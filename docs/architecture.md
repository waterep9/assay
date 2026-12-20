# Assay 架构说明

本文说明 Assay 的分层职责、关键数据模型、提交与执行时序、并发控制与安全模型，以及可演进路径。实现代码位于 `src/assay/`。

## 1. 分层与依赖

```
api.py ──► service.py ──► policy.py         （Profile 规格 / 覆盖值钳制 / 静态 AST）
              │  ├──────► security.py       （作用域 / 凭证解析 / 令牌桶）
              │  ├──────► queue.py ──► runtime.py ──► bootstrap.py（隔离子进程）
              │  ├──────► audit.py / metrics.py / ids.py
              │  └──────► db.py             （SQLite WAL / 可嵌套写事务）
              └────────► seed.py / cli.py（工具入口）
```

- **接入层 `api.py`**：FastAPI 路由、`require(*scopes)` 依赖（认证 → 令牌桶 → 作用域）、请求体 1MiB 限制中间件、`{"error": {...}}` 错误信封、lifespan 启停 worker/sweeper、静态控制台。
- **领域服务 `service.py`**：唯一编排入口。所有校验、幂等判断、配额检查、队列上限、作业落库与审计在同一 `db.write()` 事务中完成；查询/总览/指标/完整性巡检也在此收口。
- **策略层 `policy.py`**：Profile 规格规范化（未知字段 fail-closed、`network=true` 拒绝）、`spec_sha256`、生效资源钳制 `resolve_limits`、静态 AST 检查 `analyze_code`。
- **执行层 `queue.py` + `runtime.py` + `bootstrap.py`**：队列租约状态机、看门狗与资源判定、子进程内审计钩子。
- **持久层 `db.py`**：SQLite WAL，线程局部连接，进程级 `RLock` + `BEGIN IMMEDIATE`，可嵌套事务上下文，不读取系统时间（时间由调用方注入，便于测试与确定性重放）。

## 2. 数据模型（SQLite）

| 表 | 关键列与约束 | 作用 |
| --- | --- | --- |
| `meta` | `key PK, value` | 启动引导/种子标记（`seeded_at`） |
| `api_keys` | `id PK, name, prefix, key_hash UNIQUE, scopes_json, rate_capacity, rate_refill, max_concurrency, active, created_at, last_used_at` | 只存 SHA-256 摘要；`safe-delete` 之外无明文 |
| `profiles` | `id PK, name UNIQUE, description, created_at` | Profile 身份 |
| `profile_versions` | `id PK, profile_id, version, spec_json, spec_sha256, created_by, created_at`，`UNIQUE(profile_id, version)`、`UNIQUE(profile_id, spec_sha256)` | 只追加不可变版本；同规格拒绝 |
| `jobs` | 状态/租约/资源/结果列；`status, visible_at`、`key_id, status`、`created_at DESC`、`profile_name, profile_version` 索引 | 作业主体；`lease_token` 围栏、`attempts`、`revision` |
| `idempotency` | `PRIMARY KEY(key_id, idem_key), request_sha256, job_id, status_code, created_at` | 幂等记录与作业同事务插入 |
| `artifacts` | `id PK, job_id, name, sha256, size, content_type, created_at`，`UNIQUE(job_id, name)`，`sha256` 索引 | 产物元数据；blob 以 `sha256` 内容寻址存放于 `data/artifacts/<sha[:2]>/<sha>` |
| `audit` | `id AUTOINCREMENT, ts, actor, action, target, detail_json, prev_hash, hash` | 防篡改哈希链 |

事务边界约定：

- 写：`with db.write() as conn:` → `RLock` + `BEGIN IMMEDIATE`；嵌套调用复用外层事务；异常 `ROLLBACK`（`BaseException`）。
- 读：使用线程局部连接的自动提交查询，不额外开事务；WAL 允许读与写并发。
- WAL 模式只在初始化连接设置一次；`busy_timeout=5000`、`synchronous=NORMAL`、`foreign_keys=ON` 在每个连接设置。

## 3. 提交流水线（受理阶段）

`POST /api/jobs` → `Service.submit_job`，全部在一个写事务内：

1. 参数校验（Pydantic `extra=forbid`）：字段类型/长度/范围；`Idempotency-Key` 非空且 ≤128 字符。
2. 计算 `submission_fingerprint`（规范化 JSON 的 SHA-256，覆盖 profile/code/stdin/args/files/五类覆盖值）。
3. **幂等短路**：查 `idempotency(key_id, idem_key)`；命中且指纹一致 → 返回原作业 `202` + `X-Idempotent-Replay: true`（早于 Profile/配额/队列检查，因此重放不受配额约束）；指纹不同 → `409 idempotency_conflict`。
4. 解析 `profile` 引用为 `(name, pinned_version)`；查 Profile 与版本（`404 profile_not_found` / `profile_version_not_found`）。
5. 提交体校验（非空代码、体积/数量硬上限、文件相对路径合法性、覆盖值为正整数）。
6. **静态策略**：`effective_blocked_modules(spec)` 合并强制黑名单与 `extra_blocked_modules`；`analyze_code` 先 `ast.parse`（语法错误 `422 syntax_error` 带行列），再遍历产生 findings（最多 50 条）。有任何 finding → `422 policy_rejected`，不建作业。
7. **生效限额**：`resolve_limits(spec, submission)` 把请求覆盖值钳制到 Profile 区间，记录到作业行（`timeout_ms/memory_mb/max_output_bytes/max_artifacts/max_artifact_bytes/max_attempts`）。
8. **队列上限**：`COUNT(status='queued') >= max_queue_depth` → `503 queue_full`。
9. **Key 配额**：`COUNT(key_id=? AND status IN ('queued','running')) >= key.max_concurrency` → `429 quota_exceeded`。
10. 插入 `jobs`（`status='queued'`、`visible_at=now`、`lease_token=0`、`attempts=0`、`revision=1`）、插入 `idempotency`（若提供）、追加审计 `job.submitted`；计数器 `assay_jobs_submitted_total`。

> 说明：Profile 版本钉住的是提交时的版本号，作业行同时保存 `profile_name/profile_version` 与已钳制的实际限额，因此后续 Profile 升级或回滚都不会改变作业执行语义。

## 4. 队列、租约与取消

### 4.1 领取（claim）

- Worker 先做只读探测：`SELECT 1 FROM jobs WHERE status='queued' AND visible_at<=now LIMIT 1`；无作业则直接返回，不进写事务（避免空转抢写锁）。
- 有作业时在写事务内循环取最老的 `queued` 行：
  - 若 `attempts >= max_attempts` → 置 `internal_error / attempts_exhausted` 并审计 `job.lease_expired(action=exhausted)`；
  - 否则 `lease_token = lease_token + 1`、`attempts = attempts + 1`、`status='running'`、`lease_owner=worker_id`、`lease_until=now+TTL`、`started_at=COALESCE(started_at, now)`、`revision+1`，审计 `job.started`。

### 4.2 执行与心跳

`Worker` 线程调用 `Service.process_next(worker_id)`：

1. `JobQueue.claim` 得到作业行与 `lease_token`。
2. `LocalExecutor.execute` 准备独立运行目录（`work/<job>-<rand>/`，含 `work/`、`work/out`、`work/tmp`、`work/inputs`、`bootstrap.py`、`spec.json`），拉起 `python -I -S -B bootstrap.py spec.json`（使用 `sys._base_executable` 规避 Windows venv 启动器的 PID 问题）。
3. 看门狗主循环（约 10ms 粒度）：
   - `elapsed > timeout` → 杀进程树，原因 `timeout`；
   - 每 20ms 采样峰值内存（Windows `GetProcessMemoryInfo` / POSIX `/proc/<pid>/status`），超过 `memory_mb` → 杀进程，原因 `memory_exceeded`；
   - 每 `heartbeat_interval_s` 调用 `on_tick` → `JobQueue.heartbeat(job_id, worker_id, token)`：续租 `lease_until`；若作业 `cancel_requested=1` 返回 `cancel` → 杀进程；若 token/owner 不匹配返回 `lease_lost` → 杀进程；
   - 每 150ms 巡检 `out/` 目录：符号链接/非法文件/数量超 `max_artifacts`/累计体积超上限 → 杀进程，原因 `artifact_limit`；
   - stdout/stderr 读取线程各自计数，累计超过 `max_output_bytes` 时截断并触发 `output_exceeded`。
4. 等待进程退出，读取输出、`violations.jsonl`、`result.json`，按优先级给出判定（见 §5）。
5. `JobQueue.finish(job_id, token, outcome)`：单写事务内校验 `status='running' AND lease_token=token`（否则返回 `False`，不覆盖状态）；若 `cancel_requested` 强制改写为 `canceled` 并清空产物；仅 `succeeded/failed` 收集产物：写 blob（内容寻址、临时文件 + `os.replace`）并插入 `artifacts`；条件 UPDATE 写回状态/输出/violations/耗时/内存；审计 `job.completed`；更新计数器。
6. `finally` 清理运行目录（失败被捕获，不影响 worker 存活）。

### 4.3 过期回收与围栏

`Sweeper` 线程每 `sweeper_interval_s` 调用 `JobQueue.sweep_expired()`（单写事务）：

- 选出 `status='running' AND lease_until IS NOT NULL AND lease_until < now`（严格小于）的作业；
- `attempts >= max_attempts` → `internal_error / lease_expired`，清空 `lease_owner/lease_until`，审计 `job.lease_expired(action=dead)`；
- 否则 → 重生为 `queued`（保留 `attempts` 与 `lease_token`），审计 `job.requeued(action=requeued)`。

围栏性质：`lease_token` 单调递增且 `finish` 必须匹配 `(status='running', lease_token)`，因此「已被回收并重新领取」的旧持有者迟到写回不会污染新结果；旧持有者的心跳也会得到 `lease_lost`，看门狗随即终止其子进程。

### 4.4 取消语义

- 对 `queued`：直接置 `status='canceled'`、`verdict_reason='canceled'`、`cancel_requested=1`，审计 `job.canceled(from=queued)`，不经过 worker。
- 对 `running`：只置 `cancel_requested=1` 并审计 `job.cancel_requested(from=running)`；下一次心跳返回 `cancel` → 看门狗杀子进程 → `finish` 时即使 `outcome.status=succeeded` 也被改写为 `canceled`、丢弃 stdout 并清空产物（不写 blob/不插 artifacts）。
- 对终态：`409 job_finished`。

## 5. 判定语义

`LocalExecutor` 在进程退出后按固定优先级计算 `status/reason`：

1. 看门狗原因 `canceled` → `canceled / canceled`
2. 存在 `violations`（运行时钩子记录） → `policy_violation / policy:<第一条 rule>`
3. `timeout` → `timeout / timeout`
4. `memory_exceeded` / 子进程 `MemoryError`（退出码 87） → `memory_exceeded / memory_limit`
5. `output_exceeded` → `output_exceeded / output_limit`
6. `artifact_limit` → `artifact_limit_exceeded / artifact_limit`
7. `lease_lost` → `internal_error / lease_lost`
8. 退出码 86 或结果信封 `tripped=true` → `policy_violation / policy:runtime`
9. 退出码 0 → `succeeded / ok`
10. 其他非零退出 → `failed / nonzero_exit`（有结果信封）或 `process_crashed`（无信封）

产物收集仅在 `succeeded/failed` 时进行；收集阶段若发现符号链接/非法文件/数量或单文件超限，会改判 `artifact_limit_exceeded` 并丢弃全部产物。

## 6. 隔离执行与安全模型

### 6.1 静态层（受理期，`policy.py`）

| 维度 | 规则 |
| --- | --- |
| 导入 | 根模块必须属于 `sys.stdlib_module_names` 且不在 `MANDATORY_BLOCKED_MODULES`（`socket/ssl/subprocess/multiprocessing/ctypes/http/urllib/importlib/runpy/pty/venv/pip/winreg/...`）与 Profile 的 `extra_blocked_modules` 中；禁止相对导入 |
| 调用 | 禁止 `eval/exec/compile/__import__/breakpoint`；禁止 `os.system/popen/exec*/spawn*/fork/kill/startfile` 等属性调用；`getattr/setattr/delattr/hasattr` 第二参数为字面量时检查危险属性，否则判 `dynamic_attribute_access` |
| 属性/名称 | 任何 `__dunder__` 属性、`f_globals/f_locals/f_back/f_code/tb_frame/mro/_getframe` 等危险属性；`__builtins__/__loader__/__spec__/__package__` 名称 |
| 语法 | `ast.parse` 失败直接 `422 syntax_error`（带行列），findings 最多返回 50 条按行列排序 |

### 6.2 运行时层（`bootstrap.py`）

子进程以 `-I -S -B` 启动（隔离模式、不导入 site、不写 pyc），先读取 spec 并 `compile` 用户代码，再安装 `sys.addaudithook`，随后 `exec`。钩子含重入保护（`state["in_hook"]`）与终结窗口（`state["finalizing"]`，用于异常回溯与写结果信封），处理：

| 事件族 | 处理 |
| --- | --- |
| `open` / `os.listdir` / `os.scandir` / `os.chdir` | 计算 `realpath` 后判定：写只在 `out/`、`tmp/` 内允许；读只在工作目录与解释器/标准库路径允许；越界记 `fs_write` / `fs_read` |
| `os.remove/rmdir/mkdir/rename/link/chmod/chown/truncate/utime` | 目标必须在可写根内，否则 `fs_write` |
| `os.symlink` | 直接禁止 `symlink` |
| `os.system/exec/posix_spawn/spawn/fork/forkpty/kill/killpg/startfile`、`subprocess.Popen`、`pty.spawn` | `process_spawn` |
| `socket.connect/bind/sendto/...`、`urllib.Request`、`http.client.connect`、`ftplib/smtplib/...` | `network` |
| `ctypes.dlopen/dlsym/call_function` | `native_call` |
| `object.__getattr__` | 仅当调用者为用户帧（`caller_is_user()`）时拦 `dunder_access`，避免回溯格式化误伤 |
| `exec` / `compile` | 用户帧直接触发 → `blocked_call` |
| `import` | 用户帧导入黑名单模块 → `blocked_import` |

违规处理：记录到 `violations.jsonl`（按 rule 去重）并抛出 `PolicyViolation`；若用户代码捕获它继续执行，`state["tripped"]` 仍为真，最终以退出码 86 结束；结果信封写入运行目录（父进程保护，用户不可写）。捕获到 `MemoryError` 以退出码 87 结束并标记 `memory_exceeded`。

POSIX 上额外设置 `RLIMIT_AS`（`memory_mb + 32MiB` 预留解释器映射）、`RLIMIT_CPU`（`timeout_s+2`）、`RLIMIT_CORE=0`、`RLIMIT_NOFILE=64` 作为兜底；Windows 上由父进程看门狗按 WorkingSet 轮询强制。

### 6.3 边界声明

该模型是**进程级 + 语言级纵深防御**，不提供内核级隔离：同一台机器上恶意代码若绕过 Python 解释器约束（如 CPython 漏洞）仍可能逃逸。生产部署必须叠加操作系统/容器层隔离（rootless、只读根、seccomp/AppArmor/gVisor、断网、cgroup 限额），并将 API 与执行 worker 分离。`network=true` 在 Profile 校验阶段即被拒绝，平台不提供出网执行能力。

## 7. 产物内容寻址与完整性

- 运行目录隔离：`work/<job>-<rand>/work` 为子进程 cwd；`inputs/` 写入提交文件（相对路径经 `safe_relative_path` 校验，拒绝绝对路径、`..`、反斜杠、盘符、控制字符）。
- 收集：遍历 `out/`（不跟随链接），校验普通文件、数量、单文件大小，按 SHA-256 命名，MIME 由 `mimetypes` 推断。
- 存储：blob 写入 `artifacts/<sha[:2]>/<sha>`（先写临时文件再 `os.replace`，已存在则跳过）；元数据行 `UNIQUE(job_id, name)`。
- 读取：`GET /api/jobs/{id}/artifacts/{name}` 读 blob 后重算 SHA-256 与长度；缺失或篡改 → `500 artifact_corrupt`。
- 巡检：`Service.verify_all()` 同时校验审计链与所有产物引用（missing/corrupt 列表），CLI `verify` 退出码反映结果。

## 8. 幂等、限流与配额

- **幂等键**：作用域 `(key_id, idem_key)`，主键保证并发同键只有一个事务能插入；其他请求在锁内重查命中记录并按指纹判定重放/冲突。指纹使用规范化 JSON（`sort_keys + 紧凑分隔符`）避免键序/空白差异。
- **令牌桶**：`TokenBucketLimiter.allow(bucket=key.id, capacity, refill)`，按单调时钟补充；拒绝时 `429 rate_limited` + `Retry-After = ceil(retry)`。进程内内存态，重启即清空。
- **配额**：按 Key 统计 `queued + running` 作业数，提交事务内计数并插入，写锁串行化保证不超卖；重放旁路配额。
- **队列水位**：全局 `queued` 计数 ≥ `max_queue_depth` → `503 queue_full`（先于配额检查）。

## 9. 审计

- 追加：`hash = sha256(f"{prev}|{ts:.6f}|{actor}|{action}|{target}|{detail_json}")`，`detail_json` 为规范化 JSON；首条 `prev = "0"*64`。
- 动作：`key.created/revoked`、`profile.created/version_created`、`job.submitted/started/completed/canceled/cancel_requested/requeued/lease_expired`。
- 校验：按 id 顺序重算，返回 `{ok, checked, broken_at, reason, total}`；`reason` 为 `prev_hash_mismatch` 或 `hash_mismatch`。
- 审计写入与业务写共享同一事务（`db.write()` 可嵌套），保证一致性；列表接口倒序返回最近条目与 `last_id`。

## 10. 可观测性

- `/metrics` 每次抓取渲染：Gauge 从数据库实时聚合（状态分布、队列深度、运行中、最老排队年龄、产物计数/字节、Profile/版本/Key 数、worker 配置数、构建信息）；Counter 来自进程内 `Metrics` 累加器。
- 日志：`assay.api` / `assay.queue` 记录未处理异常与 worker 循环错误；uvicorn 记录访问日志。

## 11. 性能与扩展分析

- 单进程约束：Python GIL + SQLite 单写者模型使受理吞吐约 300–600 rps 量级（视机器而定），读接口吞吐随并发升高而下降、延迟线性上升，属于单进程饱和而非锁竞争。
- 端到端作业吞吐主要由**子进程启动 + 用户代码执行耗时**决定（本机约 125–156ms/作业，2 worker 理论 ~14 作业/s，实测 cycle 并发 4 达 14.2 作业/s）。提升路径：增加 worker 数/进程池、或替换为容器池执行后端。
- 写入优化点（已实施）：仅初始化连接设置 WAL；`synchronous=NORMAL`/`busy_timeout` 逐连接；空闲 worker 只读快速路径；幂等表主键；队列/状态/Key/Profile 索引；`_touch_key` 30 秒节流减少无谓写事务。
- 扩展路线：
  1. `Database` 接口抽象 → PostgreSQL（读多写少、多实例）；
  2. `JobQueue` 用 Redis Streams/SQS 重写领取/租约/可见性超时，实现多机 worker 池；
  3. `LocalExecutor` 增加容器后端（同一 `RunOutcome` 契约，判定口径不变）；
  4. 令牌桶换共享存储；审计链定期锚定外部不可变存储；
  5. 判题封装：在平台之上加「用例集 + 输出比对」批作业层，本平台保持只做隔离执行与确定性判定。
