# Assay · 隔离代码执行与判定平台

**Assay**（试金）是一个面向「不受信任 Python 代码」的**隔离执行与可复核判定平台**：它把一段用户代码、一份版本化的执行策略（Profile）和一组资源上限组合成作业，交给后台 worker 在隔离子进程中执行，输出**确定性的机器判定**（`status` + `verdict_reason`）、受限输出与内容寻址产物，并把全过程写入防篡改审计链。

它不是「在线判题玩具脚本」，而是一套可落地的评测/执行控制面：静态 AST 策略 + 运行时审计钩子双层拦截、租约队列与围栏写回、资源看门狗、幂等与配额、版本钉住、产物完整性校验、Prometheus 指标与中文控制台一应俱全。

![控制台总览](docs/console-overview.png)

> 控制台截图由真实 `seed` 数据在 Chrome headless 下生成（`docs/console-job-detail.png`、`console-profiles.png`、`console-audit.png`、`console-jobs.png`、`console-submit.png` 同目录）。

---

## 1. 解决什么问题

在线评测、AI 生成代码验证、低代码数据脚本、客户自带规则脚本等场景都有一个共同难题：**代码不可信，但结果必须可信**。

- 直接 `exec` / `subprocess` 跑用户代码：一次 `open("../secret")`、死循环或 1GB 输出就可能拖垮或污染宿主；
- 用「全局固定超时 + 一个容器镜像」：无法按任务分档、策略不可追溯、判定口径含糊（退出码非 0 到底是失败、超时还是违规？）；
- 重复提交同一份作业：要么重复收费/重复占资源，要么重试把结果覆盖；
- 产物散落磁盘：无法校验、无法去重、无法证明「这个结果就是那次执行的」。

Assay 的答案是：**策略版本化 + 双层纵深防护 + 租约围栏判定 + 内容寻址产物 + 哈希链审计**，所有资源上限与判定语义都是显式、可测试、可复现的。

---

## 2. 核心特性

- **版本化 Profile 策略**：只追加不可变的 Profile 版本（`name@version` 钉住旧版），同规格再追加 409，未知字段/网络开启 fail-closed；请求级覆盖值被**钳制**到 Profile 上下限而非隐式拒绝。
- **静态 AST 策略**：受理时即拒绝危险导入（`socket/subprocess/ctypes/importlib/...`）、非标准库导入、相对导入、`eval/exec/__import__`、危险 `os` 调用、双下划线与动态属性访问、`__builtins__` 访问，返回带行列的 findings。
- **运行时审计钩子**：隔离子进程先编译再装 `sys.addaudithook`，拦截越界读写（仅 `out/`、`tmp/` 可写）、`os.rename/mkdir/chmod/...`、进程创建、网络、原生调用、动态 `exec/compile/import` 与用户帧敏感属性访问；违规退出码 86，且**捕获异常也无法绕过**。
- **确定性判定语义**：`status`（10 个终态枚举）+ `verdict_reason` 分离；超时、内存超限、输出超限、产物超限、策略违规、取消、进程崩溃都有明确归因。
- **租约队列与围栏**：`lease_token` 单调自增 + `lease_owner` + `attempts`；过期回收重排或耗尽转 `internal_error/lease_expired`；迟到写回被条件 UPDATE 拒绝；运行中取消经心跳传递、写回时强制改写并丢弃产物。
- **幂等与配额**：`Idempotency-Key` 按 `(Key, key)` 作用域 + 请求指纹，重放返回原作业并带 `X-Idempotent-Replay: true`，同键异体 409；Key 未完成配额（防单 Key 占满队列）与全局队列上限；令牌桶限流。
- **内容寻址产物**：`out/` 目录产物按 SHA-256 去重存储，读时校验摘要与大小；损坏/缺失返回 `artifact_corrupt`；`verify_all` 与 CLI `verify` 可巡检。
- **防篡改审计链**：业务写、审计、幂等记录在同一事务提交；链哈希覆盖落库字符串，任意篡改可定位 `broken_at`。
- **可操作界面**：原生 JS 单页控制台（总览/作业/详情/提交执行/Profile 策略/审计链）+ REST API + CLI（`seed / verify / run / serve`）。
- **可观测性**：自实现 Prometheus 文本指标（队列深度、状态分布、提交/完成/违规/限流/幂等重放/租约回收计数）。
- **单进程零外部依赖**：Python 标准库 + FastAPI + SQLite WAL，`docker compose` 或本地 venv 一条命令即可运行。

---

## 3. 架构总览

```
                 ┌──────────────────────────────────────────────────────────────┐
  HTTP / 控制台   │ 接入层 api.py                                                │
                 │ FastAPI 路由 · 作用域鉴权 · 令牌桶 · 错误信封 · 1MiB 体积限制 │
                 │ lifespan 启停 Worker / Sweeper · 静态控制台 static/index.html│
                 └──────────────┬───────────────────────────────────────────────┘
                                │
                 ┌──────────────▼───────────────────────────────────────────────┐
 领域服务层        │ service.py                                                   │
                 │ 提交校验 · Profile 解析与钉版 · 静态策略 · 覆盖值钳制 · 配额   │
                 │ 幂等指纹 · 审计 · 总览/指标 · 产物完整性校验                   │
                 │ 支撑：policy.py / security.py / audit.py / metrics.py / ids.py│
                 └──────────────┬───────────────────────────────────────────────┘
                                │
        ┌───────────────────────┼────────────────────────────┐
        │                       │                            │
┌───────▼────────┐    ┌─────────▼──────────┐       ┌──────────▼────────────┐
│ 队列与围栏      │    │ 本地隔离执行器      │       │ 持久化 db.py           │
│ queue.py       │    │ runtime.py         │       │ SQLite WAL · 线程局部  │
│ JobQueue       │    │ 子进程 · 看门狗     │       │ 连接 · RLock+          │
│ Worker/Sweeper │    │ 资源采样 · 产物收集 │       │ BEGIN IMMEDIATE · 可嵌套│
│ 租约/心跳/取消  │    │ bootstrap.py(+审计)│       │ 事务 · 审计哈希链      │
└────────────────┘    └────────────────────┘       └───────────────────────┘
```

更详细的分层、数据表、状态机与时序分析见 [`docs/architecture.md`](docs/architecture.md)。

### 目录结构

```
assay/
├── src/assay/
│   ├── api.py            # FastAPI 接入层：路由、鉴权依赖、错误处理、体积中间件、lifespan
│   ├── service.py        # 领域服务：提交/查询/取消/产物/审计/总览/指标
│   ├── policy.py         # Profile 规格校验、覆盖值钳制、AST 静态策略
│   ├── security.py       # 作用域、凭证解析、令牌桶
│   ├── queue.py          # 租约队列、心跳、围栏写回、过期回收、Worker/Sweeper
│   ├── runtime.py        # 隔离子进程看门狗、资源限制、判定映射、产物收集
│   ├── bootstrap.py      # 子进程引导脚本（仅标准库）+ sys.addaudithook
│   ├── db.py             # SQLite WAL、schema、可嵌套写事务
│   ├── audit.py          # 审计哈希链追加/校验
│   ├── metrics.py        # 自实现 Prometheus 计数器与文本渲染
│   ├── seed.py           # 演示 Profile / Key / 7 个覆盖主要判定的样例作业
│   ├── cli.py            # seed / verify / run / serve
│   ├── config.py / errors.py / ids.py
│   └── static/index.html # 单页控制台（原生 JS）
├── tests/                # 259 个 pytest 用例（单元/集成/HTTP/并发/租约/E2E）
├── scripts/
│   ├── scenarios.py      # 115 项端到端故障与安全场景演练（离线）
│   └── bench.py          # HTTP 基准压测（read / cycle / submit）
├── docs/                 # 架构说明与控制台截图
├── Dockerfile / docker-compose.yml / Makefile / pyproject.toml
└── README.md
```

---

## 4. 关键设计取舍

| 主题 | 取舍 | 理由与边界 |
| --- | --- | --- |
| 隔离模型 | **静态 AST 白名单 + `sys.addaudithook` 运行时拦截 + 子进程看门狗**，而非每作业容器 | 单机零依赖、子进程启动约 125–156ms，适合中等吞吐判题；**不宣称内核级隔离**，生产应把 worker 放进 rootless、只读根文件系统、`seccomp/AppArmor` 或 gVisor 容器并断网。`network=true` 直接拒绝（fail-closed）。 |
| 静态 vs 运行时 | 静态在受理时拒绝（不占队列、返回行列）；运行时兜底防绕过 | 静态拒绝提供即时、可解释反馈；运行时钩子防护动态构造与标准库间接路径，钩子内用重入标志 + `caller_is_user()` 限定用户帧，避免回溯格式化误伤；捕获 `PolicyViolation` 仍以 86 退出。 |
| 判定语义 | `status` + `verdict_reason` 双字段；优先级 `canceled > violations > timeout > memory > output > artifact > policy > exit code` | 调用方按 `status` 路由、按 `verdict_reason` 归因；只有 `succeeded/failed` 才收集产物（取消/违规/超限一律丢弃），避免「失败但留下半截产物」被误用。 |
| 覆盖值处理 | 请求级 `timeout_ms/memory_mb/...` **钳制**到 Profile 区间（`resolve_limits`） | 调用方可以「要更小」，但不能越权放大；实际生效值落盘在作业详情里可审计。Profile 用 `name@version` 钉住，升级 Profile 不影响重放。 |
| 队列与租约 | `lease_token` 自增围栏 + `lease_until` + `attempts`；`finish` 条件 UPDATE 匹配 `status='running' AND lease_token` | 防「已过期被回收的旧持有者迟到写回覆盖新结果」；回收按 `lease_until < now` 严格小于；尝试耗尽转 `internal_error/lease_expired`。取消对运行中只置 `cancel_requested`，由心跳传给看门狗杀进程，写回时再强制改写为 `canceled` 并丢弃产物。 |
| 幂等 | `Idempotency-Key` 作用域 `(key_id, idem_key)` + `submission_fingerprint`（规范化 JSON SHA-256） | 幂等查找先于 Profile/配额/队列检查：同键同体返回原作业（202 + `X-Idempotent-Replay: true`），同键异体 409 `idempotency_conflict`，跨 Key 互不影响；并发同键仅一个胜者（主键 + 写锁事务）。 |
| 产物存储 | 内容寻址 `artifacts/<sha[:2]>/<sha256>`，临时文件原子 `os.replace`；元数据按 `(job_id, name)` 关联 | 跨作业自然去重（同内容只存一份）；读取时重算 SHA-256 与长度，篡改/缺失返回 500 `artifact_corrupt`；`verify_all` 可全量巡检。 |
| 持久化 | SQLite WAL + 线程局部连接 + 进程级 `RLock` + `BEGIN IMMEDIATE`；可嵌套 `db.write()` | 零外部依赖、事务边界清晰（业务写 + 幂等记录 + 审计同事务）；代价是写吞吐受单进程 GIL 与写锁串行化限制，多实例部署需替换为 Postgres/Redis。WAL 只在初始化连接设置一次，`synchronous=NORMAL`/`busy_timeout` 逐连接设置。 |
| 队列空闲路径 | Worker 先做只读 `SELECT 1` 判断是否有可领作业，再决定是否进写事务 | 避免多 worker 空轮询时反复抢写锁，保护受理吞吐。 |
| 限流与配额 | 令牌桶管**请求速率**（429 + `Retry-After`）；Key `max_concurrency` 管**未完成作业数**（429 `quota_exceeded`）；全局 `max_queue_depth` 管**队列水位**（503 `queue_full`） | 三种拒绝语义分开，便于调用方区分「慢一点」「别占坑」「系统满了」。令牌桶为进程内内存实现，多实例需共享限流。 |
| 审计 | 哈希链覆盖**落库字符串** `prev|ts(6位)|actor|action|target|detail_json`，写入前规范化 | 校验时不重建 JSON，规避浮点/键序漂移；断链返回 `broken_at + reason`；审计与业务同事务，不会出现「操作成功但无审计」。 |

---

## 5. 快速开始

### 5.1 本地运行（Windows / Linux / macOS）

要求 Python ≥ 3.10（验证环境 Python 3.12）。

```bash
# 1) 建虚拟环境并安装（含 pytest / pyflakes）
python -m venv .venv
.venv/Scripts/python.exe -m pip install -e ".[dev]"   # Linux/macOS: .venv/bin/python

# 2) 写入演示 Profile / API Key / 7 个样例作业（覆盖成功、失败、超时、违规、输出超限等）
.venv/Scripts/python.exe -m assay.cli --db data/assay.db --data data seed
#    输出里 data/demo_tokens.json 含 admin / runner / auditor 三个演示令牌

# 3) 启动服务与控制台（默认 127.0.0.1:8080）
.venv/Scripts/python.exe -m assay.cli --db data/assay.db --data data serve --port 8080
```

打开 <http://127.0.0.1:8080/>，从 `data/demo_tokens.json` 复制 `runner` 或 `admin` 令牌填入右上角 API Key 即可操作（也支持 `/?token=<token>#/jobs` 深链）。

> 也可以用 `Makefile`：`make install` / `make seed` / `make serve PORT=8080` / `make test` / `make lint` / `make scenarios` / `make bench`。

### 5.2 CLI 同步执行一段代码

```bash
# 无需先建 Profile：--profile strict 不存在时会按内置默认规格自动创建
.venv/Scripts/python.exe -m assay.cli --db data/try.db --data data-try run \
  --profile strict \
  --code 'from pathlib import Path
print("hello assay")
Path("out/result.txt").write_text("ok", encoding="utf-8")'
```

输出为 JSON（`status`、`verdict_reason`、`stdout`、`stderr`、`duration_ms`、`violations`、`artifacts`…）。

### 5.3 校验审计链与产物

```bash
.venv/Scripts/python.exe -m assay.cli --db data/assay.db --data data verify
# ok=true 时退出码 0；审计断链或产物损坏/缺失时返回 ok=false 且退出码 1
```

### 5.4 Docker / Compose

```bash
docker compose up --build -d          # 首次可先 docker compose run --rm assay assay seed
docker compose config                 # 校验 compose 文件
```

- 镜像基于 `python:3.12-slim`，以非 root `assay`（uid 10001）运行，带 `/healthz` HEALTHCHECK，数据卷挂载 `/data`。
- **如实说明**：本机环境没有 Docker，容器未实机运行；已完成的是 compose YAML 结构校验、`pip install --no-build-isolation --no-deps --target ... .` 非可编辑安装验证（`static/index.html` 随包打包）、以及同一份代码在本地 venv + 独立数据目录下的完整启动/种子/压测验证。

### 5.5 配置项（环境变量）

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `ASSAY_DB` | `data/assay.db` | SQLite 数据库路径（WAL） |
| `ASSAY_DATA` | `data` | 数据目录（`artifacts/`、`work/`、`assay.token`） |
| `ASSAY_WORKERS` | `2` | 后台 worker 线程数（每个 worker 串行执行一个作业子进程） |
| `ASSAY_LEASE_TTL` | `30` | 作业租约 TTL（秒） |
| `ASSAY_HEARTBEAT_INTERVAL` | `0.15` | 执行看门狗心跳/取消巡检间隔（秒） |
| `ASSAY_POLL_INTERVAL` | `0.05` | 空闲 worker 轮询间隔（秒） |
| `ASSAY_SWEEPER_INTERVAL` | `0.2` | 过期租约回收线程间隔（秒） |
| `ASSAY_MAX_BODY_BYTES` | `1048576` | HTTP 请求体上限（字节，超限 413） |
| `ASSAY_MAX_QUEUE_DEPTH` | `1000` | 全局排队作业上限（超限 503） |
| `ASSAY_RATE_CAPACITY` | `600` | 新建 Key 默认令牌桶容量 |
| `ASSAY_RATE_REFILL` | `300` | 新建 Key 默认令牌桶回复速率（令牌/秒） |
| `ASSAY_ADMIN_KEY` | （自动生成） | 指定引导管理员令牌；未指定则首次生成并写入 `<data>/assay.token` |
| `ASSAY_KEEP_WORKDIRS` | `0` | 设为 `1` 保留作业工作目录（排障用，会持续占磁盘） |

---

## 6. 使用指南

### 6.1 提交作业

```bash
curl -s http://127.0.0.1:8080/api/jobs \
  -H "Authorization: Bearer <runner-token>" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: order-2026-0001" \
  -d '{
    "profile": "strict",
    "code": "import sys\nprint(\"args:\", sys.argv[1:])\nprint(\"stdin:\", sys.stdin.read().strip())\nfrom pathlib import Path\nPath(\"out/report.txt\").write_text(\"done\", encoding=\"utf-8\")\n",
    "stdin": "hello\n",
    "args": ["--mode", "fast"],
    "files": [{"name": "inputs/a.csv", "content": "id,value\n1,2\n"}],
    "timeout_ms": 500,
    "memory_mb": 64
  }'
```

响应 `202`，返回作业详情（`id`、`status: queued`、生效 `limits`、`profile: {name, version}` 等）。之后轮询 `GET /api/jobs/{id}`，直到 `status` 进入终态。

### 6.2 作业状态与判定原因

终态集合：`succeeded`、`failed`、`timeout`、`policy_violation`、`memory_exceeded`、`output_exceeded`、`artifact_limit_exceeded`、`canceled`、`internal_error`（非终态：`queued`、`running`）。

| `status` | 典型 `verdict_reason` | 含义 |
| --- | --- | --- |
| `succeeded` | `ok` | 退出码 0，无策略违规，未超任何上限 |
| `failed` | `nonzero_exit` / `process_crashed` | 用户非零退出或未捕获异常（异常回溯在 `stderr`） |
| `timeout` | `timeout` | 超过生效 `timeout_ms`，进程树被杀 |
| `memory_exceeded` | `memory_limit` | 内存采样超过 `memory_mb`（或子进程 `MemoryError`） |
| `output_exceeded` | `output_limit` | stdout/stderr 合计超过 `max_output_bytes`，内容截断 |
| `artifact_limit_exceeded` | `too_many_artifacts` / `artifact_too_large` / `artifact_limit` / `artifact_symlink` / `artifact_invalid` | 产物数量/单文件体积/总体积/链接等违规，产物丢弃 |
| `policy_violation` | `policy:<rule>`（如 `policy:fs_write`） | 运行时审计钩子拦截；`violations` 给出 `rule/event/detail`，退出码 86 |
| `canceled` | `canceled` | 排队或运行中被取消，产物丢弃 |
| `internal_error` | `lease_expired` / `attempts_exhausted` / `lease_lost` / `executor_error` | 租约/调度/执行器层异常，不是用户代码语义 |

补充：`policy_rejected`（422）与 `syntax_error`（422）发生在**受理阶段**，不会创建作业、不占队列。

### 6.3 取消、重试与幂等

- `POST /api/jobs/{id}/cancel`：`queued` 直接转 `canceled`；`running` 只置 `cancel_requested=true`，worker 心跳感知后杀进程并写回 `canceled`；终态作业取消返回 `409 job_finished`。
- 重试：作业被领取时 `attempts+1`；worker 崩溃/租约过期由 sweeper 回收：`attempts < max_attempts` 重新排队，否则 `internal_error/lease_expired`。
- 幂等：同一 API Key + 同一 `Idempotency-Key` + 同一请求体 → 返回原作业并带响应头 `X-Idempotent-Replay: true`（**旁路配额与队列水位检查**）；同键不同请求体 → `409 idempotency_conflict`；不同 Key 使用同一 `Idempotency-Key` 互不干扰。

### 6.4 产物

- 用户代码只能写 `out/`（会被收集为产物）与 `tmp/`（可写但不收集）；其他路径写/读/改目录都会被运行时钩子拦截。
- 下载：`GET /api/jobs/{id}/artifacts/{name}`（`name` 可含 `/` 表示子目录），响应头 `X-Artifact-Sha256` 与 `Content-Disposition`；服务端读取时重算 SHA-256 与长度，损坏或缺失返回 `500 artifact_corrupt`。
- 同一内容跨作业只存一份 blob，元数据按 `(job_id, name)` 各记一条引用（`UNIQUE(job_id, name)`）。

### 6.5 Profile 规格与覆盖值钳制

```json
{
  "max_timeout_ms": 3000,
  "default_timeout_ms": 1000,
  "max_memory_mb": 128,
  "default_memory_mb": 64,
  "max_output_bytes": 32768,
  "default_output_bytes": 8192,
  "max_artifacts": 4,
  "max_artifact_bytes": 1048576,
  "max_attempts": 2,
  "extra_blocked_modules": [],
  "network": false
}
```

| 字段 | 默认 | 合法范围 / 约束 |
| --- | --- | --- |
| `max_timeout_ms` | 5000 | 100..60000 |
| `default_timeout_ms` | 1000 | 10..`max_timeout_ms` |
| `max_memory_mb` | 256 | 32..2048 |
| `default_memory_mb` | 128 | 32..`max_memory_mb` |
| `max_output_bytes` | 65536 | 1024..1048576 |
| `default_output_bytes` | 16384 | 64..`max_output_bytes` |
| `max_artifacts` | 8 | 1..64 |
| `max_artifact_bytes` | 1048576 | 1024..16777216 |
| `max_attempts` | 2 | 1..5 |
| `extra_blocked_modules` | `[]` | 合法模块名，去重排序，最多 64 项 |
| `network` | `false` | 仅允许 `false`；`true` 直接拒绝（平台不支持出网执行） |

- 未知字段直接 422（fail-closed）；与现有版本规格完全相同的新版本返回 `409 profile_unchanged`。
- 提交里可覆盖 `timeout_ms / memory_mb / max_output_bytes / max_artifacts / max_artifact_bytes`，生效值按 Profile 区间**钳制**：`timeout_ms ∈ [10, max_timeout_ms]`、`memory_mb ∈ [32, max_memory_mb]`、`max_output_bytes ∈ [64, max_output_bytes]`、`max_artifacts ∈ [1, max_artifacts]`（不传时默认 `min(4, max_artifacts)`）、`max_artifact_bytes ∈ [1024, max_artifact_bytes]`。
- 提交硬上限（与 Profile 无关）：代码 128KiB、stdin 64KiB、输入文件 ≤16 个且总大小 ≤256KiB、参数 ≤32 个且单个 ≤256 字符、请求体 ≤1MiB。

### 6.6 静态策略规则

| 规则 | 触发示例 |
| --- | --- |
| `blocked_import` | `import socket` / `from subprocess import run` / `ctypes` / `importlib` / `http` / `urllib` …（`MANDATORY_BLOCKED_MODULES`） |
| `non_stdlib_import` | `import numpy`（仅允许 Python 标准库） |
| `relative_import` | `from . import helper` |
| `blocked_call` | `eval(...)`、`exec(...)`、`compile(...)`、`__import__(...)`、`breakpoint()` |
| `dangerous_call` | `os.system(...)`、`os.popen(...)`、`os.exec*`、`os.fork`、`os.spawn*`、`os.startfile` 等 |
| `dunder_access` | `A.__dict__`、`f.__globals__`、`getattr(x, "__class__")` 等 |
| `dynamic_attribute_access` | `getattr(x, name)`（非字符串字面量属性名） |
| `forbidden_name` | `__builtins__`、`__loader__`、`__spec__`、`__package__` |

运行时钩子补充规则（写入 `violations`）：`fs_write`、`fs_read`、`symlink`、`process_spawn`、`network`、`native_call`、`dunder_access`、`blocked_call`、`blocked_import`。

---

## 7. API 文档

所有 `/api/*`（除健康检查外）均需 `Authorization: Bearer <token>` 或 `X-API-Key: <token>`。错误统一为 `{"error": {"code": "...", "message": "...", ...}}`。完整 OpenAPI 见运行后的 `/docs` 与 `/openapi.json`。

作用域：`jobs:write`、`jobs:read`、`profiles:write`、`profiles:read`、`artifacts:read`、`audit:read`、`metrics:read`、`admin`（`admin` 可访问全部接口）。

| 方法与路径 | 所需作用域 | 说明 |
| --- | --- | --- |
| `GET /` | 无 | 单页控制台 |
| `GET /healthz` | 无 | 健康检查 `{status, version, time}` |
| `GET /metrics` | `metrics:read` | Prometheus 文本指标（gauge + counter） |
| `GET /api/whoami` | `jobs:read` / `jobs:write` / `profiles:read` | 当前 Key 的作用域与限流/配额参数 |
| `GET /api/overview` | `jobs:read` | 作业状态分布、队列水位、产物、Profile、Key、审计摘要 |
| `POST /api/admin/keys` | `admin` | 创建 API Key（返回一次性明文 `token`，只存摘要） |
| `GET /api/admin/keys` | `admin` | 列出 Key（仅前缀与元数据） |
| `POST /api/admin/keys/{key_id}/revoke` | `admin` | 吊销 Key（幂等返回最新状态） |
| `POST /api/profiles` | `admin` / `profiles:write` | 创建 Profile（v1）；重名 `409 profile_exists` |
| `GET /api/profiles` | `profiles:read` / `jobs:write` | 列出各 Profile 最新版本 |
| `GET /api/profiles/{name}?version=N` | `profiles:read` / `jobs:write` | 读取指定/最新版本 |
| `GET /api/profiles/{name}/versions` | `profiles:read` / `jobs:write` | 列出版本历史（只追加） |
| `POST /api/profiles/{name}/versions` | `admin` / `profiles:write` | 追加新版本；同规格 `409 profile_unchanged` |
| `GET /api/profiles/{name}/versions/{version}` | `profiles:read` / `jobs:write` | 读取指定版本 |
| `POST /api/jobs` | `jobs:write` | 提交作业，成功 `202`；支持 `Idempotency-Key` |
| `GET /api/jobs?status=&profile=&limit=&cursor=` | `jobs:read` | 游标分页列表（按 `rowid` 倒序），`next_cursor` 为最后一条 id |
| `GET /api/jobs/{job_id}` | `jobs:read` | 作业详情（代码、限额、输出、violations、产物、时间戳） |
| `POST /api/jobs/{job_id}/cancel` | `jobs:write` | 取消排队/运行中作业 |
| `GET /api/jobs/{job_id}/artifacts` | `artifacts:read` / `jobs:read` | 产物元数据列表 |
| `GET /api/jobs/{job_id}/artifacts/{name}` | `artifacts:read` | 下载产物（流式字节 + 完整性校验） |
| `GET /api/audit?limit=&after=` | `audit:read` | 审计条目（按 id 倒序，含 `prev_hash/hash/detail`） |
| `GET /api/audit/verify` | `audit:read` | 校验审计哈希链（`ok/checked/broken_at/reason/total`） |

### 常见错误码

| HTTP | `error.code` | 场景 |
| --- | --- | --- |
| 401 | `unauthorized` | 缺少/伪造/已吊销凭证 |
| 403 | `forbidden` | 作用域不足（`required_any` 列出所需作用域） |
| 404 | `profile_not_found` / `profile_version_not_found` / `artifact_not_found` / `not_found` | 资源不存在 |
| 409 | `profile_exists` / `profile_unchanged` / `idempotency_conflict` / `job_finished` | 状态/幂等冲突 |
| 413 | `payload_too_large` | 请求体超过上限 |
| 422 | `validation_error` / `policy_rejected` / `syntax_error` | 参数/策略/语法校验失败 |
| 429 | `rate_limited` / `quota_exceeded` | 令牌桶限流 / Key 未完成作业配额（均带 `Retry-After`） |
| 500 | `artifact_corrupt` / `internal_error` | 产物损坏或缺失 / 未预期错误 |
| 503 | `queue_full` | 全局队列达到 `max_queue_depth` |

### 指标（`/metrics` 摘要）

- Gauge：`assay_jobs{status}`、`assay_queue_depth`、`assay_running_jobs`、`assay_queue_oldest_age_seconds`、`assay_artifacts_count`、`assay_artifacts_bytes`、`assay_profiles`、`assay_profile_versions`、`assay_api_keys_active`、`assay_workers_configured`、`assay_build_info{version}`。
- Counter：`assay_jobs_submitted_total{profile}`、`assay_jobs_completed_total{status}`、`assay_jobs_canceled_total`、`assay_policy_rejections_total{rule}`、`assay_rate_limited_total{key}`、`assay_auth_failures_total{reason}`、`assay_idempotency_replays_total`、`assay_lease_expired_total{action}`、`assay_lease_lost_total`、`assay_artifacts_written_total`、`assay_artifact_bytes_total`。
- 注意：Counter 为进程内累计，重启后归零；Gauge 每次抓取实时从数据库聚合。

---

## 8. 测试与验证结果

### 8.1 自动化测试

```bash
.venv/Scripts/python.exe -m pytest tests -o addopts=''
# 259 passed
.venv/Scripts/python.exe -m pyflakes src/assay tests scripts
# 无输出（干净）
```

测试文件分工：`test_policy.py`（规格校验/静态规则）、`test_runtime.py`（真实子进程、资源限制、运行时拦截、产物、相对数据目录回归）、`test_queue.py`（租约/围栏/回收/取消）、`test_service.py`（提交/幂等/配额/Profile/审计/完整性）、`test_api.py`（HTTP 契约/权限/错误码/限流）、`test_security.py`（认证/作用域/令牌桶）、`test_e2e.py`（带真实 worker 与看门狗的端到端）、`test_concurrency.py`（并发幂等、配额不超卖、审计链并发追加、并发产物写回）、`test_cli.py`（seed/verify/run/serve）。

### 8.2 故障与安全场景演练（115/115）

```bash
.venv/Scripts/python.exe scripts/scenarios.py
# 场景演练结果：115/115 通过 · 数据目录: <临时目录>
```

覆盖：正常执行/输入/输出/产物与内容寻址去重；8 类静态拒绝 + 语法错误行列；5 类运行时越界拦截与 `out/tmp` 放行、捕获异常仍判违规；超时/内存/输出/产物数量与体积/非零退出；覆盖值钳制；运行中取消（产物丢弃、终态再取消 409）；Profile 版本追加、`@version` 钉住与钳制、未知字段/`network=true`/重名/缺失版本；鉴权/作用域/吊销/令牌桶 429/请求体 413；总览与指标格式；审计链篡改定位与恢复、产物字节篡改与缺失检测；无 worker 实例下的配额 429、队列 503、幂等重放/异体 409/跨 Key 隔离/重放旁路配额；并发 8 线程同键单胜者与 8 抢 2 配额不超卖；注入时钟的租约续租/过期重排/迟到写回被拒/重试耗尽/取消覆写/审计动作。

### 8.3 真实问题（验证过程中发现并修复）

1. **默认相对数据目录导致所有真实作业 `process_crashed`**：`LocalExecutor` 以相对路径传 `bootstrap.py`，而子进程 `cwd` 切到工作目录，路径被二次拼接。已改为在构造时 `resolve()` 工作根与脚本路径，并补 `test_relative_data_dir_resolves_from_cwd` 回归用例（此前测试都用绝对 `tmp_path`，未能暴露）。
2. **空闲 worker 空转抢写锁**：`claim()` 原先无论有无作业都开 `BEGIN IMMEDIATE` 写事务；已加只读快速路径，无待领作业直接返回。
3. **清理失败可能带走 worker 线程**：工作目录清理在受限环境抛出 `SystemExit` 时不在 `except Exception` 范围内，导致 worker 线程静默退出、队列停滞；现已捕获清理异常并让 Worker/Sweeper 循环对异常兜底。
4. **审计钩子自触发与回溯读取**：钩子内部访问 `frame.f_code` 会再次触发审计事件，`traceback.print_exc()` 读取引导脚本源码会触发 `fs_read`；通过重入标志、`caller_is_user()` 限定用户帧与 `finalizing` 窗口解决。
5. **Windows venv 启动器 PID 问题**：venv 的 `python.exe` 是启动器，内存采样与终止读到的是启动器 PID，导致内存超限不生效并留下孤儿进程；改用 `sys._base_executable` 启动并先杀根进程再兜底 `taskkill /T`。

### 8.4 性能基准（Windows 单进程，真实 HTTP 回环）

环境：`Windows / Python 3.12.10 / uvicorn 单进程 / ASSAY_WORKERS=2 / SQLite WAL`；压测脚本 `scripts/bench.py` 每档并发用 Barrier 对齐并排除连接预热，每档提交/闭环场景使用新签发的临时 Key 避免配额噪声；压测服务开启 `ASSAY_KEEP_WORKDIRS=1`（本机沙箱对批量删除有外部拦截，与业务逻辑无关；作业子进程本身执行耗时 125–156ms 为实测值）。`--concurrency 1,4,8` 结果（`calls` = 迭代/闭环数，`reqs` = HTTP 请求总数）：

| scenario | conc | calls | ok | reqs | err | sec | units/s | req/s | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| read | 1 | 40 | 40 | 40 | 0 | 0.066 | 602.1 | 602.1 | 1.63 | 1.99 | 2.51 |
| read | 4 | 160 | 160 | 160 | 0 | 0.297 | 539.2 | 539.2 | 6.02 | 13.73 | 22.56 |
| read | 8 | 320 | 320 | 320 | 0 | 0.664 | 482.1 | 482.1 | 12.20 | 35.57 | 40.40 |
| cycle | 1 | 8 | 8 | 136 | 0 | 1.490 | 5.4 | 91.3 | 174.58 | 248.43 | 248.43 |
| cycle | 4 | 32 | 32 | 702 | 0 | 2.259 | 14.2 | 310.8 | 273.04 | 315.08 | 323.27 |
| cycle | 8 | 64 | 64 | 2457 | 0 | 4.950 | 12.9 | 496.4 | 604.02 | 655.19 | 717.83 |
| submit | 1 | 15 | 15 | 15 | 0 | 0.032 | 465.9 | 465.9 | 2.13 | 2.70 | 2.70 |
| submit | 4 | 60 | 60 | 60 | 0 | 0.193 | 311.6 | 311.6 | 10.28 | 42.71 | 43.31 |
| submit | 8 | 120 | 120 | 120 | 0 | 0.313 | 383.5 | 383.5 | 18.94 | 32.17 | 33.88 |

- **read**（overview / 作业列表 / 作业详情 / Profile / 产物下载轮转）：单并发约 600 req/s，p50 1.6ms；并发升高后吞吐下降、延迟线性上升，符合单进程 GIL 上限特征（不是锁竞争）。
- **cycle**（提交→轮询→下载产物）：`units/s` 即每秒完成作业数；并发 4 时达到约 14.2 作业/s（2 worker，每作业子进程约 140ms，理论上限 ~14/s），并发 8 反而因轮询与 GIL 争用使单作业尾延迟升到 ~0.7s。轮询请求占比高（每闭环约 29–38 次请求）。
- **submit**（仅受理）：约 310–470 req/s，p50 2–19ms；每次受理包含 AST 静态解析、Profile 读、幂等/配额/队列检查、作业与审计同事务写入。
- 结论：该架构适合单机/小规模评测控制面；要提高端到端吞吐优先增加 worker 数或把作业执行面拆成独立进程/容器池，而不是调大并发。

---

## 9. 安全模型与边界（请先读）

- **这是应用级纵深防护，不是内核级安全沙箱。** 静态 AST 与运行时审计钩子能挡住常见越界、进程、网络和动态代码路径，但 Python 解释器内没有真正的内存/权限隔离。
- 生产部署建议：
  1. worker 进程运行在无特权、只读根文件系统、无外网、带 seccomp/AppArmor 或 gVisor 的容器内（每租户/每作业可加 cgroup 限额）；
  2. 数据目录与数据库放在受控卷，API 与 worker 分机部署时把 SQLite 换成服务端数据库、将令牌桶换成共享限流；
  3. 不要把 `ASSAY_ADMIN_KEY` 写进镜像或仓库，使用密钥管理注入；定期轮换并吊销演示 Key。
- 已知限制：
  - 单进程 SQLite：写事务串行化，无多实例高可用；令牌桶与运行指标计数器为进程内内存态。
  - 作业重试不是「恰好一次」：worker 崩溃后作业可能被重放，用户代码应避免外部副作用（平台本身已禁止网络/进程，且产物只在本次成功写回后入库）。
  - `out/` 与 `tmp/` 内写入不受读取限制；产物总量与单文件大小有上限，但工作区磁盘配额依赖外部卷配额。
  - 运行中取消依赖看门狗心跳（默认 0.15s）感知，存在毫秒级延迟；取消后写回时强制丢弃产物。

---

## 10. 后续可扩展方向

- 存储与协调外置：`Database` 抽象替换为 PostgreSQL，`JobQueue` 对接 Redis Streams / SQS 实现多实例 worker 池。
- 执行隔离升级：为 `LocalExecutor` 增加容器/gVisor 后端，保留相同的 `RunOutcome` 判定契约。
- 判题扩展：在 `scripts/` 与 Profile 上增加「输入用例集 + 期望输出比对」批作业封装（当前平台只做隔离执行与确定性判定，不内置判题逻辑）。
- 审计与合规：审计链定期锚定到外部不可变存储；导出审计报告与作业复核快照。
- 观测：增加请求级直方图指标与 OpenTelemetry 链路（当前为自实现 Prometheus 文本）。

---

## 11. 许可证

MIT。
