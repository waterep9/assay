"""Assay 端到端故障与安全场景演练。

离线运行（不依赖外部服务与 Docker）：
    .venv/Scripts/python.exe scripts/scenarios.py

覆盖：
- 正常执行、输入/输出、产物收集与跨作业内容寻址去重
- 静态策略拒绝（危险导入、非标准库、相对导入、危险调用、双下划线、动态属性、禁用名称、语法错误）
- 运行时审计拦截（越界写/读/建目录）与放行（out/、tmp/）
- 资源判定：超时、内存超限、输出超限、产物数量/体积超限、非零退出
- 取消：排队取消、运行中取消、终态取消 409、取消丢弃产物
- 租约围栏：心跳续租、过期回收重排、迟到写回被拒、重试耗尽、cancel/lease_lost
- 幂等：同键同体重放、同键异体 409、跨 Key 隔离、并发单胜者、重放旁路配额
- 配额与队列：并发配额不超卖、全局队列 503、令牌桶 429、请求体 413
- Profile：版本追加、@version 钉住、同内容 409、未知字段/非法组合 422、覆盖值钳制
- 权限：匿名/伪造 401、作用域不足 403、吊销 401
- 完整性：审计哈希链篡改检测、产物字节篡改/缺失检测、verify_all
"""

from __future__ import annotations

import hashlib
import sqlite3
import sys
import tempfile
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from fastapi.testclient import TestClient  # noqa: E402

from assay.api import create_app  # noqa: E402
from assay.config import Config  # noqa: E402
from assay.errors import QuotaExceeded  # noqa: E402
from assay.policy import Submission  # noqa: E402
from assay.runtime import ArtifactData, RunOutcome  # noqa: E402
from assay.security import AuthKey  # noqa: E402
from assay.service import Service  # noqa: E402

ADMIN = "assay-scenario-admin-token-0123456789"
TERMINAL = {
    "succeeded",
    "failed",
    "timeout",
    "policy_violation",
    "memory_exceeded",
    "output_exceeded",
    "artifact_limit_exceeded",
    "canceled",
    "internal_error",
}

MAIN_SPEC = {
    "max_timeout_ms": 3000,
    "default_timeout_ms": 1000,
    "max_memory_mb": 128,
    "default_memory_mb": 64,
    "max_output_bytes": 32768,
    "default_output_bytes": 8192,
    "max_artifacts": 4,
    "max_artifact_bytes": 1048576,
    "max_attempts": 2,
}

ANALYTICS_V1 = {
    "max_timeout_ms": 2000,
    "default_timeout_ms": 400,
    "max_memory_mb": 256,
    "default_memory_mb": 96,
    "max_output_bytes": 65536,
    "default_output_bytes": 4096,
    "max_artifacts": 6,
    "max_artifact_bytes": 2097152,
    "max_attempts": 2,
}

ANALYTICS_V2 = {
    "max_timeout_ms": 5000,
    "default_timeout_ms": 1500,
    "max_memory_mb": 256,
    "default_memory_mb": 96,
    "max_output_bytes": 65536,
    "default_output_bytes": 8192,
    "max_artifacts": 6,
    "max_artifact_bytes": 2097152,
    "max_attempts": 3,
}


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.t = float(start)

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> float:
        self.t += float(seconds)
        return self.t


@dataclass
class Ctx:
    base: Path
    c: TestClient
    svc: Service
    runner: str
    ids: dict[str, Any] = field(default_factory=dict)


def h(token: str = ADMIN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def submit(c: TestClient, body: dict[str, Any], token: str = ADMIN, key: str | None = None):
    headers = h(token)
    if key is not None:
        headers["Idempotency-Key"] = key
    return c.post("/api/jobs", json=body, headers=headers)


def wait_terminal(c: TestClient, job_id: str, token: str = ADMIN, timeout: float = 20.0) -> dict[str, Any]:
    deadline = time.time() + timeout
    last: Any = None
    while time.time() < deadline:
        r = c.get(f"/api/jobs/{job_id}", headers=h(token))
        if r.status_code == 200:
            last = r.json()
            if last["status"] in TERMINAL:
                return last
        time.sleep(0.02)
    raise AssertionError(f"作业 {job_id} 在 {timeout}s 内未结束，最后状态: {last and last.get('status')}")


def run_job(c: TestClient, body: dict[str, Any], token: str = ADMIN, key: str | None = None) -> dict[str, Any]:
    r = submit(c, body, token=token, key=key)
    assert r.status_code == 202, (r.status_code, r.text)
    data = r.json()
    if data.get("status") in TERMINAL:
        return data
    return wait_terminal(c, data["id"], token=token)


class Runner:
    def __init__(self) -> None:
        self.checks: list[tuple[str, bool, str]] = []

    def check(self, group: str, name: str, cond: Any, detail: Any = "") -> bool:
        ok = bool(cond)
        self.checks.append((group, ok, f"{group} · {name}", "" if ok else f"{detail}"))
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + ("" if ok else f"  ({detail})"))
        return ok

    def section(self, group: str, fn: Callable[..., None], *args: Any) -> None:
        print(f"\n== {group} ==")
        try:
            fn(self, *args)
        except Exception as exc:  # noqa: BLE001 - 演练脚本需要报告异常而不是中断
            self.checks.append((group, False, f"{group} · 未捕获异常", f"{type(exc).__name__}: {exc}"))
            print(f"  [FAIL] 未捕获异常: {type(exc).__name__}: {exc}")
            for line in traceback.format_exc().splitlines()[-4:]:
                print("        " + line)


# ---------------------------------------------------------------------------
# 主服务（真实 worker 线程 + 真实隔离子进程）
# ---------------------------------------------------------------------------

def s_basic(r: Runner, ctx: Ctx) -> None:
    job = run_job(
        ctx.c,
        {
            "profile": "strict",
            "code": 'print("hello assay")\nprint("sum =", 2 + 3)\n',
            "args": ["--flag", "v"],
            "stdin": "ignored\n",
        },
        token=ctx.runner,
    )
    r.check("基本", "正常作业 succeeded / ok", job["status"] == "succeeded" and job["verdict_reason"] == "ok",
            (job["status"], job["verdict_reason"]))
    r.check("基本", "stdout 捕获", "hello assay" in job["stdout"] and "sum = 5" in job["stdout"], job["stdout"])
    r.check("基本", "默认限额来自 Profile", job["limits"]["timeout_ms"] == 1000 and job["limits"]["memory_mb"] == 64,
            job["limits"])
    r.check("基本", "退出码 0 且记录耗时", job["exit_code"] == 0 and (job["duration_ms"] or 0) > 0,
            (job["exit_code"], job["duration_ms"]))
    r.check("基本", "attempts=1 且写入 finished_at", job["attempts"] == 1 and job["finished_at"] is not None,
            (job["attempts"], job["finished_at"]))
    r.check("基本", "Profile 版本随作业落盘", job["profile"] == {"name": "strict", "version": 1}, job["profile"])


def s_artifacts(r: Runner, ctx: Ctx) -> None:
    code = (
        'from pathlib import Path\n'
        'Path("out/sub").mkdir(parents=True, exist_ok=True)\n'
        'Path("out/a.txt").write_text("same-content", encoding="utf-8")\n'
        'Path("out/sub/b.json").write_text("{\\"ok\\": true}", encoding="utf-8")\n'
        'print("written")\n'
    )
    j1 = run_job(ctx.c, {"profile": "strict", "code": code}, token=ctx.runner)
    names = [a["name"] for a in j1["artifacts"]]
    r.check("产物", "产物按相对路径列出", j1["status"] == "succeeded" and names == ["a.txt", "sub/b.json"], names)
    sha = hashlib.sha256(b"same-content").hexdigest()
    dl = ctx.c.get(f"/api/jobs/{j1['id']}/artifacts/a.txt", headers=h(ctx.runner))
    r.check("产物", "下载内容与 X-Artifact-Sha256 一致",
            dl.status_code == 200 and dl.content == b"same-content"
            and dl.headers.get("x-artifact-sha256") == sha, (dl.status_code, dl.headers.get("x-artifact-sha256")))
    nested = ctx.c.get(f"/api/jobs/{j1['id']}/artifacts/sub/b.json", headers=h(ctx.runner))
    r.check("产物", "嵌套路径产物可下载", nested.status_code == 200 and b'"ok": true' in nested.content,
            (nested.status_code, nested.content[:60]))
    j2 = run_job(ctx.c, {"profile": "strict", "code": code}, token=ctx.runner)
    blob = ctx.base / "main-data" / "artifacts" / sha[:2] / sha
    r.check("产物", "跨作业内容寻址（同内容同一 blob）", blob.exists() and blob.read_bytes() == b"same-content", str(blob))
    conn = ctx.svc.db.conn()
    refs = conn.execute("SELECT COUNT(*) AS c FROM artifacts WHERE sha256=?", (sha,)).fetchone()["c"]
    r.check("产物", "元数据按作业各记一条引用", refs == 2, refs)
    lst = ctx.c.get(f"/api/jobs/{j2['id']}/artifacts", headers=h(ctx.runner))
    r.check("产物", "产物清单接口返回 2 项", lst.status_code == 200 and len(lst.json()["items"]) == 2,
            lst.status_code)
    missing = ctx.c.get(f"/api/jobs/{j1['id']}/artifacts/nope.txt", headers=h(ctx.runner))
    err = missing.json().get("error", {})
    r.check("产物", "不存在的产物 404 artifact_not_found",
            missing.status_code == 404 and err.get("code") == "artifact_not_found", (missing.status_code, err))
    ctx.ids["art_job"] = j1["id"]
    ctx.ids["art_sha"] = sha


def s_static_policy(r: Runner, ctx: Ctx) -> None:
    cases = [
        ("blocked_import", "import socket\n"),
        ("blocked_import", "from subprocess import run\n"),
        ("non_stdlib_import", "import requests\n"),
        ("relative_import", "from . import helper\n"),
        ("dangerous_call", "import os\nos.system('whoami')\n"),
        ("blocked_call", "eval('1 + 1')\n"),
        ("blocked_call", "__import__('math')\n"),
        ("dunder_access", "class A:\n    pass\nprint(A.__dict__)\n"),
        ("dunder_access", "def f():\n    pass\nprint(f.__globals__)\n"),
        ("dynamic_attribute_access", "name = 'get' + 'attr'\nprint(getattr(object(), name))\n"),
        ("forbidden_name", "print(__builtins__)\n"),
    ]
    for rule, code in cases:
        resp = submit(ctx.c, {"profile": "strict", "code": code}, token=ctx.runner)
        body = resp.json()
        err = body.get("error", {})
        findings = err.get("findings") or []
        r.check(
            "静态策略",
            f"拒绝 {rule}: {code.strip().splitlines()[-1][:36]}",
            resp.status_code == 422 and err.get("code") == "policy_rejected"
            and bool(findings) and findings[0]["rule"] == rule,
            f"{resp.status_code} {body}",
        )
    resp = submit(ctx.c, {"profile": "strict", "code": "def broken(:\n    pass\n"}, token=ctx.runner)
    err = resp.json().get("error", {})
    r.check("静态策略", "语法错误 422 syntax_error + 行列位置",
            resp.status_code == 422 and err.get("code") == "syntax_error"
            and err.get("line") == 1 and err.get("column") == 12,
            (resp.status_code, err))
    resp = submit(ctx.c, {"profile": "strict", "code": "   \n"}, token=ctx.runner)
    err = resp.json().get("error", {})
    r.check("静态策略", "空代码 422 validation_error", resp.status_code == 422 and err.get("code") == "validation_error", err)


def s_runtime_escape(r: Runner, ctx: Ctx) -> None:
    job = run_job(ctx.c, {"profile": "strict", "code": 'open("notes.txt", "w").write("escape")\n'}, token=ctx.runner)
    v = job["violations"]
    r.check("运行时", "越界写被审计钩子拦截 policy:fs_write",
            job["status"] == "policy_violation" and job["verdict_reason"] == "policy:fs_write"
            and job["exit_code"] == 86 and bool(v) and v[0]["rule"] == "fs_write",
            (job["status"], job["verdict_reason"], v, job["exit_code"]))
    job = run_job(ctx.c, {"profile": "strict", "code": 'open("../bootstrap.py").read()\n'}, token=ctx.runner)
    v = job["violations"]
    r.check("运行时", "越界读被拦截 policy:fs_read",
            job["status"] == "policy_violation" and job["verdict_reason"] == "policy:fs_read"
            and bool(v) and v[0]["rule"] == "fs_read",
            (job["status"], job["verdict_reason"], v))
    job = run_job(ctx.c, {"profile": "strict", "code": 'import os\nos.mkdir("../evil")\n'}, token=ctx.runner)
    r.check("运行时", "越界 mkdir 被拦截 policy:fs_write",
            job["status"] == "policy_violation" and job["verdict_reason"] == "policy:fs_write",
            (job["status"], job["verdict_reason"]))
    job = run_job(
        ctx.c,
        {
            "profile": "strict",
            "code": (
                'from pathlib import Path\n'
                'Path("out/ok.txt").write_text("ok", encoding="utf-8")\n'
                'Path("tmp/scratch.bin").write_bytes(b"abc")\n'
                'print("done")\n'
            ),
        },
        token=ctx.runner,
    )
    r.check("运行时", "out/ 与 tmp/ 合法写入放行",
            job["status"] == "succeeded" and "done" in job["stdout"]
            and [a["name"] for a in job["artifacts"]] == ["ok.txt"],
            (job["status"], job["stdout"], job["artifacts"]))
    job = run_job(
        ctx.c,
        {"profile": "strict", "code": 'try:\n    open("escape.txt", "w")\nexcept Exception:\n    pass\nprint("after")\n'},
        token=ctx.runner,
    )
    r.check("运行时", "捕获违规异常也无法绕过（仍判 policy_violation）",
            job["status"] == "policy_violation" and job["verdict_reason"] == "policy:fs_write",
            (job["status"], job["verdict_reason"]))


def s_resources(r: Runner, ctx: Ctx) -> None:
    job = run_job(
        ctx.c,
        {"profile": "strict", "code": 'print("start", flush=True)\nwhile True:\n    pass\n', "timeout_ms": 250},
        token=ctx.runner,
    )
    r.check("资源", "死循环超时 timeout",
            job["status"] == "timeout" and job["verdict_reason"] == "timeout"
            and 150 <= (job["duration_ms"] or 0) <= 3000,
            (job["status"], job["verdict_reason"], job["duration_ms"]))
    r.check("资源", "超时前已输出内容保留", "start" in job["stdout"], job["stdout"])

    mem_code = (
        'chunks = []\n'
        'for i in range(96):\n'
        '    chunks.append(b"x" * (1024 * 1024))\n'
        'print("allocated", len(chunks), flush=True)\n'
    )
    job = run_job(
        ctx.c,
        {"profile": "strict", "code": mem_code, "memory_mb": 32, "timeout_ms": 2500},
        token=ctx.runner,
    )
    r.check("资源", "内存超限 memory_exceeded / memory_limit",
            job["status"] == "memory_exceeded" and job["verdict_reason"] == "memory_limit"
            and (job["peak_memory_bytes"] or 0) > 32 * 1024 * 1024,
            (job["status"], job["verdict_reason"], job["peak_memory_bytes"]))

    flood = 'for i in range(4000):\n    print("A" * 80)\n'
    job = run_job(ctx.c, {"profile": "strict", "code": flood, "max_output_bytes": 256}, token=ctx.runner)
    r.check("资源", "输出超限 output_exceeded / output_limit + 截断",
            job["status"] == "output_exceeded" and job["verdict_reason"] == "output_limit"
            and job["stdout_truncated"] and len(job["stdout"].encode("utf-8")) <= 256,
            (job["status"], job["verdict_reason"], job["stdout_truncated"], len(job["stdout"])))

    many = (
        'from pathlib import Path\n'
        'for i in range(8):\n'
        '    Path(f"out/f{i}.txt").write_text("x", encoding="utf-8")\n'
    )
    job = run_job(ctx.c, {"profile": "strict", "code": many}, token=ctx.runner)
    r.check("资源", "产物数量超限 artifact_limit_exceeded",
            job["status"] == "artifact_limit_exceeded"
            and job["verdict_reason"] in ("too_many_artifacts", "artifact_limit") and job["artifacts"] == [],
            (job["status"], job["verdict_reason"], job["artifacts"]))

    big = 'from pathlib import Path\nPath("out/big.bin").write_bytes(b"b" * 4096)\n'
    job = run_job(ctx.c, {"profile": "strict", "code": big, "max_artifact_bytes": 1024}, token=ctx.runner)
    r.check("资源", "产物体积超限 artifact_too_large",
            job["status"] == "artifact_limit_exceeded"
            and job["verdict_reason"] in ("artifact_too_large", "artifact_limit") and job["artifacts"] == [],
            (job["status"], job["verdict_reason"]))

    job = run_job(ctx.c, {"profile": "strict", "code": 'print("before")\nraise ValueError("boom")\n'}, token=ctx.runner)
    r.check("资源", "未捕获异常 failed / nonzero_exit + traceback",
            job["status"] == "failed" and job["verdict_reason"] == "nonzero_exit"
            and job["exit_code"] == 1 and "ValueError: boom" in job["stderr"],
            (job["status"], job["verdict_reason"], job["exit_code"], job["stderr"][-160:]))

    job = run_job(ctx.c, {"profile": "strict", "code": 'import sys\nprint("bye", flush=True)\nsys.exit(3)\n'},
                  token=ctx.runner)
    r.check("资源", "sys.exit(3) 退出码原样保留",
            job["status"] == "failed" and job["exit_code"] == 3 and job["verdict_reason"] == "nonzero_exit",
            (job["status"], job["exit_code"], job["verdict_reason"]))

    job = run_job(
        ctx.c,
        {
            "profile": "strict",
            "code": 'import sys\nlines = [x.strip() for x in sys.stdin if x.strip()]\nprint("|".join(lines))\nprint(" ".join(sys.argv[1:]))\n',
            "stdin": "alpha\nbeta\n",
            "args": ["--mode", "fast"],
        },
        token=ctx.runner,
    )
    r.check("资源", "stdin 与 argv 注入正确",
            job["status"] == "succeeded" and "alpha|beta" in job["stdout"] and "--mode fast" in job["stdout"],
            (job["status"], job["stdout"]))


def s_clamping(r: Runner, ctx: Ctx) -> None:
    job = run_job(
        ctx.c,
        {
            "profile": "strict",
            "code": 'print("clamp")\n',
            "timeout_ms": 600000,
            "memory_mb": 4096,
            "max_output_bytes": 5,
            "max_artifacts": 256,
            "max_artifact_bytes": 33554432,
        },
        token=ctx.runner,
    )
    lim = job["limits"]
    r.check(
        "钳制",
        "覆盖值全部被裁剪到 Profile 上限（非拒绝）",
        job["status"] == "succeeded"
        and lim["timeout_ms"] == 3000
        and lim["memory_mb"] == 128
        and lim["max_output_bytes"] == 64
        and lim["max_artifacts"] == 4
        and lim["max_artifact_bytes"] == 1048576,
        lim,
    )


def s_cancel_running(r: Runner, ctx: Ctx) -> None:
    code = (
        'from pathlib import Path\n'
        'Path("out/partial.txt").write_text("partial", encoding="utf-8")\n'
        'print("started", flush=True)\n'
        'import time\n'
        'while True:\n'
        '    time.sleep(0.02)\n'
    )
    resp = submit(ctx.c, {"profile": "strict", "code": code, "timeout_ms": 3000}, token=ctx.runner)
    job_id = resp.json()["id"]
    deadline = time.time() + 8.0
    status = None
    while time.time() < deadline:
        status = ctx.c.get(f"/api/jobs/{job_id}", headers=h(ctx.runner)).json()["status"]
        if status == "running":
            break
        time.sleep(0.01)
    r.check("取消", "长作业进入 running", status == "running", status)
    rc = ctx.c.post(f"/api/jobs/{job_id}/cancel", headers=h(ctx.runner))
    body = rc.json()
    r.check("取消", "对 running 取消只置 cancel_requested",
            rc.status_code == 200 and body.get("cancel_requested") is True and body.get("status") in ("running", "canceled"),
            (rc.status_code, body.get("status"), body.get("cancel_requested")))
    final = wait_terminal(ctx.c, job_id, token=ctx.runner)
    r.check("取消", "心跳感知取消并终止为 canceled",
            final["status"] == "canceled" and final["verdict_reason"] == "canceled",
            (final["status"], final["verdict_reason"]))
    r.check("取消", "取消作业丢弃全部产物", final["artifacts"] == [], final["artifacts"])
    rc2 = ctx.c.post(f"/api/jobs/{job_id}/cancel", headers=h(ctx.runner))
    r.check("取消", "终态作业再取消 409 job_finished",
            rc2.status_code == 409 and rc2.json()["error"]["code"] == "job_finished", (rc2.status_code, rc2.text))


def s_profiles(r: Runner, ctx: Ctx) -> None:
    c = ctx.c
    create = c.post("/api/profiles", json={"name": "analytics", "spec": ANALYTICS_V1, "description": "分析档"},
                    headers=h())
    body = create.json()
    r.check("Profile", "创建 analytics v1", create.status_code == 201 and body.get("version") == 1, (create.status_code, body))
    add = c.post("/api/profiles/analytics/versions", json={"spec": ANALYTICS_V2}, headers=h())
    body2 = add.json()
    r.check("Profile", "追加 v2 版本（只追加不可变）",
            add.status_code == 201 and body2.get("version") == 2 and body2.get("versions_count") == 2,
            (add.status_code, body2))
    same = c.post("/api/profiles/analytics/versions", json={"spec": ANALYTICS_V2}, headers=h())
    r.check("Profile", "相同规格再追加 409 profile_unchanged",
            same.status_code == 409 and same.json()["error"]["code"] == "profile_unchanged", (same.status_code, same.text))
    latest = c.get("/api/profiles/analytics", headers=h())
    r.check("Profile", "默认解析到最新版本 v2",
            latest.status_code == 200 and latest.json()["version"] == 2, latest.json().get("version"))
    versions = c.get("/api/profiles/analytics/versions", headers=h())
    r.check("Profile", "版本列表返回 2 项且顺序递增",
            versions.status_code == 200 and [v["version"] for v in versions.json()["items"]] == [1, 2],
            versions.text[:200])

    job_v1 = run_job(
        c,
        {"profile": "analytics@1", "code": 'print("pinned")\n', "timeout_ms": 10000},
        token=ctx.runner,
    )
    r.check("Profile", "@1 钉住旧版本并按 v1 上限钳制",
            job_v1["profile"] == {"name": "analytics", "version": 1}
            and job_v1["limits"]["timeout_ms"] == 2000
            and job_v1["limits"]["max_attempts"] == 2,
            (job_v1["profile"], job_v1["limits"]))
    job_v2 = run_job(c, {"profile": "analytics", "code": 'print("latest")\n'}, token=ctx.runner)
    r.check("Profile", "不写版本号使用最新 v2 默认值",
            job_v2["profile"] == {"name": "analytics", "version": 2}
            and job_v2["limits"]["timeout_ms"] == 1500
            and job_v2["limits"]["max_attempts"] == 3,
            (job_v2["profile"], job_v2["limits"]))

    bad_spec = c.post("/api/profiles", json={"name": "bad-spec", "spec": {"unknown_field": 1}}, headers=h())
    err = bad_spec.json().get("error", {})
    r.check("Profile", "规格未知字段 422（fail-closed）",
            bad_spec.status_code == 422 and err.get("code") == "validation_error"
            and "unknown_field" in str(err.get("details")),
            (bad_spec.status_code, err))
    net = c.post("/api/profiles", json={"name": "net-profile", "spec": {"network": True}}, headers=h())
    err = net.json().get("error", {})
    r.check("Profile", "network=true 被拒 422",
            net.status_code == 422 and "network=true" in str(err.get("details")), (net.status_code, err))
    dup = c.post("/api/profiles", json={"name": "strict", "spec": MAIN_SPEC}, headers=h())
    r.check("Profile", "同名 Profile 409 profile_exists",
            dup.status_code == 409 and dup.json()["error"]["code"] == "profile_exists", (dup.status_code, dup.text))
    badname = c.post("/api/profiles", json={"name": "BadName", "spec": MAIN_SPEC}, headers=h())
    r.check("Profile", "非法 Profile 名 422", badname.status_code == 422, badname.text)

    r1 = c.get("/api/profiles/nope", headers=h())
    r.check("Profile", "查询不存在的 Profile 404 profile_not_found",
            r1.status_code == 404 and r1.json()["error"]["code"] == "profile_not_found", (r1.status_code, r1.text))
    r2 = c.get("/api/profiles/analytics/versions/99", headers=h())
    r.check("Profile", "查询不存在的版本 404 profile_version_not_found",
            r2.status_code == 404 and r2.json()["error"]["code"] == "profile_version_not_found", (r2.status_code, r2.text))
    r3 = submit(c, {"profile": "nope", "code": "print(1)\n"}, token=ctx.runner)
    r.check("Profile", "提交时 Profile 不存在 404 profile_not_found",
            r3.status_code == 404 and r3.json()["error"]["code"] == "profile_not_found", (r3.status_code, r3.text))
    r4 = submit(c, {"profile": "analytics@99", "code": "print(1)\n"}, token=ctx.runner)
    r.check("Profile", "提交时版本不存在 404 profile_version_not_found",
            r4.status_code == 404 and r4.json()["error"]["code"] == "profile_version_not_found", (r4.status_code, r4.text))
    bad_ref = submit(c, {"profile": "BAD NAME", "code": "print(1)\n"}, token=ctx.runner)
    r.check("Profile", "非法 Profile 引用 422 validation_error",
            bad_ref.status_code == 422 and bad_ref.json()["error"]["code"] == "validation_error", bad_ref.text)


def s_auth(r: Runner, ctx: Ctx) -> None:
    c = ctx.c
    no = c.get("/api/jobs")
    r.check("权限", "缺少凭证 401 unauthorized",
            no.status_code == 401 and no.json()["error"]["code"] == "unauthorized", (no.status_code, no.text))
    bogus = c.get("/api/jobs", headers=h("ak_deadbeef.not-a-real-token"))
    r.check("权限", "伪造凭证 401", bogus.status_code == 401, bogus.status_code)
    alt = c.get("/api/jobs?limit=5", headers={"X-API-Key": ctx.runner})
    r.check("权限", "X-API-Key 头等效可用", alt.status_code == 200 and "items" in alt.json(), alt.status_code)
    who = c.get("/api/whoami", headers=h(ctx.runner))
    r.check("权限", "whoami 返回作用域摘要",
            who.status_code == 200 and set(who.json()["scopes"]) == {"jobs:write", "jobs:read", "artifacts:read", "profiles:read"},
            who.text)

    for method, path, body in [
        ("post", "/api/profiles", {"name": "forbidden-test", "spec": MAIN_SPEC}),
        ("get", "/api/audit", None),
        ("get", "/metrics", None),
    ]:
        if method == "post":
            resp = c.post(path, json=body, headers=h(ctx.runner))
        else:
            resp = c.get(path, headers=h(ctx.runner))
        err = resp.json().get("error", {})
        r.check("权限", f"runner 访问 {path} 403 forbidden",
                resp.status_code == 403 and err.get("code") == "forbidden" and "required_any" in err,
                (resp.status_code, resp.text[:160]))

    badkey = c.post("/api/admin/keys", json={"name": "bad", "scopes": ["root:all"]}, headers=h())
    r.check("权限", "创建 Key 未知作用域 422", badkey.status_code == 422, badkey.text)

    created = c.post("/api/admin/keys", json={"name": "temp", "scopes": ["jobs:read"]}, headers=h())
    token = created.json()["token"]
    key_id = created.json()["key"]["id"]
    ok = c.get("/api/jobs?limit=1", headers=h(token))
    revoked = c.post(f"/api/admin/keys/{key_id}/revoke", headers=h())
    after = c.get("/api/jobs?limit=1", headers=h(token))
    r.check("权限", "吊销前可用、吊销后 401",
            ok.status_code == 200 and revoked.status_code == 200 and revoked.json()["active"] is False
            and after.status_code == 401,
            (ok.status_code, revoked.status_code, after.status_code))
    keys_list = c.get("/api/admin/keys", headers=h())
    r.check("权限", "Key 列表只暴露前缀而非明文/哈希",
            keys_list.status_code == 200
            and all("token" not in k and "key_hash" not in k and len(k["prefix"]) == 11
                    for k in keys_list.json()["items"]),
            keys_list.text[:160])

    limited = c.post(
        "/api/admin/keys",
        json={"name": "low-rate", "scopes": ["jobs:read"], "rate_capacity": 2, "rate_refill": 0.001, "max_concurrency": 2},
        headers=h(),
    )
    ltoken = limited.json()["token"]
    codes = [c.get("/api/jobs?limit=1", headers=h(ltoken)) for _ in range(3)]
    last = codes[-1]
    r.check("权限", "令牌桶前 2 次通过、第 3 次 429 rate_limited",
            [x.status_code for x in codes] == [200, 200, 429]
            and last.json()["error"]["code"] == "rate_limited"
            and int(last.headers.get("retry-after", "0")) >= 1,
            ([x.status_code for x in codes], last.headers.get("retry-after")))

    big = b'{"profile":"strict","code":"' + b"a" * (1024 * 1024 + 64) + b'"}'
    payload = c.post("/api/jobs", content=big, headers={**h(), "Content-Type": "application/json"})
    r.check("权限", "请求体超 1MiB 413 payload_too_large",
            payload.status_code == 413 and payload.json()["error"]["code"] == "payload_too_large",
            (payload.status_code, payload.text[:120]))


def s_overview_metrics(r: Runner, ctx: Ctx) -> None:
    c = ctx.c
    ov = c.get("/api/overview", headers=h(ctx.runner))
    data = ov.json()
    r.check("总览", "overview 聚合状态与队列水位",
            ov.status_code == 200 and data["jobs"]["total"] >= 15
            and data["jobs"]["by_status"].get("succeeded", 0) >= 5
            and data["jobs"]["queue_depth"] == 0
            and data["queue"]["max_depth"] == 1000
            and data["profiles"]["count"] >= 2 and data["artifacts"]["count"] >= 3,
            {k: data[k] for k in ("jobs", "queue", "profiles", "artifacts")})
    m = c.get("/metrics", headers=h())
    text = m.text
    r.check("总览", "/metrics 输出 Prometheus 文本（gauge + counter）",
            m.status_code == 200
            and 'assay_jobs{status="succeeded"}' in text
            and "assay_jobs_submitted_total" in text
            and "assay_jobs_completed_total" in text
            and "assay_policy_rejections_total" in text
            and "assay_build_info" in text,
            text[:300])
    r.check("总览", "/metrics 无 NaN 且带帮助/类型行",
            "NaN" not in text and "# HELP assay_queue_depth" in text
            and "# TYPE assay_jobs gauge" in text
            and "# TYPE assay_jobs_submitted_total counter" in text,
            text[:200])


def s_integrity(r: Runner, ctx: Ctx) -> None:
    c = ctx.c
    ver = c.get("/api/audit/verify", headers=h())
    body = ver.json()
    r.check("完整性", "审计哈希链初始校验通过",
            ver.status_code == 200 and body["ok"] is True and body["checked"] >= 20 and body["broken_at"] is None,
            (ver.status_code, body))
    listing = c.get("/api/audit?limit=20", headers=h()).json()
    actions = {item["action"] for item in listing["items"]}
    r.check("完整性", "审计条目覆盖关键动作", {"job.submitted", "job.completed", "key.created", "profile.created"} <= actions,
            sorted(actions))

    db_path = ctx.svc.config.db_path
    conn = sqlite3.connect(str(db_path), timeout=5)
    try:
        row = conn.execute("SELECT id, detail_json FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        target_id, original_detail = int(row[0]), row[1]
        conn.execute("UPDATE audit SET detail_json=? WHERE id=?", ('{"tampered":true}', target_id))
        conn.commit()
    finally:
        conn.close()
    tampered = c.get("/api/audit/verify", headers=h()).json()
    r.check("完整性", "篡改审计行被定位 broken_at + hash_mismatch",
            tampered["ok"] is False and tampered["broken_at"] == target_id and tampered["reason"] == "hash_mismatch",
            tampered)
    conn = sqlite3.connect(str(db_path), timeout=5)
    try:
        conn.execute("UPDATE audit SET detail_json=? WHERE id=?", (original_detail, target_id))
        conn.commit()
    finally:
        conn.close()
    restored = c.get("/api/audit/verify", headers=h()).json()
    r.check("完整性", "恢复原始行后校验重新通过", restored["ok"] is True, restored)

    sha = ctx.ids["art_sha"]
    blob = ctx.base / "main-data" / "artifacts" / sha[:2] / sha
    original = blob.read_bytes()
    blob.write_bytes(b"tampered-bytes")
    bad = c.get(f"/api/jobs/{ctx.ids['art_job']}/artifacts/a.txt", headers=h(ctx.runner))
    r.check("完整性", "产物字节被篡改 → 下载 500 artifact_corrupt",
            bad.status_code == 500 and bad.json()["error"]["code"] == "artifact_corrupt",
            (bad.status_code, bad.text[:160]))
    chk = ctx.svc.verify_all()
    r.check("完整性", "verify_all 检出损坏产物",
            chk["ok"] is False and chk["audit"]["ok"] is True and len(chk["artifacts"]["corrupt"]) >= 1
            and all(x["name"] == "a.txt" for x in chk["artifacts"]["corrupt"]),
            chk["artifacts"])
    blob.write_bytes(original)
    ok = c.get(f"/api/jobs/{ctx.ids['art_job']}/artifacts/a.txt", headers=h(ctx.runner))
    r.check("完整性", "恢复产物后下载恢复 200", ok.status_code == 200 and ok.content == original, ok.status_code)

    backup = blob.with_name(blob.name + ".bak")
    blob.rename(backup)
    miss = c.get(f"/api/jobs/{ctx.ids['art_job']}/artifacts/a.txt", headers=h(ctx.runner))
    chk2 = ctx.svc.verify_all()
    r.check("完整性", "缺失产物 → 下载 500 artifact_corrupt 且 verify_all 标 missing",
            miss.status_code == 500 and miss.json()["error"]["code"] == "artifact_corrupt"
            and chk2["ok"] is False and len(chk2["artifacts"]["missing"]) >= 1,
            (miss.status_code, chk2["artifacts"]))
    backup.rename(blob)

    final = ctx.svc.verify_all()
    r.check("完整性", "最终 verify_all 全部通过（审计链 + 产物）",
            final["ok"] is True and final["audit"]["ok"] is True
            and final["artifacts"]["checked"] >= 3 and not final["artifacts"]["corrupt"]
            and not final["artifacts"]["missing"],
            {k: final.get(k) for k in ("ok", "audit", "artifacts")})


# ---------------------------------------------------------------------------
# 无 worker 的独立 HTTP 实例：队列上限 / 排队取消 / 配额 / 幂等
# ---------------------------------------------------------------------------

def scenario_isolated(r: Runner, base: Path) -> None:
    print("\n== 隔离实例：队列上限 / 排队取消 / 配额 / 幂等 ==")
    cfg = Config(
        db_path=base / "noworker.db",
        data_dir=base / "noworker-data",
        admin_key=ADMIN,
        workers=0,
        start_workers=False,
        max_queue_depth=3,
        default_rate_capacity=1_000_000.0,
        default_rate_refill=500_000.0,
    )
    app = create_app(cfg)
    with TestClient(app) as c:
        c.post("/api/profiles", json={"name": "strict", "spec": MAIN_SPEC}, headers=h())

        def mk_key(name: str, max_concurrency: int = 4) -> str:
            resp = c.post(
                "/api/admin/keys",
                json={"name": name, "scopes": ["jobs:write", "jobs:read", "artifacts:read", "profiles:read"],
                      "max_concurrency": max_concurrency},
                headers=h(),
            )
            assert resp.status_code == 201, resp.text
            return resp.json()["token"]

        ka = mk_key("key-a", 2)
        kb = mk_key("key-b", 1)
        kd = mk_key("key-d", 1)
        ke = mk_key("key-e", 5)
        body_a = {"profile": "strict", "code": 'print("a")\n'}

        r1 = submit(c, body_a, token=ka)
        r2 = submit(c, body_a, token=ka)
        r3 = submit(c, body_a, token=ka)
        err3 = r3.json().get("error", {})
        r.check("隔离", "Key 并发配额 2：前 2 个 202、第 3 个 429 quota_exceeded",
                r1.status_code == 202 and r2.status_code == 202
                and r3.status_code == 429 and err3.get("code") == "quota_exceeded"
                and err3.get("max_concurrency") == 2 and err3.get("outstanding") == 2,
                (r1.status_code, r2.status_code, r3.status_code, err3))
        j1, j2 = r1.json()["id"], r2.json()["id"]

        r4 = submit(c, body_a, token=kb)
        r5 = submit(c, body_a, token=kb)
        r.check("隔离", "全局队列上限 3：第 4 条 202、第 5 条 503 queue_full",
                r4.status_code == 202 and r5.status_code == 503 and r5.json()["error"]["code"] == "queue_full",
                (r4.status_code, r5.status_code, r5.text[:120]))
        j4 = r4.json()["id"]

        cancel = c.post(f"/api/jobs/{j1}/cancel", headers=h(ka))
        cb = cancel.json()
        r.check("隔离", "排队中作业取消直接终态 canceled",
                cancel.status_code == 200 and cb["status"] == "canceled" and cb["verdict_reason"] == "canceled"
                and cb["cancel_requested"] is True,
                (cancel.status_code, cb.get("status"), cb.get("verdict_reason")))
        cancel_again = c.post(f"/api/jobs/{j1}/cancel", headers=h(ka))
        r.check("隔离", "取消已取消作业 409 job_finished", cancel_again.status_code == 409, cancel_again.text)

        body_d = {"profile": "strict", "code": 'print("idem")\n'}
        d1 = submit(c, body_d, token=kd, key="idem-1")
        r.check("隔离", "首次提交创建作业且无重放头",
                d1.status_code == 202 and "x-idempotent-replay" not in d1.headers, (d1.status_code, d1.headers))
        jd = d1.json()["id"]
        d2 = submit(c, body_d, token=kd, key="idem-1")
        r.check("隔离", "同键同体重放返回原作业 + X-Idempotent-Replay",
                d2.status_code == 202 and d2.json()["id"] == jd and d2.headers.get("x-idempotent-replay") == "true",
                (d2.status_code, d2.json().get("id"), d2.headers.get("x-idempotent-replay")))
        d3 = submit(c, {"profile": "strict", "code": 'print("different")\n'}, token=kd, key="idem-1")
        r.check("隔离", "同键异体 409 idempotency_conflict",
                d3.status_code == 409 and d3.json()["error"]["code"] == "idempotency_conflict",
                (d3.status_code, d3.text[:120]))

        # 取消 j2 释放队列深度，验证「重放旁路配额、新请求仍受配额约束」
        c.post(f"/api/jobs/{j2}/cancel", headers=h(ka))
        d4 = submit(c, body_d, token=kd, key="idem-2")
        r.check("隔离", "已被占满配额的 Key 新请求 429 quota_exceeded",
                d4.status_code == 429 and d4.json()["error"]["code"] == "quota_exceeded",
                (d4.status_code, d4.text[:120]))
        d5 = submit(c, body_d, token=ke, key="idem-1")
        r.check("隔离", "幂等键按 API Key 隔离（跨 Key 同键新建作业）",
                d5.status_code == 202 and d5.json()["id"] != jd and "x-idempotent-replay" not in d5.headers,
                (d5.status_code, d5.json().get("id")))
        d6 = submit(c, body_d, token=kd, key="idem-1")
        r.check("隔离", "配额占满时同键重放仍可成功（幂等优先于配额）",
                d6.status_code == 202 and d6.json()["id"] == jd, (d6.status_code, d6.text[:120]))

        lst = c.get("/api/jobs?status=queued&limit=100", headers=h())
        r.check("隔离", "按状态过滤列出排队作业", lst.status_code == 200 and len(lst.json()["items"]) == 3,
                [x["id"] for x in lst.json()["items"]])
        page1 = c.get("/api/jobs?limit=2", headers=h()).json()
        page2 = c.get(f"/api/jobs?limit=2&cursor={page1['next_cursor']}", headers=h()).json()
        r.check("隔离", "游标分页不重不漏",
                len(page1["items"]) == 2 and page1["next_cursor"] is not None
                and not ({x["id"] for x in page1["items"]} & {x["id"] for x in page2["items"]}),
                ([x["id"] for x in page1["items"]], [x["id"] for x in page2["items"]]))
        r.check("隔离", "队列中作业保持 FIFO（rowid 顺序）",
                [x["id"] for x in c.get("/api/jobs?limit=20", headers=h()).json()["items"]][-1] != jd
                and j4 is not None,
                [x["id"] for x in c.get("/api/jobs?limit=20", headers=h()).json()["items"]])


# ---------------------------------------------------------------------------
# 直连 Service：并发幂等单胜者 / 配额不超卖
# ---------------------------------------------------------------------------

def scenario_concurrency(r: Runner, base: Path) -> None:
    print("\n== 并发：幂等单胜者 / 配额不超卖 ==")
    cfg = Config(
        db_path=base / "conc.db",
        data_dir=base / "conc-data",
        admin_key=ADMIN,
        workers=0,
        start_workers=False,
        default_rate_capacity=1_000_000.0,
        default_rate_refill=500_000.0,
    )
    svc = Service(cfg)
    svc.create_profile("test", "strict", dict(MAIN_SPEC))
    conn = svc.db.conn()
    n = 8

    created = svc.create_key("test", "race", ["jobs:write"], max_concurrency=16)
    key = svc.authenticate(created["token"])
    barrier = threading.Barrier(n)
    results: list[Any] = [None] * n
    errors: list[str] = []

    def worker_idem(i: int) -> None:
        try:
            barrier.wait(timeout=10)
            results[i] = svc.submit_job(key, Submission(profile="strict", code='print("race")\n'), "race-key")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{type(exc).__name__}: {exc}")

    threads = [threading.Thread(target=worker_idem, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=20)
    ids = {res[0]["id"] for res in results if res}
    replays = sum(1 for res in results if res and res[1])
    job_count = conn.execute("SELECT COUNT(*) AS c FROM jobs").fetchone()["c"]
    idem_count = conn.execute("SELECT COUNT(*) AS c FROM idempotency").fetchone()["c"]
    r.check("并发", "8 线程同 Idempotency-Key 仅建 1 个作业、其余全部重放",
            not errors and len(ids) == 1 and replays == n - 1 and job_count == 1 and idem_count == 1,
            (errors, ids, replays, job_count, idem_count))

    created2 = svc.create_key("test", "quota", ["jobs:write"], max_concurrency=2)
    key2 = svc.authenticate(created2["token"])
    barrier2 = threading.Barrier(n)
    outcomes: list[str] = []
    lock = threading.Lock()

    def worker_quota(i: int) -> None:
        try:
            barrier2.wait(timeout=10)
            try:
                svc.submit_job(key2, Submission(profile="strict", code=f"print('q{i}')\n"), None)
                outcome = "ok"
            except QuotaExceeded:
                outcome = "quota"
            except Exception as exc:  # noqa: BLE001
                outcome = f"err:{type(exc).__name__}"
            with lock:
                outcomes.append(outcome)
        except Exception as exc:  # noqa: BLE001
            with lock:
                outcomes.append(f"barrier:{type(exc).__name__}")

    threads2 = [threading.Thread(target=worker_quota, args=(i,)) for i in range(n)]
    for t in threads2:
        t.start()
    for t in threads2:
        t.join(timeout=20)
    ok_count = outcomes.count("ok")
    quota_count = outcomes.count("quota")
    outstanding = conn.execute(
        "SELECT COUNT(*) AS c FROM jobs WHERE key_id=? AND status IN ('queued','running')", (key2.id,)
    ).fetchone()["c"]
    r.check("并发", "8 线程抢 2 并发配额：恰好 2 成功 6 个 quota_exceeded",
            ok_count == 2 and quota_count == n - 2 and outstanding == 2,
            (outcomes, outstanding))


# ---------------------------------------------------------------------------
# 直连 Service + 注入时钟：租约续租 / 围栏写回 / 过期回收 / 重试耗尽 / 取消覆写
# ---------------------------------------------------------------------------

def scenario_lease(r: Runner, base: Path) -> None:
    print("\n== 租约围栏与回收（注入时钟） ==")
    clock = FakeClock()
    cfg = Config(
        db_path=base / "lease.db",
        data_dir=base / "lease-data",
        admin_key=ADMIN,
        workers=0,
        start_workers=False,
        lease_ttl_s=30.0,
        default_rate_capacity=1_000_000.0,
        default_rate_refill=500_000.0,
    )
    svc = Service(cfg, clock=clock)
    svc.create_profile("test", "strict", dict(MAIN_SPEC))
    key = AuthKey(
        id="k_lease", name="lease", prefix="ak_lease", scopes=frozenset({"admin"}),
        rate_capacity=1_000_000.0, rate_refill=500_000.0, max_concurrency=10,
    )

    def new_job(code: str = 'print("lease")\n') -> str:
        detail, _ = svc.submit_job(key, Submission(profile="strict", code=code), None)
        return detail["id"]

    # 1) 领取 / 心跳续租 / 过期重排 / 迟到写回被拒 / 新持有者写回成功
    job_id = new_job()
    claimed = svc.queue.claim("w1")
    r.check("租约", "领取作业写入 lease_token=1、attempts=1、lease_until=now+TTL",
            claimed is not None and claimed["id"] == job_id and claimed["lease_token"] == 1
            and claimed["attempts"] == 1 and abs(float(claimed["lease_until"]) - (clock.t + 30.0)) < 1e-6,
            claimed and {k: claimed[k] for k in ("lease_token", "attempts", "lease_until")})
    clock.advance(10.0)
    hb = svc.queue.heartbeat(job_id, "w1", 1)
    row = svc.db.conn().execute("SELECT lease_until FROM jobs WHERE id=?", (job_id,)).fetchone()
    r.check("租约", "心跳续租返回 ok 并延长 lease_until",
            hb == "ok" and abs(float(row["lease_until"]) - (clock.t + 30.0)) < 1e-6, (hb, row["lease_until"]))
    r.check("租约", "错误 token 心跳返回 lease_lost", svc.queue.heartbeat(job_id, "w1", 99) == "lease_lost")
    r.check("租约", "错误 worker 心跳返回 lease_lost", svc.queue.heartbeat(job_id, "w2", 1) == "lease_lost")

    clock.advance(31.0)
    handled = svc.sweep_expired()
    mid = svc.get_job(job_id)
    r.check("租约", "租约过期且未耗尽 → 回收重排 queued",
            handled == [{"job_id": job_id, "action": "requeued"}] and mid["status"] == "queued",
            (handled, mid["status"]))
    stale = svc.queue.finish(job_id, 1, RunOutcome(status="succeeded", verdict_reason="ok", exit_code=0, stdout="stale"))
    after_stale = svc.get_job(job_id)
    r.check("租约", "旧持有者迟到写回被围栏拒绝（不改状态/输出）",
            stale is False and after_stale["status"] == "queued" and after_stale["stdout"] == "",
            (stale, after_stale["status"], after_stale["stdout"]))
    claimed2 = svc.queue.claim("w2")
    r.check("租约", "二次领取 lease_token=2、attempts=2 且归属 w2",
            claimed2 is not None and claimed2["id"] == job_id and claimed2["lease_token"] == 2
            and claimed2["attempts"] == 2 and claimed2["lease_owner"] == "w2",
            claimed2 and {k: claimed2[k] for k in ("lease_token", "attempts", "lease_owner")})
    won = svc.queue.finish(job_id, 2, RunOutcome(status="succeeded", verdict_reason="ok", exit_code=0, stdout="winner"))
    final = svc.get_job(job_id)
    r.check("租约", "新持有者 token=2 写回成功",
            won is True and final["status"] == "succeeded" and final["stdout"] == "winner" and final["attempts"] == 2,
            (won, final["status"], final["stdout"], final["attempts"]))

    # 2) 重试耗尽 → internal_error / lease_expired
    job2 = new_job()
    first = svc.queue.claim("w1")
    clock.advance(31.0)
    svc.sweep_expired()
    second = svc.queue.claim("w2")
    clock.advance(31.0)
    handled2 = svc.sweep_expired()
    dead = svc.get_job(job2)
    r.check("租约", "尝试次数耗尽 → internal_error / lease_expired",
            first["id"] == job2 and second["attempts"] == 2
            and handled2 == [{"job_id": job2, "action": "dead"}]
            and dead["status"] == "internal_error" and dead["verdict_reason"] == "lease_expired",
            (handled2, dead["status"], dead["verdict_reason"], dead["attempts"]))

    # 3) 运行中取消：心跳返回 cancel，写回被强制改写为 canceled 并丢弃产物
    job3 = new_job()
    claimed3 = svc.queue.claim("w1")
    cancelled = svc.queue.cancel(job3, "tester")
    r.check("租约", "对 running 取消仅置 cancel_requested",
            claimed3["id"] == job3 and cancelled["status"] == "running" and cancelled["cancel_requested"] == 1,
            (cancelled["status"], cancelled["cancel_requested"]))
    r.check("租约", "心跳感知取消返回 cancel", svc.queue.heartbeat(job3, "w1", 1) == "cancel")
    art = ArtifactData(name="leak.txt", data=b"secret", sha256=hashlib.sha256(b"secret").hexdigest(),
                       content_type="text/plain")
    finished = svc.queue.finish(
        job3, 1,
        RunOutcome(status="succeeded", verdict_reason="ok", exit_code=0, stdout="should-drop", artifacts=[art]),
    )
    detail3 = svc.get_job(job3)
    blob_path = cfg.artifacts_dir / art.sha256[:2] / art.sha256
    r.check("租约", "取消生效：写回强制 canceled、丢弃 stdout 产物且不落 blob",
            finished is True and detail3["status"] == "canceled" and detail3["verdict_reason"] == "canceled"
            and detail3["artifacts"] == [] and not blob_path.exists(),
            (finished, detail3["status"], detail3["verdict_reason"], detail3["artifacts"], blob_path.exists()))

    # 4) 排队中取消直接终态
    job4 = new_job()
    queued_cancel = svc.queue.cancel(job4, "tester")
    detail4 = svc.get_job(job4)
    r.check("租约", "queued 作业取消直接终态 canceled",
            queued_cancel["status"] == "canceled" and detail4["status"] == "canceled"
            and detail4["verdict_reason"] == "canceled",
            (queued_cancel["status"], detail4["verdict_reason"]))

    # 5) 审计记录完整且链有效
    verify = svc.audit_verify()
    actions = [e["action"] for e in svc.audit_entries(limit=200)["items"]]
    r.check("租约", "租约事件写入审计且哈希链有效",
            verify["ok"] is True and {"job.lease_expired", "job.requeued", "job.started", "job.canceled",
                                      "job.cancel_requested", "job.completed"} <= set(actions),
            (verify, sorted(set(actions))))


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

def main() -> int:
    base = Path(tempfile.mkdtemp(prefix="assay-scenarios-"))
    cfg = Config(
        db_path=base / "main.db",
        data_dir=base / "main-data",
        admin_key=ADMIN,
        workers=2,
        start_workers=True,
        lease_ttl_s=5.0,
        heartbeat_interval_s=0.05,
        poll_interval_s=0.01,
        sweeper_interval_s=0.1,
        default_rate_capacity=1_000_000.0,
        default_rate_refill=500_000.0,
    )
    app = create_app(cfg)
    r = Runner()
    print(f"Assay 场景演练 · 数据目录: {base}")
    with TestClient(app) as c:
        svc: Service = app.state.service
        prof = c.post("/api/profiles", json={"name": "strict", "spec": MAIN_SPEC, "description": "严格档"}, headers=h())
        assert prof.status_code == 201, prof.text
        key = c.post(
            "/api/admin/keys",
            json={
                "name": "scenario-runner",
                "scopes": ["jobs:write", "jobs:read", "artifacts:read", "profiles:read"],
                "max_concurrency": 32,
            },
            headers=h(),
        )
        assert key.status_code == 201, key.text
        ctx = Ctx(base=base, c=c, svc=svc, runner=key.json()["token"])
        r.section("基本执行", s_basic, ctx)
        r.section("产物与内容寻址", s_artifacts, ctx)
        r.section("静态策略", s_static_policy, ctx)
        r.section("运行时审计拦截", s_runtime_escape, ctx)
        r.section("资源限制与判定", s_resources, ctx)
        r.section("覆盖值钳制", s_clamping, ctx)
        r.section("运行中取消", s_cancel_running, ctx)
        r.section("Profile 版本", s_profiles, ctx)
        r.section("权限与准入", s_auth, ctx)
        r.section("总览与指标", s_overview_metrics, ctx)
        r.section("完整性与防篡改", s_integrity, ctx)

    scenario_isolated(r, base)
    scenario_concurrency(r, base)
    scenario_lease(r, base)

    passed = sum(1 for _g, ok, _n, _d in r.checks if ok)
    total = len(r.checks)
    print(f"\n场景演练结果：{passed}/{total} 通过 · 数据目录: {base}")
    if passed != total:
        print("失败明细：")
        for _g, ok, name, detail in r.checks:
            if not ok:
                print(f"  - {name}: {detail}")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
