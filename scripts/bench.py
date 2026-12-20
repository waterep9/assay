"""Assay HTTP 基准压测：读取 / 端到端执行闭环 / 并发受理提交。

前置（建议用独立数据库与数据目录，全部落在 data/ 下，避免污染演示数据）：
    unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy
    ASSAY_DB=data/bench/bench.db ASSAY_DATA=data/bench \\
        .venv/Scripts/python.exe -m assay.cli --db data/bench/bench.db --data data/bench seed
    ASSAY_DB=data/bench/bench.db ASSAY_DATA=data/bench \\
        ASSAY_RATE_CAPACITY=1000000 ASSAY_RATE_REFILL=500000 \\
        ASSAY_MAX_QUEUE_DEPTH=5000 ASSAY_MAX_QUEUE_DEPTH=5000 \\
        .venv/Scripts/python.exe -m assay.cli --db data/bench/bench.db --data data/bench serve --port 8089

运行：
    .venv/Scripts/python.exe scripts/bench.py --base-url http://127.0.0.1:8089 \\
        --token-file data/bench/assay.token --concurrency 1,4,8

说明：
- 每档并发在 Barrier 对齐后只统计负载窗口（线程创建、连接预热不计入）；
- 提交与闭环场景每档都会新签发一个临时 Key，避免 Key 并发配额（未完成作业数）成为假瓶颈；
- 闭环的「units/s」= 每秒完成并取回产物的作业数，「req/s」= 含轮询在内的 HTTP 请求速率；
- 建议按 read → cycle → submit 顺序执行（脚本内部固定此顺序），submit 会留下排队作业给 worker 消化。
"""

from __future__ import annotations

import argparse
import json
import math
import threading
import time
from pathlib import Path
from typing import Any, Callable

import httpx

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


def pct(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    data = sorted(values)
    idx = min(len(data) - 1, max(0, math.ceil(p / 100.0 * len(data)) - 1))
    return data[idx]


def load_token(path: str) -> str:
    raw = Path(path).read_text(encoding="utf-8").strip()
    if raw.startswith("{"):
        data = json.loads(raw)
        for name in ("admin", "runner"):
            if data.get(name):
                return str(data[name])
        return str(next(iter(data.values())))
    return raw


def run_load(
    base_url: str,
    headers: dict[str, str],
    factory: Callable[[int], Callable[[httpx.Client], tuple[int, int, bool]]],
    concurrency: int,
    iterations: int,
) -> dict[str, Any]:
    """每个线程预建 Client 并预热连接；Barrier 对齐后只统计负载窗口。"""
    fns = [factory(tid) for tid in range(concurrency)]
    latencies: list[list[float]] = [[] for _ in range(concurrency)]
    call_ok = [0] * concurrency
    requests = [0] * concurrency
    errors = [0] * concurrency
    statuses: list[dict[int, int]] = [{} for _ in range(concurrency)]
    starts = [0.0] * concurrency
    ends = [0.0] * concurrency
    barrier = threading.Barrier(concurrency + 1)
    failures: list[str] = []

    def worker(tid: int, fn: Callable[[httpx.Client], tuple[int, int, bool]]) -> None:
        with httpx.Client(base_url=base_url, headers=headers, timeout=20.0, trust_env=False) as client:
            try:
                client.get("/healthz")  # 预热回环 TCP 与连接池，不计入统计
                barrier.wait(timeout=30)
                starts[tid] = time.perf_counter()
                for _ in range(iterations):
                    t0 = time.perf_counter()
                    code, reqs, ok = fn(client)
                    latencies[tid].append((time.perf_counter() - t0) * 1000.0)
                    requests[tid] += int(reqs)
                    if ok:
                        call_ok[tid] += 1
                    statuses[tid][code] = statuses[tid].get(code, 0) + 1
                    if code >= 500:
                        errors[tid] += 1
                ends[tid] = time.perf_counter()
            except Exception as exc:  # noqa: BLE001 - 压测需要汇报失败原因
                failures.append(f"thread-{tid}: {type(exc).__name__}: {exc}")
                barrier.abort()

    threads = [threading.Thread(target=worker, args=(tid, fns[tid])) for tid in range(concurrency)]
    for t in threads:
        t.start()
    try:
        barrier.wait(timeout=30)
    except threading.BrokenBarrierError:
        pass
    for t in threads:
        t.join(timeout=120)

    flat = [x for row in latencies for x in row]
    merged: dict[int, int] = {}
    for s in statuses:
        for k, v in s.items():
            merged[k] = merged.get(k, 0) + v
    window = max(ends) - min(starts) if flat and max(ends) > 0 else 0.0
    calls = sum(len(row) for row in latencies)
    total_reqs = sum(requests)
    return {
        "calls": calls,
        "ok": sum(call_ok),
        "requests": total_reqs,
        "errors": sum(errors),
        "seconds": window,
        "units_per_s": calls / window if window > 0 else 0.0,
        "req_per_s": total_reqs / window if window > 0 else 0.0,
        "p50": pct(flat, 50),
        "p95": pct(flat, 95),
        "p99": pct(flat, 99),
        "statuses": merged,
        "failures": failures,
    }


class Context:
    def __init__(self, base_url: str, token: str) -> None:
        self.base = base_url.rstrip("/")
        self.admin_headers = {"Authorization": f"Bearer {token}"}
        with httpx.Client(base_url=self.base, headers=self.admin_headers, timeout=20.0, trust_env=False) as client:
            health = client.get("/healthz")
            assert health.status_code == 200, f"服务不可用: {health.status_code} {health.text[:120]}"
            overview = client.get("/api/overview").json()
            self.base_url = self.base
            profiles = client.get("/api/profiles").json()["items"]
            names = {p["name"] for p in profiles}
            self.profile = "strict" if "strict" in names else (sorted(names)[0] if names else None)
            assert self.profile, "没有可用 Profile：请先执行 assay seed"
            self.seeded_jobs = overview["jobs"]["total"]
            items = client.get("/api/jobs?limit=100").json()["items"]
            self.job_ids = [j["id"] for j in items]
            assert self.job_ids, "没有可读作业：请先执行 assay seed"
            self.artifact_job = None
            for j in items:
                if j.get("artifact_count", 0) > 0 and j["status"] == "succeeded":
                    arts = client.get(f"/api/jobs/{j['id']}/artifacts").json()["items"]
                    if arts:
                        self.artifact_job = (j["id"], arts[0]["name"])
                        break

    def issue_worker_headers(self, name: str, max_concurrency: int = 256) -> dict[str, str]:
        with httpx.Client(base_url=self.base, headers=self.admin_headers, timeout=20.0, trust_env=False) as client:
            r = client.post(
                "/api/admin/keys",
                json={
                    "name": name,
                    "scopes": ["jobs:write", "jobs:read", "artifacts:read"],
                    "max_concurrency": max_concurrency,
                    "rate_capacity": 1_000_000.0,
                    "rate_refill": 500_000.0,
                },
            )
            assert r.status_code == 201, f"签发压测 Key 失败: {r.status_code} {r.text[:200]}"
            token = r.json()["token"]
        return {"Authorization": f"Bearer {token}"}


def main() -> int:
    parser = argparse.ArgumentParser(description="Assay HTTP 基准压测")
    parser.add_argument("--base-url", default="http://127.0.0.1:8089")
    parser.add_argument("--token-file", default="data/bench.token")
    parser.add_argument("--concurrency", default="1,4,8")
    parser.add_argument("--read-iterations", type=int, default=40, help="read 场景每线程迭代数（每迭代 1 次 GET）")
    parser.add_argument("--cycle-iterations", type=int, default=8, help="cycle 场景每线程闭环数（提交→轮询→取产物）")
    parser.add_argument("--submit-iterations", type=int, default=15, help="submit 场景每线程提交数")
    parser.add_argument("--only", default="read,cycle,submit")
    parser.add_argument("--json-out", default="", help="可选：把汇总 JSON 写入文件")
    args = parser.parse_args()

    token = load_token(args.token_file)
    ctx = Context(args.base_url, token)
    cc = [int(x) for x in args.concurrency.split(",") if x.strip()]
    only = {x.strip() for x in args.only.split(",") if x.strip()}

    def read_factory(tid: int):
        state = {"i": tid}
        job_id = ctx.job_ids[tid % len(ctx.job_ids)]
        artifact_job = ctx.artifact_job

        def fn(client: httpx.Client) -> tuple[int, int, bool]:
            endpoints: list[tuple[str, str]] = [
                ("GET", "/api/overview"),
                ("GET", "/api/jobs?limit=20"),
                ("GET", f"/api/jobs/{job_id}"),
                ("GET", "/api/profiles"),
            ]
            if artifact_job is not None:
                endpoints.append(("GET", f"/api/jobs/{artifact_job[0]}/artifacts/{artifact_job[1]}"))
            method, path = endpoints[state["i"] % len(endpoints)]
            state["i"] += 1
            r = client.request(method, path)
            return r.status_code, 1, r.status_code == 200

        return fn

    def cycle_factory(tid: int):
        state = {"i": 0}

        def fn(client: httpx.Client) -> tuple[int, int, bool]:
            state["i"] += 1
            n = state["i"]
            content = f"bench-{tid}-{n}"
            code = f'from pathlib import Path\nPath("out/result.txt").write_text("{content}", encoding="utf-8")\nprint("ok")\n'
            reqs = 0
            r = client.post("/api/jobs", json={"profile": ctx.profile, "code": code})
            reqs += 1
            if r.status_code != 202:
                return r.status_code, reqs, False
            job_id = r.json()["id"]
            deadline = time.monotonic() + 20.0
            job: dict[str, Any] | None = None
            while time.monotonic() < deadline:
                pr = client.get(f"/api/jobs/{job_id}")
                reqs += 1
                if pr.status_code != 200:
                    return pr.status_code, reqs, False
                job = pr.json()
                if job["status"] in TERMINAL:
                    break
                time.sleep(0.01)
            if job is None or job["status"] not in TERMINAL:
                return 504, reqs, False
            if job["status"] != "succeeded":
                return 200, reqs, False
            dr = client.get(f"/api/jobs/{job_id}/artifacts/result.txt")
            reqs += 1
            if dr.status_code != 200 or content.encode("utf-8") not in dr.content:
                return dr.status_code, reqs, False
            return 200, reqs, True

        return fn

    def submit_factory(tid: int):
        state = {"i": 0}

        def fn(client: httpx.Client) -> tuple[int, int, bool]:
            state["i"] += 1
            code = f'print("bench-{tid}-{state["i"]}")\n'
            r = client.post("/api/jobs", json={"profile": ctx.profile, "code": code})
            return r.status_code, 1, r.status_code == 202

        return fn

    print(
        f"Assay bench · base={args.base_url} · profile={ctx.profile} · "
        f"已有作业={ctx.seeded_jobs} · 可读作业样本={len(ctx.job_ids)} · 并发档={cc}"
    )
    header = (
        f"{'scenario':<9}{'conc':>5}{'calls':>7}{'ok':>6}{'reqs':>7}{'err':>5}"
        f"{'sec':>8}{'units/s':>10}{'req/s':>9}{'p50ms':>8}{'p95ms':>8}{'p99ms':>8}"
    )
    print(header)
    print("-" * len(header))

    rows: list[dict[str, Any]] = []
    plan: list[tuple[str, str, int]] = []
    if "read" in only:
        plan.append(("read", "admin", args.read_iterations))
    if "cycle" in only:
        plan.append(("cycle", "key", args.cycle_iterations))
    if "submit" in only:
        plan.append(("submit", "key", args.submit_iterations))

    for name, auth_mode, iterations in plan:
        for c in cc:
            if auth_mode == "admin":
                headers = ctx.admin_headers
            else:
                headers = ctx.issue_worker_headers(f"bench-{name}-c{c}-{int(time.time() * 1000) % 1000000}")
            if name == "read":
                res = run_load(ctx.base, headers, read_factory, c, iterations)
            elif name == "cycle":
                res = run_load(ctx.base, headers, cycle_factory, c, iterations)
            else:
                res = run_load(ctx.base, headers, submit_factory, c, iterations)
            row = {
                "scenario": name,
                "concurrency": c,
                "calls": res["calls"],
                "ok": res["ok"],
                "requests": res["requests"],
                "errors": res["errors"],
                "seconds": round(res["seconds"], 4),
                "units_per_s": round(res["units_per_s"], 2),
                "req_per_s": round(res["req_per_s"], 2),
                "p50_ms": round(res["p50"], 2),
                "p95_ms": round(res["p95"], 2),
                "p99_ms": round(res["p99"], 2),
                "statuses": res["statuses"],
                "failures": res["failures"],
            }
            rows.append(row)
            print(
                f"{name:<9}{c:>5}{res['calls']:>7}{res['ok']:>6}{res['requests']:>7}{res['errors']:>5}"
                f"{res['seconds']:>8.3f}{res['units_per_s']:>10.1f}{res['req_per_s']:>9.1f}"
                f"{res['p50']:>8.2f}{res['p95']:>8.2f}{res['p99']:>8.2f}"
            )
            if res["failures"]:
                for f in res["failures"][:3]:
                    print("  !", f)
            bad = {k: v for k, v in res["statuses"].items() if k >= 400}
            if bad:
                print("  非 2xx 状态分布:", bad)

    ok_all = all(r["errors"] == 0 and not r["failures"] and r["ok"] == r["calls"] for r in rows)
    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps({"base_url": args.base_url, "profile": ctx.profile, "rows": rows}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    print(f"\n完成：{len(rows)} 档 · 全部调用成功={'是' if ok_all else '否'}（非 2xx 业务状态会在上方单独列出）")
    print("提示：submit 场景会在队列留下待处理作业，压测后可用独立 bench 数据库或等待 worker 消化。")
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
