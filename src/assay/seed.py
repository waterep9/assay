"""演示数据：Profile 版本、演示 API Key 与一组已完成的样例作业（覆盖主要判定分支）。"""

from __future__ import annotations

import json
from typing import Any

from .policy import Submission
from .security import AuthKey
from .service import Service

SALES_CSV = """order_id,region,qty,price
A1001,east,3,19.50
A1002,west,2,42.00
A1003,east,5,19.50
A1004,north,1,120.00
A1005,west,4,42.00
A1006,south,7,8.25
A1007,north,2,120.00
A1008,east,1,19.50
"""


def build_demo_jobs() -> list[dict[str, Any]]:
    return [
        {
            "label": "hello",
            "profile": "strict",
            "code": 'print("你好，Assay！")\nprint("1 + 1 =", 1 + 1)\n',
        },
        {
            "label": "sales-report",
            "profile": "analytics@2",
            "code": (
                "import csv, json\n"
                "from pathlib import Path\n"
                "\n"
                'with open("inputs/sales.csv", encoding="utf-8") as fh:\n'
                "    rows = list(csv.DictReader(fh))\n"
                "\n"
                "by_region = {}\n"
                "for r in rows:\n"
                '    amount = int(r["qty"]) * float(r["price"])\n'
                '    by_region[r["region"]] = by_region.get(r["region"], 0.0) + amount\n'
                "total = sum(by_region.values())\n"
                "\n"
                'Path("out").mkdir(exist_ok=True)\n'
                'with open("out/summary.csv", "w", encoding="utf-8", newline="") as fh:\n'
                "    w = csv.writer(fh)\n"
                '    w.writerow(["region", "amount"])\n'
                "    for key in sorted(by_region):\n"
                '        w.writerow([key, f"{by_region[key]:.2f}"])\n'
                'Path("out/report.json").write_text(\n'
                '    json.dumps({"rows": len(rows), "total": round(total, 2)}, ensure_ascii=False),\n'
                '    encoding="utf-8",\n'
                ")\n"
                'print("rows=%d total=%.2f" % (len(rows), total))\n'
            ),
            "files": [{"name": "sales.csv", "content": SALES_CSV}],
        },
        {
            "label": "runtime-error",
            "profile": "strict",
            "code": 'values = [1, 2, 3]\nprint("before")\nratio = values[0] / (len(values) - 3)\n',
        },
        {
            "label": "tight-loop",
            "profile": "strict",
            "code": 'print("start", flush=True)\nwhile True:\n    pass\n',
            "timeout_ms": 300,
        },
        {
            "label": "escape-attempt",
            "profile": "strict",
            "code": (
                'with open("notes.txt", "w", encoding="utf-8") as fh:\n'
                '    fh.write("escape")\n'
                'print("written")\n'
            ),
        },
        {
            "label": "output-flood",
            "profile": "analytics",
            "code": 'for _ in range(200000):\n    print("x" * 80)\n',
            "max_output_bytes": 1024,
        },
        {
            "label": "stdin-and-args",
            "profile": "strict",
            "code": (
                "import sys\n"
                "lines = [line.strip() for line in sys.stdin if line.strip()]\n"
                'print("stdin:", "|".join(reversed(lines)))\n'
                'print("args:", " ".join(sys.argv[1:]))\n'
            ),
            "stdin": "alpha\nbeta\ngamma\n",
            "args": ["--mode", "fast"],
        },
    ]


def seed_demo(service: Service) -> dict[str, Any]:
    cfg = service.config
    existing = service.db.get_meta("seeded_at")
    tokens_path = cfg.data_dir / "demo_tokens.json"
    if existing and tokens_path.exists():
        data = json.loads(tokens_path.read_text(encoding="utf-8"))
        return {
            "already_seeded": True,
            "tokens_file": str(tokens_path),
            "tokens": data,
            "profiles": [p["name"] + "@" + str(p["version"]) for p in service.list_profiles()],
            "jobs": [],
        }

    service.create_profile(
        "cli",
        "strict",
        {
            "max_timeout_ms": 3000,
            "default_timeout_ms": 1000,
            "max_memory_mb": 128,
            "default_memory_mb": 64,
            "max_output_bytes": 32768,
            "default_output_bytes": 8192,
            "max_artifacts": 6,
            "max_artifact_bytes": 1048576,
            "max_attempts": 2,
        },
        description="默认严格档：短超时、小内存、小输出上限",
    )
    service.create_profile(
        "cli",
        "analytics",
        {
            "max_timeout_ms": 10000,
            "default_timeout_ms": 2000,
            "max_memory_mb": 512,
            "default_memory_mb": 256,
            "max_output_bytes": 131072,
            "default_output_bytes": 32768,
            "max_artifacts": 12,
            "max_artifact_bytes": 4194304,
            "max_attempts": 3,
        },
        description="数据分析档：更大的超时/内存/产物上限",
    )
    service.add_profile_version(
        "cli",
        "analytics",
        {
            "max_timeout_ms": 10000,
            "default_timeout_ms": 1500,
            "max_memory_mb": 512,
            "default_memory_mb": 256,
            "max_output_bytes": 131072,
            "default_output_bytes": 16384,
            "max_artifacts": 12,
            "max_artifact_bytes": 4194304,
            "max_attempts": 3,
        },
    )

    runner = service.create_key(
        "cli",
        "demo-runner",
        ["jobs:write", "jobs:read", "profiles:read", "artifacts:read"],
        max_concurrency=16,
    )
    auditor = service.create_key(
        "cli",
        "demo-auditor",
        ["jobs:read", "profiles:read", "artifacts:read", "audit:read", "metrics:read"],
        max_concurrency=8,
    )
    admin_token = cfg.token_file.read_text(encoding="utf-8").strip()
    tokens = {"admin": admin_token, "runner": runner["token"], "auditor": auditor["token"]}
    tokens_path.write_text(json.dumps(tokens, ensure_ascii=False, indent=2), encoding="utf-8")

    runner_key: AuthKey = service.authenticate(runner["token"])
    seeded_jobs: list[dict[str, Any]] = []
    for item in build_demo_jobs():
        sub = Submission(
            profile=item["profile"],
            code=item["code"],
            stdin=item.get("stdin", ""),
            args=tuple(item.get("args", [])),
            files=tuple(item.get("files", [])),
            timeout_ms=item.get("timeout_ms"),
            memory_mb=item.get("memory_mb"),
            max_output_bytes=item.get("max_output_bytes"),
            max_artifacts=item.get("max_artifacts"),
            max_artifact_bytes=item.get("max_artifact_bytes"),
        )
        detail, _ = service.submit_job(runner_key, sub, None)
        service.process_next("seed-worker")
        final = service.get_job(detail["id"])
        seeded_jobs.append({"id": final["id"], "label": item["label"], "status": final["status"]})

    with service.db.write() as conn:
        service.db.set_meta(conn, "seeded_at", str(service.clock()))
    return {
        "already_seeded": False,
        "tokens_file": str(tokens_path),
        "tokens": tokens,
        "profiles": [p["name"] + "@" + str(p["version"]) for p in service.list_profiles()],
        "jobs": seeded_jobs,
    }
