"""命令行入口：seed / verify / run / serve。"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from pathlib import Path

from .config import Config
from .errors import AppError, Conflict, NotFound
from .policy import ProfileSpecError, Submission, normalize_spec
from .security import AuthKey
from .seed import seed_demo
from .service import Service


def _build_config(args: argparse.Namespace) -> Config:
    cfg = Config.from_env()
    if args.db:
        cfg = replace(cfg, db_path=Path(args.db))
    if args.data:
        cfg = replace(cfg, data_dir=Path(args.data))
    return cfg


def _cmd_seed(args: argparse.Namespace) -> int:
    cfg = _build_config(args)
    service = Service(cfg)
    result = seed_demo(service)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    cfg = _build_config(args)
    service = Service(cfg)
    result = service.verify_all()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["ok"] else 1


def _cmd_run(args: argparse.Namespace) -> int:
    cfg = _build_config(args)
    service = Service(cfg)
    if args.file:
        code = Path(args.file).read_text(encoding="utf-8")
    elif args.code is not None:
        code = args.code
    else:
        print("需要 --code 或 --file", file=sys.stderr)
        return 2
    if args.stdin is not None:
        stdin = args.stdin
    else:
        try:
            stdin = "" if sys.stdin.isatty() else sys.stdin.read()
        except (OSError, ValueError):
            stdin = ""
    profile = args.profile
    if "@" not in profile:
        try:
            service.get_profile(profile)
        except NotFound:
            # 首次使用未建 Profile 时，按内置默认规格自动创建，降低试用门槛
            try:
                spec = normalize_spec({})
            except ProfileSpecError as exc:  # pragma: no cover
                print(str(exc), file=sys.stderr)
                return 2
            service.create_profile("cli", profile, spec, description="auto-created by assay run")
    key = AuthKey(
        id="cli",
        name="cli",
        prefix="cli",
        scopes=frozenset({"admin"}),
        rate_capacity=1_000_000.0,
        rate_refill=500_000.0,
        max_concurrency=1,
    )
    sub = Submission(
        profile=profile,
        code=code,
        stdin=stdin,
        args=tuple(args.arg or []),
        timeout_ms=args.timeout_ms,
        memory_mb=args.memory_mb,
        max_output_bytes=args.max_output_bytes,
    )
    try:
        job, _ = service.submit_job(key, sub, None)
    except AppError as exc:
        print(json.dumps(exc.to_payload(), ensure_ascii=False, indent=2), file=sys.stderr)
        return 1
    job_id = job["id"]
    for _ in range(200):
        processed = service.process_next("cli-worker")
        current = service.get_job(job_id)
        if current["status"] not in ("queued", "running"):
            break
        if processed is None:
            break
    detail = service.get_job(job_id)
    output = {
        "id": detail["id"],
        "status": detail["status"],
        "verdict_reason": detail["verdict_reason"],
        "exit_code": detail["exit_code"],
        "stdout": detail["stdout"],
        "stderr": detail["stderr"],
        "duration_ms": detail["duration_ms"],
        "peak_memory_bytes": detail["peak_memory_bytes"],
        "violations": detail["violations"],
        "artifacts": detail["artifacts"],
    }
    print(json.dumps(output, ensure_ascii=False, indent=2))
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .api import create_app

    cfg = _build_config(args)
    if args.workers is not None:
        cfg = replace(cfg, workers=args.workers)
    app = create_app(cfg)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="assay", description="Assay 隔离代码执行与判定平台 CLI")
    parser.add_argument("--db", default=None, help="SQLite 数据库路径（默认 data/assay.db 或 ASSAY_DB）")
    parser.add_argument("--data", default=None, help="数据目录（产物/工作区/令牌；默认 data 或 ASSAY_DATA）")
    sub = parser.add_subparsers(dest="command", required=True)

    p_seed = sub.add_parser("seed", help="写入演示 Profile、演示 API Key 与样例作业")
    p_seed.set_defaults(func=_cmd_seed)

    p_verify = sub.add_parser("verify", help="校验审计哈希链与产物完整性")
    p_verify.set_defaults(func=_cmd_verify)

    p_run = sub.add_parser("run", help="同步执行一段代码并输出结果 JSON")
    p_run.add_argument("--profile", default="strict")
    p_run.add_argument("--code", "-c", default=None)
    p_run.add_argument("--file", "-f", default=None)
    p_run.add_argument("--stdin", default=None)
    p_run.add_argument("--arg", action="append", default=None)
    p_run.add_argument("--timeout-ms", type=int, default=None)
    p_run.add_argument("--memory-mb", type=int, default=None)
    p_run.add_argument("--max-output-bytes", type=int, default=None)
    p_run.set_defaults(func=_cmd_run)

    p_serve = sub.add_parser("serve", help="启动 HTTP 服务与控制台")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8080)
    p_serve.add_argument("--workers", type=int, default=None)
    p_serve.set_defaults(func=_cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except AppError as exc:
        print(json.dumps(exc.to_payload(), ensure_ascii=False, indent=2), file=sys.stderr)
        return 1
    except (Conflict, ProfileSpecError) as exc:  # pragma: no cover
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
