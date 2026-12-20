"""执行内核集成测试：真实子进程、资源限制、运行时策略、产物收集与清理。"""

from __future__ import annotations

import hashlib
import time
from pathlib import Path

import pytest

from assay.errors import PolicyRejected, SyntaxRejected
from helpers import run_job


def test_success_stdout_stderr_exit(service, admin_key):
    job = run_job(service, admin_key, 'import sys\nprint("hello")\nprint("warn", file=sys.stderr)\n')
    assert job["status"] == "succeeded"
    assert job["verdict_reason"] == "ok"
    assert job["exit_code"] == 0
    assert job["stdout"] == "hello\n"
    assert job["stderr"] == "warn\n"
    assert job["duration_ms"] is not None and job["duration_ms"] >= 0
    assert job["peak_memory_bytes"] is not None and job["peak_memory_bytes"] > 0
    assert job["attempts"] == 1 and job["max_attempts"] == 2
    assert job["artifacts"] == []


def test_utf8_output(service, admin_key):
    job = run_job(service, admin_key, 'print("你好，世界 🚀")\n')
    assert job["status"] == "succeeded"
    assert "你好，世界 🚀" in job["stdout"]


def test_stdin_and_args(service, admin_key):
    code = 'import sys\nprint(sys.stdin.read().strip())\nprint("|".join(sys.argv[1:]))\n'
    job = run_job(service, admin_key, code, stdin="line1\nline2\n", args=("--flag", "值"))
    assert job["status"] == "succeeded"
    assert job["stdout"] == "line1\nline2\n--flag|值\n"
    assert job["args"] == ["--flag", "值"]


def test_input_files_nested(service, admin_key):
    code = 'print(open("inputs/data/a.txt", encoding="utf-8").read())\nprint(open("inputs/b.csv").read().strip())\n'
    job = run_job(
        service, admin_key, code,
        files=({"name": "data/a.txt", "content": "nested"}, {"name": "b.csv", "content": "x,y\n1,2\n"}),
    )
    assert job["status"] == "succeeded"
    assert job["stdout"] == "nested\nx,y\n1,2\n"
    assert job["files"] == [{"name": "data/a.txt", "bytes": 6}, {"name": "b.csv", "bytes": 8}]


def test_artifacts_collected_and_stored(service, admin_key):
    code = (
        'from pathlib import Path\n'
        'Path("out/sub").mkdir(parents=True)\n'
        'Path("out/result.txt").write_text("hello artifact", encoding="utf-8")\n'
        'Path("out/sub/numbers.csv").write_text("a,b\\n1,2\\n", encoding="utf-8")\n'
        'print("done")\n'
    )
    job = run_job(service, admin_key, code)
    assert job["status"] == "succeeded"
    names = [a["name"] for a in job["artifacts"]]
    assert names == ["result.txt", "sub/numbers.csv"]
    data, meta = service.get_artifact(job["id"], "result.txt")
    assert data == b"hello artifact"
    assert meta["sha256"] == hashlib.sha256(b"hello artifact").hexdigest()
    assert meta["size"] == len(b"hello artifact")
    assert meta["content_type"].startswith("text/plain")
    csv_data, csv_meta = service.get_artifact(job["id"], "sub/numbers.csv")
    assert csv_data in (b"a,b\n1,2\n", b"a,b\r\n1,2\r\n")
    assert isinstance(csv_meta["content_type"], str) and csv_meta["content_type"]


def test_artifacts_deduplicated_by_content(service, admin_key):
    code = 'open("out/same.txt", "w").write("identical-content")\n'
    job1 = run_job(service, admin_key, code)
    job2 = run_job(service, admin_key, code)
    assert job1["status"] == job2["status"] == "succeeded"
    a1 = service.get_artifact(job1["id"], "same.txt")[1]
    a2 = service.get_artifact(job2["id"], "same.txt")[1]
    assert a1["sha256"] == a2["sha256"]
    files = list((service.config.artifacts_dir).rglob("*"))
    blob_files = [p for p in files if p.is_file()]
    assert len(blob_files) == 1
    assert service.verify_all()["ok"] is True


def test_empty_artifact_file(service, admin_key):
    job = run_job(service, admin_key, 'open("out/empty.bin", "wb").close()\n')
    assert job["status"] == "succeeded"
    assert [a["name"] for a in job["artifacts"]] == ["empty.bin"]
    data, meta = service.get_artifact(job["id"], "empty.bin")
    assert data == b"" and meta["size"] == 0
    assert meta["sha256"] == hashlib.sha256(b"").hexdigest()


def test_uncaught_exception_failed_with_traceback(service, admin_key):
    job = run_job(service, admin_key, 'print("before")\nx = 1 / 0\n')
    assert job["status"] == "failed"
    assert job["verdict_reason"] == "nonzero_exit"
    assert job["exit_code"] == 1
    assert job["stdout"] == "before\n"
    assert "ZeroDivisionError" in job["stderr"]
    assert job["violations"] == []


def test_sys_exit_codes(service, admin_key):
    ok = run_job(service, admin_key, 'import sys\nprint("bye")\nsys.exit(0)\n')
    assert ok["status"] == "succeeded" and ok["exit_code"] == 0
    bad = run_job(service, admin_key, 'import sys\nsys.exit(5)\n')
    assert bad["status"] == "failed" and bad["exit_code"] == 5 and bad["verdict_reason"] == "nonzero_exit"
    msg = run_job(service, admin_key, 'import sys\nsys.exit("fatal message")\n')
    assert msg["status"] == "failed" and msg["exit_code"] == 1 and "fatal message" in msg["stderr"]


def test_syntax_error_rejected_at_submit(service, admin_key):
    with pytest.raises(SyntaxRejected) as ei:
        run_job(service, admin_key, "def broken(:\n    pass\n")
    assert ei.value.extra["line"] == 1
    assert service.db.conn().execute("SELECT COUNT(*) AS c FROM jobs").fetchone()["c"] == 0


def test_static_blocked_import_rejected_before_queue(service, admin_key):
    with pytest.raises(PolicyRejected) as ei:
        run_job(service, admin_key, "import socket\n")
    assert ei.value.extra["findings"][0]["rule"] == "blocked_import"
    assert service.db.conn().execute("SELECT COUNT(*) AS c FROM jobs").fetchone()["c"] == 0


def test_timeout_kills_process(service, admin_key):
    t0 = time.time()
    job = run_job(service, admin_key, 'print("start", flush=True)\nwhile True:\n    pass\n', timeout_ms=250)
    wall = time.time() - t0
    assert job["status"] == "timeout"
    assert job["verdict_reason"] == "timeout"
    assert job["stdout"] == "start\n"
    assert wall < 5.0
    assert job["duration_ms"] >= 200


def test_output_limit_stdout(service, admin_key):
    job = run_job(service, admin_key, 'print("a" * 5000)\n', max_output_bytes=512)
    assert job["status"] == "output_exceeded"
    assert job["verdict_reason"] == "output_limit"
    assert job["stdout_truncated"] is True
    assert len(job["stdout"].encode("utf-8")) == 512


def test_output_limit_stderr(service, admin_key):
    code = 'import sys\nfor _ in range(5000):\n    sys.stderr.write("e" * 100)\n'
    job = run_job(service, admin_key, code, max_output_bytes=300)
    assert job["status"] == "output_exceeded"
    assert job["stderr_truncated"] is True
    assert len(job["stderr"].encode("utf-8")) == 300


def test_memory_limit(service, admin_key):
    code = (
        "chunks = []\n"
        "while True:\n"
        "    chunks.append(bytearray([7]) * (4 * 1024 * 1024))\n"
    )
    job = run_job(service, admin_key, code, memory_mb=48, timeout_ms=4000)
    assert job["status"] == "memory_exceeded"
    assert job["verdict_reason"] == "memory_limit"
    assert job["peak_memory_bytes"] is not None
    assert job["peak_memory_bytes"] > 48 * 1024 * 1024


def test_runtime_policy_write_outside_out(service, admin_key):
    job = run_job(service, admin_key, 'open("escape.txt", "w").write("x")\n')
    assert job["status"] == "policy_violation"
    assert job["verdict_reason"] == "policy:fs_write"
    assert job["violations"][0]["rule"] == "fs_write"
    assert job["exit_code"] == 86


def test_runtime_policy_read_outside_workdir(service, admin_key):
    job = run_job(service, admin_key, 'print(open("../spec.json").read())\n')
    assert job["status"] == "policy_violation"
    assert job["violations"][0]["rule"] == "fs_read"


def test_runtime_policy_not_escapable_by_catching_exception(service, admin_key):
    code = 'try:\n    open("escape.txt", "w").write("x")\nexcept Exception:\n    pass\nprint("kept going")\n'
    job = run_job(service, admin_key, code)
    assert job["status"] == "policy_violation"
    assert job["stdout"] == "kept going\n"
    assert job["violations"][0]["rule"] == "fs_write"


def test_runtime_policy_os_rename_escape(service, admin_key):
    code = 'import os\nopen("out/a.txt", "w").write("a")\nos.rename("out/a.txt", "b.txt")\n'
    job = run_job(service, admin_key, code)
    assert job["status"] == "policy_violation"
    assert job["violations"][0]["event"] == "os.rename"


def test_runtime_policy_star_import_bypass_attempt(service, admin_key):
    # 静态分析看不到 system 这个 Name，但 CPython 审计事件 os.system 会拦住
    code = 'from os import *\nsystem("echo hacked")\n'
    job = run_job(service, admin_key, code)
    assert job["status"] == "policy_violation"
    assert job["violations"][0]["rule"] == "process_spawn"


def test_runtime_policy_dynamic_dunder_attribute(service, admin_key):
    # 静态检查只看源码字面量，运行时 object.__getattr__ 审计事件兜底
    code = 'name = "__cl" + "ass__"\nx = object.__getattribute__("", name)\nprint(x)\n'
    # object.__getattribute__ 属于 dunder 属性，静态即拒绝
    with pytest.raises(PolicyRejected):
        run_job(service, admin_key, code)


def test_allowed_writes_inside_out_and_tmp(service, admin_key):
    code = (
        'import os\n'
        'open("out/a.txt", "w").write("a")\n'
        'os.rename("out/a.txt", "out/b.txt")\n'
        'open("tmp/scratch.txt", "w").write("t")\n'
        'print(open("tmp/scratch.txt").read())\n'
    )
    job = run_job(service, admin_key, code)
    assert job["status"] == "succeeded"
    assert job["stdout"] == "t\n"
    assert [a["name"] for a in job["artifacts"]] == ["b.txt"]


def test_artifacts_too_many(service, admin_key):
    code = 'from pathlib import Path\nfor i in range(3):\n    Path(f"out/{i}.txt").write_text("x")\n'
    job = run_job(service, admin_key, code, max_artifacts=2)
    assert job["status"] == "artifact_limit_exceeded"
    assert job["verdict_reason"] == "too_many_artifacts"
    assert job["artifacts"] == []


def test_artifact_too_large(service, admin_key):
    job = run_job(service, admin_key, 'open("out/big.bin", "wb").write(b"x" * 3000)\n', max_artifact_bytes=2048)
    assert job["status"] == "artifact_limit_exceeded"
    assert job["verdict_reason"] == "artifact_too_large"
    assert job["artifacts"] == []
    assert service.verify_all()["artifacts"]["checked"] == 0


def test_failed_job_still_collects_artifacts(service, admin_key):
    code = 'open("out/partial.txt", "w").write("partial")\nraise RuntimeError("boom")\n'
    job = run_job(service, admin_key, code)
    assert job["status"] == "failed"
    assert [a["name"] for a in job["artifacts"]] == ["partial.txt"]


def test_workdirs_cleaned_after_run(service, admin_key):
    job = run_job(service, admin_key, 'from pathlib import Path\nPath("out/a.txt").write_text("a")\nPath("tmp/b").write_text("b")\n')
    assert job["status"] == "succeeded"
    leftovers = list(service.config.work_dir.iterdir())
    assert leftovers == []


def test_relative_data_dir_resolves_from_cwd(tmp_path, monkeypatch):
    """默认相对数据目录（data/）不能用相对 bootstrap 路径：子进程 chdir 后会二次拼接。"""
    from assay.config import Config
    from assay.policy import Submission
    from assay.security import AuthKey
    from assay.service import Service

    monkeypatch.chdir(tmp_path)
    cfg = Config(db_path=tmp_path / "rel.db", data_dir=Path("rel-data"), admin_key="tok-rel", workers=0, start_workers=False)
    svc = Service(cfg)
    svc.create_profile("t", "strict", {})
    key = AuthKey(
        id="k_rel", name="rel", prefix="ak_rel", scopes=frozenset({"admin"}),
        rate_capacity=1_000_000.0, rate_refill=500_000.0, max_concurrency=2,
    )
    code = 'from pathlib import Path\nPath("out/x.txt").write_text("ok", encoding="utf-8")\nprint("rel")\n'
    detail, _ = svc.submit_job(key, Submission(profile="strict", code=code), None)
    svc.process_next("w")
    job = svc.get_job(detail["id"])
    assert job["status"] == "succeeded", job["stderr"]
    assert job["stdout"] == "rel\n"
    assert [a["name"] for a in job["artifacts"]] == ["x.txt"]
    assert svc.verify_all()["ok"] is True
