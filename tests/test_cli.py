"""CLI 测试：seed / verify / run 与异常退出码。"""

from __future__ import annotations

import json
import sqlite3

from assay.cli import main


def _run(capsys, args):
    rc = main(args)
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def test_seed_creates_demo_data_and_verify_ok(tmp_path, capsys):
    db, data = tmp_path / "assay.db", tmp_path / "data"
    rc, out, err = _run(capsys, ["--db", str(db), "--data", str(data), "seed"])
    assert rc == 0, err
    summary = json.loads(out)
    assert summary["already_seeded"] is False
    assert summary["profiles"] == ["analytics@2", "strict@1"]
    statuses = {j["label"]: j["status"] for j in summary["jobs"]}
    assert statuses == {
        "hello": "succeeded",
        "sales-report": "succeeded",
        "runtime-error": "failed",
        "tight-loop": "timeout",
        "escape-attempt": "policy_violation",
        "output-flood": "output_exceeded",
        "stdin-and-args": "succeeded",
    }
    tokens = json.loads((data / "demo_tokens.json").read_text(encoding="utf-8"))
    assert set(tokens) == {"admin", "runner", "auditor"}
    assert tokens["admin"].startswith("ak_admin.")
    assert tokens["runner"].startswith("ak_") and tokens["runner"] != tokens["auditor"]

    # 验证产出的报告文件确实落盘且可校验
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    job = conn.execute("SELECT id FROM jobs WHERE status='succeeded' AND profile_name='analytics'").fetchone()
    names = [r["name"] for r in conn.execute("SELECT name FROM artifacts WHERE job_id=? ORDER BY name", (job["id"],))]
    assert names == ["report.json", "summary.csv"]
    conn.close()

    rc2, out2, err2 = _run(capsys, ["--db", str(db), "--data", str(data), "verify"])
    assert rc2 == 0, err2
    report = json.loads(out2)
    assert report["ok"] is True
    assert report["audit"]["ok"] is True and report["audit"]["checked"] > 0
    assert report["artifacts"]["checked"] == 2
    audit_actions = set()
    # 审计链覆盖作业生命周期与 Profile 版本
    conn = sqlite3.connect(db)
    audit_actions = {r[0] for r in conn.execute("SELECT DISTINCT action FROM audit")}
    conn.close()
    assert {"profile.created", "profile.version_created", "key.created", "job.submitted", "job.started", "job.completed"} <= audit_actions


def test_seed_is_idempotent(tmp_path, capsys):
    db, data = tmp_path / "assay.db", tmp_path / "data"
    rc1, out1, _ = _run(capsys, ["--db", str(db), "--data", str(data), "seed"])
    assert rc1 == 0
    rc2, out2, _ = _run(capsys, ["--db", str(db), "--data", str(data), "seed"])
    assert rc2 == 0
    second = json.loads(out2)
    assert second["already_seeded"] is True
    assert second["jobs"] == []
    assert second["tokens"]["runner"] == json.loads(out1)["tokens"]["runner"]
    conn = sqlite3.connect(db)
    assert conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 7
    assert conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0] == 2
    conn.close()


def test_verify_detects_audit_tamper(tmp_path, capsys):
    db, data = tmp_path / "assay.db", tmp_path / "data"
    assert _run(capsys, ["--db", str(db), "--data", str(data), "seed"])[0] == 0
    conn = sqlite3.connect(db)
    conn.execute("UPDATE audit SET target='tampered' WHERE id=(SELECT MIN(id) FROM audit)")
    conn.commit()
    conn.close()
    rc, out, _ = _run(capsys, ["--db", str(db), "--data", str(data), "verify"])
    assert rc == 1
    report = json.loads(out)
    assert report["ok"] is False
    assert report["audit"]["ok"] is False and report["audit"]["broken_at"] == 1


def test_verify_detects_artifact_tamper(tmp_path, capsys):
    db, data = tmp_path / "assay.db", tmp_path / "data"
    assert _run(capsys, ["--db", str(db), "--data", str(data), "seed"])[0] == 0
    blobs = [p for p in (data / "artifacts").rglob("*") if p.is_file()]
    assert len(blobs) >= 2
    blobs[0].write_bytes(b"corrupted")
    rc, out, _ = _run(capsys, ["--db", str(db), "--data", str(data), "verify"])
    assert rc == 1
    report = json.loads(out)
    assert report["ok"] is False
    assert len(report["artifacts"]["corrupt"]) == 1


def test_run_command_autocreates_profile(tmp_path, capsys):
    db, data = tmp_path / "assay.db", tmp_path / "data"
    rc, out, err = _run(capsys, ["--db", str(db), "--data", str(data), "run", "--profile", "auto", "-c", "print(6 * 7)"])
    assert rc == 0, err
    result = json.loads(out)
    assert result["status"] == "succeeded"
    assert result["stdout"] == "42\n"
    assert result["exit_code"] == 0
    rc2, out2, _ = _run(capsys, ["--db", str(db), "--data", str(data), "run", "--profile", "auto", "-c", "import sys; print(sys.argv[1:])", "--arg", "x", "--arg", "y"])
    assert json.loads(out2)["stdout"] == "['x', 'y']\n"


def test_run_command_timeout_and_policy_rejection(tmp_path, capsys):
    db, data = tmp_path / "assay.db", tmp_path / "data"
    rc, out, _ = _run(capsys, ["--db", str(db), "--data", str(data), "run", "--profile", "auto", "-c", "while True:\n    pass\n", "--timeout-ms", "200"])
    assert rc == 0
    assert json.loads(out)["status"] == "timeout"
    rc2, out2, err2 = _run(capsys, ["--db", str(db), "--data", str(data), "run", "--profile", "auto", "-c", "import socket\n"])
    assert rc2 == 1
    assert "policy_rejected" in err2


def test_run_command_file_input(tmp_path, capsys):
    db, data = tmp_path / "assay.db", tmp_path / "data"
    script = tmp_path / "script.py"
    script.write_text('from pathlib import Path\nPath("out").mkdir(exist_ok=True)\nPath("out/x.txt").write_text("from-file")\nprint("ok")\n', encoding="utf-8")
    rc, out, err = _run(capsys, ["--db", str(db), "--data", str(data), "run", "--profile", "auto", "--file", str(script)])
    assert rc == 0, err
    result = json.loads(out)
    assert result["status"] == "succeeded"
    assert [a["name"] for a in result["artifacts"]] == ["x.txt"]
