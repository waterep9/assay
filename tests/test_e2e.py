"""端到端测试：真实后台 worker/sweeper + HTTP 轮询，覆盖执行、取消、心跳、重启与租约回收。"""

from __future__ import annotations

import time

from fastapi.testclient import TestClient

from conftest import make_config
from assay.api import create_app
from helpers import auth, get_job, submit, wait_job


def test_e2e_success_with_artifacts_and_metrics(running_client):
    code = (
        'from pathlib import Path\n'
        'Path("out").mkdir(exist_ok=True)\n'
        'Path("out/result.txt").write_text("e2e-ok", encoding="utf-8")\n'
        'print("done")\n'
    )
    r = submit(running_client, code, timeout_ms=2000)
    assert r.status_code == 202
    job = wait_job(running_client, r.json()["id"])
    assert job["status"] == "succeeded"
    assert job["stdout"] == "done\n"
    assert job["duration_ms"] is not None
    assert job["queue_ms"] is not None
    assert [a["name"] for a in job["artifacts"]] == ["result.txt"]
    dl = running_client.get(f"/api/jobs/{job['id']}/artifacts/result.txt", headers=auth())
    assert dl.status_code == 200 and dl.content == b"e2e-ok"
    ov = running_client.get("/api/overview", headers=auth()).json()
    assert ov["jobs"]["by_status"]["succeeded"] == 1
    assert ov["artifacts"]["count"] == 1
    assert running_client.get("/api/audit/verify", headers=auth()).json()["ok"] is True
    metrics = running_client.get("/metrics", headers=auth()).text
    assert 'assay_jobs{status="succeeded"} 1' in metrics
    assert 'assay_jobs_completed_total{status="succeeded"} 1' in metrics


def test_e2e_failure_and_timeout_and_policy(running_client):
    jid = submit(running_client, "1/0\n", timeout_ms=2000).json()["id"]
    assert wait_job(running_client, jid)["status"] == "failed"

    jid2 = submit(running_client, "while True:\n    pass\n", timeout_ms=250).json()["id"]
    job2 = wait_job(running_client, jid2)
    assert job2["status"] == "timeout"

    jid3 = submit(running_client, 'open("escape.txt", "w").write("x")\n').json()["id"]
    job3 = wait_job(running_client, jid3)
    assert job3["status"] == "policy_violation"
    assert job3["violations"][0]["rule"] == "fs_write"

    # 静态拒绝不进入队列、不占用量配额
    bad = submit(running_client, "import socket\n")
    assert bad.status_code == 422 and bad.json()["error"]["code"] == "policy_rejected"


def test_e2e_cancel_running_job_and_worker_keeps_working(running_client):
    jid = submit(running_client, "while True:\n    pass\n", timeout_ms=5000).json()["id"]
    deadline = time.time() + 5
    while time.time() < deadline:
        cur = get_job(running_client, jid).json()
        if cur["status"] == "running":
            break
        time.sleep(0.02)
    else:
        raise AssertionError("job never started")
    r = running_client.post(f"/api/jobs/{jid}/cancel", headers=auth())
    assert r.status_code == 200
    job = wait_job(running_client, jid, timeout=5)
    assert job["status"] == "canceled"
    assert job["verdict_reason"] == "canceled"
    assert job["duration_ms"] < 4000
    # worker 仍能处理后续作业
    jid2 = submit(running_client, 'print("after-cancel")\n', timeout_ms=2000).json()["id"]
    assert wait_job(running_client, jid2, timeout=5)["status"] == "succeeded"


def test_e2e_heartbeat_keeps_long_job_lease_alive(running_client):
    # lease_ttl=1.0s，作业执行 1.6s，靠心跳续租不被 sweeper 误回收
    code = 'import time\ntime.sleep(1.6)\nprint("still mine")\n'
    jid = submit(running_client, code, timeout_ms=4000).json()["id"]
    job = wait_job(running_client, jid, timeout=10)
    assert job["status"] == "succeeded"
    assert job["stdout"] == "still mine\n"
    assert job["attempts"] == 1
    actions = [e["action"] for e in running_client.get("/api/audit?limit=200", headers=auth()).json()["items"]]
    assert "job.requeued" not in actions


def test_e2e_sweeper_requeues_expired_lease(running_client):
    svc = running_client.svc
    jid = submit(running_client, 'print("recovered")\n', timeout_ms=2000).json()["id"]
    # 模拟持锁 worker 崩溃：把作业伪造成 running 且租约已过期
    with svc.db.write() as conn:
        conn.execute(
            "UPDATE jobs SET status='running', lease_owner='dead-worker', lease_token=1, attempts=1, "
            "lease_until=?, started_at=?, updated_at=? WHERE id=?",
            (time.time() - 5, time.time() - 5, time.time() - 5, jid),
        )
    job = wait_job(running_client, jid, timeout=10)
    assert job["status"] == "succeeded"
    assert job["stdout"] == "recovered\n"
    assert job["attempts"] == 2
    assert job["revision"] > 2
    events = running_client.get("/api/audit?limit=200", headers=auth()).json()["items"]
    acts = [e["action"] for e in events if e["target"] == jid]
    assert "job.requeued" in acts and "job.completed" in acts


def test_e2e_idempotent_replay_while_processing(running_client):
    payload = {"profile": "strict", "code": 'import time\ntime.sleep(0.3)\nprint("once")\n'}
    hdrs = auth()
    hdrs["Idempotency-Key"] = "e2e-idem"
    r1 = running_client.post("/api/jobs", json=payload, headers=hdrs)
    assert r1.status_code == 202
    r2 = running_client.post("/api/jobs", json=payload, headers=hdrs)
    assert r2.status_code == 202 and r2.headers.get("X-Idempotent-Replay") == "true"
    assert r1.json()["id"] == r2.json()["id"]
    job = wait_job(running_client, r1.json()["id"])
    assert job["status"] == "succeeded"
    r3 = running_client.post("/api/jobs", json=payload, headers=hdrs)
    assert r3.json()["id"] == job["id"] and r3.json()["status"] == "succeeded"
    listed = running_client.get("/api/jobs", headers=auth()).json()["items"]
    assert len(listed) == 1


def test_e2e_fifo_processing(running_client):
    ids = [submit(running_client, f'print("job-{i}")\n', timeout_ms=2000).json()["id"] for i in range(3)]
    jobs = [wait_job(running_client, jid, timeout=15) for jid in ids]
    assert [j["status"] for j in jobs] == ["succeeded"] * 3
    assert [j["stdout"] for j in jobs] == [f"job-{i}\n" for i in range(3)]
    # 单 worker 下串行执行，后一个作业的 started_at 不早于前一个 finished_at
    assert jobs[1]["started_at"] >= jobs[0]["finished_at"] - 1e-6
    assert jobs[2]["started_at"] >= jobs[1]["finished_at"] - 1e-6


def test_restart_persistence(tmp_path):
    cfg = make_config(tmp_path, workers=1, start_workers=True, lease_ttl_s=1.0, heartbeat_interval_s=0.05)
    app1 = create_app(cfg)
    with TestClient(app1) as c1:
        app1.state.service.create_profile("test", "strict", {"default_timeout_ms": 1000, "max_timeout_ms": 3000})
        jid = submit(c1, 'open("out/a.txt", "w").write("persist")\nprint("first")\n').json()["id"]
        first = wait_job(c1, jid)
        assert first["status"] == "succeeded"
    # 重启：新 app 指向同一 DB/data
    app2 = create_app(cfg)
    with TestClient(app2) as c2:
        old = get_job(c2, jid)
        assert old.status_code == 200 and old.json()["status"] == "succeeded"
        assert c2.get(f"/api/jobs/{jid}/artifacts/a.txt", headers=auth()).content == b"persist"
        prof = c2.get("/api/profiles/strict", headers=auth()).json()
        assert prof["version"] == 1
        jid2 = submit(c2, 'print("second")\n').json()["id"]
        second = wait_job(c2, jid2)
        assert second["status"] == "succeeded" and second["stdout"] == "second\n"
        assert c2.get("/api/audit/verify", headers=auth()).json()["ok"] is True
