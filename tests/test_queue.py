"""队列与租约语义测试：领取、心跳、围栏写回、取消、过期回收、并发领取。"""

from __future__ import annotations

import threading

import pytest

from assay.errors import Conflict, NotFound
from assay.policy import Submission
from assay.runtime import ArtifactData, RunOutcome
from helpers import run_job


def _submit(svc, key, code="print(1)", idem=None, profile="strict", **kw):
    sub = Submission(profile=profile, code=code, **kw)
    detail, _ = svc.submit_job(key, sub, idem)
    return detail["id"]


def _outcome(status="succeeded", reason="ok", exit_code=0, stdout="ok\n", artifacts=None):
    return RunOutcome(
        status=status,
        verdict_reason=reason,
        exit_code=exit_code,
        stdout=stdout,
        stderr="",
        duration_ms=12.5,
        peak_memory_bytes=12345,
        violations=[],
        artifacts=artifacts or [],
    )


def test_claim_empty_returns_none(service):
    assert service.queue.claim("w0") is None


def test_claim_fifo_and_fields(service, admin_key, clock):
    id1 = _submit(service, admin_key, "print(1)")
    clock.advance(1)
    id2 = _submit(service, admin_key, "print(2)")
    clock.advance(1)
    job = service.queue.claim("w1")
    assert job["id"] == id1
    assert job["status"] == "running"
    assert job["lease_owner"] == "w1"
    assert job["lease_token"] == 1
    assert job["attempts"] == 1
    assert job["started_at"] == clock.t
    assert job["lease_until"] == clock.t + service.config.lease_ttl_s
    assert service.queue.claim("w2")["id"] == id2
    assert service.queue.claim("w3") is None


def test_claim_respects_visible_at(service, admin_key, clock):
    jid = _submit(service, admin_key)
    with service.db.write() as conn:
        conn.execute("UPDATE jobs SET visible_at=? WHERE id=?", (clock.t + 10, jid))
    assert service.queue.claim("w") is None
    clock.advance(10)
    assert service.queue.claim("w")["id"] == jid


def test_claim_skips_exhausted_attempts_row(service, admin_key, clock):
    jid = _submit(service, admin_key, "print(1)")
    with service.db.write() as conn:
        conn.execute("UPDATE jobs SET attempts=2, max_attempts=2 WHERE id=?", (jid,))
    assert service.queue.claim("w") is None
    row = service.db.conn().execute("SELECT * FROM jobs WHERE id=?", (jid,)).fetchone()
    assert row["status"] == "internal_error"
    assert row["verdict_reason"] == "attempts_exhausted"


def test_heartbeat_renews_and_reports_states(service, admin_key, clock):
    jid = _submit(service, admin_key)
    job = service.queue.claim("w1")
    token = job["lease_token"]
    old_lease = job["lease_until"]
    clock.advance(5)
    assert service.queue.heartbeat(jid, "w1", token) == "ok"
    row = service.db.conn().execute("SELECT lease_until FROM jobs WHERE id=?", (jid,)).fetchone()
    assert row["lease_until"] == old_lease + 5
    # 错主
    assert service.queue.heartbeat(jid, "w2", token) == "lease_lost"
    # 错 token（旧持有者）
    assert service.queue.heartbeat(jid, "w1", token - 1) == "lease_lost"
    # 取消请求可被心跳感知
    with service.db.write() as conn:
        conn.execute("UPDATE jobs SET cancel_requested=1 WHERE id=?", (jid,))
    assert service.queue.heartbeat(jid, "w1", token) == "cancel"
    # 已完成
    with service.db.write() as conn:
        conn.execute("UPDATE jobs SET status='canceled' WHERE id=?", (jid,))
    assert service.queue.heartbeat(jid, "w1", token) == "lease_lost"


def test_finish_success_stores_fields_audit_and_metrics(service, admin_key, clock):
    jid = _submit(service, admin_key)
    clock.advance(0.25)
    job = service.queue.claim("w1")
    clock.advance(1.25)
    import hashlib

    sha = hashlib.sha256(b"result").hexdigest()
    art = ArtifactData(name="r.txt", data=b"result", sha256=sha, content_type="text/plain")
    ok = service.queue.finish(jid, job["lease_token"], _outcome(artifacts=[art]))
    assert ok is True
    d = service.get_job(jid)
    assert d["status"] == "succeeded"
    assert d["exit_code"] == 0
    assert d["stdout"] == "ok\n"
    assert d["duration_ms"] == 12.5
    assert d["peak_memory_bytes"] == 12345
    assert d["queue_ms"] == pytest.approx(250.0)
    assert [a["name"] for a in d["artifacts"]] == ["r.txt"]
    assert service.metrics.get("assay_jobs_completed_total", {"status": "succeeded"}) == 1
    assert service.metrics.get("assay_artifacts_written_total") == 1
    assert service.metrics.get("assay_artifact_bytes_total") == 6
    actions = [r["action"] for r in service.db.conn().execute("SELECT action FROM audit ORDER BY id").fetchall()]
    assert "job.completed" in actions
    assert service.verify_all()["ok"] is True


def test_finish_wrong_token_or_status_returns_false(service, admin_key):
    jid = _submit(service, admin_key)
    job = service.queue.claim("w1")
    assert service.queue.finish(jid, job["lease_token"] + 5, _outcome()) is False
    assert service.get_job(jid)["status"] == "running"
    assert service.queue.finish("j_missing", 1, _outcome()) is False
    service.queue.finish(jid, job["lease_token"], _outcome())
    # 二次写回
    assert service.queue.finish(jid, job["lease_token"], _outcome(stdout="overwrite")) is False
    assert service.get_job(jid)["stdout"] == "ok\n"


def test_fencing_stale_worker_cannot_overwrite_new_owner(service, admin_key, clock):
    jid = _submit(service, admin_key)
    first = service.queue.claim("w1", )
    t1 = first["lease_token"]
    clock.advance(service.config.lease_ttl_s + 1)
    handled = service.queue.sweep_expired()
    assert handled == [{"job_id": jid, "action": "dead"}] or handled == [{"job_id": jid, "action": "requeued"}]
    assert handled[0]["action"] == "requeued"
    second = service.queue.claim("w2")
    assert second["lease_token"] == 2 and second["attempts"] == 2
    # 旧 worker 迟到写回被围栏拒绝
    assert service.queue.finish(jid, t1, _outcome(stdout="stale\n")) is False
    # 新 worker 正常写回
    assert service.queue.finish(jid, second["lease_token"], _outcome(stdout="fresh\n")) is True
    d = service.get_job(jid)
    assert d["status"] == "succeeded" and d["stdout"] == "fresh\n" and d["attempts"] == 2
    assert "job.completed" in [r["action"] for r in service.db.conn().execute("SELECT action FROM audit ORDER BY id").fetchall()]


def test_cancel_queued_sets_terminal_and_audit(service, admin_key, clock):
    jid = _submit(service, admin_key)
    row = service.queue.cancel(jid, "key:k1")
    assert row["status"] == "canceled"
    assert row["verdict_reason"] == "canceled"
    assert row["cancel_requested"] == 1
    assert row["finished_at"] == clock.t
    assert service.queue.claim("w") is None
    assert service.metrics.get("assay_jobs_canceled_total") == 1
    d = service.get_job(jid)
    assert d["status"] == "canceled"


def test_cancel_terminal_conflict(service, admin_key):
    jid = _submit(service, admin_key)
    service.queue.cancel(jid, "actor")
    with pytest.raises(Conflict) as ei:
        service.cancel_job("actor", jid)
    assert ei.value.code == "job_finished" and ei.value.extra["status"] == "canceled"


def test_cancel_missing_not_found(service):
    with pytest.raises(NotFound):
        service.queue.cancel("j_nope", "actor")


def test_cancel_running_then_finish_becomes_canceled_and_drops_artifacts(service, admin_key):
    jid = _submit(service, admin_key)
    job = service.queue.claim("w1")
    row = service.queue.cancel(jid, "key:k1")
    assert row["status"] == "running" and row["cancel_requested"] == 1
    assert service.queue.heartbeat(jid, "w1", job["lease_token"]) == "cancel"
    art = ArtifactData(name="x.txt", data=b"x", sha256="b" * 64, content_type="text/plain")
    assert service.queue.finish(jid, job["lease_token"], _outcome(stdout="finished anyway", artifacts=[art])) is True
    d = service.get_job(jid)
    assert d["status"] == "canceled"
    assert d["verdict_reason"] == "canceled"
    assert d["artifacts"] == []
    assert d["cancel_requested"] is True
    assert service.metrics.get("assay_jobs_completed_total", {"status": "canceled"}) == 1


def test_sweep_expired_noop_when_not_expired(service, admin_key, clock):
    jid = _submit(service, admin_key)
    service.queue.claim("w1")
    clock.advance(service.config.lease_ttl_s - 0.01)
    assert service.queue.sweep_expired() == []
    assert service.get_job(jid)["status"] == "running"
    # 恰好等于租约到期时间不算过期（严格小于）
    clock.advance(0.01)
    assert service.queue.sweep_expired() == []
    clock.advance(0.001)
    assert service.queue.sweep_expired() == [{"job_id": jid, "action": "requeued"}]


def test_sweep_expired_exhausts_attempts(service, admin_key, clock):
    jid = _submit(service, admin_key)
    service.queue.claim("w1")
    clock.advance(service.config.lease_ttl_s + 1)
    assert service.queue.sweep_expired()[0]["action"] == "requeued"
    service.queue.claim("w2")
    clock.advance(service.config.lease_ttl_s + 1)
    assert service.queue.sweep_expired() == [{"job_id": jid, "action": "dead"}]
    d = service.get_job(jid)
    assert d["status"] == "internal_error"
    assert d["verdict_reason"] == "lease_expired"
    assert d["attempts"] == 2
    assert service.queue.claim("w3") is None
    assert service.metrics.get("assay_lease_expired_total", {"action": "dead"}) == 1
    assert service.metrics.get("assay_lease_expired_total", {"action": "requeued"}) == 1
    assert service.verify_all()["ok"] is True


def test_finish_timeout_outcome_stores_no_artifacts(service, admin_key):
    jid = _submit(service, admin_key)
    job = service.queue.claim("w1")
    art = ArtifactData(name="x.txt", data=b"x", sha256="c" * 64, content_type="text/plain")
    service.queue.finish(jid, job["lease_token"], _outcome(status="timeout", reason="timeout", exit_code=1, artifacts=[art]))
    d = service.get_job(jid)
    assert d["status"] == "timeout"
    assert d["artifacts"] == []
    assert list(service.config.artifacts_dir.rglob("*")) == []


def test_run_job_via_process_next(service, admin_key):
    d = run_job(service, admin_key, "print(40 + 2)\n")
    assert d["status"] == "succeeded"
    assert d["stdout"] == "42\n"
    assert d["attempts"] == 1
    assert d["queue_ms"] is not None and d["duration_ms"] is not None


def test_concurrent_claim_single_winner(service, admin_key):
    jid = _submit(service, admin_key)
    results = []
    barrier = threading.Barrier(8)

    def worker(i):
        barrier.wait()
        results.append(service.queue.claim(f"w{i}"))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    claimed = [r for r in results if r is not None]
    assert len(claimed) == 1
    assert claimed[0]["id"] == jid
    assert claimed[0]["lease_token"] == 1
    assert service.get_job(jid)["attempts"] == 1


def test_concurrent_claims_never_double_assign(service, admin_key):
    ids = {_submit(service, admin_key, f"print({i})") for i in range(12)}
    results = []
    barrier = threading.Barrier(8)

    def worker(i):
        barrier.wait()
        got = []
        while True:
            job = service.queue.claim(f"w{i}")
            if job is None:
                break
            got.append(job["id"])
        results.append(got)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assigned = [jid for got in results for jid in got]
    assert len(assigned) == 12
    assert set(assigned) == ids
    for jid in ids:
        row = service.db.conn().execute("SELECT attempts, status FROM jobs WHERE id=?", (jid,)).fetchone()
        assert row["attempts"] == 1 and row["status"] == "running"


def test_lease_expired_then_requeued_job_completes_normally(service, admin_key, clock):
    jid = _submit(service, admin_key, "print(7 * 6)")
    service.queue.claim("crashed-worker")
    clock.advance(service.config.lease_ttl_s + 1)
    service.queue.sweep_expired()
    # process_next 第二次领取并真正执行
    processed = service.process_next("replacement-worker")
    assert processed == jid
    d = service.get_job(jid)
    assert d["status"] == "succeeded"
    assert d["stdout"] == "42\n"
    assert d["attempts"] == 2
