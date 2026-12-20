"""并发语义测试：幂等唯一、配额不超卖、领取单胜者、取消竞争、审计链与令牌桶线程安全。"""

from __future__ import annotations

import threading

from assay import audit
from assay.errors import Conflict, QuotaExceeded
from assay.policy import Submission
from assay.security import TokenBucketLimiter
from helpers import make_key, run_job


def _barrier_run(n, fn):
    barrier = threading.Barrier(n)
    results: list = [None] * n
    errors: list = [None] * n

    def wrapper(i):
        barrier.wait()
        try:
            results[i] = fn(i)
        except Exception as exc:  # noqa: BLE001
            errors[i] = exc

    threads = [threading.Thread(target=wrapper, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results, errors


def test_concurrent_idempotent_submit_creates_one_job(service, admin_key):
    sub = Submission(profile="strict", code="print('concurrent-idem')\n")

    def submit(_):
        return service.submit_job(admin_key, sub, "race-idem")

    results, errors = _barrier_run(8, submit)
    assert all(e is None for e in errors)
    ids = {job["id"] for job, _ in results}
    assert len(ids) == 1
    created = [replayed for _, replayed in results]
    assert created.count(False) == 1
    assert created.count(True) == 7
    assert service.db.conn().execute("SELECT COUNT(*) AS c FROM jobs").fetchone()["c"] == 1
    assert service.db.conn().execute("SELECT COUNT(*) AS c FROM audit WHERE action='job.submitted'").fetchone()["c"] == 1


def test_concurrent_idempotency_different_bodies_one_wins(service, admin_key):
    results: list = []
    lock = threading.Lock()
    barrier = threading.Barrier(6)

    def submit(i):
        sub = Submission(profile="strict", code=f"print({i})\n")
        barrier.wait()
        try:
            job, replayed = service.submit_job(admin_key, sub, "race-idem-2")
            with lock:
                results.append(("ok", job["id"], replayed))
        except Conflict as exc:
            with lock:
                results.append(("conflict", exc.code, None))

    threads = [threading.Thread(target=submit, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(1 for r in results if r[0] == "ok") == 1
    assert sum(1 for r in results if r[0] == "conflict" and r[1] == "idempotency_conflict") == 5
    assert service.db.conn().execute("SELECT COUNT(*) AS c FROM jobs").fetchone()["c"] == 1


def test_concurrent_quota_not_oversold(service):
    _, key = make_key(service, "quota", max_concurrency=3)

    def submit(i):
        sub = Submission(profile="strict", code=f"print({i})\n")
        try:
            return ("ok", service.submit_job(key, sub, None)[0]["id"])
        except QuotaExceeded:
            return ("quota", None)

    results, errors = _barrier_run(10, submit)
    assert all(e is None for e in errors)
    assert sum(1 for r in results if r[0] == "ok") == 3
    assert sum(1 for r in results if r[0] == "quota") == 7
    count = service.db.conn().execute("SELECT COUNT(*) AS c FROM jobs WHERE key_id=?", (key.id,)).fetchone()["c"]
    assert count == 3


def test_concurrent_claim_single_winner_and_no_overlap(service, admin_key):
    ids = {service.submit_job(admin_key, Submission(profile="strict", code=f"print({i})"))[0]["id"] for i in range(6)}

    def claim(i):
        return service.queue.claim(f"w{i}")

    results, errors = _barrier_run(6, claim)
    assert all(e is None for e in errors)
    claimed = [r["id"] for r in results if r is not None]
    assert len(claimed) == 6 and set(claimed) == ids
    assert len(set(claimed)) == 6


def test_concurrent_cancel_queued_single_winner(service, admin_key):
    jid = service.submit_job(admin_key, Submission(profile="strict", code="print(1)"))[0]["id"]

    def cancel(_):
        try:
            return ("ok", service.cancel_job("actor", jid)["status"])
        except Conflict as exc:
            return ("conflict", exc.code)

    results, errors = _barrier_run(6, cancel)
    assert all(e is None for e in errors)
    assert sum(1 for r in results if r[0] == "ok" and r[1] == "canceled") == 1
    assert sum(1 for r in results if r[0] == "conflict") == 5
    assert service.db.conn().execute("SELECT COUNT(*) AS c FROM audit WHERE action='job.canceled'").fetchone()["c"] == 1


def test_concurrent_audit_append_chain_valid(service, admin_key):
    baseline = service.db.conn().execute("SELECT COUNT(*) AS c FROM audit").fetchone()["c"]

    def append(i):
        with service.db.write() as conn:
            for j in range(5):
                audit.append(conn, service.clock(), f"t{i}", "test.action", f"obj-{i}-{j}", {"i": i, "j": j})

    results, errors = _barrier_run(8, append)
    assert all(e is None for e in errors)
    res = service.audit_verify()
    assert res["ok"] is True
    total = service.db.conn().execute("SELECT COUNT(*) AS c FROM audit").fetchone()["c"]
    assert res["checked"] == total == baseline + 40


def test_token_bucket_thread_safety():
    lim = TokenBucketLimiter()

    def take(_):
        return lim.allow("shared", 5, 0, now=100.0)[0]

    results, errors = _barrier_run(20, take)
    assert all(e is None for e in errors)
    assert sum(1 for r in results if r) == 5


def test_concurrent_runs_dedupe_artifact_blob(service, admin_key):
    ids = []
    for _ in range(2):
        sub = Submission(profile="strict", code='open("out/same.txt", "w").write("same-bytes")\n')
        ids.append(service.submit_job(admin_key, sub)[0]["id"])

    def run(_):
        return service.process_next(f"w{_}")

    results, errors = _barrier_run(2, run)
    assert all(e is None for e in errors)
    for jid in ids:
        job = service.get_job(jid)
        assert job["status"] == "succeeded", job
        assert [a["name"] for a in job["artifacts"]] == ["same.txt"]
    blobs = [p for p in service.config.artifacts_dir.rglob("*") if p.is_file()]
    assert len(blobs) == 1
    assert service.verify_all()["ok"] is True


def test_concurrent_finish_and_cancel_are_serialized(service, admin_key):
    jid = service.submit_job(admin_key, Submission(profile="strict", code="print(1)"))[0]["id"]
    job = service.queue.claim("w")
    token = job["lease_token"]
    from assay.runtime import RunOutcome

    outcome = RunOutcome(status="succeeded", verdict_reason="ok", exit_code=0, stdout="ok\n", duration_ms=5.0)

    def act(i):
        if i == 0:
            return ("finish", service.queue.finish(jid, token, outcome))
        try:
            return ("cancel", service.cancel_job("actor", jid)["status"])
        except Conflict as exc:
            return ("conflict", exc.code)

    results, errors = _barrier_run(4, act)
    assert all(e is None for e in errors)
    final = service.get_job(jid)
    # 结果只能是 canceled 或 succeeded 之一，且审计链保持完整
    assert final["status"] in ("canceled", "succeeded")
    finish_results = [r for r in results if r[0] == "finish"]
    assert len(finish_results) == 1
    if finish_results[0][1] is True:
        assert final["status"] in ("succeeded", "canceled")
    assert service.verify_all()["ok"] is True


def test_concurrent_reads_during_writes(service, admin_key):
    errors = []

    def writer():
        for i in range(10):
            run_job(service, admin_key, f"print({i})\n")

    def reader():
        for _ in range(30):
            try:
                service.overview()
                service.list_jobs(limit=10)
                service.metrics_text()
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

    t1 = threading.Thread(target=writer)
    t2 = threading.Thread(target=reader)
    t3 = threading.Thread(target=reader)
    for t in (t1, t2, t3):
        t.start()
    for t in (t1, t2, t3):
        t.join()
    assert errors == []
    assert service.db.conn().execute("SELECT COUNT(*) AS c FROM jobs WHERE status='succeeded'").fetchone()["c"] == 10
