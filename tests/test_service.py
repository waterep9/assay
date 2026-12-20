"""领域服务测试：Profile 版本、受理校验与钳制、配额、幂等、列表分页、产物与审计校验。"""

from __future__ import annotations

import json

import pytest

from conftest import make_config
from assay.errors import (
    AppError,
    Conflict,
    NotFound,
    PolicyRejected,
    QuotaExceeded,
    QueueFull,
    ValidationError,
)
from assay.policy import Submission, normalize_spec, resolve_limits
from assay.runtime import RunOutcome
from assay.service import Service, submission_fingerprint
from helpers import make_key, run_job, spec


def _sub(**kw):
    base = dict(profile="strict", code="print(1)")
    base.update(kw)
    return Submission(**base)


# --------------------------------------------------------------------- Profile 版本
def test_profile_create_get_list(service):
    p = service.get_profile("strict")
    assert p["name"] == "strict" and p["version"] == 1 and p["versions_count"] == 1
    assert p["spec"]["max_timeout_ms"] == 3000
    assert p["latest_version"] == 1
    assert [x["name"] for x in service.list_profiles()] == ["strict"]


def test_profile_create_duplicate_conflict(service):
    with pytest.raises(Conflict) as ei:
        service.create_profile("test", "strict", dict(spec()))
    assert ei.value.code == "profile_exists"


@pytest.mark.parametrize("bad_name", ["A", "1abc", "a", "a" * 41, "has space", "bad/name", ""])
def test_profile_invalid_name(service, bad_name):
    with pytest.raises(ValidationError):
        service.create_profile("test", bad_name, {})


def test_profile_invalid_spec_returns_details(service):
    with pytest.raises(ValidationError) as ei:
        service.create_profile("test", "bad", {"max_timeout_ms": 1, "unknown": 1})
    assert len(ei.value.extra["details"]) >= 2


def test_profile_description_limit(service):
    with pytest.raises(ValidationError):
        service.create_profile("test", "desc", {}, "x" * 501)


def test_profile_add_version_immutable_and_latest_switches(service):
    v1 = service.get_profile("strict")
    v1_spec = json.loads(json.dumps(v1["spec"]))
    new_spec = dict(spec(max_timeout_ms=4000))
    v2 = service.add_profile_version("test", "strict", new_spec)
    assert v2["version"] == 2 and v2["versions_count"] == 2
    assert service.get_profile("strict")["version"] == 2
    assert service.get_profile("strict", 1)["spec"] == v1_spec
    assert service.get_profile("strict", 1)["spec"]["max_timeout_ms"] == 3000
    # 版本只追加：旧版本不可修改
    assert service.get_profile("strict", 1)["spec_sha256"] == v1["spec_sha256"]


def test_profile_add_version_same_content_conflict(service):
    with pytest.raises(Conflict) as ei:
        service.add_profile_version("test", "strict", dict(spec()))
    assert ei.value.code == "profile_unchanged"
    assert ei.value.extra["existing_version"] == 1


def test_profile_add_version_unknown_profile(service):
    with pytest.raises(NotFound):
        service.add_profile_version("test", "ghost", {})


def test_profile_version_listing(service):
    service.add_profile_version("test", "strict", spec(max_timeout_ms=4000))
    data = service.list_profile_versions("strict")
    assert data["profile"] == "strict"
    assert data["latest_version"] == 2
    assert [i["version"] for i in data["items"]] == [1, 2]
    assert data["items"][0]["spec"]["max_timeout_ms"] == 3000
    assert data["items"][1]["spec"]["max_timeout_ms"] == 4000
    with pytest.raises(NotFound):
        service.list_profile_versions("ghost")


def test_profile_not_found_version(service):
    with pytest.raises(NotFound):
        service.get_profile("strict", 9)
    with pytest.raises(NotFound):
        service.get_profile("ghost")


def test_profile_audit_actions(service):
    service.add_profile_version("test", "strict", spec(max_timeout_ms=4000))
    rows = service.db.conn().execute("SELECT action, target, detail_json FROM audit ORDER BY id").fetchall()
    actions = [(r["action"], r["target"]) for r in rows]
    assert ("profile.created", "strict") in actions
    assert ("profile.version_created", "strict") in actions
    assert service.verify_all()["ok"] is True


# --------------------------------------------------------------------- 提交与钉版本
def test_submit_queues_with_default_limits(service, admin_key):
    job, replayed = service.submit_job(admin_key, _sub())
    assert replayed is False
    assert job["status"] == "queued"
    assert job["profile"] == {"name": "strict", "version": 1}
    assert job["limits"] == {
        "timeout_ms": 1000, "memory_mb": 64, "max_output_bytes": 8192,
        "max_artifacts": 4, "max_artifact_bytes": 1048576, "max_attempts": 2,
    }
    assert job["attempts"] == 0 and job["revision"] == 1
    assert job["violations"] == [] and job["artifacts"] == []


def test_submit_pins_profile_version(service, admin_key):
    first, _ = service.submit_job(admin_key, _sub())
    assert first["profile"]["version"] == 1
    service.add_profile_version("test", "strict", spec(max_timeout_ms=4000, default_timeout_ms=1500))
    second, _ = service.submit_job(admin_key, _sub())
    assert second["profile"]["version"] == 2
    assert second["limits"]["timeout_ms"] == 1500
    pinned, _ = service.submit_job(admin_key, _sub(profile="strict@1"))
    assert pinned["profile"]["version"] == 1
    assert pinned["limits"]["timeout_ms"] == 1000
    # 已受理作业的生效上限不随后续版本变化
    assert service.get_job(first["id"])["limits"]["timeout_ms"] == 1000


def test_submit_unknown_profile_and_version(service, admin_key):
    with pytest.raises(NotFound):
        service.submit_job(admin_key, _sub(profile="ghost"))
    with pytest.raises(NotFound):
        service.submit_job(admin_key, _sub(profile="strict@9"))
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(profile="bad ref!"))
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(profile="strict@0"))


def test_submit_clamps_overrides_to_profile_limits(service, admin_key):
    job, _ = service.submit_job(
        admin_key,
        _sub(timeout_ms=999999, memory_mb=99999, max_output_bytes=9999999, max_artifacts=999, max_artifact_bytes=99999999),
    )
    assert job["limits"]["timeout_ms"] == 3000
    assert job["limits"]["memory_mb"] == 256
    assert job["limits"]["max_output_bytes"] == 32768
    assert job["limits"]["max_artifacts"] == 6
    assert job["limits"]["max_artifact_bytes"] == 1048576


def test_submit_lower_override_allowed(service, admin_key):
    job, _ = service.submit_job(admin_key, _sub(timeout_ms=500, memory_mb=40, max_output_bytes=512, max_artifacts=2, max_artifact_bytes=2048))
    assert job["limits"]["timeout_ms"] == 500
    assert job["limits"]["memory_mb"] == 40
    assert job["limits"]["max_output_bytes"] == 512
    assert job["limits"]["max_artifacts"] == 2
    assert job["limits"]["max_artifact_bytes"] == 2048


def test_submit_validation_sizes(service, admin_key):
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(code=""))
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(code="   \n"))
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(code="x" * (131072 + 1)))
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(stdin="x" * (65536 + 1)))
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(args=tuple(["a"] * 33)))
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(args=("a" * 257,)))
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(timeout_ms=0))


@pytest.mark.parametrize("bad_name", ["../evil.txt", "/abs.txt", "a/../b", "a\\b", "C:evil", "", "a//b", "./a", "a/", "x\x00y"])
def test_submit_invalid_input_file_names(service, admin_key, bad_name):
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(files=({"name": bad_name, "content": "x"},)))


def test_submit_input_files_limits(service, admin_key):
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(files=tuple({"name": f"f{i}.txt", "content": "x"} for i in range(17))))
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(files=({"name": "a.txt", "content": "x"}, {"name": "a.txt", "content": "y"})))
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(files=({"name": "a.txt", "content": "x" * (262144 + 1)},)))


def test_submit_static_policy_rejection_metrics(service, admin_key):
    with pytest.raises(PolicyRejected) as ei:
        service.submit_job(admin_key, _sub(code="import socket\nimport subprocess\n"))
    findings = ei.value.extra["findings"]
    assert [f["rule"] for f in findings] == ["blocked_import", "blocked_import"]
    assert ei.value.extra["profile"] == "strict"
    assert service.metrics.get("assay_policy_rejections_total", {"rule": "blocked_import"}) == 2
    assert service.db.conn().execute("SELECT COUNT(*) AS c FROM jobs").fetchone()["c"] == 0


def test_submit_syntax_error(service, admin_key):
    with pytest.raises(Exception) as ei:
        service.submit_job(admin_key, _sub(code="if :\n"))
    assert getattr(ei.value, "code", None) == "syntax_error"
    assert service.db.conn().execute("SELECT COUNT(*) AS c FROM jobs").fetchone()["c"] == 0


# --------------------------------------------------------------------- 配额与队列上限
def test_quota_outstanding_includes_queued_and_running(service, admin_key):
    _, key = make_key(service, "limited", max_concurrency=1)
    first, _ = service.submit_job(key, _sub())
    with pytest.raises(QuotaExceeded) as ei:
        service.submit_job(key, _sub())
    assert ei.value.headers["Retry-After"] == "1"
    assert ei.value.extra["max_concurrency"] == 1
    # 另一个 Key 不受影响
    other, _ = service.submit_job(admin_key, _sub())
    assert other["status"] == "queued"
    # 第一个作业完成后释放配额
    service.process_next("w")
    job2, _ = service.submit_job(key, _sub())
    assert job2["status"] == "queued"


def test_quota_counts_running_jobs(service, admin_key):
    _, key = make_key(service, "limited2", max_concurrency=1)
    jid = service.submit_job(key, _sub())[0]["id"]
    service.queue.claim("w")
    with pytest.raises(QuotaExceeded):
        service.submit_job(key, _sub())
    service.queue.finish(jid, 1, RunOutcome(status="succeeded", verdict_reason="ok", exit_code=0))
    job2, _ = service.submit_job(key, _sub())
    assert job2["status"] == "queued"


def test_queue_full_returns_503_error(tmp_path, clock, admin_key):
    svc = Service(make_config(tmp_path, max_queue_depth=2), clock=clock)
    svc.create_profile("test", "strict", dict(spec()))
    for _ in range(2):
        svc.submit_job(admin_key, _sub())
    with pytest.raises(QueueFull) as ei:
        svc.submit_job(admin_key, _sub())
    assert ei.value.status == 503 and ei.value.headers["Retry-After"] == "1"


# --------------------------------------------------------------------- 幂等
def test_idempotency_replay_same_key_same_body(service, admin_key):
    sub = _sub(code="print('idem')")
    first, replayed1 = service.submit_job(admin_key, sub, "idem-1")
    second, replayed2 = service.submit_job(admin_key, sub, "idem-1")
    assert replayed1 is False and replayed2 is True
    assert first["id"] == second["id"]
    assert service.db.conn().execute("SELECT COUNT(*) AS c FROM jobs").fetchone()["c"] == 1
    submitted = service.db.conn().execute("SELECT COUNT(*) AS c FROM audit WHERE action='job.submitted'").fetchone()["c"]
    assert submitted == 1
    assert service.metrics.get("assay_idempotency_replays_total") == 1


def test_idempotency_conflict_different_body(service, admin_key):
    service.submit_job(admin_key, _sub(code="print(1)"), "idem-2")
    with pytest.raises(Conflict) as ei:
        service.submit_job(admin_key, _sub(code="print(2)"), "idem-2")
    assert ei.value.code == "idempotency_conflict"
    # 空白差异也视为不同请求体
    with pytest.raises(Conflict):
        service.submit_job(admin_key, _sub(code="print(1)\n"), "idem-2")
    assert service.db.conn().execute("SELECT COUNT(*) AS c FROM jobs").fetchone()["c"] == 1


def test_idempotency_scoped_per_key(service, admin_key):
    _, key2 = make_key(service, "key2")
    j1, _ = service.submit_job(admin_key, _sub(), "shared-key")
    j2, r2 = service.submit_job(key2, _sub(), "shared-key")
    assert r2 is False and j1["id"] != j2["id"]


def test_idempotency_replay_after_completion_returns_latest_state(service, admin_key):
    sub = _sub(code="print('later')")
    first, _ = service.submit_job(admin_key, sub, "idem-3")
    service.process_next("w")
    replay, replayed = service.submit_job(admin_key, sub, "idem-3")
    assert replayed is True
    assert replay["id"] == first["id"]
    assert replay["status"] == "succeeded"
    assert replay["stdout"] == "later\n"


def test_idempotency_replay_ignores_quota(service, admin_key):
    _, key = make_key(service, "q", max_concurrency=1)
    sub = _sub(code="print('q')")
    first, _ = service.submit_job(key, sub, "idem-q")
    with pytest.raises(QuotaExceeded):
        service.submit_job(key, _sub(code="print('other')"), "different")
    replay, replayed = service.submit_job(key, sub, "idem-q")
    assert replayed is True and replay["id"] == first["id"]


def test_idempotency_invalid_key(service, admin_key):
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(), "")
    with pytest.raises(ValidationError):
        service.submit_job(admin_key, _sub(), "x" * 129)


def test_submission_fingerprint_stable_and_sensitive():
    a = submission_fingerprint(_sub())
    b = submission_fingerprint(_sub())
    assert a == b and len(a) == 64
    assert a != submission_fingerprint(_sub(stdin="x"))
    assert a != submission_fingerprint(_sub(timeout_ms=999))
    assert a != submission_fingerprint(_sub(args=("a",)))


# --------------------------------------------------------------------- 列表 / 详情
def test_list_jobs_order_filter_and_cursor(service, admin_key, clock):
    ids = []
    for i in range(5):
        clock.advance(1)
        jid = service.submit_job(admin_key, _sub(code=f"print({i})"))[0]["id"]
        ids.append(jid)
    page1 = service.list_jobs(limit=2)
    assert [i["id"] for i in page1["items"]] == list(reversed(ids))[:2]
    assert page1["next_cursor"] == page1["items"][-1]["id"]
    page2 = service.list_jobs(limit=2, cursor=page1["next_cursor"])
    assert [i["id"] for i in page2["items"]] == list(reversed(ids))[2:4]
    page3 = service.list_jobs(limit=2, cursor=page2["next_cursor"])
    assert [i["id"] for i in page3["items"]] == [ids[0]]
    assert page3["next_cursor"] is None
    # 状态过滤
    service.process_next("w")
    done = service.list_jobs(status="succeeded")
    assert len(done["items"]) == 1
    assert done["items"][0]["id"] == ids[0]
    assert done["items"][0]["artifact_count"] == 0
    assert len(service.list_jobs(status="queued")["items"]) == 4


def test_list_jobs_profile_filter(service, admin_key):
    service.add_profile_version("test", "strict", spec(max_timeout_ms=4000))
    service.create_profile("test", "other", dict(spec()))
    service.submit_job(admin_key, _sub(profile="strict@1"))
    service.submit_job(admin_key, _sub(profile="strict"))
    service.submit_job(admin_key, _sub(profile="other"))
    assert len(service.list_jobs(profile="strict")["items"]) == 2
    assert len(service.list_jobs(profile="strict@1")["items"]) == 1
    assert len(service.list_jobs(profile="strict@2")["items"]) == 1
    assert len(service.list_jobs(profile="other")["items"]) == 1


def test_list_jobs_invalid_params(service):
    with pytest.raises(ValidationError):
        service.list_jobs(limit=0)
    with pytest.raises(ValidationError):
        service.list_jobs(limit=101)
    with pytest.raises(ValidationError):
        service.list_jobs(status="bogus")
    with pytest.raises(ValidationError):
        service.list_jobs(cursor="j_missing")


def test_get_job_not_found(service):
    with pytest.raises(NotFound):
        service.get_job("j_missing")


def test_cancel_job_service_returns_detail(service, admin_key):
    jid = service.submit_job(admin_key, _sub())[0]["id"]
    d = service.cancel_job("key:k1", jid)
    assert d["status"] == "canceled" and d["finished_at"] is not None


# --------------------------------------------------------------------- 产物与一致性校验
def test_get_artifact_missing_cases(service, admin_key):
    jid = service.submit_job(admin_key, _sub())[0]["id"]
    with pytest.raises(NotFound):
        service.get_artifact(jid, "nope.txt")
    with pytest.raises(NotFound):
        service.get_artifact("j_missing", "nope.txt")
    job = run_job(service, admin_key, 'open("out/a.txt", "w").write("abc")\n')
    blob = next(p for p in service.config.artifacts_dir.rglob("*") if p.is_file())
    blob.write_bytes(b"tampered")
    with pytest.raises(AppError) as ei:
        service.get_artifact(job["id"], "a.txt")
    assert ei.value.status == 500 and ei.value.code == "artifact_corrupt"
    result = service.verify_all()
    assert result["ok"] is False
    assert result["audit"]["ok"] is True
    assert result["artifacts"]["corrupt"] == [{"job_id": job["id"], "name": "a.txt"}]
    blob.unlink()
    with pytest.raises(AppError) as ei2:
        service.get_artifact(job["id"], "a.txt")
    assert ei2.value.code == "artifact_corrupt"
    result2 = service.verify_all()
    assert result2["artifacts"]["missing"] == [{"job_id": job["id"], "name": "a.txt"}]


def test_audit_verify_detects_tampering(service, admin_key):
    service.submit_job(admin_key, _sub())
    assert service.audit_verify()["ok"] is True
    with service.db.write() as conn:
        conn.execute("UPDATE audit SET detail_json='{\"x\":1}' WHERE id=1")
    res = service.audit_verify()
    assert res["ok"] is False and res["broken_at"] == 1 and res["reason"] == "hash_mismatch"


def test_audit_verify_detects_broken_prev_hash(service, admin_key):
    service.submit_job(admin_key, _sub())
    service.submit_job(admin_key, _sub(code="print(2)"))
    with service.db.write() as conn:
        conn.execute("UPDATE audit SET prev_hash=? WHERE id=2", ("f" * 64,))
    res = service.audit_verify()
    assert res["ok"] is False and res["broken_at"] == 2 and res["reason"] == "prev_hash_mismatch"


def test_audit_entries_pagination_order(service, admin_key):
    for i in range(3):
        service.submit_job(admin_key, _sub(code=f"print({i})"))
    page = service.audit_entries(limit=2, after=0)
    assert len(page["items"]) == 2
    assert page["items"][0]["id"] > page["items"][1]["id"]
    ids = [i["id"] for i in page["items"]]
    assert ids == sorted(ids, reverse=True)
    nxt = service.audit_entries(limit=10, after=page["last_id"])
    assert all(i["id"] > page["last_id"] for i in nxt["items"])
    assert service.audit_entries(limit=9999)["count"] <= 500


def test_overview_counts(service, admin_key):
    run_job(service, admin_key, "print(1)\n")
    run_job(service, admin_key, 'open("out/a.txt", "w").write("abc")\n')
    run_job(service, admin_key, "1/0\n")
    service.submit_job(admin_key, _sub())  # queued
    ov = service.overview()
    assert ov["jobs"]["total"] == 4
    assert ov["jobs"]["by_status"]["succeeded"] == 2
    assert ov["jobs"]["by_status"]["failed"] == 1
    assert ov["jobs"]["by_status"]["queued"] == 1
    assert ov["jobs"]["terminal"] == 3
    assert ov["jobs"]["success_rate"] == pytest.approx(2 / 3, abs=0.001)
    assert ov["queue"]["depth"] == 1 and ov["queue"]["max_depth"] == 1000
    assert ov["artifacts"]["count"] == 1 and ov["artifacts"]["bytes"] == 3
    assert ov["profiles"] == {"count": 1, "versions": 1}
    assert ov["keys"]["active"] == 1
    assert len(ov["recent_jobs"]) == 4
    assert ov["audit"]["entries"] > 0 and len(ov["audit"]["last_hash"]) == 64
    assert service.verify_all()["ok"] is True


def test_overview_empty(service):
    ov = service.overview()
    assert ov["jobs"]["total"] == 0 and ov["jobs"]["success_rate"] == 0.0
    assert ov["jobs"]["oldest_queued_age_s"] == 0
    assert ov["artifacts"] == {"count": 0, "bytes": 0}
    assert ov["recent_jobs"] == []


def test_metrics_text_families_merged(service, admin_key):
    run_job(service, admin_key, "print(1)\n")
    run_job(service, admin_key, "1/0\n")
    text = service.metrics_text()
    assert "# TYPE assay_jobs gauge" in text
    assert 'assay_jobs{status="succeeded"} 1' in text
    assert 'assay_jobs{status="failed"} 1' in text
    assert "assay_build_info{version=\"1.0.0\"} 1" in text
    assert "# TYPE assay_jobs_completed_total counter" in text
    # 同一指标多个标签只出现一次 HELP/TYPE
    assert text.count("# HELP assay_jobs_completed_total") == 1
    assert 'assay_jobs_completed_total{status="succeeded"} 1' in text
    assert 'assay_jobs_completed_total{status="failed"} 1' in text
    assert text.endswith("\n")
    for line in text.splitlines():
        assert line.startswith("#") or " " in line


def test_metrics_renderer_escapes_labels():
    from assay.metrics import Metrics, MetricsRenderer

    m = Metrics()
    m.inc("x_total", {"a": 'va"l\nue\\'})
    r = MetricsRenderer()
    for name, labels, val in m.snapshot():
        r.counter_family(name, "help", [(labels, val)])
    out = r.render()
    assert 'a="va\\"l\\nue\\\\"' in out
    assert 'x_total{a="va\\"l\\nue\\\\"} 1' in out


def test_resolve_limits_with_lower_profile(tmp_path, clock, admin_key):
    svc = Service(make_config(tmp_path), clock=clock)
    svc.create_profile("t", "tiny", spec(max_timeout_ms=1000, default_timeout_ms=200, max_memory_mb=64, default_memory_mb=32,
                                        max_output_bytes=2048, default_output_bytes=512, max_artifacts=1, max_artifact_bytes=2048, max_attempts=1))
    job, _ = svc.submit_job(admin_key, _sub(profile="tiny", timeout_ms=5000, max_artifacts=5))
    spec_norm = normalize_spec(spec(max_timeout_ms=1000, default_timeout_ms=200, max_memory_mb=64, default_memory_mb=32,
                                    max_output_bytes=2048, default_output_bytes=512, max_artifacts=1, max_artifact_bytes=2048, max_attempts=1))
    expect = resolve_limits(spec_norm, _sub(profile="tiny", timeout_ms=5000, max_artifacts=5))
    assert job["limits"]["timeout_ms"] == 1000
    assert job["limits"]["max_artifacts"] == 1
    assert expect.max_artifacts == 1
    assert job["limits"]["max_attempts"] == 1
    assert job["limits"]["memory_mb"] == 32
    assert job["limits"]["max_output_bytes"] == 512
