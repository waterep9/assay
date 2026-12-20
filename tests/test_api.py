"""HTTP 接口层测试：鉴权/作用域/限流、错误信封、Profile/作业/产物/审计/指标端点。"""

from __future__ import annotations

import hashlib
import json

from helpers import auth, create_profile, get_job, submit


def _create_key(client, scopes, **extra):
    body = {"name": extra.pop("name", "k"), "scopes": scopes}
    body.update(extra)
    return client.post("/api/admin/keys", json=body, headers=auth())


def _processed_job(client, code, **extra):
    resp = submit(client, code, **extra)
    assert resp.status_code == 202, resp.text
    job_id = resp.json()["id"]
    client.svc.process_next("test-worker")
    got = get_job(client, job_id)
    assert got.status_code == 200
    return got.json()


# --------------------------------------------------------------------- 基础入口
def test_healthz_and_console_no_auth(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    page = client.get("/")
    assert page.status_code == 200
    assert "ASSAY" in page.text and "隔离代码执行与判定平台" in page.text
    assert client.get("/favicon.ico").status_code == 204


def test_openapi_and_docs(client):
    r = client.get("/openapi.json")
    assert r.status_code == 200
    paths = r.json()["paths"]
    for p in ["/api/jobs", "/api/profiles", "/api/audit/verify", "/api/admin/keys", "/metrics"]:
        assert p in paths
    assert client.get("/docs").status_code == 200


def test_unknown_route_error_envelope(client):
    r = client.get("/api/does-not-exist")
    assert r.status_code == 404
    body = r.json()
    assert body["error"]["code"] == "not_found"
    assert "message" in body["error"]


def test_method_not_allowed_envelope(client):
    r = client.delete("/api/jobs")
    assert r.status_code == 405
    assert r.json()["error"]["code"] == "method_not_allowed"


# --------------------------------------------------------------------- 鉴权与作用域
def test_auth_missing_and_invalid(client):
    r = client.get("/api/overview")
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthorized"
    r2 = client.get("/api/overview", headers=auth("ak_deadbeef." + "0" * 32))
    assert r2.status_code == 401
    r3 = client.get("/api/overview", headers={"Authorization": "Basic abc"})
    assert r3.status_code == 401


def test_auth_x_api_key_header_and_whoami(client):
    created = _create_key(client, ["jobs:read"], name="reader")
    assert created.status_code == 201
    token = created.json()["token"]
    r = client.get("/api/whoami", headers={"X-API-Key": token})
    assert r.status_code == 200
    body = r.json()
    assert body["name"] == "reader" and body["scopes"] == ["jobs:read"]
    assert body["prefix"].startswith("ak_")
    assert token not in json.dumps(body)


def test_scope_forbidden_envelope(client):
    token = _create_key(client, ["jobs:read"], name="ro").json()["token"]
    r = client.post("/api/jobs", json={"profile": "strict", "code": "print(1)"}, headers=auth(token))
    assert r.status_code == 403
    err = r.json()["error"]
    assert err["code"] == "forbidden"
    assert "jobs:write" in err["required_any"]
    assert client.get("/metrics", headers=auth(token)).status_code == 403
    assert client.get("/api/audit", headers=auth(token)).status_code == 403
    assert client.get("/api/overview", headers=auth(token)).status_code == 200


def test_admin_wildcard_and_key_management(client):
    token = _create_key(client, ["metrics:read"], name="m").json()["token"]
    assert client.get("/metrics", headers=auth(token)).status_code == 200
    # 非管理员不能创建 Key
    r = client.post("/api/admin/keys", json={"name": "x", "scopes": ["jobs:read"]}, headers=auth(token))
    assert r.status_code == 403
    listed = client.get("/api/admin/keys", headers=auth()).json()["items"]
    names = [k["name"] for k in listed]
    assert "m" in names and "bootstrap-admin" in names
    for k in listed:
        assert "token" not in k and "key_hash" not in k


def test_revoke_key_http(client):
    created = _create_key(client, ["jobs:read"], name="revokeme").json()
    kid, token = created["key"]["id"], created["token"]
    assert client.get("/api/overview", headers=auth(token)).status_code == 200
    r = client.post(f"/api/admin/keys/{kid}/revoke", headers=auth())
    assert r.status_code == 200 and r.json()["active"] is False
    assert client.get("/api/overview", headers=auth(token)).status_code == 401
    assert client.post("/api/admin/keys/k_missing/revoke", headers=auth()).status_code == 404


def test_auth_with_only_metrics_scope_and_artifact_scope(client):
    m = _create_key(client, ["metrics:read"], name="metrics-only").json()["token"]
    assert client.get("/metrics", headers=auth(m)).status_code == 200
    assert client.get("/api/jobs", headers=auth(m)).status_code == 403
    ro = _create_key(client, ["jobs:read"], name="jobs-only").json()["token"]
    job = _processed_job(client, 'open("out/a.txt", "w").write("x")\n')
    assert client.get(f"/api/jobs/{job['id']}/artifacts", headers=auth(ro)).status_code == 200
    assert client.get(f"/api/jobs/{job['id']}/artifacts/a.txt", headers=auth(ro)).status_code == 403


# --------------------------------------------------------------------- Profiles
def test_profile_endpoints_create_list_get_version(client):
    r = create_profile(client, "batch", max_timeout_ms=4000, default_timeout_ms=1200)
    assert r.status_code == 201
    body = r.json()
    assert body["name"] == "batch" and body["version"] == 1
    assert body["spec"]["max_timeout_ms"] == 4000
    listed = client.get("/api/profiles", headers=auth()).json()["items"]
    assert {p["name"] for p in listed} == {"strict", "batch"}
    assert client.get("/api/profiles/batch", headers=auth()).json()["version"] == 1
    # 新版本
    r2 = client.post("/api/profiles/batch/versions", json={"spec": {"max_timeout_ms": 5000}}, headers=auth())
    assert r2.status_code == 201 and r2.json()["version"] == 2
    assert client.get("/api/profiles/batch", headers=auth()).json()["version"] == 2
    assert client.get("/api/profiles/batch?version=1", headers=auth()).json()["version"] == 1
    versions = client.get("/api/profiles/batch/versions", headers=auth()).json()
    assert [v["version"] for v in versions["items"]] == [1, 2]
    assert versions["latest_version"] == 2
    # 相同内容再次发布 409
    r3 = client.post("/api/profiles/batch/versions", json={"spec": {"max_timeout_ms": 5000}}, headers=auth())
    assert r3.status_code == 409 and r3.json()["error"]["code"] == "profile_unchanged"
    # 重名 409
    r4 = create_profile(client, "batch")
    assert r4.status_code == 409 and r4.json()["error"]["code"] == "profile_exists"


def test_profile_validation_errors(client):
    r = client.post("/api/profiles", json={"name": "bad", "spec": {"max_timeout_ms": -5, "oops": 1}}, headers=auth())
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "validation_error" and len(err["details"]) >= 2
    r2 = client.post("/api/profiles", json={"name": "bad2", "spec": {}, "extra_field": 1}, headers=auth())
    assert r2.status_code == 422 and r2.json()["error"]["code"] == "validation_error"
    r3 = client.post("/api/profiles", json={"name": "net", "spec": {"network": True}}, headers=auth())
    assert r3.status_code == 422
    assert client.get("/api/profiles/ghost", headers=auth()).status_code == 404
    assert client.get("/api/profiles/strict?version=99", headers=auth()).status_code == 404
    assert client.post("/api/profiles/ghost/versions", json={"spec": {}}, headers=auth()).status_code == 404


def test_profile_write_requires_scope(client):
    token = _create_key(client, ["jobs:write"], name="submitter").json()["token"]
    assert client.post("/api/profiles", json={"name": "x1", "spec": {}}, headers=auth(token)).status_code == 403
    assert client.post("/api/profiles/strict/versions", json={"spec": {"max_timeout_ms": 4000}}, headers=auth(token)).status_code == 403
    # jobs:write 可读 Profile（提交时需要选择）
    assert client.get("/api/profiles", headers=auth(token)).status_code == 200


def test_profile_writer_scope_can_create_but_not_admin(client):
    token = _create_key(client, ["profiles:write", "profiles:read"], name="pw").json()["token"]
    r = client.post("/api/profiles", json={"name": "by-writer", "spec": {}}, headers=auth(token))
    assert r.status_code == 201
    assert client.post("/api/admin/keys", json={"name": "x", "scopes": ["admin"]}, headers=auth(token)).status_code == 403


# --------------------------------------------------------------------- 作业接口
def test_submit_job_and_fetch_detail(client):
    r = submit(client, 'print("hi")\n', stdin="in\n", args=["a", "b"], timeout_ms=800)
    assert r.status_code == 202
    job = r.json()
    assert job["status"] == "queued"
    assert job["profile"] == {"name": "strict", "version": 1}
    assert job["limits"]["timeout_ms"] == 800
    assert job["args"] == ["a", "b"] and job["stdin"] == "in\n"
    # 无 worker：仍为 queued
    assert get_job(client, job["id"]).json()["status"] == "queued"
    client.svc.process_next("w")
    done = get_job(client, job["id"]).json()
    assert done["status"] == "succeeded"
    assert done["stdout"] == "hi\n"
    assert done["id"] == job["id"] and done["revision"] > job["revision"]


def test_submit_validation_errors(client):
    r = client.post("/api/jobs", json={"profile": "strict"}, headers=auth())
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    r2 = client.post("/api/jobs", json={"profile": "strict", "code": "x", "oops": 1}, headers=auth())
    assert r2.status_code == 422 and r2.json()["error"]["code"] == "validation_error"
    r3 = client.post("/api/jobs", json={"profile": "strict", "code": ""}, headers=auth())
    assert r3.status_code == 422
    r4 = client.post("/api/jobs", json={"profile": "strict", "code": "x" * 300000}, headers=auth())
    assert r4.status_code == 422
    r5 = submit(client, "print(1)", timeout_ms=0)
    assert r5.status_code == 422 and r5.json()["error"]["code"] == "validation_error"
    r6 = submit(client, "print(1)", args=["a" * 300])
    assert r6.status_code == 422 and r6.json()["error"]["code"] == "validation_error"


def test_submit_syntax_and_policy_rejections(client):
    r = submit(client, "def f(:\n    pass\n")
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "syntax_error" and err["line"] == 1
    r2 = submit(client, "import socket\nos.system('x')\n")
    assert r2.status_code == 422
    err2 = r2.json()["error"]
    assert err2["code"] == "policy_rejected"
    assert {f["rule"] for f in err2["findings"]} == {"blocked_import", "dangerous_call"}
    r3 = submit(client, "print(1)", profile="ghost")
    assert r3.status_code == 404 and r3.json()["error"]["code"] == "profile_not_found"


def test_submit_invalid_input_file(client):
    r = submit(client, "print(1)", files=[{"name": "../x.txt", "content": "x"}])
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"


def test_submit_idempotency_headers(client):
    headers = {"Idempotency-Key": "http-idem-1"}
    r1 = submit(client, "print('idem')\n", headers=headers)
    assert r1.status_code == 202
    assert "X-Idempotent-Replay" not in r1.headers
    r2 = submit(client, "print('idem')\n", headers=headers)
    assert r2.status_code == 202
    assert r2.headers.get("X-Idempotent-Replay") == "true"
    assert r1.json()["id"] == r2.json()["id"]
    r3 = submit(client, "print('different')\n", headers=headers)
    assert r3.status_code == 409
    assert r3.json()["error"]["code"] == "idempotency_conflict"


def test_body_size_limit_413(client):
    huge = {"profile": "strict", "code": "x", "stdin": "a" * (1024 * 1024 + 10)}
    r = client.post("/api/jobs", json=huge, headers=auth())
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "payload_too_large"


def test_list_jobs_pagination_and_filters(client):
    ids = []
    for i in range(4):
        ids.append(submit(client, f"print({i})\n").json()["id"])
    r = client.get("/api/jobs?limit=2", headers=auth())
    assert r.status_code == 200
    page1 = r.json()
    assert [i["id"] for i in page1["items"]] == [ids[3], ids[2]]
    assert page1["next_cursor"] == ids[2]
    r2 = client.get(f"/api/jobs?limit=2&cursor={page1['next_cursor']}", headers=auth())
    page2 = r2.json()
    assert [i["id"] for i in page2["items"]] == [ids[1], ids[0]]
    assert page2["next_cursor"] is None
    client.svc.process_next("w")
    done = client.get("/api/jobs?status=succeeded", headers=auth()).json()
    assert len(done["items"]) == 1 and done["items"][0]["id"] == ids[0]
    assert done["items"][0]["artifact_count"] == 0
    prof = client.get("/api/jobs?profile=strict@1", headers=auth()).json()
    assert len(prof["items"]) == 4
    assert client.get("/api/jobs?status=nope", headers=auth()).status_code == 422
    assert client.get("/api/jobs?limit=0", headers=auth()).status_code == 422
    assert client.get("/api/jobs?limit=101", headers=auth()).status_code == 422
    assert client.get("/api/jobs?cursor=j_missing", headers=auth()).status_code == 422
    assert client.get("/api/jobs?profile=bad!ref", headers=auth()).status_code == 422


def test_get_job_not_found(client):
    r = get_job(client, "j_missing")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_cancel_job_endpoints(client):
    job_id = submit(client, "print(1)").json()["id"]
    r = client.post(f"/api/jobs/{job_id}/cancel", headers=auth())
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "canceled" and body["cancel_requested"] is True
    r2 = client.post(f"/api/jobs/{job_id}/cancel", headers=auth())
    assert r2.status_code == 409 and r2.json()["error"]["code"] == "job_finished"
    assert client.post("/api/jobs/j_missing/cancel", headers=auth()).status_code == 404


def test_artifact_endpoints(client):
    code = 'from pathlib import Path\nPath("out").mkdir(exist_ok=True)\nPath("out/report.txt").write_text("hello 产物", encoding="utf-8")\nprint("ok")\n'
    job = _processed_job(client, code)
    listed = client.get(f"/api/jobs/{job['id']}/artifacts", headers=auth())
    assert listed.status_code == 200
    items = listed.json()["items"]
    assert [a["name"] for a in items] == ["report.txt"]
    dl = client.get(f"/api/jobs/{job['id']}/artifacts/report.txt", headers=auth())
    assert dl.status_code == 200
    assert dl.content == "hello 产物".encode("utf-8")
    assert dl.headers["x-artifact-sha256"] == hashlib.sha256(dl.content).hexdigest()
    assert "attachment" in dl.headers["content-disposition"]
    assert client.get(f"/api/jobs/{job['id']}/artifacts/nope.txt", headers=auth()).status_code == 404
    assert client.get("/api/jobs/j_missing/artifacts", headers=auth()).status_code == 404
    assert client.get("/api/jobs/j_missing/artifacts/x.txt", headers=auth()).status_code == 404


def test_metrics_endpoint_content(client):
    _processed_job(client, "print(1)\n")
    r = client.get("/metrics", headers=auth())
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    text = r.text
    assert "assay_jobs" in text and 'status="succeeded"' in text
    assert "assay_queue_depth" in text
    assert "# TYPE assay_jobs_submitted_total counter" in text or "assay_jobs_submitted_total" in text


def test_audit_endpoints(client):
    for i in range(3):
        submit(client, f"print({i})")
    r = client.get("/api/audit?limit=2", headers=auth())
    assert r.status_code == 200
    body = r.json()
    assert body["count"] == 2
    assert body["items"][0]["id"] > body["items"][1]["id"]
    assert body["last_id"] == max(i["id"] for i in body["items"])
    v = client.get("/api/audit/verify", headers=auth())
    assert v.status_code == 200 and v.json()["ok"] is True and v.json()["checked"] >= 3
    assert client.get("/api/audit?limit=0", headers=auth()).status_code == 422
    assert client.get("/api/audit?after=-1", headers=auth()).status_code == 422


def test_overview_endpoint(client):
    _processed_job(client, "print(1)\n")
    r = client.get("/api/overview", headers=auth())
    assert r.status_code == 200
    body = r.json()
    assert body["jobs"]["total"] == 1
    assert body["jobs"]["by_status"]["succeeded"] == 1
    assert len(body["recent_jobs"]) == 1
    assert body["workers"]["configured"] == 0


# --------------------------------------------------------------------- 限流与配额
def test_rate_limit_http(client):
    created = _create_key(client, ["jobs:read"], name="slow", rate_capacity=1, rate_refill=0.1).json()
    token = created["token"]
    assert client.get("/api/whoami", headers=auth(token)).status_code == 200
    r = client.get("/api/overview", headers=auth(token))
    assert r.status_code == 429
    err = r.json()["error"]
    assert err["code"] == "rate_limited"
    assert int(r.headers["Retry-After"]) >= 1


def test_quota_http(client):
    created = _create_key(client, ["jobs:write", "jobs:read"], name="one", max_concurrency=1).json()
    token = created["token"]
    r1 = submit(client, "print(1)", token=token)
    assert r1.status_code == 202
    r2 = submit(client, "print(2)", token=token)
    assert r2.status_code == 429
    err = r2.json()["error"]
    assert err["code"] == "quota_exceeded"
    assert err["max_concurrency"] == 1 and err["outstanding"] == 1
    assert int(r2.headers["Retry-After"]) >= 1
