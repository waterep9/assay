"""测试辅助函数。"""

from __future__ import annotations

import time

from conftest import ADMIN_TOKEN, BASE_SPEC
from assay.policy import Submission
from assay.security import AuthKey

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


def auth(token: str | None = None) -> dict[str, str]:
    return {"Authorization": f"Bearer {token or ADMIN_TOKEN}"}


def spec(**overrides) -> dict:
    base = dict(BASE_SPEC)
    base.update(overrides)
    return base


def make_key(svc, name: str = "tester", scopes: list[str] | None = None, **kwargs):
    """创建 API Key，返回 (token, AuthKey)。"""
    scopes = scopes or ["jobs:write", "jobs:read", "profiles:read", "artifacts:read"]
    created = svc.create_key("test", name, scopes, **kwargs)
    token = created["token"]
    key = svc.authenticate(token)
    return token, key


def create_profile(client, name: str = "strict", token: str | None = None, **overrides):
    return client.post(
        "/api/profiles",
        json={"name": name, "spec": spec(**overrides), "description": "test"},
        headers=auth(token),
    )


def submit(client, code: str, profile: str = "strict", token: str | None = None, headers: dict | None = None, **extra):
    payload = {"profile": profile, "code": code}
    payload.update(extra)
    hdrs = auth(token)
    if headers:
        hdrs.update(headers)
    return client.post("/api/jobs", json=payload, headers=hdrs)


def get_job(client, job_id: str, token: str | None = None):
    return client.get(f"/api/jobs/{job_id}", headers=auth(token))


def wait_job(client, job_id: str, token: str | None = None, timeout: float = 15.0, interval: float = 0.03):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        resp = get_job(client, job_id, token)
        if resp.status_code == 200:
            last = resp.json()
            if last["status"] in TERMINAL:
                return last
        time.sleep(interval)
    raise AssertionError(f"job {job_id} not terminal in {timeout}s: {last}")


def run_job(svc, key: AuthKey, code: str, profile: str = "strict", idem: str | None = None, **kwargs):
    """提交并同步执行到终态（仅用于队列为空/单线程测试）。"""
    sub = Submission(profile=profile, code=code, **kwargs)
    detail, replayed = svc.submit_job(key, sub, idem)
    job_id = detail["id"]
    for _ in range(200):
        cur = svc.get_job(job_id)
        if cur["status"] in TERMINAL:
            return cur
        if svc.process_next("test-worker") is None:
            break
    return svc.get_job(job_id)
