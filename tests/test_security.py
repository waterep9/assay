"""安全层单元测试：API Key 生成/校验/吊销、作用域、令牌桶限流、凭证解析。"""

from __future__ import annotations

import re

import pytest

from assay.errors import RateLimited, Unauthorized, ValidationError
from assay.ids import generate_admin_token, generate_api_key, hash_token
from assay.security import SCOPES, TokenBucketLimiter, parse_token, validate_scopes
from helpers import auth, make_key


def test_generate_api_key_format_and_uniqueness():
    seen = set()
    for _ in range(20):
        kid, token = generate_api_key()
        assert re.fullmatch(r"k_[0-9a-f]{8}", kid)
        assert re.fullmatch(r"ak_[0-9a-f]{8}\.[0-9a-f]{32}", token)
        assert token.startswith("ak_" + kid[2:] + ".")
        seen.add(token)
    assert len(seen) == 20
    assert generate_admin_token().startswith("ak_admin.")


def test_hash_token_is_sha256_hex():
    h = hash_token("abc")
    assert re.fullmatch(r"[0-9a-f]{64}", h)
    assert h == hash_token("abc")
    assert h != hash_token("abd")


def test_scopes_known():
    assert {"jobs:write", "jobs:read", "profiles:write", "profiles:read", "artifacts:read", "audit:read", "metrics:read", "admin"} == set(SCOPES)


def test_validate_scopes_dedupes_and_sorts():
    assert validate_scopes(["jobs:read", "jobs:write", "jobs:read"]) == ["jobs:read", "jobs:write"]


def test_validate_scopes_rejects_empty_and_unknown():
    with pytest.raises(ValidationError):
        validate_scopes([])
    with pytest.raises(ValidationError) as ei:
        validate_scopes(["jobs:read", "root:everything"])
    assert "root:everything" in ei.value.message


def test_parse_token_variants():
    assert parse_token("Bearer abc.def", None) == "abc.def"
    assert parse_token("bearer abc.def", None) == "abc.def"
    assert parse_token(None, "xyz") == "xyz"
    assert parse_token("Bearer x", "y") == "x"
    assert parse_token("Basic xyz", None) is None
    assert parse_token("Bearer ", None) is None
    assert parse_token(None, None) is None
    assert parse_token("", "  ") is None


def test_token_bucket_limiter_consume_refill_and_retry():
    lim = TokenBucketLimiter()
    assert lim.allow("a", 2, 1, now=0.0)[0] is True
    assert lim.allow("a", 2, 1, now=0.0)[0] is True
    ok, retry = lim.allow("a", 2, 1, now=0.0)
    assert ok is False and retry == pytest.approx(1.0)
    ok, _ = lim.allow("a", 2, 1, now=0.5)
    assert ok is False
    ok, _ = lim.allow("a", 2, 1, now=1.0)
    assert ok is True
    # 容量封顶：长时间空闲不会超过 capacity
    for _ in range(2):
        assert lim.allow("a", 2, 1, now=100.0)[0] is True
    assert lim.allow("a", 2, 1, now=100.0)[0] is False


def test_token_bucket_limiter_isolated_buckets_and_zero_refill():
    lim = TokenBucketLimiter()
    assert lim.allow("a", 1, 0, now=0.0)[0] is True
    assert lim.allow("b", 1, 0, now=0.0)[0] is True
    ok, retry = lim.allow("a", 1, 0, now=10.0)
    assert ok is False and retry == 1.0
    lim.reset()
    assert lim.allow("a", 1, 0, now=10.0)[0] is True


# --------------------------------------------------------------------- Service 鉴权
def test_authenticate_missing_and_unknown(service):
    with pytest.raises(Unauthorized):
        service.authenticate(None)
    with pytest.raises(Unauthorized):
        service.authenticate("ak_deadbeef." + "0" * 32)
    assert service.metrics.get("assay_auth_failures_total", {"reason": "missing"}) == 1
    assert service.metrics.get("assay_auth_failures_total", {"reason": "unknown"}) == 1


def test_authenticate_admin_bootstrap(service):
    key = service.authenticate(service.config.token_file.read_text(encoding="utf-8").strip())
    assert key.id == "k_admin"
    assert key.scopes == frozenset({"admin"})
    assert service.config.token_file.exists()


def test_admin_token_rotation_updates_hash(tmp_path):
    from conftest import make_config
    from assay.service import Service

    svc1 = Service(make_config(tmp_path, admin_key="first-admin-token-123456"))
    assert svc1.authenticate("first-admin-token-123456").id == "k_admin"
    svc2 = Service(make_config(tmp_path, admin_key="second-admin-token-123456"))
    assert svc2.authenticate("second-admin-token-123456").id == "k_admin"
    with pytest.raises(Unauthorized):
        svc2.authenticate("first-admin-token-123456")


def test_create_key_and_authenticate_and_storage(service):
    created = service.create_key("test", "worker", ["jobs:write", "jobs:read"], max_concurrency=3)
    token = created["token"]
    assert token.startswith("ak_")
    row = service.db.conn().execute("SELECT * FROM api_keys WHERE id=?", (created["key"]["id"],)).fetchone()
    assert row["key_hash"] == hash_token(token)
    assert token not in row["key_hash"]
    assert token not in str(row["prefix"])
    key = service.authenticate(token)
    assert key.name == "worker"
    assert key.scopes == frozenset({"jobs:write", "jobs:read"})
    assert key.max_concurrency == 3
    # 审计里不落明文密钥
    aud = service.db.conn().execute("SELECT detail_json FROM audit WHERE action='key.created'").fetchone()
    assert token not in aud["detail_json"]


def test_revoke_key_blocks_authentication(service):
    token, key = make_key(service, "temp")
    assert service.authenticate(token).id == key.id
    out = service.revoke_key("test", key.id)
    assert out["active"] is False
    with pytest.raises(Unauthorized):
        service.authenticate(token)
    # 幂等吊销
    again = service.revoke_key("test", key.id)
    assert again["active"] is False
    assert service.metrics.get("assay_auth_failures_total", {"reason": "revoked"}) == 1


def test_revoke_unknown_key_not_found(service):
    from assay.errors import NotFound

    with pytest.raises(NotFound):
        service.revoke_key("test", "k_nope")


def test_create_key_validation(service):
    with pytest.raises(ValidationError):
        service.create_key("test", "", ["jobs:read"])
    with pytest.raises(ValidationError):
        service.create_key("test", "x" * 65, ["jobs:read"])
    with pytest.raises(ValidationError):
        service.create_key("test", "x", [])
    with pytest.raises(ValidationError):
        service.create_key("test", "x", ["nope"])
    with pytest.raises(ValidationError):
        service.create_key("test", "x", ["jobs:read"], max_concurrency=0)
    with pytest.raises(ValidationError):
        service.create_key("test", "x", ["jobs:read"], rate_capacity=0)
    with pytest.raises(ValidationError):
        service.create_key("test", "x", ["jobs:read"], rate_refill=-1)


def test_list_keys_excludes_secrets(service):
    make_key(service, "a")
    items = service.list_keys()
    assert len(items) == 2  # admin + a
    for item in items:
        assert "token" not in item and "key_hash" not in item
        assert set(item) == {"id", "name", "prefix", "scopes", "rate_capacity", "rate_refill", "max_concurrency", "active", "created_at", "last_used_at"}


def test_authenticate_touches_last_used(service):
    token, key = make_key(service, "toucher")
    with service.db.write() as conn:
        conn.execute("UPDATE api_keys SET last_used_at=NULL WHERE id=?", (key.id,))
    row = service.db.conn().execute("SELECT last_used_at FROM api_keys WHERE id=?", (key.id,)).fetchone()
    assert row["last_used_at"] is None
    service._touched.pop(key.id, None)  # 清掉 make_key 内首次鉴权留下的节流标记
    service.authenticate(token)
    row = service.db.conn().execute("SELECT last_used_at FROM api_keys WHERE id=?", (key.id,)).fetchone()
    assert row["last_used_at"] == service.clock()
    # 30 秒节流窗口内重复鉴权不再写库
    with service.db.write() as conn:
        conn.execute("UPDATE api_keys SET last_used_at=0 WHERE id=?", (key.id,))
    service.authenticate(token)
    row = service.db.conn().execute("SELECT last_used_at FROM api_keys WHERE id=?", (key.id,)).fetchone()
    assert row["last_used_at"] == 0


def test_check_rate_raises_with_retry_after(service):
    _, key = make_key(service, "slow", rate_capacity=1, rate_refill=0.5)
    service.check_rate(key)
    with pytest.raises(RateLimited) as ei:
        service.check_rate(key)
    assert "Retry-After" in ei.value.headers
    assert int(ei.value.headers["Retry-After"]) >= 1
    assert service.metrics.get("assay_rate_limited_total", {"key": key.id}) == 1


def test_key_scopes_has_any_and_admin_wildcard():
    from assay.security import AuthKey

    regular = AuthKey(id="k", name="n", prefix="p", scopes=frozenset({"jobs:read"}), rate_capacity=1, rate_refill=1, max_concurrency=1)
    admin = AuthKey(id="a", name="n", prefix="p", scopes=frozenset({"admin"}), rate_capacity=1, rate_refill=1, max_concurrency=1)
    assert regular.has_any({"jobs:read", "jobs:write"}) is True
    assert regular.has_any({"jobs:write"}) is False
    assert admin.has_any({"audit:read"}) is True


def test_whoami_endpoint(client):
    token, _ = make_key(client.svc, "who", ["jobs:read"])
    resp = client.get("/api/whoami", headers=auth(token))
    assert resp.status_code == 200
    body = resp.json()
    assert body["name"] == "who"
    assert body["scopes"] == ["jobs:read"]
    assert body["prefix"] == token[:11]
