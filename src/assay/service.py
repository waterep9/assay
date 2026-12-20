"""领域服务：鉴权、配额、Profile 版本、作业受理、查询、产物读取、总览与指标。"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import threading
import time
from typing import Any, Callable

from . import audit
from .config import Config
from .db import Database
from .errors import (
    AppError,
    Conflict,
    NotFound,
    PolicyRejected,
    QuotaExceeded,
    QueueFull,
    RateLimited,
    Unauthorized,
    ValidationError,
)
from .ids import KEY_PREFIX_LEN, generate_admin_token, generate_api_key, hash_token, new_id
from .metrics import Metrics, MetricsRenderer
from .policy import (
    MAX_ARG_LEN,
    MAX_ARGS,
    MAX_CODE_BYTES,
    MAX_INPUT_BYTES,
    MAX_INPUT_FILES,
    MAX_STDIN_BYTES,
    Limits,
    ProfileSpecError,
    Submission,
    analyze_code,
    effective_blocked_modules,
    normalize_spec,
    resolve_limits,
    spec_sha256,
)
from .queue import ALL_STATUSES, JobQueue
from .runtime import LocalExecutor, RunOutcome, safe_relative_path
from .security import AuthKey, TokenBucketLimiter, validate_scopes

PROFILE_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,39}$")
PROFILE_REF_RE = re.compile(r"^([a-z][a-z0-9_-]{1,39})(?:@([1-9][0-9]*))?$")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def submission_fingerprint(sub: Submission) -> str:
    payload = {
        "profile": sub.profile,
        "code": sub.code,
        "stdin": sub.stdin,
        "args": list(sub.args),
        "files": list(sub.files),
        "timeout_ms": sub.timeout_ms,
        "memory_mb": sub.memory_mb,
        "max_output_bytes": sub.max_output_bytes,
        "max_artifacts": sub.max_artifacts,
        "max_artifact_bytes": sub.max_artifact_bytes,
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def parse_profile_ref(ref: str) -> tuple[str, int | None]:
    if not isinstance(ref, str):
        raise ValidationError("profile 必须是字符串")
    m = PROFILE_REF_RE.match(ref.strip())
    if not m:
        raise ValidationError("profile 引用格式应为 name 或 name@version", extra={"profile": ref})
    return m.group(1), (int(m.group(2)) if m.group(2) else None)


def key_public(row: Any) -> dict[str, Any]:
    return {
        "id": row["id"],
        "name": row["name"],
        "prefix": row["prefix"],
        "scopes": json.loads(row["scopes_json"]),
        "rate_capacity": row["rate_capacity"],
        "rate_refill": row["rate_refill"],
        "max_concurrency": row["max_concurrency"],
        "active": bool(row["active"]),
        "created_at": row["created_at"],
        "last_used_at": row["last_used_at"],
    }


def job_summary(row: Any) -> dict[str, Any]:
    keys = row.keys()
    return {
        "id": row["id"],
        "status": row["status"],
        "verdict_reason": row["verdict_reason"],
        "profile": row["profile_name"],
        "profile_version": row["profile_version"],
        "exit_code": row["exit_code"],
        "attempts": row["attempts"],
        "max_attempts": row["max_attempts"],
        "duration_ms": row["duration_ms"],
        "queue_ms": row["queue_ms"],
        "artifact_count": row["artifact_count"] if "artifact_count" in keys else None,
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
    }


class Service:
    def __init__(self, config: Config, *, clock: Callable[[], float] = time.time) -> None:
        self.config = config
        self.clock = clock
        config.data_dir.mkdir(parents=True, exist_ok=True)
        config.artifacts_dir.mkdir(parents=True, exist_ok=True)
        config.work_dir.mkdir(parents=True, exist_ok=True)
        self.db = Database(config.db_path)
        self.metrics = Metrics()
        self.limiter = TokenBucketLimiter()
        self.queue = JobQueue(self.db, config, clock, self.metrics)
        self.executor = LocalExecutor(
            config.work_dir,
            heartbeat_interval_s=config.heartbeat_interval_s,
            keep_workdirs=config.keep_workdirs,
        )
        self._touch_lock = threading.Lock()
        self._touched: dict[str, float] = {}
        self._bootstrap_admin()

    # ------------------------------------------------------------------ 启动引导
    def _bootstrap_admin(self) -> None:
        token = self.config.admin_key
        if not token and self.config.token_file.exists():
            token = self.config.token_file.read_text(encoding="utf-8").strip() or None
        if not token:
            token = generate_admin_token()
        if not self.config.token_file.exists():
            self.config.token_file.write_text(token + "\n", encoding="utf-8")
        with self.db.write() as conn:
            existing = conn.execute("SELECT id, key_hash FROM api_keys WHERE id='k_admin'").fetchone()
            digest = hash_token(token)
            if existing is None:
                conn.execute(
                    "INSERT INTO api_keys(id, name, prefix, key_hash, scopes_json, rate_capacity, rate_refill, "
                    "max_concurrency, active, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (
                        "k_admin",
                        "bootstrap-admin",
                        token[:KEY_PREFIX_LEN],
                        digest,
                        json.dumps(["admin"]),
                        1_000_000.0,
                        500_000.0,
                        64,
                        1,
                        self.clock(),
                    ),
                )
            elif existing["key_hash"] != digest:
                conn.execute(
                    "UPDATE api_keys SET key_hash=?, prefix=?, active=1 WHERE id='k_admin'",
                    (digest, token[:KEY_PREFIX_LEN]),
                )

    # ------------------------------------------------------------------ 鉴权与限流
    def authenticate(self, token: str | None) -> AuthKey:
        if not token:
            self.metrics.inc("assay_auth_failures_total", {"reason": "missing"})
            raise Unauthorized("缺少 API Key（Authorization: Bearer ... 或 X-API-Key）")
        digest = hash_token(token)
        row = self.db.conn().execute("SELECT * FROM api_keys WHERE key_hash = ?", (digest,)).fetchone()
        if row is None or not hmac.compare_digest(row["key_hash"], digest):
            self.metrics.inc("assay_auth_failures_total", {"reason": "unknown"})
            raise Unauthorized("无效或已吊销的 API Key")
        if not row["active"]:
            self.metrics.inc("assay_auth_failures_total", {"reason": "revoked"})
            raise Unauthorized("无效或已吊销的 API Key")
        self._touch_key(row["id"])
        return AuthKey(
            id=row["id"],
            name=row["name"],
            prefix=row["prefix"],
            scopes=frozenset(json.loads(row["scopes_json"])),
            rate_capacity=float(row["rate_capacity"]),
            rate_refill=float(row["rate_refill"]),
            max_concurrency=int(row["max_concurrency"]),
        )

    def _touch_key(self, key_id: str) -> None:
        now_mono = time.monotonic()
        with self._touch_lock:
            last = self._touched.get(key_id)
            if last is not None and now_mono - last < 30.0:
                return
            self._touched[key_id] = now_mono
        try:
            with self.db.write() as conn:
                conn.execute("UPDATE api_keys SET last_used_at=? WHERE id=?", (self.clock(), key_id))
        except Exception:
            pass

    def check_rate(self, key: AuthKey) -> None:
        allowed, retry = self.limiter.allow(key.id, key.rate_capacity, key.rate_refill)
        if not allowed:
            self.metrics.inc("assay_rate_limited_total", {"key": key.id})
            raise RateLimited(
                "请求过于频繁，触发 API Key 令牌桶限流",
                headers={"Retry-After": str(max(1, math.ceil(retry)))},
                extra={"retry_after": retry},
            )

    # ------------------------------------------------------------------ API Key 管理
    def create_key(
        self,
        actor: str,
        name: str,
        scopes: list[str],
        *,
        rate_capacity: float | None = None,
        rate_refill: float | None = None,
        max_concurrency: int = 4,
    ) -> dict[str, Any]:
        if not isinstance(name, str) or not name.strip() or len(name.strip()) > 64:
            raise ValidationError("name 需为 1..64 字符")
        clean_scopes = validate_scopes(scopes)
        cap = float(rate_capacity if rate_capacity is not None else self.config.default_rate_capacity)
        refill = float(rate_refill if rate_refill is not None else self.config.default_rate_refill)
        if not (0 < cap <= 1_000_000) or not (0 < refill <= 1_000_000):
            raise ValidationError("rate_capacity / rate_refill 需在 (0, 1000000] 区间")
        if isinstance(max_concurrency, bool) or not isinstance(max_concurrency, int) or not (1 <= max_concurrency <= 256):
            raise ValidationError("max_concurrency 需为 1..256 的整数")
        key_id, token = generate_api_key()
        with self.db.write() as conn:
            now = self.clock()
            conn.execute(
                "INSERT INTO api_keys(id, name, prefix, key_hash, scopes_json, rate_capacity, rate_refill, "
                "max_concurrency, active, created_at) VALUES (?,?,?,?,?,?,?,?,1,?)",
                (
                    key_id,
                    name.strip(),
                    token[:KEY_PREFIX_LEN],
                    hash_token(token),
                    json.dumps(clean_scopes),
                    cap,
                    refill,
                    max_concurrency,
                    now,
                ),
            )
            audit.append(
                conn, now, actor, "key.created", key_id,
                {"name": name.strip(), "scopes": clean_scopes, "prefix": token[:KEY_PREFIX_LEN], "max_concurrency": max_concurrency},
            )
            row = conn.execute("SELECT * FROM api_keys WHERE id=?", (key_id,)).fetchone()
            return {"token": token, "key": key_public(row)}

    def list_keys(self) -> list[dict[str, Any]]:
        rows = self.db.conn().execute("SELECT * FROM api_keys ORDER BY created_at ASC, rowid ASC").fetchall()
        return [key_public(r) for r in rows]

    def revoke_key(self, actor: str, key_id: str) -> dict[str, Any]:
        with self.db.write() as conn:
            now = self.clock()
            row = conn.execute("SELECT * FROM api_keys WHERE id=?", (key_id,)).fetchone()
            if row is None:
                raise NotFound("API Key 不存在", extra={"key_id": key_id})
            if row["active"]:
                conn.execute("UPDATE api_keys SET active=0 WHERE id=?", (key_id,))
                audit.append(conn, now, actor, "key.revoked", key_id, {"name": row["name"]})
                row = conn.execute("SELECT * FROM api_keys WHERE id=?", (key_id,)).fetchone()
            return key_public(row)

    # ------------------------------------------------------------------ Profile 版本
    def _latest_version_row(self, conn, profile_id: str, version: int | None = None):
        if version is None:
            return conn.execute(
                "SELECT * FROM profile_versions WHERE profile_id=? ORDER BY version DESC LIMIT 1",
                (profile_id,),
            ).fetchone()
        return conn.execute(
            "SELECT * FROM profile_versions WHERE profile_id=? AND version=?",
            (profile_id, version),
        ).fetchone()

    def _profile_dict(self, conn, prow, vrow) -> dict[str, Any]:
        count = conn.execute(
            "SELECT COUNT(*) AS c, MAX(version) AS m FROM profile_versions WHERE profile_id=?",
            (prow["id"],),
        ).fetchone()
        return {
            "id": prow["id"],
            "name": prow["name"],
            "description": prow["description"],
            "version": vrow["version"],
            "spec": json.loads(vrow["spec_json"]),
            "spec_sha256": vrow["spec_sha256"],
            "created_by": vrow["created_by"],
            "created_at": vrow["created_at"],
            "profile_created_at": prow["created_at"],
            "versions_count": count["c"],
            "latest_version": count["m"],
        }

    def create_profile(self, actor: str, name: str, spec_raw: Any, description: str = "") -> dict[str, Any]:
        if not isinstance(name, str) or not PROFILE_NAME_RE.match(name):
            raise ValidationError("Profile 名称需为 2..40 位小写字母/数字/下划线/连字符，且以字母开头")
        if not isinstance(description, str) or len(description) > 500:
            raise ValidationError("description 最多 500 字符")
        try:
            spec = normalize_spec(spec_raw)
        except ProfileSpecError as exc:
            raise ValidationError("Profile 规格校验失败", extra={"details": exc.details}) from None
        digest = spec_sha256(spec)
        with self.db.write() as conn:
            now = self.clock()
            if conn.execute("SELECT 1 FROM profiles WHERE name=?", (name,)).fetchone():
                raise Conflict("Profile 已存在", code="profile_exists", extra={"profile": name})
            profile_id = new_id("p", 8)
            conn.execute(
                "INSERT INTO profiles(id, name, description, created_at) VALUES (?,?,?,?)",
                (profile_id, name, description, now),
            )
            conn.execute(
                "INSERT INTO profile_versions(id, profile_id, version, spec_json, spec_sha256, created_by, created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (new_id("pv", 8), profile_id, 1, _canonical_json(spec), digest, actor, now),
            )
            audit.append(conn, now, actor, "profile.created", name, {"version": 1, "spec_sha256": digest})
            prow = conn.execute("SELECT * FROM profiles WHERE id=?", (profile_id,)).fetchone()
            vrow = self._latest_version_row(conn, profile_id)
            return self._profile_dict(conn, prow, vrow)

    def add_profile_version(self, actor: str, name: str, spec_raw: Any) -> dict[str, Any]:
        try:
            spec = normalize_spec(spec_raw)
        except ProfileSpecError as exc:
            raise ValidationError("Profile 规格校验失败", extra={"details": exc.details}) from None
        digest = spec_sha256(spec)
        with self.db.write() as conn:
            now = self.clock()
            prow = conn.execute("SELECT * FROM profiles WHERE name=?", (name,)).fetchone()
            if prow is None:
                raise NotFound("Profile 不存在", code="profile_not_found", extra={"profile": name})
            dup = conn.execute(
                "SELECT version FROM profile_versions WHERE profile_id=? AND spec_sha256=?",
                (prow["id"], digest),
            ).fetchone()
            if dup is not None:
                raise Conflict(
                    "新版本内容与已有版本完全一致",
                    code="profile_unchanged",
                    extra={"profile": name, "existing_version": dup["version"]},
                )
            latest = conn.execute(
                "SELECT MAX(version) AS m FROM profile_versions WHERE profile_id=?", (prow["id"],)
            ).fetchone()["m"]
            new_version = int(latest) + 1
            conn.execute(
                "INSERT INTO profile_versions(id, profile_id, version, spec_json, spec_sha256, created_by, created_at) "
                "VALUES (?,?,?,?,?,?,?)",
                (new_id("pv", 8), prow["id"], new_version, _canonical_json(spec), digest, actor, now),
            )
            audit.append(
                conn, now, actor, "profile.version_created", name,
                {"version": new_version, "spec_sha256": digest},
            )
            vrow = self._latest_version_row(conn, prow["id"], new_version)
            return self._profile_dict(conn, prow, vrow)

    def get_profile(self, name: str, version: int | None = None) -> dict[str, Any]:
        conn = self.db.conn()
        prow = conn.execute("SELECT * FROM profiles WHERE name=?", (name,)).fetchone()
        if prow is None:
            raise NotFound("Profile 不存在", code="profile_not_found", extra={"profile": name})
        vrow = self._latest_version_row(conn, prow["id"], version)
        if vrow is None:
            raise NotFound("Profile 版本不存在", code="profile_version_not_found", extra={"profile": name, "version": version})
        return self._profile_dict(conn, prow, vrow)

    def list_profile_versions(self, name: str) -> dict[str, Any]:
        conn = self.db.conn()
        prow = conn.execute("SELECT * FROM profiles WHERE name=?", (name,)).fetchone()
        if prow is None:
            raise NotFound("Profile 不存在", code="profile_not_found", extra={"profile": name})
        rows = conn.execute(
            "SELECT * FROM profile_versions WHERE profile_id=? ORDER BY version ASC", (prow["id"],)
        ).fetchall()
        return {
            "profile": name,
            "latest_version": rows[-1]["version"] if rows else None,
            "items": [
                {
                    "version": r["version"],
                    "spec": json.loads(r["spec_json"]),
                    "spec_sha256": r["spec_sha256"],
                    "created_by": r["created_by"],
                    "created_at": r["created_at"],
                }
                for r in rows
            ],
        }

    def list_profiles(self) -> list[dict[str, Any]]:
        conn = self.db.conn()
        profiles = conn.execute("SELECT * FROM profiles ORDER BY name ASC").fetchall()
        out = []
        for prow in profiles:
            vrow = self._latest_version_row(conn, prow["id"])
            if vrow is not None:
                out.append(self._profile_dict(conn, prow, vrow))
        return out

    # ------------------------------------------------------------------ 受理校验
    def _validate_submission(self, sub: Submission) -> None:
        if not isinstance(sub.code, str) or not sub.code.strip():
            raise ValidationError("code 不能为空")
        code_bytes = len(sub.code.encode("utf-8"))
        if code_bytes > MAX_CODE_BYTES:
            raise ValidationError("code 超过大小上限", extra={"limit": MAX_CODE_BYTES, "actual": code_bytes})
        stdin_bytes = len(sub.stdin.encode("utf-8"))
        if stdin_bytes > MAX_STDIN_BYTES:
            raise ValidationError("stdin 超过大小上限", extra={"limit": MAX_STDIN_BYTES, "actual": stdin_bytes})
        if len(sub.args) > MAX_ARGS:
            raise ValidationError("args 数量超过上限", extra={"limit": MAX_ARGS})
        for a in sub.args:
            if not isinstance(a, str) or len(a) > MAX_ARG_LEN:
                raise ValidationError("单个参数过长或类型非法", extra={"limit": MAX_ARG_LEN})
        if len(sub.files) > MAX_INPUT_FILES:
            raise ValidationError("输入文件数量超过上限", extra={"limit": MAX_INPUT_FILES})
        seen_names: set[str] = set()
        total = 0
        for item in sub.files:
            if not isinstance(item, dict):
                raise ValidationError("files 元素格式非法")
            name = item.get("name")
            content = item.get("content", "")
            if not isinstance(name, str) or safe_relative_path(name) is None:
                raise ValidationError("输入文件名非法（仅允许相对路径、禁止 .. 与反斜杠）", extra={"name": name})
            if name in seen_names:
                raise ValidationError("输入文件名重复", extra={"name": name})
            if not isinstance(content, str):
                raise ValidationError("输入文件内容必须是字符串", extra={"name": name})
            seen_names.add(name)
            total += len(content.encode("utf-8"))
            if total > MAX_INPUT_BYTES:
                raise ValidationError("输入文件总大小超过上限", extra={"limit": MAX_INPUT_BYTES})
        for value in (sub.timeout_ms, sub.memory_mb, sub.max_output_bytes, sub.max_artifacts, sub.max_artifact_bytes):
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or value < 1):
                raise ValidationError("资源覆盖值必须为正整数")

    # ------------------------------------------------------------------ 作业提交
    def submit_job(
        self,
        key: AuthKey,
        sub: Submission,
        idempotency_key: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        if idempotency_key is not None:
            if (
                not isinstance(idempotency_key, str)
                or not idempotency_key.strip()
                or len(idempotency_key) > 128
            ):
                raise ValidationError("Idempotency-Key 需为 1..128 字符")
        fingerprint = submission_fingerprint(sub)
        profile_name, pinned_version = parse_profile_ref(sub.profile)

        with self.db.write() as conn:
            now = self.clock()
            if idempotency_key is not None:
                rec = conn.execute(
                    "SELECT * FROM idempotency WHERE key_id=? AND idem_key=?",
                    (key.id, idempotency_key),
                ).fetchone()
                if rec is not None:
                    if rec["request_sha256"] != fingerprint:
                        raise Conflict(
                            "同一 Idempotency-Key 对应了不同的请求体",
                            code="idempotency_conflict",
                            extra={"idempotency_key": idempotency_key},
                        )
                    row = conn.execute("SELECT * FROM jobs WHERE id=?", (rec["job_id"],)).fetchone()
                    if row is None:
                        raise AppError("幂等记录引用的作业不存在", status=500, code="idempotency_broken")
                    self.metrics.inc("assay_idempotency_replays_total")
                    return self._detail_from_conn(conn, row), True

            prow = conn.execute("SELECT * FROM profiles WHERE name=?", (profile_name,)).fetchone()
            if prow is None:
                raise NotFound("Profile 不存在", code="profile_not_found", extra={"profile": profile_name})
            vrow = self._latest_version_row(conn, prow["id"], pinned_version)
            if vrow is None:
                raise NotFound(
                    "Profile 版本不存在",
                    code="profile_version_not_found",
                    extra={"profile": profile_name, "version": pinned_version},
                )
            spec = json.loads(vrow["spec_json"])

            self._validate_submission(sub)
            blocked = effective_blocked_modules(spec)
            findings = analyze_code(sub.code, blocked)
            if findings:
                for f in findings:
                    self.metrics.inc("assay_policy_rejections_total", {"rule": f["rule"]})
                raise PolicyRejected(
                    "提交未通过静态策略检查",
                    extra={
                        "profile": profile_name,
                        "profile_version": vrow["version"],
                        "findings": findings,
                    },
                )
            limits = resolve_limits(spec, sub)

            queued_total = conn.execute("SELECT COUNT(*) AS c FROM jobs WHERE status='queued'").fetchone()["c"]
            if queued_total >= self.config.max_queue_depth:
                raise QueueFull("全局队列已满，请稍后重试", headers={"Retry-After": "1"})

            outstanding = conn.execute(
                "SELECT COUNT(*) AS c FROM jobs WHERE key_id=? AND status IN ('queued','running')",
                (key.id,),
            ).fetchone()["c"]
            if outstanding >= key.max_concurrency:
                raise QuotaExceeded(
                    "超出该 API Key 的并发配额",
                    headers={"Retry-After": "1"},
                    extra={"max_concurrency": key.max_concurrency, "outstanding": outstanding},
                )

            job_id = new_id("j", 8)
            inputs = [{"name": f["name"], "content": f["content"]} for f in sub.files]
            conn.execute(
                "INSERT INTO jobs(id, key_id, profile_id, profile_name, profile_version, request_sha256, "
                "idempotency_key, code, stdin, args_json, inputs_json, policy_json, timeout_ms, memory_mb, "
                "max_output_bytes, max_artifacts, max_artifact_bytes, max_attempts, status, visible_at, "
                "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    job_id,
                    key.id,
                    prow["id"],
                    profile_name,
                    vrow["version"],
                    fingerprint,
                    idempotency_key,
                    sub.code,
                    sub.stdin,
                    _canonical_json(list(sub.args)),
                    _canonical_json(inputs),
                    _canonical_json({"blocked_modules": blocked}),
                    limits.timeout_ms,
                    limits.memory_mb,
                    limits.max_output_bytes,
                    limits.max_artifacts,
                    limits.max_artifact_bytes,
                    limits.max_attempts,
                    "queued",
                    now,
                    now,
                    now,
                ),
            )
            if idempotency_key is not None:
                conn.execute(
                    "INSERT INTO idempotency(key_id, idem_key, request_sha256, job_id, status_code, created_at) "
                    "VALUES (?,?,?,?,?,?)",
                    (key.id, idempotency_key, fingerprint, job_id, 202, now),
                )
            audit.append(
                conn, now, f"key:{key.id}", "job.submitted", job_id,
                {
                    "profile": profile_name,
                    "profile_version": vrow["version"],
                    "timeout_ms": limits.timeout_ms,
                    "memory_mb": limits.memory_mb,
                    "idempotent": idempotency_key is not None,
                },
            )
            self.metrics.inc("assay_jobs_submitted_total", {"profile": profile_name})
            row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
            return self._detail_from_conn(conn, row), False

    # ------------------------------------------------------------------ 查询
    def _artifacts_for(self, conn, job_id: str) -> list[dict[str, Any]]:
        rows = conn.execute(
            "SELECT id, name, sha256, size, content_type, created_at FROM artifacts WHERE job_id=? ORDER BY name ASC",
            (job_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    def _detail_from_conn(self, conn, row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "status": row["status"],
            "verdict_reason": row["verdict_reason"],
            "profile": {"name": row["profile_name"], "version": row["profile_version"]},
            "key_id": row["key_id"],
            "code": row["code"],
            "stdin": row["stdin"],
            "args": json.loads(row["args_json"]),
            "files": [
                {"name": f["name"], "bytes": len(str(f.get("content", "")).encode("utf-8"))}
                for f in json.loads(row["inputs_json"])
            ],
            "limits": {
                "timeout_ms": row["timeout_ms"],
                "memory_mb": row["memory_mb"],
                "max_output_bytes": row["max_output_bytes"],
                "max_artifacts": row["max_artifacts"],
                "max_artifact_bytes": row["max_artifact_bytes"],
                "max_attempts": row["max_attempts"],
            },
            "idempotency_key": row["idempotency_key"],
            "cancel_requested": bool(row["cancel_requested"]),
            "attempts": row["attempts"],
            "max_attempts": row["max_attempts"],
            "exit_code": row["exit_code"],
            "stdout": row["stdout"],
            "stderr": row["stderr"],
            "stdout_truncated": bool(row["stdout_truncated"]),
            "stderr_truncated": bool(row["stderr_truncated"]),
            "duration_ms": row["duration_ms"],
            "queue_ms": row["queue_ms"],
            "peak_memory_bytes": row["peak_memory_bytes"],
            "violations": json.loads(row["violation_json"] or "[]"),
            "artifacts": self._artifacts_for(conn, row["id"]),
            "created_at": row["created_at"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
            "updated_at": row["updated_at"],
            "revision": row["revision"],
        }

    def get_job(self, job_id: str) -> dict[str, Any]:
        conn = self.db.conn()
        row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
        if row is None:
            raise NotFound("作业不存在", extra={"job_id": job_id})
        return self._detail_from_conn(conn, row)

    def list_jobs(
        self,
        *,
        status: str | None = None,
        profile: str | None = None,
        limit: int = 20,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
            raise ValidationError("limit 需在 1..100 之间")
        where: list[str] = []
        params: list[Any] = []
        if status is not None:
            if status not in ALL_STATUSES:
                raise ValidationError("未知 status 过滤值", extra={"allowed": sorted(ALL_STATUSES)})
            where.append("j.status = ?")
            params.append(status)
        if profile is not None:
            pname, pver = parse_profile_ref(profile)
            where.append("j.profile_name = ?")
            params.append(pname)
            if pver is not None:
                where.append("j.profile_version = ?")
                params.append(pver)
        conn = self.db.conn()
        if cursor is not None:
            crow = conn.execute("SELECT rowid FROM jobs WHERE id=?", (cursor,)).fetchone()
            if crow is None:
                raise ValidationError("cursor 非法", extra={"cursor": cursor})
            where.append("j.rowid < ?")
            params.append(crow["rowid"])
        sql = (
            "SELECT j.*, (SELECT COUNT(*) FROM artifacts a WHERE a.job_id = j.id) AS artifact_count "
            "FROM jobs j"
        )
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY j.rowid DESC LIMIT ?"
        params.append(limit + 1)
        rows = conn.execute(sql, params).fetchall()
        has_more = len(rows) > limit
        rows = rows[:limit]
        items = [job_summary(r) for r in rows]
        return {"items": items, "next_cursor": items[-1]["id"] if has_more and items else None}

    def cancel_job(self, actor: str, job_id: str) -> dict[str, Any]:
        self.queue.cancel(job_id, actor)
        return self.get_job(job_id)

    def get_artifact(self, job_id: str, name: str) -> tuple[bytes, dict[str, Any]]:
        conn = self.db.conn()
        if conn.execute("SELECT 1 FROM jobs WHERE id=?", (job_id,)).fetchone() is None:
            raise NotFound("作业不存在", extra={"job_id": job_id})
        row = conn.execute(
            "SELECT * FROM artifacts WHERE job_id=? AND name=?", (job_id, name)
        ).fetchone()
        if row is None:
            raise NotFound("产物不存在", code="artifact_not_found", extra={"job_id": job_id, "name": name})
        path = self.config.artifacts_dir / row["sha256"][:2] / row["sha256"]
        if not path.exists():
            raise AppError("产物文件缺失", status=500, code="artifact_corrupt")
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != row["sha256"] or len(data) != row["size"]:
            raise AppError("产物完整性校验失败", status=500, code="artifact_corrupt")
        return data, dict(row)

    # ------------------------------------------------------------------ 总览 / 审计 / 指标
    def overview(self) -> dict[str, Any]:
        conn = self.db.conn()
        now = self.clock()
        rows = conn.execute("SELECT status, COUNT(*) AS c FROM jobs GROUP BY status").fetchall()
        by_status = {r["status"]: r["c"] for r in rows}
        total = sum(by_status.values())
        queued = by_status.get("queued", 0)
        running = by_status.get("running", 0)
        terminal = total - queued - running
        succeeded = by_status.get("succeeded", 0)
        oldest = conn.execute("SELECT MIN(created_at) AS m FROM jobs WHERE status='queued'").fetchone()["m"]
        oldest_age = max(0.0, now - float(oldest)) if oldest is not None else 0.0
        art = conn.execute("SELECT COUNT(*) AS c, COALESCE(SUM(size), 0) AS b FROM artifacts").fetchone()
        profiles = conn.execute("SELECT COUNT(*) AS c FROM profiles").fetchone()["c"]
        versions = conn.execute("SELECT COUNT(*) AS c FROM profile_versions").fetchone()["c"]
        keys = conn.execute(
            "SELECT COUNT(*) AS total, COALESCE(SUM(active), 0) AS active FROM api_keys"
        ).fetchone()
        audit_count = conn.execute("SELECT COUNT(*) AS c FROM audit").fetchone()["c"]
        last_hash = conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        recent = conn.execute(
            "SELECT j.*, (SELECT COUNT(*) FROM artifacts a WHERE a.job_id = j.id) AS artifact_count "
            "FROM jobs j ORDER BY j.rowid DESC LIMIT 8"
        ).fetchall()
        return {
            "generated_at": now,
            "jobs": {
                "total": total,
                "by_status": by_status,
                "terminal": terminal,
                "success_rate": round(succeeded / terminal, 4) if terminal else 0.0,
                "queue_depth": queued,
                "running": running,
                "oldest_queued_age_s": round(oldest_age, 3),
            },
            "queue": {"depth": queued, "max_depth": self.config.max_queue_depth},
            "artifacts": {"count": art["c"], "bytes": art["b"]},
            "profiles": {"count": profiles, "versions": versions},
            "keys": {"total": keys["total"], "active": keys["active"]},
            "workers": {"configured": self.config.workers},
            "audit": {"entries": audit_count, "last_hash": last_hash["hash"] if last_hash else None},
            "recent_jobs": [job_summary(r) for r in recent],
        }

    def audit_entries(self, limit: int = 100, after: int = 0) -> dict[str, Any]:
        limit = max(1, min(500, int(limit)))
        after = max(0, int(after))
        items = audit.list_entries(self.db.conn(), limit=limit, after=after)
        return {
            "items": list(reversed(items)),
            "count": len(items),
            "last_id": items[-1]["id"] if items else after,
        }

    def audit_verify(self) -> dict[str, Any]:
        return audit.verify(self.db.conn())

    def metrics_text(self) -> str:
        conn = self.db.conn()
        now = self.clock()
        renderer = MetricsRenderer()
        status_rows = conn.execute("SELECT status, COUNT(*) AS c FROM jobs GROUP BY status").fetchall()
        renderer.gauge(
            "assay_jobs",
            "Current job count by status",
            [({"status": r["status"]}, r["c"]) for r in status_rows],
        )
        queued = conn.execute("SELECT COUNT(*) AS c FROM jobs WHERE status='queued'").fetchone()["c"]
        running = conn.execute("SELECT COUNT(*) AS c FROM jobs WHERE status='running'").fetchone()["c"]
        oldest = conn.execute("SELECT MIN(created_at) AS m FROM jobs WHERE status='queued'").fetchone()["m"]
        art = conn.execute("SELECT COUNT(*) AS c, COALESCE(SUM(size), 0) AS b FROM artifacts").fetchone()
        renderer.gauge("assay_queue_depth", "Queued jobs", [(None, queued)])
        renderer.gauge("assay_running_jobs", "Running jobs", [(None, running)])
        renderer.gauge(
            "assay_queue_oldest_age_seconds",
            "Age of oldest queued job",
            [(None, max(0.0, now - float(oldest)) if oldest is not None else 0.0)],
        )
        renderer.gauge("assay_artifacts_count", "Stored artifacts", [(None, art["c"])])
        renderer.gauge("assay_artifacts_bytes", "Stored artifact bytes", [(None, art["b"])])
        renderer.gauge(
            "assay_profiles",
            "Profiles",
            [(None, conn.execute("SELECT COUNT(*) AS c FROM profiles").fetchone()["c"])],
        )
        renderer.gauge(
            "assay_profile_versions",
            "Profile versions",
            [(None, conn.execute("SELECT COUNT(*) AS c FROM profile_versions").fetchone()["c"])],
        )
        renderer.gauge(
            "assay_api_keys_active",
            "Active API keys",
            [(None, conn.execute("SELECT COUNT(*) AS c FROM api_keys WHERE active=1").fetchone()["c"])],
        )
        renderer.gauge("assay_workers_configured", "Configured worker threads", [(None, self.config.workers)])
        renderer.gauge("assay_build_info", "Build info", [({"version": "1.0.0"}, 1)])

        grouped: dict[str, list[tuple[dict[str, Any] | None, float]]] = {}
        for name, labels, value in self.metrics.snapshot():
            grouped.setdefault(name, []).append((labels or None, value))
        for name in sorted(grouped):
            renderer.counter_family(name, f"Assay counter {name}", grouped[name])
        return renderer.render()

    # ------------------------------------------------------------------ 工人入口
    def process_next(self, worker_id: str) -> str | None:
        job = self.queue.claim(worker_id)
        if job is None:
            return None
        job_id = job["id"]
        token = int(job["lease_token"])
        try:
            limits = Limits(
                timeout_ms=int(job["timeout_ms"]),
                memory_mb=int(job["memory_mb"]),
                max_output_bytes=int(job["max_output_bytes"]),
                max_artifacts=int(job["max_artifacts"]),
                max_artifact_bytes=int(job["max_artifact_bytes"]),
                max_attempts=int(job["max_attempts"]),
            )
            blocked = json.loads(job["policy_json"]).get("blocked_modules", [])
            args = json.loads(job["args_json"])
            inputs = json.loads(job["inputs_json"])

            def on_tick() -> str:
                result = self.queue.heartbeat(job_id, worker_id, token)
                if result == "lease_lost":
                    self.metrics.inc("assay_lease_lost_total")
                return result

            outcome = self.executor.execute(
                job_id=job_id,
                code=job["code"],
                stdin=job["stdin"],
                argv=args,
                inputs=inputs,
                limits=limits,
                blocked_modules=blocked,
                on_tick=on_tick,
            )
        except Exception as exc:  # 执行器基础设施异常
            outcome = RunOutcome(
                status="internal_error",
                verdict_reason="executor_error",
                exit_code=None,
                stderr=f"executor error: {type(exc).__name__}: {exc}"[:2000],
            )
        finished = self.queue.finish(job_id, token, outcome)
        if not finished:
            self.metrics.inc("assay_lease_lost_total")
        return job_id

    def sweep_expired(self) -> list[dict[str, Any]]:
        return self.queue.sweep_expired()

    # ------------------------------------------------------------------ 一致性校验
    def verify_all(self) -> dict[str, Any]:
        audit_res = self.audit_verify()
        conn = self.db.conn()
        rows = conn.execute("SELECT id, job_id, name, sha256, size FROM artifacts ORDER BY job_id, name").fetchall()
        missing: list[dict[str, Any]] = []
        corrupt: list[dict[str, Any]] = []
        for r in rows:
            path = self.config.artifacts_dir / r["sha256"][:2] / r["sha256"]
            if not path.exists():
                missing.append({"job_id": r["job_id"], "name": r["name"]})
                continue
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() != r["sha256"] or len(data) != r["size"]:
                corrupt.append({"job_id": r["job_id"], "name": r["name"]})
        jobs_by_status = {
            r["status"]: r["c"] for r in conn.execute("SELECT status, COUNT(*) AS c FROM jobs GROUP BY status").fetchall()
        }
        return {
            "ok": bool(audit_res["ok"] and not missing and not corrupt),
            "audit": audit_res,
            "artifacts": {"checked": len(rows), "missing": missing, "corrupt": corrupt},
            "jobs": {"total": sum(jobs_by_status.values()), "by_status": jobs_by_status},
        }
