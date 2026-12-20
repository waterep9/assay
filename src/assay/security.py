"""API Key 作用域、令牌桶限流与请求凭证解析。"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from .errors import ValidationError

SCOPES = frozenset(
    {
        "jobs:write",
        "jobs:read",
        "profiles:write",
        "profiles:read",
        "artifacts:read",
        "audit:read",
        "metrics:read",
        "admin",
    }
)


@dataclass(frozen=True)
class AuthKey:
    id: str
    name: str
    prefix: str
    scopes: frozenset[str]
    rate_capacity: float
    rate_refill: float
    max_concurrency: int

    def has_any(self, required: set[str] | frozenset[str]) -> bool:
        if "admin" in self.scopes:
            return True
        return bool(self.scopes & set(required))


def validate_scopes(scopes: list[str]) -> list[str]:
    if not isinstance(scopes, list) or not scopes:
        raise ValidationError("scopes 不能为空")
    cleaned: list[str] = []
    for s in scopes:
        if not isinstance(s, str) or s not in SCOPES:
            raise ValidationError(f"未知作用域: {s!r}", extra={"allowed": sorted(SCOPES)})
        if s not in cleaned:
            cleaned.append(s)
    return sorted(cleaned)


def parse_token(authorization: str | None, x_api_key: str | None) -> str | None:
    if authorization:
        parts = authorization.split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
        return None
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    return None


class TokenBucketLimiter:
    """按 Key 计数的内存令牌桶；只用于单进程准入削峰，多实例需换成共享存储。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, float]] = {}

    def allow(
        self,
        bucket: str,
        capacity: float,
        refill: float,
        now: float | None = None,
    ) -> tuple[bool, float]:
        if now is None:
            now = time.monotonic()
        capacity = float(capacity)
        refill = float(refill)
        with self._lock:
            tokens, last = self._buckets.get(bucket, (capacity, now))
            elapsed = max(0.0, now - last)
            tokens = min(capacity, tokens + elapsed * refill)
            if tokens >= 1.0:
                tokens -= 1.0
                allowed = True
                retry = 0.0
            else:
                allowed = False
                retry = (1.0 - tokens) / refill if refill > 0 else 1.0
            self._buckets[bucket] = (tokens, now)
        return allowed, retry

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()
