"""统一错误模型：API 层把 AppError 映射为 ``{"error": {...}}`` 响应。"""

from __future__ import annotations

from typing import Any


class AppError(Exception):
    status = 400
    code = "bad_request"

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        code: str | None = None,
        extra: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status = status if status is not None else self.status
        self.code = code or self.code
        self.extra = dict(extra or {})
        self.headers = dict(headers or {})

    def to_payload(self) -> dict[str, Any]:
        body: dict[str, Any] = {"code": self.code, "message": self.message}
        body.update(self.extra)
        return {"error": body}


class NotFound(AppError):
    status = 404
    code = "not_found"


class Conflict(AppError):
    status = 409
    code = "conflict"


class Unauthorized(AppError):
    status = 401
    code = "unauthorized"


class Forbidden(AppError):
    status = 403
    code = "forbidden"


class RateLimited(AppError):
    status = 429
    code = "rate_limited"


class QuotaExceeded(AppError):
    status = 429
    code = "quota_exceeded"


class PolicyRejected(AppError):
    status = 422
    code = "policy_rejected"


class SyntaxRejected(AppError):
    status = 422
    code = "syntax_error"


class ValidationError(AppError):
    status = 422
    code = "validation_error"


class PayloadTooLarge(AppError):
    status = 413
    code = "payload_too_large"


class QueueFull(AppError):
    status = 503
    code = "queue_full"
