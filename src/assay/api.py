"""FastAPI 接口层：鉴权/限流依赖、请求体积限制、错误信封、后台 worker 生命周期与静态控制台。"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import Depends, FastAPI, Header, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .config import Config
from .errors import AppError, Forbidden
from .policy import (
    MAX_ARGS,
    MAX_ARG_LEN,
    MAX_CODE_BYTES,
    MAX_INPUT_BYTES,
    MAX_INPUT_FILES,
    MAX_STDIN_BYTES,
    Submission,
)
from .queue import Sweeper, Worker
from .security import AuthKey, parse_token
from .service import Service

logger = logging.getLogger("assay.api")

STATIC_DIR = Path(__file__).with_name("static")


class ProfileCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=40)
    spec: dict[str, Any]
    description: str = Field(default="", max_length=500)


class ProfileVersionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    spec: dict[str, Any]


class FileIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=128)
    content: str = Field(default="", max_length=MAX_INPUT_BYTES)


class JobCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    profile: str = Field(min_length=2, max_length=64)
    code: str = Field(min_length=1, max_length=MAX_CODE_BYTES * 2)
    stdin: str = Field(default="", max_length=MAX_STDIN_BYTES * 2)
    args: list[str] = Field(default_factory=list, max_length=MAX_ARGS)
    files: list[FileIn] = Field(default_factory=list, max_length=MAX_INPUT_FILES)
    timeout_ms: int | None = Field(default=None, ge=1, le=600000)
    memory_mb: int | None = Field(default=None, ge=1, le=4096)
    max_output_bytes: int | None = Field(default=None, ge=1, le=4 * 1024 * 1024)
    max_artifacts: int | None = Field(default=None, ge=1, le=256)
    max_artifact_bytes: int | None = Field(default=None, ge=1, le=32 * 1024 * 1024)

    def to_submission(self) -> Submission:
        for a in self.args:
            if len(a) > MAX_ARG_LEN:
                raise AppError(
                    "单个参数过长",
                    status=422,
                    code="validation_error",
                    extra={"field": "args", "limit": MAX_ARG_LEN},
                )
        return Submission(
            profile=self.profile,
            code=self.code,
            stdin=self.stdin,
            args=tuple(self.args),
            files=tuple({"name": f.name, "content": f.content} for f in self.files),
            timeout_ms=self.timeout_ms,
            memory_mb=self.memory_mb,
            max_output_bytes=self.max_output_bytes,
            max_artifacts=self.max_artifacts,
            max_artifact_bytes=self.max_artifact_bytes,
        )


class KeyCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=64)
    scopes: list[str] = Field(min_length=1, max_length=16)
    rate_capacity: float | None = Field(default=None, gt=0, le=1_000_000)
    rate_refill: float | None = Field(default=None, gt=0, le=1_000_000)
    max_concurrency: int = Field(default=4, ge=1, le=256)


def create_app(config: Config | None = None, *, start_workers: bool | None = None) -> FastAPI:
    cfg = config or Config.from_env()
    service = Service(cfg)
    should_start = cfg.start_workers if start_workers is None else start_workers

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        threads: list = []
        if app.state.start_workers and cfg.workers > 0:
            for i in range(cfg.workers):
                worker = Worker(service, f"worker-{i}", poll_interval_s=cfg.poll_interval_s)
                worker.start()
                threads.append(worker)
            sweeper = Sweeper(service, interval_s=cfg.sweeper_interval_s)
            sweeper.start()
            threads.append(sweeper)
        app.state.threads = threads
        try:
            yield
        finally:
            for t in threads:
                try:
                    t.stop()
                except Exception:
                    pass
            for t in threads:
                try:
                    t.join(timeout=5.0)
                except Exception:
                    pass

    app = FastAPI(
        title="Assay",
        version=__version__,
        description="隔离代码执行与判定平台：版本化 Profile、静态+运行时双层策略、租约队列、资源限制与产物存储。",
        lifespan=lifespan,
    )
    app.state.service = service
    app.state.config = cfg
    app.state.start_workers = should_start

    # ------------------------------------------------------------------ 依赖
    def require(*scopes: str):
        required = set(scopes)

        def dependency(
            request: Request,
            authorization: str | None = Header(default=None),
            x_api_key: str | None = Header(default=None),
        ) -> AuthKey:
            svc: Service = request.app.state.service
            token = parse_token(authorization, x_api_key)
            key = svc.authenticate(token)
            svc.check_rate(key)
            if not key.has_any(required):
                raise Forbidden(
                    "该 API Key 缺少所需作用域",
                    extra={"required_any": sorted(required), "scopes": sorted(key.scopes)},
                )
            request.state.key = key
            return key

        return dependency

    # ------------------------------------------------------------------ 错误处理
    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError):
        return JSONResponse(status_code=exc.status, content=exc.to_payload(), headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError):
        details = []
        for err in exc.errors()[:20]:
            details.append(
                {
                    "loc": [str(x) for x in err.get("loc", [])],
                    "msg": str(err.get("msg", "")),
                    "type": str(err.get("type", "")),
                }
            )
        return JSONResponse(
            status_code=422,
            content={"error": {"code": "validation_error", "message": "请求参数校验失败", "details": details}},
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_error(request: Request, exc: StarletteHTTPException):
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "http_error")
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": code, "message": str(exc.detail)}},
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def handle_unexpected(request: Request, exc: Exception):
        logger.exception("unhandled error on %s %s", request.method, request.url.path)
        return JSONResponse(
            status_code=500,
            content={"error": {"code": "internal_error", "message": "服务内部错误"}},
        )

    # ------------------------------------------------------------------ 请求体积限制
    @app.middleware("http")
    async def body_limit_middleware(request: Request, call_next):
        limit = request.app.state.config.max_body_bytes
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                declared = int(cl)
            except ValueError:
                declared = 0
            if declared > limit:
                return JSONResponse(
                    status_code=413,
                    content={
                        "error": {
                            "code": "payload_too_large",
                            "message": f"请求体超过上限 {limit} 字节",
                            "limit": limit,
                        }
                    },
                )
        if request.method in ("POST", "PUT", "PATCH"):
            body = await request.body()
            if len(body) > limit:
                return JSONResponse(
                    status_code=413,
                    content={
                        "error": {
                            "code": "payload_too_large",
                            "message": f"请求体超过上限 {limit} 字节",
                            "limit": limit,
                        }
                    },
                )
        return await call_next(request)

    # ------------------------------------------------------------------ 基础入口
    @app.get("/", include_in_schema=False)
    def console():
        index = STATIC_DIR / "index.html"
        if index.exists():
            return FileResponse(index, media_type="text/html; charset=utf-8")
        return JSONResponse({"service": "assay", "version": __version__, "docs": "/docs"})

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        return Response(status_code=204)

    @app.get("/healthz", tags=["meta"])
    def healthz(request: Request):
        svc: Service = request.app.state.service
        return {"status": "ok", "version": __version__, "time": svc.clock()}

    @app.get("/metrics", tags=["meta"], response_class=PlainTextResponse)
    def metrics(request: Request, key: AuthKey = Depends(require("metrics:read"))):
        svc: Service = request.app.state.service
        return PlainTextResponse(
            svc.metrics_text(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/api/whoami", tags=["meta"])
    def whoami(request: Request, key: AuthKey = Depends(require("jobs:read", "jobs:write", "profiles:read"))):
        return {
            "id": key.id,
            "name": key.name,
            "prefix": key.prefix,
            "scopes": sorted(key.scopes),
            "rate_capacity": key.rate_capacity,
            "rate_refill": key.rate_refill,
            "max_concurrency": key.max_concurrency,
        }

    @app.get("/api/overview", tags=["meta"])
    def overview(request: Request, key: AuthKey = Depends(require("jobs:read"))):
        return request.app.state.service.overview()

    # ------------------------------------------------------------------ API Key 管理
    @app.post("/api/admin/keys", status_code=201, tags=["admin"])
    def create_key(body: KeyCreateIn, request: Request, key: AuthKey = Depends(require("admin"))):
        svc: Service = request.app.state.service
        return svc.create_key(
            f"key:{key.id}",
            body.name,
            body.scopes,
            rate_capacity=body.rate_capacity,
            rate_refill=body.rate_refill,
            max_concurrency=body.max_concurrency,
        )

    @app.get("/api/admin/keys", tags=["admin"])
    def list_keys(request: Request, key: AuthKey = Depends(require("admin"))):
        return {"items": request.app.state.service.list_keys()}

    @app.post("/api/admin/keys/{key_id}/revoke", tags=["admin"])
    def revoke_key(key_id: str, request: Request, key: AuthKey = Depends(require("admin"))):
        return request.app.state.service.revoke_key(f"key:{key.id}", key_id)

    # ------------------------------------------------------------------ Profiles
    @app.post("/api/profiles", status_code=201, tags=["profiles"])
    def create_profile(body: ProfileCreateIn, request: Request, key: AuthKey = Depends(require("admin", "profiles:write"))):
        svc: Service = request.app.state.service
        return svc.create_profile(f"key:{key.id}", body.name, body.spec, body.description)

    @app.get("/api/profiles", tags=["profiles"])
    def list_profiles(request: Request, key: AuthKey = Depends(require("profiles:read", "jobs:write"))):
        return {"items": request.app.state.service.list_profiles()}

    @app.get("/api/profiles/{name}", tags=["profiles"])
    def get_profile(name: str, request: Request, version: int | None = Query(default=None, ge=1),
                    key: AuthKey = Depends(require("profiles:read", "jobs:write"))):
        return request.app.state.service.get_profile(name, version)

    @app.get("/api/profiles/{name}/versions", tags=["profiles"])
    def list_profile_versions(name: str, request: Request,
                              key: AuthKey = Depends(require("profiles:read", "jobs:write"))):
        return request.app.state.service.list_profile_versions(name)

    @app.post("/api/profiles/{name}/versions", status_code=201, tags=["profiles"])
    def add_profile_version(name: str, body: ProfileVersionIn, request: Request,
                            key: AuthKey = Depends(require("admin", "profiles:write"))):
        svc: Service = request.app.state.service
        return svc.add_profile_version(f"key:{key.id}", name, body.spec)

    @app.get("/api/profiles/{name}/versions/{version}", tags=["profiles"])
    def get_profile_version(name: str, version: int, request: Request,
                            key: AuthKey = Depends(require("profiles:read", "jobs:write"))):
        return request.app.state.service.get_profile(name, version)

    # ------------------------------------------------------------------ Jobs
    @app.post("/api/jobs", status_code=202, tags=["jobs"])
    def create_job(
        body: JobCreateIn,
        request: Request,
        response: Response,
        key: AuthKey = Depends(require("jobs:write")),
        idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    ):
        svc: Service = request.app.state.service
        job, replayed = svc.submit_job(key, body.to_submission(), idempotency_key)
        if replayed:
            response.headers["X-Idempotent-Replay"] = "true"
        return job

    @app.get("/api/jobs", tags=["jobs"])
    def list_jobs(
        request: Request,
        status: str | None = Query(default=None),
        profile: str | None = Query(default=None),
        limit: int = Query(default=20, ge=1, le=100),
        cursor: str | None = Query(default=None),
        key: AuthKey = Depends(require("jobs:read")),
    ):
        return request.app.state.service.list_jobs(status=status, profile=profile, limit=limit, cursor=cursor)

    @app.get("/api/jobs/{job_id}", tags=["jobs"])
    def get_job(job_id: str, request: Request, key: AuthKey = Depends(require("jobs:read"))):
        return request.app.state.service.get_job(job_id)

    @app.post("/api/jobs/{job_id}/cancel", tags=["jobs"])
    def cancel_job(job_id: str, request: Request, key: AuthKey = Depends(require("jobs:write"))):
        return request.app.state.service.cancel_job(f"key:{key.id}", job_id)

    @app.get("/api/jobs/{job_id}/artifacts", tags=["artifacts"])
    def list_artifacts(job_id: str, request: Request, key: AuthKey = Depends(require("artifacts:read", "jobs:read"))):
        job = request.app.state.service.get_job(job_id)
        return {"job_id": job_id, "items": job["artifacts"]}

    @app.get("/api/jobs/{job_id}/artifacts/{name:path}", tags=["artifacts"])
    def download_artifact(job_id: str, name: str, request: Request,
                          key: AuthKey = Depends(require("artifacts:read"))):
        data, meta = request.app.state.service.get_artifact(job_id, name)
        headers = {
            "X-Artifact-Sha256": meta["sha256"],
            "Content-Disposition": f"attachment; filename*=UTF-8''{quote(meta['name'])}",
        }
        return Response(content=data, media_type=meta["content_type"], headers=headers)

    # ------------------------------------------------------------------ 审计
    @app.get("/api/audit", tags=["audit"])
    def audit_list(
        request: Request,
        limit: int = Query(default=100, ge=1, le=500),
        after: int = Query(default=0, ge=0),
        key: AuthKey = Depends(require("audit:read")),
    ):
        return request.app.state.service.audit_entries(limit=limit, after=after)

    @app.get("/api/audit/verify", tags=["audit"])
    def audit_verify(request: Request, key: AuthKey = Depends(require("audit:read"))):
        return request.app.state.service.audit_verify()

    return app
