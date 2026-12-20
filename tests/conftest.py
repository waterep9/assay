"""pytest 夹具：隔离的临时数据库/数据目录、假时钟 Service、HTTP 客户端（无 worker / 有 worker）。"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from assay.api import create_app  # noqa: E402
from assay.config import Config  # noqa: E402
from assay.security import AuthKey  # noqa: E402
from assay.service import Service  # noqa: E402

ADMIN_TOKEN = "test-admin-key-0123456789abcdef"

BASE_SPEC = {
    "max_timeout_ms": 3000,
    "default_timeout_ms": 1000,
    "max_memory_mb": 256,
    "default_memory_mb": 64,
    "max_output_bytes": 32768,
    "default_output_bytes": 8192,
    "max_artifacts": 6,
    "max_artifact_bytes": 1048576,
    "max_attempts": 2,
}


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.t = float(start)

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> float:
        self.t += float(seconds)
        return self.t


def make_config(tmp_path: Path, **overrides) -> Config:
    base = dict(
        db_path=tmp_path / "assay.db",
        data_dir=tmp_path / "data",
        workers=0,
        start_workers=False,
        admin_key=ADMIN_TOKEN,
        lease_ttl_s=30.0,
        heartbeat_interval_s=0.05,
        poll_interval_s=0.01,
        sweeper_interval_s=0.05,
    )
    base.update(overrides)
    return Config(**base)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def cfg(tmp_path) -> Config:
    return make_config(tmp_path)


@pytest.fixture
def service(tmp_path, clock) -> Service:
    svc = Service(make_config(tmp_path), clock=clock)
    svc.create_profile("test", "strict", dict(BASE_SPEC), description="test profile")
    return svc


@pytest.fixture
def admin_key() -> AuthKey:
    return AuthKey(
        id="k_admin",
        name="bootstrap-admin",
        prefix="ak_admin",
        scopes=frozenset({"admin"}),
        rate_capacity=1_000_000.0,
        rate_refill=500_000.0,
        max_concurrency=64,
    )


@pytest.fixture
def client(tmp_path):
    """无后台 worker 的 HTTP 客户端（由测试手动推进队列）；已建 strict Profile。"""
    application = create_app(make_config(tmp_path, workers=0, start_workers=False))
    svc: Service = application.state.service
    svc.create_profile("test", "strict", dict(BASE_SPEC))
    with TestClient(application) as c:
        c.svc = svc
        yield c


@pytest.fixture
def running_client(tmp_path):
    """带 1 个真实 worker + sweeper 的 HTTP 客户端（端到端执行真实子进程）。"""
    application = create_app(
        make_config(tmp_path, workers=1, start_workers=True, lease_ttl_s=1.0, heartbeat_interval_s=0.05)
    )
    svc: Service = application.state.service
    svc.create_profile("test", "strict", dict(BASE_SPEC))
    with TestClient(application) as c:
        c.svc = svc
        yield c
