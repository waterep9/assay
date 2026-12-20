"""运行配置：全部来自环境变量或显式 overrides，便于测试与容器部署。"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace
from pathlib import Path


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass(frozen=True)
class Config:
    db_path: Path = Path("data/assay.db")
    data_dir: Path = Path("data")
    workers: int = 2
    lease_ttl_s: float = 30.0
    heartbeat_interval_s: float = 0.15
    poll_interval_s: float = 0.05
    sweeper_interval_s: float = 0.2
    max_body_bytes: int = 1024 * 1024
    max_queue_depth: int = 1000
    default_rate_capacity: float = 600.0
    default_rate_refill: float = 300.0
    admin_key: str | None = None
    start_workers: bool = True
    keep_workdirs: bool = False

    @property
    def artifacts_dir(self) -> Path:
        return self.data_dir / "artifacts"

    @property
    def work_dir(self) -> Path:
        return self.data_dir / "work"

    @property
    def token_file(self) -> Path:
        return self.data_dir / "assay.token"

    @classmethod
    def from_env(cls, **overrides) -> "Config":
        base = cls(
            db_path=Path(os.environ.get("ASSAY_DB", "data/assay.db")),
            data_dir=Path(os.environ.get("ASSAY_DATA", "data")),
            workers=_env_int("ASSAY_WORKERS", 2),
            lease_ttl_s=_env_float("ASSAY_LEASE_TTL", 30.0),
            heartbeat_interval_s=_env_float("ASSAY_HEARTBEAT_INTERVAL", 0.15),
            poll_interval_s=_env_float("ASSAY_POLL_INTERVAL", 0.05),
            sweeper_interval_s=_env_float("ASSAY_SWEEPER_INTERVAL", 0.2),
            max_body_bytes=_env_int("ASSAY_MAX_BODY_BYTES", 1024 * 1024),
            max_queue_depth=_env_int("ASSAY_MAX_QUEUE_DEPTH", 1000),
            default_rate_capacity=_env_float("ASSAY_RATE_CAPACITY", 600.0),
            default_rate_refill=_env_float("ASSAY_RATE_REFILL", 300.0),
            admin_key=os.environ.get("ASSAY_ADMIN_KEY") or None,
            keep_workdirs=os.environ.get("ASSAY_KEEP_WORKDIRS", "0") in ("1", "true", "yes"),
        )
        if overrides:
            base = replace(base, **overrides)
        return base
