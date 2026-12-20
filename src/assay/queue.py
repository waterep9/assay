"""作业队列与工作线程：租约领取、心跳续租/取消感知、围栏写回、过期回收。

所有状态迁移都在 ``db.write()`` 的单个写事务里完成；``lease_token`` 是围栏令牌，
每次领取自增，完成写回必须同时匹配 ``status='running'`` 与 ``lease_token``，
迟到/错主的写回不会覆盖新持有者的结果。
"""

from __future__ import annotations

import json
import logging
import os
import threading
import uuid
from pathlib import Path

from . import audit
from .config import Config
from .db import Database
from .errors import Conflict, NotFound
from .ids import new_id
from .metrics import Metrics
from .runtime import RunOutcome

logger = logging.getLogger("assay.queue")

TERMINAL_STATUSES = frozenset(
    {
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
)

ALL_STATUSES = frozenset({"queued", "running"}) | TERMINAL_STATUSES


class JobQueue:
    def __init__(self, db: Database, config: Config, clock, metrics: Metrics) -> None:
        self.db = db
        self.config = config
        self.clock = clock
        self.metrics = metrics
        self.artifacts_dir = Path(config.artifacts_dir)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ 队列
    def claim(self, worker_id: str) -> dict | None:
        # 空闲快速路径：没有可领取作业时用只读查询返回，避免每个 worker 在空轮询时
        # 反复开写事务抢进程级写锁（多 worker 时空转会把写吞吐压下去）。
        ready = self.db.conn().execute(
            "SELECT 1 FROM jobs WHERE status='queued' AND visible_at <= ? LIMIT 1",
            (self.clock(),),
        ).fetchone()
        if ready is None:
            return None
        with self.db.write() as conn:
            while True:
                now = self.clock()
                row = conn.execute(
                    "SELECT * FROM jobs WHERE status='queued' AND visible_at <= ? ORDER BY rowid ASC LIMIT 1",
                    (now,),
                ).fetchone()
                if row is None:
                    return None
                if row["attempts"] >= row["max_attempts"]:
                    conn.execute(
                        "UPDATE jobs SET status='internal_error', verdict_reason='attempts_exhausted', "
                        "finished_at=?, updated_at=?, revision=revision+1 WHERE id=? AND status='queued'",
                        (now, now, row["id"]),
                    )
                    audit.append(
                        conn, now, "worker", "job.lease_expired", row["id"],
                        {"attempts": row["attempts"], "action": "exhausted"},
                    )
                    self.metrics.inc("assay_jobs_completed_total", {"status": "internal_error"})
                    continue
                token = int(row["lease_token"]) + 1
                attempt = int(row["attempts"]) + 1
                cur = conn.execute(
                    "UPDATE jobs SET status='running', lease_owner=?, lease_token=?, lease_until=?, "
                    "attempts=attempts+1, started_at=COALESCE(started_at, ?), updated_at=?, revision=revision+1 "
                    "WHERE id=? AND status='queued'",
                    (worker_id, token, now + self.config.lease_ttl_s, now, now, row["id"]),
                )
                if cur.rowcount != 1:
                    continue
                audit.append(
                    conn, now, f"worker:{worker_id}", "job.started", row["id"],
                    {"attempt": attempt, "lease_token": token},
                )
                claimed = conn.execute("SELECT * FROM jobs WHERE id=?", (row["id"],)).fetchone()
                return dict(claimed)

    def heartbeat(self, job_id: str, worker_id: str, token: int) -> str:
        """返回 ok / cancel / lease_lost。"""
        with self.db.write() as conn:
            now = self.clock()
            row = conn.execute(
                "SELECT status, lease_owner, lease_token, cancel_requested FROM jobs WHERE id=?",
                (job_id,),
            ).fetchone()
            if (
                row is None
                or row["status"] != "running"
                or row["lease_token"] != token
                or row["lease_owner"] != worker_id
            ):
                return "lease_lost"
            conn.execute(
                "UPDATE jobs SET lease_until=?, updated_at=? WHERE id=? AND status='running' AND lease_token=?",
                (now + self.config.lease_ttl_s, now, job_id, token),
            )
            if row["cancel_requested"]:
                return "cancel"
            return "ok"

    # ------------------------------------------------------------------ 产物
    def _blob_path(self, sha256: str) -> Path:
        return self.artifacts_dir / sha256[:2] / sha256

    def _write_blob(self, sha256: str, data: bytes) -> None:
        target = self._blob_path(sha256)
        if target.exists():
            return
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f"{sha256}.tmp-{uuid.uuid4().hex[:8]}")
        tmp.write_bytes(data)
        os.replace(tmp, target)

    # ------------------------------------------------------------------ 写回
    def finish(self, job_id: str, token: int, outcome: RunOutcome) -> bool:
        with self.db.write() as conn:
            now = self.clock()
            row = conn.execute(
                "SELECT status, lease_token, cancel_requested, started_at, created_at, max_attempts FROM jobs WHERE id=?",
                (job_id,),
            ).fetchone()
            if row is None or row["status"] != "running" or row["lease_token"] != token:
                return False

            status = outcome.status
            verdict_reason = outcome.verdict_reason
            artifacts = list(outcome.artifacts)
            violations = list(outcome.violations)
            if row["cancel_requested"]:
                status, verdict_reason, artifacts = "canceled", "canceled", []
            if status not in ("succeeded", "failed"):
                artifacts = []
            artifact_meta: list[dict] = []
            for art in artifacts:
                self._write_blob(art.sha256, art.data)
                conn.execute(
                    "INSERT OR IGNORE INTO artifacts(id, job_id, name, sha256, size, content_type, created_at) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (new_id("a", 8), job_id, art.name, art.sha256, len(art.data), art.content_type, now),
                )
                artifact_meta.append({"name": art.name, "sha256": art.sha256, "size": len(art.data)})

            queue_ms = None
            if row["started_at"] is not None:
                queue_ms = round(max(0.0, float(row["started_at"]) - float(row["created_at"])) * 1000.0, 3)

            cur = conn.execute(
                "UPDATE jobs SET status=?, verdict_reason=?, exit_code=?, stdout=?, stderr=?, "
                "stdout_truncated=?, stderr_truncated=?, duration_ms=?, queue_ms=?, peak_memory_bytes=?, "
                "violation_json=?, finished_at=?, updated_at=?, lease_owner=NULL, lease_until=NULL, "
                "revision=revision+1 WHERE id=? AND status='running' AND lease_token=?",
                (
                    status,
                    verdict_reason,
                    outcome.exit_code,
                    outcome.stdout,
                    outcome.stderr,
                    1 if outcome.stdout_truncated else 0,
                    1 if outcome.stderr_truncated else 0,
                    outcome.duration_ms,
                    queue_ms,
                    outcome.peak_memory_bytes,
                    json.dumps(violations, ensure_ascii=False),
                    now,
                    now,
                    job_id,
                    token,
                ),
            )
            if cur.rowcount != 1:
                return False

            audit.append(
                conn, now, "worker", "job.completed", job_id,
                {
                    "status": status,
                    "reason": verdict_reason,
                    "exit_code": outcome.exit_code,
                    "duration_ms": outcome.duration_ms,
                    "artifacts": [m["name"] for m in artifact_meta],
                },
            )
            self.metrics.inc("assay_jobs_completed_total", {"status": status})
            if artifact_meta:
                self.metrics.inc("assay_artifacts_written_total", value=len(artifact_meta))
                self.metrics.inc("assay_artifact_bytes_total", value=sum(m["size"] for m in artifact_meta))
            return True

    # ------------------------------------------------------------------ 取消
    def cancel(self, job_id: str, actor: str) -> dict:
        with self.db.write() as conn:
            now = self.clock()
            row = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
            if row is None:
                raise NotFound("作业不存在", extra={"job_id": job_id})
            status = row["status"]
            if status in TERMINAL_STATUSES:
                raise Conflict("作业已结束，无法取消", code="job_finished", extra={"status": status})
            if status == "queued":
                conn.execute(
                    "UPDATE jobs SET status='canceled', verdict_reason='canceled', cancel_requested=1, "
                    "finished_at=?, updated_at=?, revision=revision+1 WHERE id=? AND status='queued'",
                    (now, now, job_id),
                )
                audit.append(conn, now, actor, "job.canceled", job_id, {"from": "queued"})
                self.metrics.inc("assay_jobs_completed_total", {"status": "canceled"})
                self.metrics.inc("assay_jobs_canceled_total")
            else:  # running
                conn.execute(
                    "UPDATE jobs SET cancel_requested=1, updated_at=?, revision=revision+1 WHERE id=? AND status='running'",
                    (now, job_id),
                )
                audit.append(conn, now, actor, "job.cancel_requested", job_id, {"from": "running"})
            return dict(conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone())

    # ------------------------------------------------------------------ 过期回收
    def sweep_expired(self) -> list[dict]:
        handled: list[dict] = []
        with self.db.write() as conn:
            now = self.clock()
            rows = conn.execute(
                "SELECT id, attempts, max_attempts FROM jobs WHERE status='running' AND lease_until IS NOT NULL AND lease_until < ?",
                (now,),
            ).fetchall()
            for r in rows:
                if r["attempts"] >= r["max_attempts"]:
                    cur = conn.execute(
                        "UPDATE jobs SET status='internal_error', verdict_reason='lease_expired', finished_at=?, "
                        "updated_at=?, lease_owner=NULL, lease_until=NULL, revision=revision+1 "
                        "WHERE id=? AND status='running'",
                        (now, now, r["id"]),
                    )
                    if cur.rowcount:
                        audit.append(
                            conn, now, "sweeper", "job.lease_expired", r["id"],
                            {"attempts": r["attempts"], "action": "dead"},
                        )
                        self.metrics.inc("assay_lease_expired_total", {"action": "dead"})
                        self.metrics.inc("assay_jobs_completed_total", {"status": "internal_error"})
                        handled.append({"job_id": r["id"], "action": "dead"})
                else:
                    cur = conn.execute(
                        "UPDATE jobs SET status='queued', lease_owner=NULL, lease_until=NULL, visible_at=?, "
                        "updated_at=?, revision=revision+1 WHERE id=? AND status='running'",
                        (now, now, r["id"]),
                    )
                    if cur.rowcount:
                        audit.append(
                            conn, now, "sweeper", "job.requeued", r["id"],
                            {"attempts": r["attempts"], "action": "requeued"},
                        )
                        self.metrics.inc("assay_lease_expired_total", {"action": "requeued"})
                        handled.append({"job_id": r["id"], "action": "requeued"})
        return handled


class Worker(threading.Thread):
    """单执行槽工作线程：一次只领取并执行一个作业。"""

    def __init__(self, service, worker_id: str, poll_interval_s: float = 0.05) -> None:
        super().__init__(name=f"assay-{worker_id}", daemon=True)
        self.service = service
        self.worker_id = worker_id
        self.poll_interval_s = poll_interval_s
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        while not self._stop_event.is_set():
            try:
                processed = self.service.process_next(self.worker_id)
            except BaseException:  # pragma: no cover - 防御性兜底：单个作业异常不得终止 worker 线程
                logger.exception("worker %s loop error", self.worker_id)
                processed = None
            if processed is None:
                self._stop_event.wait(self.poll_interval_s)


class Sweeper(threading.Thread):
    def __init__(self, service, interval_s: float = 0.2) -> None:
        super().__init__(name="assay-sweeper", daemon=True)
        self.service = service
        self.interval_s = interval_s
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.service.sweep_expired()
            except BaseException:  # pragma: no cover - 防御性兜底
                logger.exception("sweeper loop error")
            self._stop_event.wait(self.interval_s)
