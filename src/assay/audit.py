"""防篡改审计哈希链。

链式哈希覆盖落库字符串：``prev_hash|ts(6位小数)|actor|action|target|detail_json``。
detail_json 在写入前已规范化（sort_keys + 紧凑分隔符），校验时直接对落库字符串重算，
不重新序列化，避免浮点/键序漂移。
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

GENESIS_HASH = "0" * 64


def canonical(detail: dict[str, Any] | None) -> str:
    return json.dumps(detail or {}, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _hash(prev: str, ts: float, actor: str, action: str, target: str, detail_json: str) -> str:
    payload = f"{prev}|{ts:.6f}|{actor}|{action}|{target}|{detail_json}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def append(
    conn,
    ts: float,
    actor: str,
    action: str,
    target: str,
    detail: dict[str, Any] | None = None,
) -> int:
    ts_r = round(float(ts), 6)
    row = conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev = row["hash"] if row else GENESIS_HASH
    detail_json = canonical(detail)
    digest = _hash(prev, ts_r, actor, action, target, detail_json)
    cur = conn.execute(
        "INSERT INTO audit(ts, actor, action, target, detail_json, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
        (ts_r, actor, action, target, detail_json, prev, digest),
    )
    return int(cur.lastrowid)


def list_entries(conn, limit: int = 100, after: int = 0) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, ts, actor, action, target, detail_json, prev_hash, hash FROM audit WHERE id > ? ORDER BY id ASC LIMIT ?",
        (after, limit),
    ).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        try:
            item["detail"] = json.loads(item.pop("detail_json"))
        except ValueError:
            item["detail"] = {}
            item.pop("detail_json", None)
        out.append(item)
    return out


def last_entries(conn, limit: int = 20) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, ts, actor, action, target, detail_json, prev_hash, hash FROM audit ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        try:
            item["detail"] = json.loads(item.pop("detail_json"))
        except ValueError:
            item["detail"] = {}
            item.pop("detail_json", None)
        out.append(item)
    return out


def verify(conn) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT id, ts, actor, action, target, detail_json, prev_hash, hash FROM audit ORDER BY id ASC"
    ).fetchall()
    prev = GENESIS_HASH
    checked = 0
    for r in rows:
        expected_prev = prev
        expected_hash = _hash(expected_prev, float(r["ts"]), r["actor"], r["action"], r["target"], r["detail_json"])
        if r["prev_hash"] != expected_prev:
            return {
                "ok": False,
                "checked": checked,
                "broken_at": r["id"],
                "total": len(rows),
                "reason": "prev_hash_mismatch",
            }
        if r["hash"] != expected_hash:
            return {
                "ok": False,
                "checked": checked,
                "broken_at": r["id"],
                "total": len(rows),
                "reason": "hash_mismatch",
            }
        prev = r["hash"]
        checked += 1
    return {"ok": True, "checked": checked, "broken_at": None, "total": len(rows), "reason": None}
