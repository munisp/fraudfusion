"""Lakehouse export — publishes outbox history to the jsonl landing zone.

Files land partitioned as  <dir>/<event_type>/<YYYY-MM-DD>.jsonl  (one JSON
event per line) — exactly what the events-consumer FileTailSource and any
DuckDB/Spark read of the MinIO bucket expects. Incremental via the
ff_lakehouse_exports watermark; re-running exports only new rows.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .db import Database

SINK = "minio-jsonl"


def export_jsonl(db: Database, *, tenant_id: str,
                 out_dir: str) -> dict[str, Any]:
    wm = db.query_one(
        "SELECT last_seq FROM ff_lakehouse_exports"
        " WHERE tenant_id = :t AND sink = :s",
        {"t": tenant_id, "s": SINK})
    rows = db.query(
        "SELECT seq, id, tenant_id, event_type, entity_id, payload,"
        " occurred_at FROM ff_outbox WHERE tenant_id = :t AND seq > :last"
        " ORDER BY seq",
        {"t": tenant_id, "last": wm["last_seq"] if wm else 0})
    if not rows:
        return {"exported": 0, "sink": SINK}
    root = Path(out_dir)
    written: dict[str, int] = {}
    for r in rows:
        day = str(r["occurred_at"])[:10]
        d = root / r["event_type"]
        d.mkdir(parents=True, exist_ok=True)
        with open(d / f"{day}.jsonl", "a") as f:
            f.write(json.dumps({
                "id": r["id"], "tenant_id": r["tenant_id"],
                "event_type": r["event_type"], "entity_id": r["entity_id"],
                "payload": r["payload"], "occurred_at": str(r["occurred_at"]),
            }, default=str) + "\n")
        written[r["event_type"]] = written.get(r["event_type"], 0) + 1
    db.execute(
        "INSERT INTO ff_lakehouse_exports (tenant_id, sink, last_seq)"
        " VALUES (:t, :s, :l)"
        " ON CONFLICT (tenant_id, sink)"
        " DO UPDATE SET last_seq = :l, exported_at = now()",
        {"t": tenant_id, "s": SINK, "l": rows[-1]["seq"]})
    return {"exported": len(rows), "by_type": written, "sink": SINK}
