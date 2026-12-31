"""Behavioral anomaly scoring — learned baselines, not static thresholds.

Robust z-scores (median/MAD) per actor: gates, levy collectors, conductors.
MAD survives the outliers it's trying to find, unlike mean/std. Runs on the
operational tables directly; anything the outbox aggregates later can reuse
the same scorer.
"""

from __future__ import annotations

import statistics
from typing import Any

from .db import Database


def _robust_scores(values: list[float]) -> list[float]:
    if len(values) < 3:
        return [0.0] * len(values)
    med = statistics.median(values)
    mad = statistics.median([abs(v - med) for v in values]) or 1.0
    return [0.6745 * (v - med) / mad for v in values]


def gate_scan_anomalies(db: Database, *, tenant_id: str,
                        event_id: str,
                        z_threshold: float = 3.5) -> dict[str, Any]:
    """Which gates scan at a learned-abnormal rate for this event?"""
    rows = db.query(
        "SELECT gate_id, count(*) AS n FROM ev_gate_scans"
        " WHERE tenant_id = :t AND event_id = :e GROUP BY gate_id",
        {"t": tenant_id, "e": event_id})
    scores = _robust_scores([float(r["n"]) for r in rows])
    flagged = [{"gate_id": r["gate_id"], "scans": r["n"],
                "z": round(s, 2)}
               for r, s in zip(rows, scores) if abs(s) >= z_threshold]
    return {"event_id": event_id, "gates": len(rows),
            "z_threshold": z_threshold, "flagged": flagged}


def collector_anomalies(db: Database, *, tenant_id: str, market_id: str,
                        z_threshold: float = 3.5) -> dict[str, Any]:
    """Which collectors' receipt volumes break the market's baseline?"""
    rows = db.query(
        "SELECT collector_id, count(*) AS n,"
        " coalesce(sum(amount_kobo), 0) AS total FROM mk_levy_receipts"
        " WHERE tenant_id = :t AND market_id = :m AND NOT revoked"
        " GROUP BY collector_id", {"t": tenant_id, "m": market_id})
    scores = _robust_scores([float(r["n"]) for r in rows])
    flagged = [{"collector_id": r["collector_id"], "receipts": r["n"],
                "collected_kobo": int(r["total"]), "z": round(s, 2)}
               for r, s in zip(rows, scores) if abs(s) >= z_threshold]
    return {"market_id": market_id, "collectors": len(rows),
            "z_threshold": z_threshold, "flagged": flagged}
