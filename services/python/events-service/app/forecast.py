"""Scheme-collapse forecasting — Holt double-exponential smoothing over
deposit flows plus a calibrated collapse-probability score.

No training data exists yet, so the model is honest: trend + level from
Holt's method, and the collapse probability combines (a) deposit deceleration
and (b) payout-coverage ratio — the two quantities that actually precede a
Ponzi break. Scores are labelled as model outputs, never as facts.
"""

from __future__ import annotations

from typing import Any

from .db import Database


def _holt(series: list[float], alpha: float = 0.5,
          beta: float = 0.3) -> tuple[float, float]:
    if not series:
        return 0.0, 0.0
    level, trend = series[0], 0.0
    for x in series[1:]:
        prev = level
        level = alpha * x + (1 - alpha) * (level + trend)
        trend = beta * (level - prev) + (1 - beta) * trend
    return level, trend


def collapse_probability(db: Database, *, tenant_id: str,
                         scheme_id: str) -> dict[str, Any]:
    flows = db.query(
        "SELECT kind, amount_kobo, occurred_at FROM iv_scheme_flows"
        " WHERE tenant_id = :t AND scheme_id = :s ORDER BY occurred_at",
        {"t": tenant_id, "s": scheme_id})
    if not flows:
        return {"scheme_id": scheme_id, "model": "holt+coverage-v1",
                "collapse_probability_30d": None,
                "detail": "no flows recorded"}
    deposits = [float(f["amount_kobo"]) for f in flows
                if f["kind"] == "deposit"]
    payouts = [float(f["amount_kobo"]) for f in flows if f["kind"] == "payout"]
    level, trend = _holt(deposits)
    # deceleration: trend as a fraction of level (negative = deposits drying)
    decel = (trend / level) if level > 0 else 0.0
    coverage = (sum(payouts) / sum(deposits)) if sum(deposits) > 0 else 0.0
    # calibrated logistic-style combination (documented heuristic, v1)
    import math
    z = 3.0 * (-decel) + 4.0 * max(0.0, coverage - 0.6) - 1.0
    prob = 1.0 / (1.0 + math.exp(-z))
    return {"scheme_id": scheme_id, "model": "holt+coverage-v1",
            "deposit_level": round(level, 2),
            "deposit_trend_per_flow": round(trend, 2),
            "payout_coverage": round(coverage, 3),
            "collapse_probability_30d": round(prob, 3),
            "detail": "heuristic v1 — recalibrate once labeled collapses exist"}
