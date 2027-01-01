"""Public transparency metrics (Round 64).

Trust through radical visibility: the dashboard never estimates — every
number is a counter bumped by the code path that did the work, or a live
count from the operational tables. Anyone can recompute them.
"""

from __future__ import annotations

from typing import Any

from .db import Database


def bump(db: Database, *, tenant_id: str, metric: str, n: int = 1) -> None:
    """Increment a public metric counter. Cheap; called inline by public
    verification paths."""
    db.execute(
        "INSERT INTO ff_metrics (tenant_id, metric, n) VALUES (:t, :m, :n)"
        " ON CONFLICT (tenant_id, metric) DO UPDATE"
        " SET n = ff_metrics.n + :n",
        {"t": tenant_id, "m": metric, "n": n})


def counters(db: Database, *, tenant_id: str) -> dict[str, int]:
    rows = db.query(
        "SELECT metric, n FROM ff_metrics WHERE tenant_id = :t",
        {"t": tenant_id})
    return {r["metric"]: int(r["n"]) for r in rows}


def dashboard(db: Database, *, tenant_id: str) -> dict[str, Any]:
    """The public transparency dashboard. Numbers a market can verify:
    verifications served, frauds blocked at the point of risk, money
    protected in escrow, merchants in good standing."""
    c = counters(db, tenant_id=tenant_id)
    esc = db.query_one(
        "SELECT count(*) FILTER (WHERE state = 'funded') AS funded,"
        " count(*) FILTER (WHERE state = 'released') AS released,"
        " coalesce(sum(amount_kobo) FILTER (WHERE state = 'funded'), 0)"
        "   AS protected_kobo"
        " FROM ev_escrows WHERE tenant_id = :t", {"t": tenant_id})
    merchants = db.query_one(
        "SELECT count(*) FILTER (WHERE status = 'active') AS active,"
        " count(*) FILTER (WHERE status = 'suspended') AS suspended"
        " FROM ev_merchants WHERE tenant_id = :t", {"t": tenant_id})
    swaps = db.query_one(
        "SELECT count(*) AS reports,"
        " count(DISTINCT reporter_fp) AS reporters"
        " FROM ev_swap_reports WHERE tenant_id = :t", {"t": tenant_id})
    agents = db.query_one(
        "SELECT count(*) AS n FROM ev_trust_agents"
        " WHERE tenant_id = :t AND status = 'active'", {"t": tenant_id})
    return {
        "tenant_id": tenant_id,
        "verifications_served": c.get("verify.served", 0),
        "verdicts_genuine": c.get("verify.genuine", 0),
        "frauds_blocked": c.get("verify.rejected", 0)
                          + c.get("pay.rejected", 0),
        "ussd_verifications": c.get("ussd.served", 0),
        "escrows": {"funded": int(esc["funded"]),
                    "released": int(esc["released"]),
                    "value_protected_kobo": int(esc["protected_kobo"])},
        "merchants": {"active": int(merchants["active"]),
                      "suspended": int(merchants["suspended"])},
        "swap_reports": {"total": int(swaps["reports"]),
                         "distinct_reporters": int(swaps["reporters"])},
        "trust_agents_active": int(agents["n"]),
        "methodology": "live counts from operational tables + counters"
                       " bumped by the code paths that did the work;"
                       " no estimates",
    }
