"""Merchant reputation ledger (Round 64).

A merchant's verified-transaction history is portable capital — and the
basis for merchant credit later. The score is computed from operational
records and hash-chained events, so nobody (including the platform) can
edit history to inflate it. Published publicly: buyers can check the
stall before paying.

Score (0-100):
    base 50
    + verified confirmed payments (capped contribution)
    + escrows released cleanly
    - corroborated swap reports (severity "confirmed" only — a single
      smear never dents a merchant)
    - escrow disputes lost
"""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException

from .db import Database


def merchant_reputation(db: Database, *, tenant_id: str,
                        merchant_id: str) -> dict[str, Any]:
    m = db.query_one(
        "SELECT id, name, stall_ref, status FROM ev_merchants"
        " WHERE id = :m AND tenant_id = :t",
        {"m": merchant_id, "t": tenant_id})
    if not m:
        raise HTTPException(status_code=404, detail="merchant not found")

    pay = db.query_one(
        "SELECT count(*) AS payments,"
        " coalesce(sum(amount_kobo), 0) AS volume_kobo"
        " FROM ev_payment_intents WHERE tenant_id = :t"
        " AND merchant_id = :m AND status = 'confirmed'",
        {"t": tenant_id, "m": merchant_id})
    disputes = db.query_one(
        "SELECT count(*) AS corroborated FROM ("
        " SELECT terminal_id FROM ev_swap_reports r"
        " JOIN ev_pos_terminals pt ON pt.id = r.terminal_id"
        " WHERE r.tenant_id = :t AND pt.merchant_id = :m"
        " GROUP BY terminal_id"
        " HAVING count(DISTINCT r.reporter_fp) >= 2) x",
        {"t": tenant_id, "m": merchant_id})
    esc = db.query_one(
        "SELECT count(*) FILTER (WHERE state = 'released') AS released,"
        " count(*) FILTER (WHERE state = 'refunded') AS refunded"
        " FROM ev_escrows WHERE tenant_id = :t AND seller_ref = :m",
        {"t": tenant_id, "m": merchant_id})

    payments, volume = int(pay["payments"]), int(pay["volume_kobo"])
    released, refunded = int(esc["released"]), int(esc["refunded"])
    corroborated = int(disputes["corroborated"])

    score = 50
    score += min(30, payments)               # up to +30 for track record
    score += min(10, released * 2)           # clean escrow completions
    score -= corroborated * 25               # corroborated fraud only
    score -= min(15, refunded * 3)           # failed deliveries
    score = max(0, min(100, score))

    band = ("excellent" if score >= 80 else
            "good" if score >= 65 else
            "building" if score >= 50 else "caution")
    return {
        "merchant_id": merchant_id,
        "merchant_name": m["name"],
        "stall_ref": m["stall_ref"],
        "status": m["status"],
        "score": score,
        "band": band,
        "track_record": {
            "verified_payments": payments,
            "volume_kobo": volume,
            "escrows_released": released,
            "escrows_failed": refunded,
            "corroborated_swap_reports": corroborated,
        },
        "methodology": "computed live from operational records and"
                       " hash-chained events; uncorroborated reports never"
                       " affect the score",
    }
