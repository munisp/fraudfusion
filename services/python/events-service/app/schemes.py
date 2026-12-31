"""Investment-scheme early warning — the CBEX/Ponzi detector.

The Ponzi signature is mechanical, and this module computes exactly that:
payouts to early investors funded by later deposits rather than by any
underlying yield. Signals (each adds to a 0-100 risk score):

  unlicensed_operator     (+35) not in the licensed registry / not licensed
  extreme_promised_return (+25) promised return beyond lawful-yield bounds
  payout_from_deposits    (+30) cumulative payouts exceed 60% of deposits
                                while the scheme keeps paying on schedule
  deposit_acceleration    (+15) latest-period deposits > 2x the prior period

Verdicts: monitored (<40) / warning (40-69) / critical (70-89) / frozen (90+).
'Frozen' also flips the scheme status — a frozen scheme accepts no new
deposit records, so its flow history can no longer be laundered.
Every assessment is persisted as an immutable evidence record.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any

from fastapi import HTTPException

from .db import Database

EXTREME_RETURN_PCT = 30.0        # per period — far above lawful yields
PAYOUT_DEPOSIT_RATIO = 0.60
ACCELERATION_FACTOR = 2.0


def _hash(raw: str) -> str:
    return hashlib.sha256(f"ff-investor:{raw.strip().lower()}".encode()).hexdigest()


def register_scheme(db: Database, *, tenant_id: str, name: str,
                    operator_id: str | None = None,
                    promised_return_pct: float | None = None,
                    promised_period_days: int | None = None) -> dict[str, Any]:
    existing = db.query_one(
        "SELECT id, status FROM iv_schemes WHERE tenant_id = :t AND name = :n",
        {"t": tenant_id, "n": name})
    if existing:
        return {"scheme_id": existing["id"], "status": existing["status"],
                "replayed": True}
    if operator_id:
        op = db.query_one(
            "SELECT id FROM iv_operators WHERE id = :id AND tenant_id = :t",
            {"id": operator_id, "t": tenant_id})
        if not op:
            raise HTTPException(status_code=404, detail="operator not found")
    sid = f"scm_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_schemes (id, tenant_id, name, operator_id,"
        " promised_return_pct, promised_period_days)"
        " VALUES (:id, :t, :n, :o, :p, :d)",
        {"id": sid, "t": tenant_id, "n": name, "o": operator_id,
         "p": promised_return_pct, "d": promised_period_days})
    return {"scheme_id": sid, "status": "monitored", "replayed": False}


def record_flow(db: Database, *, tenant_id: str, scheme_id: str,
                investor_ref: str, kind: str,
                amount_kobo: int) -> dict[str, Any]:
    if kind not in ("deposit", "payout"):
        raise HTTPException(status_code=422, detail="kind: deposit|payout")
    if amount_kobo <= 0:
        raise HTTPException(status_code=422, detail="amount must be positive")
    scheme = db.query_one(
        "SELECT status FROM iv_schemes WHERE id = :id AND tenant_id = :t",
        {"id": scheme_id, "t": tenant_id})
    if not scheme:
        raise HTTPException(status_code=404, detail="scheme not found")
    if scheme["status"] == "frozen":
        # A frozen scheme's books are sealed — no more flows can be written
        # into a history under investigation.
        raise HTTPException(status_code=409, detail="scheme is frozen")
    fid = f"flw_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_scheme_flows (id, tenant_id, scheme_id,"
        " investor_ref_hash, kind, amount_kobo)"
        " VALUES (:id, :t, :s, :h, :k, :a)",
        {"id": fid, "t": tenant_id, "s": scheme_id, "h": _hash(investor_ref),
         "k": kind, "a": amount_kobo})
    return {"flow_id": fid, "recorded": True}


def assess_scheme(db: Database, *, tenant_id: str,
                  scheme_id: str) -> dict[str, Any]:
    scheme = db.query_one(
        "SELECT * FROM iv_schemes WHERE id = :id AND tenant_id = :t",
        {"id": scheme_id, "t": tenant_id})
    if not scheme:
        raise HTTPException(status_code=404, detail="scheme not found")

    signals: list[str] = []
    score = 0

    # Operator licensing.
    if not scheme["operator_id"]:
        signals.append("unlicensed_operator")
        score += 35
    else:
        op = db.query_one(
            "SELECT status FROM iv_operators WHERE id = :id",
            {"id": scheme["operator_id"]})
        if not op or op["status"] != "licensed":
            signals.append("unlicensed_operator")
            score += 35

    # Promised returns.
    if (scheme["promised_return_pct"] is not None
            and float(scheme["promised_return_pct"]) > EXTREME_RETURN_PCT):
        signals.append("extreme_promised_return")
        score += 25

    # Flow analysis — the Ponzi signature.
    flows = db.query_one(
        "SELECT coalesce(sum(amount_kobo) FILTER (WHERE kind = 'deposit'), 0)"
        " AS deposits,"
        " coalesce(sum(amount_kobo) FILTER (WHERE kind = 'payout'), 0)"
        " AS payouts,"
        " count(DISTINCT investor_ref_hash) FILTER (WHERE kind = 'deposit')"
        " AS investors"
        " FROM iv_scheme_flows WHERE scheme_id = :s", {"s": scheme_id})
    deposits, payouts = float(flows["deposits"]), float(flows["payouts"])
    if deposits > 0 and payouts / deposits > PAYOUT_DEPOSIT_RATIO:
        # Most money coming in is going straight back out as "returns".
        signals.append("payout_from_deposits")
        score += 30

    # Deposit acceleration: last 7 days vs the 7 before.
    accel = db.query_one(
        "SELECT coalesce(sum(amount_kobo) FILTER ("
        " WHERE occurred_at > now() - interval '7 days'), 0) AS recent,"
        " coalesce(sum(amount_kobo) FILTER ("
        " WHERE occurred_at <= now() - interval '7 days'"
        " AND occurred_at > now() - interval '14 days'), 0) AS prior"
        " FROM iv_scheme_flows WHERE scheme_id = :s AND kind = 'deposit'",
        {"s": scheme_id})
    if float(accel["prior"]) > 0 and float(accel["recent"]) > ACCELERATION_FACTOR * float(accel["prior"]):
        signals.append("deposit_acceleration")
        score += 15

    if score >= 90:
        verdict = "frozen"
    elif score >= 70:
        verdict = "critical"
    elif score >= 40:
        verdict = "warning"
    else:
        verdict = "monitored"

    aid = f"ass_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_scheme_assessments (id, tenant_id, scheme_id,"
        " risk_score, signals, verdict)"
        " VALUES (:id, :t, :s, :r, cast(:sig as jsonb), :v)",
        {"id": aid, "t": tenant_id, "s": scheme_id, "r": score,
         "sig": json.dumps(signals), "v": verdict})
    if verdict in ("critical", "frozen") and scheme["status"] != verdict:
        db.execute(
            "UPDATE iv_schemes SET status = :v WHERE id = :s"
            " AND status <> 'frozen'",
            {"v": verdict, "s": scheme_id})
    return {"assessment_id": aid, "scheme_id": scheme_id,
            "risk_score": score, "signals": signals, "verdict": verdict,
            "deposits_kobo": int(deposits), "payouts_kobo": int(payouts),
            "investors": flows["investors"]}


def public_lookup(db: Database, *, tenant_id: str,
                  name: str) -> dict[str, Any]:
    """Verify-before-you-invest: what a member of the public sees."""
    scheme = db.query_one(
        "SELECT s.status, o.status AS op_status, o.name AS operator"
        " FROM iv_schemes s LEFT JOIN iv_operators o"
        " ON o.id = s.operator_id"
        " WHERE s.tenant_id = :t AND lower(s.name) = lower(:n)",
        {"t": tenant_id, "n": name})
    if not scheme:
        return {"verdict": "not_listed",
                "detail": "no record of this scheme — absence of a record "
                          "is not an endorsement"}
    if scheme["status"] == "frozen":
        return {"verdict": "do_not_invest",
                "detail": "this scheme is frozen pending investigation"}
    if scheme["status"] in ("warning", "critical"):
        return {"verdict": "high_risk",
                "detail": f"risk level: {scheme['status']}"}
    if not scheme["operator"] or scheme["op_status"] != "licensed":
        return {"verdict": "unlicensed",
                "detail": "operator is not in the licensed registry"}
    return {"verdict": "listed", "operator": scheme["operator"]}
