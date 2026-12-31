"""Unit-level product authentication, inventory counts, and insurance
evidence bundles.

Product authentication: every physical unit gets a unique code minted from
its lot. Consumer verification increments a counter — a code verified many
times from many places is a cloned-code signal (the counterfeit indicator).
Unknown codes are counterfeit-positive. Verification works against isolated
lots too — it reports the stop-sale status, which is the point.

Insurance bundles: one immutable, hash-stamped JSON evidence pack per fraud
case — ready for a claims system (e.g. NextGen) to ingest.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from typing import Any

from fastapi import HTTPException

from .db import Database


# --------------------------------------------- product authentication ----

def mint_unit_codes(db: Database, *, tenant_id: str, lot_id: str,
                    count: int) -> dict[str, Any]:
    """Mint unique unit codes for a lot. Count must not exceed the lot's
    remaining un-coded units (received minus already coded)."""
    lot = db.query_one(
        "SELECT * FROM ev_lots WHERE id = :id AND tenant_id = :t",
        {"id": lot_id, "t": tenant_id})
    if not lot:
        raise HTTPException(status_code=404, detail="lot not found")
    coded = db.query_one(
        "SELECT count(*) AS n FROM ev_lot_units WHERE lot_id = :l"
        " AND tenant_id = :t", {"l": lot_id, "t": tenant_id})["n"]
    if coded + count > lot["qty_received"]:
        raise HTTPException(status_code=409,
                            detail=f"lot has {lot['qty_received']} units, "
                                   f"{coded} already coded")
    ids = []
    for _ in range(count):
        uid = f"unt_{secrets.token_hex(12)}"
        code = secrets.token_urlsafe(12)
        db.execute(
            "INSERT INTO ev_lot_units (id, tenant_id, lot_id, unit_code)"
            " VALUES (:id, :t, :l, :c)",
            {"id": uid, "t": tenant_id, "l": lot_id, "c": code})
        ids.append(code)
    return {"minted": count, "unit_codes": ids}


def verify_unit(db: Database, *, tenant_id: str, unit_code: str) -> dict[str, Any]:
    """Consumer-facing verify. Honest three-way answer: genuine (coded,
    active lot, first scans), suspicious (cloned-code signal: verified many
    times), or not_our_product (unknown code). Isolated/recalled lots report
    stop-sale loudly."""
    unit = db.query_one(
        "SELECT u.*, l.status AS lot_status, l.product, l.lot_code"
        " FROM ev_lot_units u JOIN ev_lots l ON l.id = u.lot_id"
        " WHERE u.tenant_id = :t AND u.unit_code = :c",
        {"t": tenant_id, "c": unit_code})
    if not unit:
        return {"verdict": "not_our_product",
                "detail": "this code was never issued — do not consume; "
                          "report the seller"}
    n = db.execute(
        "UPDATE ev_lot_units SET verify_count = verify_count + 1,"
        " first_verified_at = coalesce(first_verified_at, now()),"
        " last_verified_at = now() WHERE id = :id",
        {"id": unit["id"]})
    count = unit["verify_count"] + 1
    if unit["lot_status"] != "active":
        verdict = "stop_sale"
        detail = (f"lot {unit['lot_code']} is {unit['lot_status']} — "
                  "do not consume; the seller was told to withdraw it")
    elif count > 3:
        verdict = "suspicious"
        detail = ("this code has been verified many times — possible "
                  "cloned/packaging-reuse; treat as suspect")
    else:
        verdict = "genuine"
        detail = f"{unit['product']}, lot {unit['lot_code']}"
    return {"verdict": verdict, "detail": detail, "verify_count": count,
            "lot_status": unit["lot_status"]}


# ------------------------------------------------------- inventory counts ----

def record_count(db: Database, *, tenant_id: str, lot_id: str,
                 counted_qty: int, counted_by: str) -> dict[str, Any]:
    """Physical count vs system expectation. Variance (negative = shrinkage)
    is the investigation trigger — the wristband-diversation pattern."""
    lot = db.query_one(
        "SELECT * FROM ev_lots WHERE id = :id AND tenant_id = :t",
        {"id": lot_id, "t": tenant_id})
    if not lot:
        raise HTTPException(status_code=404, detail="lot not found")
    if counted_qty < 0:
        raise HTTPException(status_code=422, detail="count must be >= 0")
    expected = (lot["qty_received"] - lot["qty_sold"]
                - lot["qty_returned"] - lot["qty_isolated"])
    cid = f"cnt_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO ev_inventory_counts (id, tenant_id, lot_id, counted_qty,"
        " expected_qty, variance, counted_by)"
        " VALUES (:id, :t, :l, :c, :e, :v, :b)",
        {"id": cid, "t": tenant_id, "l": lot_id, "c": counted_qty,
         "e": expected, "v": counted_qty - expected, "b": counted_by})
    variance = counted_qty - expected
    return {"count_id": cid, "expected_qty": expected,
            "counted_qty": counted_qty, "variance": variance,
            "investigate": variance != 0}


# --------------------------------------------------- evidence bundles ----

def compile_evidence_bundle(db: Database, *, tenant_id: str, case_ref: str,
                            compiled_by: str) -> dict[str, Any]:
    """Compile the full evidentiary record for a fraud case into one
    immutable, hash-stamped bundle. Gathers: anomalies, refunds, scans,
    payable history, whistleblower corroboration status — everything the
    platform already records, canonicalized for a claims system."""
    existing = db.query_one(
        "SELECT id, bundle_hash FROM ev_evidence_bundles"
        " WHERE tenant_id = :t AND case_ref = :c",
        {"t": tenant_id, "c": case_ref})
    if existing:
        return {"bundle_id": existing["id"], "bundle_hash": existing["bundle_hash"],
                "replayed": True}

    anomalies = db.query(
        "SELECT id, type, event_id, ticket_id, gate_id, staff_id, detail,"
        " status, created_at FROM ev_recon_anomalies WHERE tenant_id = :t"
        " ORDER BY created_at", {"t": tenant_id})
    refunds = db.query(
        "SELECT id, ticket_id, amount_kobo, state, requested_by, decided_by,"
        " created_at FROM ev_refunds WHERE tenant_id = :t"
        " ORDER BY created_at", {"t": tenant_id})
    scans = db.query(
        "SELECT id, event_id, ticket_id, gate_id, staff_id, scan_type, lane,"
        " scanned_at FROM ev_gate_scans WHERE tenant_id = :t"
        " ORDER BY scanned_at", {"t": tenant_id})
    payables = db.query(
        "SELECT id, vendor_id, invoice_ref, amount_kobo, state, submitted_by,"
        " approved_by, created_at FROM ev_vendor_payables WHERE tenant_id = :t"
        " ORDER BY created_at", {"t": tenant_id})
    tips = db.query(
        "SELECT id, category, subject_area, status, created_at"
        " FROM ev_whistleblower_tips WHERE tenant_id = :t",
        {"t": tenant_id})

    bundle = {
        "schema": "fraudfusion.evidence_bundle/v1",
        "case_ref": case_ref,
        "tenant_id": tenant_id,
        "compiled_by": compiled_by,
        "counts": {"anomalies": len(anomalies), "refunds": len(refunds),
                   "gate_scans": len(scans), "payables": len(payables),
                   "related_tips": len(tips)},
        "anomalies": anomalies, "refunds": refunds, "gate_scans": scans,
        "payables": payables, "related_tips": tips,
    }
    canonical = json.dumps(bundle, sort_keys=True, separators=(",", ":"),
                           default=str)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    bid = f"evb_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO ev_evidence_bundles (id, tenant_id, case_ref,"
        " bundle_json, bundle_hash, compiled_by)"
        " VALUES (:id, :t, :c, :j, :h, :b)",
        {"id": bid, "t": tenant_id, "c": case_ref, "j": canonical,
         "h": digest, "b": compiled_by})
    return {"bundle_id": bid, "bundle_hash": digest, "replayed": False,
            "counts": bundle["counts"]}


def get_evidence_bundle(db: Database, *, tenant_id: str,
                        bundle_id: str) -> dict[str, Any]:
    row = db.query_one(
        "SELECT * FROM ev_evidence_bundles WHERE id = :id AND tenant_id = :t",
        {"id": bundle_id, "t": tenant_id})
    if not row:
        raise HTTPException(status_code=404, detail="bundle not found")
    # Verify integrity on every read — the hash is the tamper evidence.
    actual = hashlib.sha256(row["bundle_json"].encode("utf-8")).hexdigest()
    return {"bundle_id": row["id"], "case_ref": row["case_ref"],
            "bundle": json.loads(row["bundle_json"]),
            "bundle_hash": row["bundle_hash"],
            "integrity_ok": actual == row["bundle_hash"]}
