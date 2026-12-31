"""Bulk CSV importers — batch onboarding for payroll, aid and scheme flows.

Every import is a batch: one idempotency key, per-row validation, per-row
outcome (imported / skipped_duplicate / rejected with reason). Replaying
the same batch key returns the stored summary — a re-upload never double-
imports. Rows that violate an invariant (second salary, wrong wallet,
unknown scheme) are rejected with the control's own reason, not silently
dropped.

CSV contracts (header row required, exact column names):
  persons:      person_ref,identity_raw,full_name
  employments:  identity_raw,agency,role,salary_account_raw,monthly_kobo
  beneficiaries: identity_raw,full_name,program,wallet_ref
  scheme_flows: scheme_name,investor_ref,kind,amount_kobo
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import secrets
from typing import Any

from fastapi import HTTPException

from .db import Database
from . import aid as aid_mod
from . import payroll as payroll_mod
from . import schemes as schemes_mod

_BATCH_COLS = {
    "persons": ("person_ref", "identity_raw", "full_name"),
    "employments": ("identity_raw", "agency", "role", "salary_account_raw",
                    "monthly_kobo"),
    "beneficiaries": ("identity_raw", "full_name", "program", "wallet_ref"),
    "scheme_flows": ("scheme_name", "investor_ref", "kind", "amount_kobo"),
}
MAX_ROWS = 50_000


def _parse(csv_text: str, kind: str) -> list[dict[str, str]]:
    reader = csv.DictReader(io.StringIO(csv_text))
    missing = [c for c in _BATCH_COLS[kind]
               if c not in (reader.fieldnames or [])]
    if missing:
        raise HTTPException(
            status_code=422,
            detail=f"missing columns: {', '.join(missing)} — "
                   f"required: {', '.join(_BATCH_COLS[kind])}")
    rows = [{(k or "").strip(): (v or "").strip()
             for k, v in r.items()} for r in reader]
    if not rows:
        raise HTTPException(status_code=422, detail="no data rows")
    if len(rows) > MAX_ROWS:
        raise HTTPException(status_code=422,
                            detail=f"batch too large (max {MAX_ROWS} rows)")
    return rows


def _batch_key(tenant_id: str, kind: str, key: str) -> str:
    return hashlib.sha256(f"import:{tenant_id}:{kind}:{key}".encode()).hexdigest()


def import_csv(db: Database, *, tenant_id: str, kind: str, csv_text: str,
               idempotency_key: str) -> dict[str, Any]:
    if kind not in _BATCH_COLS:
        raise HTTPException(status_code=422,
                            detail=f"kind must be one of {sorted(_BATCH_COLS)}")
    replay = db.query_one(
        "SELECT detail FROM iv_network_alerts"
        " WHERE tenant_id = :t AND kind = 'import_batch'"
        " AND entity_key = :k",
        {"t": tenant_id, "k": _batch_key(tenant_id, kind, idempotency_key)})
    if replay:
        out = dict(replay["detail"])
        out["replayed"] = True
        return out

    rows = _parse(csv_text, kind)
    results: list[dict[str, Any]] = []
    counts = {"imported": 0, "skipped_duplicate": 0, "rejected": 0}

    def record(i: int, outcome: str, detail: str = "") -> None:
        counts[outcome] += 1
        if outcome != "imported" or detail:
            results.append({"row": i + 2, "outcome": outcome,
                            "detail": detail})

    for i, r in enumerate(rows):
        try:
            if kind == "persons":
                out = payroll_mod.register_person(
                    db, tenant_id=tenant_id, person_ref=r["person_ref"],
                    identity_raw=r["identity_raw"], full_name=r["full_name"])
                record(i, "skipped_duplicate" if out["duplicate_identity"]
                       else "imported")
            elif kind == "employments":
                person = db.query_one(
                    "SELECT id FROM iv_payroll_persons WHERE tenant_id = :t"
                    " AND identity_hash = :h",
                    {"t": tenant_id,
                     "h": payroll_mod.hash_identity(r["identity_raw"])})
                if not person:
                    record(i, "rejected", "person not registered")
                    continue
                payroll_mod.add_employment(
                    db, tenant_id=tenant_id, person_id=person["id"],
                    agency=r["agency"], role=r["role"],
                    salary_account_raw=r["salary_account_raw"],
                    monthly_kobo=int(r["monthly_kobo"]))
                record(i, "imported")
            elif kind == "beneficiaries":
                out = aid_mod.register_beneficiary(
                    db, tenant_id=tenant_id, identity_raw=r["identity_raw"],
                    full_name=r["full_name"], program=r["program"],
                    wallet_ref=r["wallet_ref"])
                record(i, "skipped_duplicate" if out["duplicate_identity"]
                       else "imported")
            else:  # scheme_flows
                scheme = db.query_one(
                    "SELECT id FROM iv_schemes WHERE tenant_id = :t"
                    " AND name = :n",
                    {"t": tenant_id, "n": r["scheme_name"]})
                if not scheme:
                    record(i, "rejected", "scheme not registered")
                    continue
                schemes_mod.record_flow(
                    db, tenant_id=tenant_id, scheme_id=scheme["id"],
                    investor_ref=r["investor_ref"], kind=r["kind"],
                    amount_kobo=int(r["amount_kobo"]))
                record(i, "imported")
        except HTTPException as exc:
            record(i, "rejected", str(exc.detail))
        except (ValueError, KeyError) as exc:
            record(i, "rejected", f"bad value: {exc}")

    summary = {"batch": kind, "rows": len(rows), **counts,
               "issues": results[:500], "replayed": False}
    # Persisted once (UNIQUE tenant+kind+entity) — replay returns this.
    db.execute(
        "INSERT INTO iv_network_alerts (id, tenant_id, kind, entity_key,"
        " detail, status) VALUES (:id, :t, 'import_batch', :k,"
        " cast(:d as jsonb), 'resolved')"
        " ON CONFLICT (tenant_id, kind, entity_key) DO NOTHING",
        {"id": f"imp_{secrets.token_hex(10)}", "t": tenant_id,
         "k": _batch_key(tenant_id, kind, idempotency_key),
         "d": json.dumps(summary)})
    return summary
