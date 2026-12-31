"""School exam integrity.

Candidates are hall-admitted exactly once (the gate scanner pattern applied
to exam halls); script batches are merkle-sealed so a swapped or injected
script breaks the root; results ride the credentials vertical.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from .db import Database
from . import outbox


def _h(text: str) -> str:
    return hashlib.sha256(text.strip().lower().encode()).hexdigest()


def create_exam(db: Database, *, tenant_id: str, name: str, starts_at: str,
                capacity: int) -> dict[str, Any]:
    eid = f"exm_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO ex_exams (id, tenant_id, name, starts_at, capacity)"
        " VALUES (:id, :t, :n, :sa, :c)",
        {"id": eid, "t": tenant_id, "n": name, "sa": starts_at,
         "c": capacity})
    return {"exam_id": eid}


def register_candidate(db: Database, *, tenant_id: str, exam_id: str,
                       candidate_no: str, full_name: str,
                       phone: str | None = None) -> dict[str, Any]:
    exam = db.query_one(
        "SELECT capacity FROM ex_exams WHERE id = :id AND tenant_id = :t",
        {"id": exam_id, "t": tenant_id})
    if not exam:
        raise HTTPException(status_code=404, detail="exam not found")
    existing = db.query_one(
        "SELECT id FROM ex_candidates WHERE tenant_id = :t"
        " AND exam_id = :e AND candidate_no = :c",
        {"t": tenant_id, "e": exam_id, "c": candidate_no})
    if existing:
        return {"candidate_id": existing["id"], "replayed": True}
    n = db.query_one(
        "SELECT count(*) AS n FROM ex_candidates"
        " WHERE tenant_id = :t AND exam_id = :e",
        {"t": tenant_id, "e": exam_id})["n"]
    if n >= exam["capacity"]:
        raise HTTPException(status_code=409, detail="exam hall capacity full")
    cid = f"cnd_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO ex_candidates (id, tenant_id, exam_id, candidate_no,"
        " name_hash, phone_hash) VALUES (:id, :t, :e, :c, :nh, :ph)",
        {"id": cid, "t": tenant_id, "e": exam_id, "c": candidate_no,
         "nh": _h(full_name), "ph": _h(phone) if phone else None})
    return {"candidate_id": cid, "replayed": False}


def admit_candidate(db: Database, *, tenant_id: str, exam_id: str,
                    candidate_no: str) -> dict[str, Any]:
    """Hall admission — exactly once, like a gate scan."""
    c = db.query_one(
        "SELECT id, admitted_at FROM ex_candidates"
        " WHERE tenant_id = :t AND exam_id = :e AND candidate_no = :c",
        {"t": tenant_id, "e": exam_id, "c": candidate_no})
    if not c:
        raise HTTPException(status_code=404, detail="unknown candidate")
    if c["admitted_at"]:
        raise HTTPException(status_code=409, detail="already admitted")
    now = datetime.now(timezone.utc).isoformat()
    n = db.execute(
        "UPDATE ex_candidates SET admitted_at = :ts"
        " WHERE id = :id AND admitted_at IS NULL",
        {"ts": now, "id": c["id"]})
    if not n:
        raise HTTPException(status_code=409, detail="already admitted")
    outbox.emit(db, tenant_id=tenant_id,
                event_type="exams.candidate_admitted", entity_id=c["id"],
                payload={"exam_id": exam_id})
    return {"candidate_id": c["id"], "admitted_at": now}


def seal_script_batch(db: Database, *, tenant_id: str, exam_id: str,
                      batch_key: str,
                      script_ids: list[str]) -> dict[str, Any]:
    """Merkle-seal a batch of collected scripts. Replay returns the original
    seal; a different roster under the same key is tamper evidence."""
    existing = db.query_one(
        "SELECT script_count, merkle_root FROM ex_script_batches"
        " WHERE tenant_id = :t AND exam_id = :e AND batch_key = :k",
        {"t": tenant_id, "e": exam_id, "k": batch_key})
    leaves = [hashlib.sha256(c.encode()).digest() for c in sorted(script_ids)]
    if not leaves:
        raise HTTPException(status_code=422, detail="no scripts")
    lvl = leaves[:]
    while len(lvl) > 1:
        if len(lvl) % 2:
            lvl.append(lvl[-1])
        lvl = [hashlib.sha256(lvl[i] + lvl[i + 1]).digest()
               for i in range(0, len(lvl), 2)]
    root = lvl[0].hex()
    if existing:
        if existing["merkle_root"] != root:
            raise HTTPException(
                status_code=409,
                detail="batch key reused with a different script roster")
        return {"batch_key": batch_key, "merkle_root": root,
                "replayed": True}
    db.execute(
        "INSERT INTO ex_script_batches (id, tenant_id, exam_id, batch_key,"
        " script_ids, script_count, merkle_root)"
        " VALUES (:id, :t, :e, :k, :ids, :n, :r)",
        {"id": f"exb_{secrets.token_hex(10)}", "t": tenant_id, "e": exam_id,
         "k": batch_key, "ids": json.dumps(sorted(script_ids)),
         "n": len(script_ids), "r": root})
    outbox.emit(db, tenant_id=tenant_id, event_type="exams.scripts_sealed",
                entity_id=exam_id,
                payload={"batch_key": batch_key,
                         "script_count": len(script_ids),
                         "merkle_root": root})
    return {"batch_key": batch_key, "merkle_root": root,
            "script_count": len(script_ids), "replayed": False}
