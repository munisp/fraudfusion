"""External registry adapters — NIN/BVN, NAICOM, SEC, land authorities,
exam bodies. Fail-closed by design:

  * no configured source            -> verdict 'unavailable' (never a pass)
  * source unreachable / bad status -> verdict 'unavailable'
  * registry says no                -> verdict 'rejected'
  * registry confirms               -> verdict 'confirmed'

Every check is persisted with a hash of the raw response — the evidence
trail an investigation or insurer later relies on. Subjects are hashed;
raw identity numbers never touch the database.
"""

from __future__ import annotations

import hashlib
import json
import secrets
import urllib.error
import urllib.request
from typing import Any

from fastapi import HTTPException

from .db import Database

_SOURCE_KINDS = ("nin_bvn", "naicom", "sec", "land_authority", "exam_body")
_TIMEOUT = 8  # seconds — registries are slow; callers must not hang


def register_source(db: Database, *, tenant_id: str, kind: str, name: str,
                    base_url: str) -> dict[str, Any]:
    if kind not in _SOURCE_KINDS:
        raise HTTPException(status_code=422, detail="invalid source kind")
    if not base_url.startswith(("https://", "http://")):
        raise HTTPException(status_code=422, detail="base_url must be http(s)")
    existing = db.query_one(
        "SELECT id, status FROM iv_integration_sources"
        " WHERE tenant_id = :t AND kind = :k", {"t": tenant_id, "k": kind})
    if existing:
        return {"source_id": existing["id"], "status": existing["status"],
                "replayed": True}
    sid = f"src_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_integration_sources (id, tenant_id, kind, name,"
        " base_url) VALUES (:id, :t, :k, :n, :u)",
        {"id": sid, "t": tenant_id, "k": kind, "n": name, "u": base_url})
    return {"source_id": sid, "status": "active", "replayed": False}


def _subject_hash(subject: str) -> str:
    return hashlib.sha256(
        f"ff-subject:{subject.strip().lower()}".encode()).hexdigest()


def check_registry(db: Database, *, tenant_id: str, kind: str,
                   subject: str) -> dict[str, Any]:
    """Query the configured external registry for a subject. Fail-closed."""
    src = db.query_one(
        "SELECT id, base_url, status FROM iv_integration_sources"
        " WHERE tenant_id = :t AND kind = :k", {"t": tenant_id, "k": kind})
    shash = _subject_hash(subject)
    if not src or src["status"] != "active":
        return _persist(db, tenant_id, src["id"] if src else None, shash,
                        "unavailable",
                        "no active source configured for this registry kind")

    url = f"{src['base_url'].rstrip('/')}/verify/{shash}"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
            raw = resp.read().decode("utf-8", "replace")
            code = resp.status
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return _persist(db, tenant_id, src["id"], shash, "unavailable",
                        f"registry unreachable: {type(exc).__name__}")

    rhash = hashlib.sha256(raw.encode()).hexdigest()
    if code != 200:
        return _persist(db, tenant_id, src["id"], shash, "unavailable",
                        f"registry returned HTTP {code}",
                        response_hash=rhash)
    try:
        body = json.loads(raw)
    except json.JSONDecodeError:
        return _persist(db, tenant_id, src["id"], shash, "unavailable",
                        "registry returned non-JSON", response_hash=rhash)
    verdict = "confirmed" if body.get("verified") is True else "rejected"
    return _persist(db, tenant_id, src["id"], shash, verdict,
                    str(body.get("detail", ""))[:500], response_hash=rhash)


def _persist(db: Database, tenant_id: str, source_id: str | None,
             subject_hash: str, verdict: str, detail: str,
             response_hash: str | None = None) -> dict[str, Any]:
    vid = f"ver_{secrets.token_hex(12)}"
    if source_id is not None:
        db.execute(
            "INSERT INTO iv_integration_verdicts (id, tenant_id, source_id,"
            " subject_hash, verdict, response_hash, detail)"
            " VALUES (:id, :t, :s, :h, :v, :r, :d)",
            {"id": vid, "t": tenant_id, "s": source_id, "h": subject_hash,
             "v": verdict, "r": response_hash, "d": detail})
    return {"verdict_id": vid, "verdict": verdict, "detail": detail,
            "subject_hash": subject_hash}


def verdict_history(db: Database, *, tenant_id: str,
                    subject: str) -> dict[str, Any]:
    rows = db.query(
        "SELECT verdict, detail, fetched_at FROM iv_integration_verdicts"
        " WHERE tenant_id = :t AND subject_hash = :h"
        " ORDER BY fetched_at DESC",
        {"t": tenant_id, "h": _subject_hash(subject)})
    for r in rows:
        r["fetched_at"] = str(r["fetched_at"])
    return {"checks": rows, "count": len(rows)}
