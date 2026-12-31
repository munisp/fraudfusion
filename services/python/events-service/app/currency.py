"""Currency & tax-stamp practices applied to tickets and product units.

Borrowed from banknotes and excise tax stamps:
  * SERIALS WITH CHECK DIGITS — every ticket gets a human-readable serial
    (FF-XXXX-XXXX-XXXX-CD) with a mod-97 check digit, IBAN-style. A typo'd
    or invented serial fails arithmetic instantly, no network required.
  * DENOMINATION BINDING — signed ticket payloads carry event + price; a
    code swapped across events or re-priced fails verification, exactly as
    a banknote's denomination is part of its secured design.
  * SERIAL CONTINUITY AUDIT — mint batches must have gap-free, duplicate-
    free serial sequences; central banks audit banknote runs the same way.
  * MULTI-LAYER INSPECTION — one endpoint answers every layer an inspector
    checks: serial arithmetic, signature, live state, batch provenance —
    the UV-light-and-magnifier pass, as an API.
"""

from __future__ import annotations

import hashlib
import secrets
import string
from typing import Any

from fastapi import HTTPException

from .db import Database

_ALPHABET = string.ascii_uppercase + string.digits  # 36 symbols


def _to_digits(text: str) -> str:
    return "".join(str(_ALPHABET.index(c)) for c in text)


def human_serial() -> str:
    """Generate FF-XXXX-XXXX-XXXX-CD with a mod-97 check digit pair."""
    body = "".join(secrets.choice(_ALPHABET) for _ in range(12))
    # IBAN-style: append '00', compute 98 - (number mod 97).
    num = int(_to_digits(body) + "00")
    check = 98 - (num % 97)
    cd = f"{check:02d}"
    grouped = "-".join(body[i:i + 4] for i in range(0, 12, 4))
    return f"FF-{grouped}-{cd}"


def valid_serial(serial: str) -> bool:
    """Arithmetic verification — offline, instant, unforgeable-by-guess.
    Format: FF-XXXX-XXXX-XXXX-CD (12-char body + 2-digit mod-97 check)."""
    s = serial.strip().upper()
    if not s.startswith("FF-"):
        return False
    parts = s.split("-")
    if len(parts) != 5:
        return False
    body = "".join(parts[1:4])
    check = parts[4]
    if len(body) != 12 or len(check) != 2 or not check.isdigit():
        return False
    if any(c not in _ALPHABET for c in body):
        return False
    num = int(_to_digits(body) + "00")
    return 98 - (num % 97) == int(check)


def assign_serials(db: Database, *, tenant_id: str) -> int:
    """Backfill human serials for any ticket lacking one. Idempotent."""
    rows = db.query(
        "SELECT id FROM ev_ticket_assets"
        " WHERE tenant_id = :t AND serial_human IS NULL", {"t": tenant_id})
    for r in rows:
        serial = human_serial()
        db.execute(
            "UPDATE ev_ticket_assets SET serial_human = :s"
            " WHERE id = :id AND serial_human IS NULL",
            {"s": serial, "id": r["id"]})
    return len(rows)


def serial_continuity_audit(db: Database, *, tenant_id: str,
                            batch_key: str) -> dict[str, Any]:
    """Banknote-run audit: a batch must be duplicate-free and fully
    serialized — any gap or duplicate means the print run was tampered."""
    batch = db.query_one(
        "SELECT ticket_ids FROM ev_mint_batches"
        " WHERE tenant_id = :t AND idempotency_key = :k",
        {"t": tenant_id, "k": batch_key})
    if not batch:
        raise HTTPException(status_code=404, detail="batch not found")
    import json
    ids = json.loads(batch["ticket_ids"])
    rows = db.query(
        "SELECT id, serial_human FROM ev_ticket_assets"
        " WHERE tenant_id = :t AND id = ANY(:ids)",
        {"t": tenant_id, "ids": ids})
    serials = [r["serial_human"] for r in rows]
    valid = [s for s in serials if s and valid_serial(s)]
    return {
        "batch_key": batch_key,
        "tickets": len(ids),
        "serialized": len(serials),
        "serials_valid": len(valid),
        "duplicates": len(serials) - len(set(serials)),
        "audit_pass": len(serials) == len(ids)
        and len(valid) == len(ids) and len(serials) == len(set(serials)),
    }


def inspect_code(db: Database, *, tenant_id: str, code: str,
                 serial: str | None = None) -> dict[str, Any]:
    """Multi-layer inspection — the UV-and-magnifier pass as one call.

    Layers: serial arithmetic, Ed25519 signature, live entity state,
    batch merkle provenance. Each reported independently.
    """
    layers: dict[str, Any] = {}
    if serial:
        layers["serial_arithmetic"] = ("pass" if valid_serial(serial)
                                       else "fail")
        row = db.query_one(
            "SELECT id, state FROM ev_ticket_assets"
            " WHERE tenant_id = :t AND serial_human = :s",
            {"t": tenant_id, "s": serial.strip().upper()})
        layers["serial_registered"] = "pass" if row else "fail"
    if code:
        from . import codes as codes_mod
        try:
            v = codes_mod.verify_code(db, tenant_id=tenant_id, code=code)
            layers["signature"] = v["signature"]
            layers["state_verdict"] = v.get("verdict")
            layers["detail"] = v.get("detail")
        except HTTPException as exc:
            layers["signature"] = "fail"
            layers["detail"] = exc.detail
        # provenance: which batch does this ticket belong to?
        try:
            _, body, _ = code.split(".")
            import json
            payload = json.loads(codes_mod._b64d(body))
            if payload.get("t") == "ticket":
                batch = db.query_one(
                    "SELECT idempotency_key, merkle_root"
                    " FROM ev_mint_batches WHERE tenant_id = :t"
                    " AND cast(ticket_ids as text) LIKE :pat",
                    {"t": tenant_id, "pat": "%" + payload["id"] + "%"})
                if batch:
                    ids = json.loads(db.query_one(
                        "SELECT ticket_ids FROM ev_mint_batches"
                        " WHERE tenant_id = :t AND idempotency_key = :k",
                        {"t": tenant_id,
                         "k": batch["idempotency_key"]})["ticket_ids"])
                    leaves = [hashlib.sha256(c.encode()).digest()
                              for c in sorted(ids)]
                    lvl = leaves[:]
                    while len(lvl) > 1:
                        if len(lvl) % 2:
                            lvl.append(lvl[-1])
                        lvl = [hashlib.sha256(lvl[i] + lvl[i + 1]).digest()
                               for i in range(0, len(lvl), 2)]
                    layers["batch_provenance"] = (
                        "pass" if lvl[0].hex() == batch["merkle_root"]
                        else "fail")
        except Exception:
            layers["batch_provenance"] = "unavailable"
    overall = "genuine" if layers and all(
        v in ("pass", "valid", "admit", "genuine")
        for k, v in layers.items() if k != "detail") else "suspect"
    return {"inspection": layers, "overall": overall}
