"""External notarization of the audit hash chain (Round 34, R10).

Why: the backoffice audit ledger is a tamper-evident hash chain, but a chain
verified only against itself can be rewritten wholesale by anyone with
database write access (re-hash every row from the tamper point forward).
Anchoring the current chain head to an external, append-only ledger bounds
that rewrite window to the time since the last anchor — the classic
OpenTimestamps / block-notarization pattern.

Design:

  * ``compute_chain_head`` reads the latest entry per tenant — the value
    that gets notarized.
  * ``NotarizationAdapter`` is the pluggable external-ledger interface.
    ``OpenTimestampsAdapter`` submits the digest to an OTS calendar server
    (env OTS_CALENDAR_URL). The adapter is fail-closed honest: with no
    calendar configured it reports ``unavailable`` with the reason — it
    never fabricates an anchor.
  * ``notarize`` always records the attempt in ``audit_chain_anchors``;
    with no external ledger configured the anchor is recorded as
    ``ledger='internal'`` (database-only — still useful as a daily snapshot
    marker, but the row says exactly what it is).
  * ``verify_latest_anchor`` recomputes the current head and compares it
    with the newest anchor — ``match`` / ``diverged`` / ``unanchored``.

Endpoints (ops role required):

    POST /api/v1/audit/notarize      — anchor the current chain head
    GET  /api/v1/audit/anchors       — anchor history
    GET  /api/v1/audit/anchors/verify — recompute + compare with latest
"""

from __future__ import annotations

import os
from typing import Any, Protocol

import httpx

from app.db import Database

CALENDAR_ENV = "OTS_CALENDAR_URL"


class AnchorUnavailable(Exception):
    """External ledger not configured/unreachable — honest, never faked."""


class NotarizationAdapter(Protocol):
    ledger: str

    def anchor(self, digest: str) -> str:
        """Submit a hex digest; return the external reference."""
        ...


class OpenTimestampsAdapter:
    """OpenTimestamps calendar server (anchors digests into Bitcoin)."""

    ledger = "opentimestamps"

    def __init__(self, calendar_url: str | None = None,
                 transport: httpx.BaseTransport | None = None):
        self._url = (calendar_url
                     or os.environ.get(CALENDAR_ENV, "")).rstrip("/")
        self._transport = transport

    def anchor(self, digest: str) -> str:
        if not self._url:
            raise AnchorUnavailable(
                f"no OpenTimestamps calendar configured ({CALENDAR_ENV} unset)")
        try:
            with httpx.Client(transport=self._transport, timeout=15.0) as cli:
                resp = cli.post(f"{self._url}/digest",
                                content=bytes.fromhex(digest),
                                headers={"Content-Type":
                                         "application/octet-stream"})
        except httpx.HTTPError as exc:
            raise AnchorUnavailable(f"calendar unreachable: {exc}") from exc
        if resp.status_code != 200:
            raise AnchorUnavailable(
                f"calendar rejected digest (HTTP {resp.status_code})")
        # OTS returns a serialized receipt; its hex is the anchor reference.
        return resp.content.hex()


def compute_chain_head(db: Database, tenant_id: str = "default"
                       ) -> dict[str, Any]:
    """Latest chain entry — the value that gets notarized."""
    row = db.query_one(
        "SELECT entry_hash, id FROM backoffice_audit_ledger"
        " WHERE tenant_id = :t ORDER BY id DESC LIMIT 1",
        {"t": tenant_id})
    if row is None:
        return {"chain_head": None, "entry_count": 0}
    count = db.query_one(
        "SELECT COUNT(*) AS n FROM backoffice_audit_ledger"
        " WHERE tenant_id = :t", {"t": tenant_id})
    return {"chain_head": row["entry_hash"],
            "entry_count": int(count["n"])}


def notarize(db: Database, tenant_id: str, anchored_by: str,
             adapter: NotarizationAdapter | None = None) -> dict[str, Any]:
    """Anchor the current head. Records the attempt either way; the row's
    `ledger` column says exactly what kind of anchor it is."""
    head = compute_chain_head(db, tenant_id)
    if head["chain_head"] is None:
        return {"status": "unavailable", "reason": "audit chain is empty",
                "tenant_id": tenant_id}
    if adapter is None:
        adapter = OpenTimestampsAdapter()
    try:
        ref = adapter.anchor(head["chain_head"])
        ledger = adapter.ledger
        anchor_status = "anchored"
    except AnchorUnavailable as exc:
        ref = f"internal-only: {exc}"
        ledger = "internal"
        anchor_status = "recorded_internal"
    db.execute(
        "INSERT INTO audit_chain_anchors (tenant_id, chain_head, entry_count,"
        " ledger, anchor_ref, anchored_by) VALUES"
        " (:t, :h, :n, :l, :r, :by)",
        {"t": tenant_id, "h": head["chain_head"], "n": head["entry_count"],
         "l": ledger, "r": ref, "by": anchored_by})
    return {"status": anchor_status, "tenant_id": tenant_id,
            "chain_head": head["chain_head"],
            "entry_count": head["entry_count"],
            "ledger": ledger, "anchor_ref": ref}


def list_anchors(db: Database, tenant_id: str) -> list[dict[str, Any]]:
    rows = db.query(
        "SELECT id, chain_head, entry_count, ledger, anchor_ref,"
        " anchored_by, anchored_at FROM audit_chain_anchors"
        " WHERE tenant_id = :t ORDER BY id DESC", {"t": tenant_id})
    return [{**r, "anchored_at": str(r["anchored_at"])} for r in rows]


def verify_latest_anchor(db: Database, tenant_id: str) -> dict[str, Any]:
    """Recompute the head and compare with the newest anchor."""
    head = compute_chain_head(db, tenant_id)
    latest = db.query_one(
        "SELECT chain_head, entry_count, ledger, anchored_at"
        " FROM audit_chain_anchors WHERE tenant_id = :t"
        " ORDER BY id DESC LIMIT 1", {"t": tenant_id})
    if latest is None:
        return {"status": "unanchored", "tenant_id": tenant_id,
                "current_head": head["chain_head"]}
    if head["chain_head"] is None:
        return {"status": "diverged", "tenant_id": tenant_id,
                "reason": "chain is empty but an anchor exists",
                "anchored_head": latest["chain_head"]}
    match = head["chain_head"] == latest["chain_head"]
    return {
        "status": "match" if match else "diverged",
        "tenant_id": tenant_id,
        "current_head": head["chain_head"],
        "anchored_head": latest["chain_head"],
        "ledger": latest["ledger"],
        "anchored_at": str(latest["anchored_at"]),
        "entries_since_anchor":
            (head["entry_count"] or 0) - int(latest["entry_count"]),
    }
