"""Procurement integrity — tenders, bids, collusion evidence, milestones.

Controls:
  * one bid per bidder per tender (no shadow bidding by the same entity)
  * awards are guarded transitions on an open tender
  * every award carries machine-computed collusion evidence:
      - shared beneficial owners between bidders
      - mirrored pricing (bids within 1% of each other)
      - rotating winners (same small set of bidders alternating wins)
  * milestone disbursement requires a completion evidence hash and can
    never exceed the awarded amount in aggregate
"""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import HTTPException

from .db import Database


def register_bidder(db: Database, *, tenant_id: str, name: str,
                    beneficial_owners: str = "") -> dict[str, Any]:
    existing = db.query_one(
        "SELECT id FROM iv_bidders WHERE tenant_id = :t AND name = :n",
        {"t": tenant_id, "n": name})
    if existing:
        return {"bidder_id": existing["id"], "replayed": True}
    bid = f"bdr_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_bidders (id, tenant_id, name, beneficial_owners)"
        " VALUES (:id, :t, :n, :o)",
        {"id": bid, "t": tenant_id, "n": name, "o": beneficial_owners})
    return {"bidder_id": bid, "replayed": False}


def create_tender(db: Database, *, tenant_id: str, ref: str, title: str,
                  budget_kobo: int) -> dict[str, Any]:
    if budget_kobo <= 0:
        raise HTTPException(status_code=422, detail="budget must be positive")
    existing = db.query_one(
        "SELECT id, status FROM iv_tenders WHERE tenant_id = :t AND ref = :r",
        {"t": tenant_id, "r": ref})
    if existing:
        return {"tender_id": existing["id"], "status": existing["status"],
                "replayed": True}
    tid = f"tnd_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_tenders (id, tenant_id, ref, title, budget_kobo)"
        " VALUES (:id, :t, :r, :ti, :b)",
        {"id": tid, "t": tenant_id, "r": ref, "ti": title, "b": budget_kobo})
    return {"tender_id": tid, "status": "open", "replayed": False}


def submit_bid(db: Database, *, tenant_id: str, tender_id: str,
               bidder_id: str, amount_kobo: int) -> dict[str, Any]:
    if amount_kobo <= 0:
        raise HTTPException(status_code=422, detail="bid must be positive")
    tender = db.query_one(
        "SELECT status, budget_kobo FROM iv_tenders"
        " WHERE id = :id AND tenant_id = :t",
        {"id": tender_id, "t": tenant_id})
    if not tender:
        raise HTTPException(status_code=404, detail="tender not found")
    if tender["status"] != "open":
        raise HTTPException(status_code=409,
                            detail=f"tender is '{tender['status']}'")
    if amount_kobo > tender["budget_kobo"]:
        raise HTTPException(status_code=422,
                            detail="bid exceeds published budget")
    existing = db.query_one(
        "SELECT id FROM iv_bids WHERE tender_id = :t AND bidder_id = :b",
        {"t": tender_id, "b": bidder_id})
    if existing:
        return {"bid_id": existing["id"], "replayed": True}
    bid = f"bid_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_bids (id, tenant_id, tender_id, bidder_id,"
        " amount_kobo) VALUES (:id, :tn, :t, :b, :a)",
        {"id": bid, "tn": tenant_id, "t": tender_id, "b": bidder_id,
         "a": amount_kobo})
    return {"bid_id": bid, "replayed": False}


def _owners(raw: str) -> set[str]:
    return {o.strip().lower() for o in raw.split(",") if o.strip()}


def collusion_evidence(db: Database, *, tenant_id: str, tender_id: str,
                       bidder_id: str) -> list[str]:
    """Machine-computed red flags attached to every award decision."""
    flags: list[str] = []
    winner = db.query_one(
        "SELECT beneficial_owners FROM iv_bidders"
        " WHERE id = :b AND tenant_id = :t", {"b": bidder_id, "t": tenant_id})
    winner_owners = _owners(winner["beneficial_owners"]) if winner else set()

    rivals = db.query(
        "SELECT b.amount_kobo, d.beneficial_owners FROM iv_bids b"
        " JOIN iv_bidders d ON d.id = b.bidder_id"
        " WHERE b.tender_id = :t AND b.bidder_id <> :w",
        {"t": tender_id, "w": bidder_id})
    mine = db.query_one(
        "SELECT amount_kobo FROM iv_bids WHERE tender_id = :t"
        " AND bidder_id = :w", {"t": tender_id, "w": bidder_id})
    for r in rivals:
        if winner_owners and winner_owners & _owners(r["beneficial_owners"]):
            flags.append("shared_beneficial_owner")
            break
    if mine:
        for r in rivals:
            if abs(r["amount_kobo"] - mine["amount_kobo"]) <= max(
                    1, mine["amount_kobo"] // 100):
                flags.append("mirrored_pricing")
                break

    # Rotating winners: this bidder won recently and the same rival set
    # keeps appearing — bid-rotation cartel pattern.
    wins = db.query_one(
        "SELECT count(*) AS n FROM iv_tenders t"
        " JOIN iv_bids b ON b.id = t.winner_bid_id"
        " WHERE t.tenant_id = :tn AND b.bidder_id = :w"
        " AND t.status IN ('awarded','completed')",
        {"tn": tenant_id, "w": bidder_id})
    distinct_winners = db.query_one(
        "SELECT count(DISTINCT b.bidder_id) AS n FROM iv_tenders t"
        " JOIN iv_bids b ON b.id = t.winner_bid_id"
        " WHERE t.tenant_id = :tn AND t.status IN ('awarded','completed')",
        {"tn": tenant_id})
    if wins and wins["n"] >= 2 and distinct_winners["n"] <= 3:
        flags.append("rotating_winners")
    return sorted(set(flags))


def award_tender(db: Database, *, tenant_id: str, tender_id: str,
                 bid_id: str) -> dict[str, Any]:
    bid = db.query_one(
        "SELECT bidder_id, amount_kobo FROM iv_bids"
        " WHERE id = :id AND tenant_id = :t",
        {"id": bid_id, "t": tenant_id})
    if not bid or db.query_one(
            "SELECT 1 AS x FROM iv_bids WHERE id = :id AND tender_id = :t",
            {"id": bid_id, "t": tender_id}) is None:
        raise HTTPException(status_code=404, detail="bid not found on tender")
    flags = collusion_evidence(db, tenant_id=tenant_id, tender_id=tender_id,
                               bidder_id=bid["bidder_id"])
    updated = db.execute(
        "UPDATE iv_tenders SET status = 'awarded', winner_bid_id = :b"
        " WHERE id = :id AND tenant_id = :t AND status = 'open'",
        {"b": bid_id, "id": tender_id, "t": tenant_id})
    if updated == 0:
        raise HTTPException(status_code=409, detail="tender not open")
    return {"tender_id": tender_id, "status": "awarded",
            "winning_amount_kobo": bid["amount_kobo"],
            "collusion_flags": flags,
            "requires_review": bool(flags)}


def add_milestone(db: Database, *, tenant_id: str, tender_id: str, seq: int,
                  amount_kobo: int) -> dict[str, Any]:
    tender = db.query_one(
        "SELECT status FROM iv_tenders WHERE id = :id AND tenant_id = :t",
        {"id": tender_id, "t": tenant_id})
    if not tender:
        raise HTTPException(status_code=404, detail="tender not found")
    if tender["status"] not in ("awarded", "completed"):
        raise HTTPException(status_code=409,
                            detail="milestones require an awarded tender")
    awarded = db.query_one(
        "SELECT b.amount_kobo AS a FROM iv_tenders t"
        " JOIN iv_bids b ON b.id = t.winner_bid_id WHERE t.id = :id",
        {"id": tender_id})
    planned = db.query_one(
        "SELECT coalesce(sum(amount_kobo), 0) AS s FROM iv_milestones"
        " WHERE tender_id = :id", {"id": tender_id})
    if planned["s"] + amount_kobo > awarded["a"]:
        raise HTTPException(
            status_code=422,
            detail="milestones would exceed the awarded amount")
    mid = f"mst_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO iv_milestones (id, tenant_id, tender_id, seq,"
        " amount_kobo) VALUES (:id, :tn, :t, :s, :a)",
        {"id": mid, "tn": tenant_id, "t": tender_id, "s": seq,
         "a": amount_kobo})
    return {"milestone_id": mid, "status": "pending"}


def submit_milestone_evidence(db: Database, *, tenant_id: str,
                              milestone_id: str,
                              evidence_hash: str) -> dict[str, Any]:
    if not evidence_hash or len(evidence_hash) < 16:
        raise HTTPException(status_code=422,
                            detail="evidence hash required (min 16 chars)")
    updated = db.execute(
        "UPDATE iv_milestones SET status = 'evidence_submitted',"
        " evidence_hash = :h WHERE id = :id AND tenant_id = :t"
        " AND status = 'pending'",
        {"h": evidence_hash, "id": milestone_id, "t": tenant_id})
    if updated == 0:
        raise HTTPException(status_code=409,
                            detail="milestone not pending (or not found)")
    return {"milestone_id": milestone_id, "status": "evidence_submitted"}


def release_milestone(db: Database, *, tenant_id: str,
                      milestone_id: str) -> dict[str, Any]:
    # Payment is impossible without physical-completion evidence on file.
    updated = db.execute(
        "UPDATE iv_milestones SET status = 'released'"
        " WHERE id = :id AND tenant_id = :t"
        " AND status = 'evidence_submitted'",
        {"id": milestone_id, "t": tenant_id})
    if updated == 0:
        raise HTTPException(
            status_code=409,
            detail="release requires submitted completion evidence")
    return {"milestone_id": milestone_id, "status": "released"}
