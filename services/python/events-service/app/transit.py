"""Transport ticketing — park manifests and BRT-style trips.

Each trip sells signed FF1 tickets with check-digit serials; conductors board
passengers with the same gate scanner. Capacity is hard-enforced; boarding a
voided or already-boarded ticket fails.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from .db import Database
from . import currency as currency_mod
from . import outbox


def create_route(db: Database, *, tenant_id: str, name: str, origin: str,
                 destination: str, fare_kobo: int) -> dict[str, Any]:
    existing = db.query_one(
        "SELECT id FROM tr_routes WHERE tenant_id = :t AND name = :n",
        {"t": tenant_id, "n": name})
    if existing:
        return {"route_id": existing["id"], "replayed": True}
    rid = f"rte_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO tr_routes (id, tenant_id, name, origin, destination,"
        " fare_kobo) VALUES (:id, :t, :n, :o, :d, :f)",
        {"id": rid, "t": tenant_id, "n": name, "o": origin,
         "d": destination, "f": fare_kobo})
    return {"route_id": rid, "replayed": False}


def create_trip(db: Database, *, tenant_id: str, route_id: str,
                vehicle_plate: str, departs_at: str,
                capacity: int) -> dict[str, Any]:
    r = db.query_one(
        "SELECT id FROM tr_routes WHERE id = :id AND tenant_id = :t",
        {"id": route_id, "t": tenant_id})
    if not r:
        raise HTTPException(status_code=404, detail="route not found")
    tid = f"trp_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO tr_trips (id, tenant_id, route_id, vehicle_plate,"
        " departs_at, capacity) VALUES (:id, :t, :r, :vp, :da, :c)",
        {"id": tid, "t": tenant_id, "r": route_id, "vp": vehicle_plate,
         "da": departs_at, "c": capacity})
    return {"trip_id": tid, "status": "boarding"}


def sell_trip_ticket(db: Database, *, tenant_id: str, trip_id: str,
                     idempotency_key: str) -> dict[str, Any]:
    trip = db.query_one(
        "SELECT t.capacity, t.status, r.fare_kobo FROM tr_trips t"
        " JOIN tr_routes r ON r.id = t.route_id"
        " WHERE t.id = :id AND t.tenant_id = :t",
        {"id": trip_id, "t": tenant_id})
    if not trip:
        raise HTTPException(status_code=404, detail="trip not found")
    if trip["status"] != "boarding":
        raise HTTPException(status_code=409,
                            detail=f"trip is '{trip['status']}'")
    sold = db.query_one(
        "SELECT count(*) AS n FROM tr_trip_tickets"
        " WHERE tenant_id = :t AND trip_id = :tr AND state != 'voided'",
        {"t": tenant_id, "tr": trip_id})["n"]
    if sold >= trip["capacity"]:
        raise HTTPException(status_code=409, detail="trip is full")
    existing = db.query_one(
        "SELECT id FROM tr_trip_tickets"
        " WHERE tenant_id = :t AND serial_human = :k",
        {"t": tenant_id, "k": idempotency_key})
    if existing:
        return {"trip_ticket_id": existing["id"], "replayed": True}
    kid = f"ttk_{secrets.token_hex(10)}"
    serial = currency_mod.human_serial()
    from . import codes as codes_mod
    db.execute(
        "INSERT INTO tr_trip_tickets (id, tenant_id, trip_id, serial_human,"
        " fare_kobo) VALUES (:id, :t, :tr, :s, :f)",
        {"id": kid, "t": tenant_id, "tr": trip_id, "s": serial,
         "f": trip["fare_kobo"]})
    code = codes_mod._sign(db, tenant_id, "ticket", kid,
                           extra={"ev": trip_id, "p": int(trip["fare_kobo"])})
    db.execute(
        "UPDATE tr_trip_tickets SET signed_code = :c WHERE id = :id",
        {"c": code, "id": kid})
    outbox.emit(db, tenant_id=tenant_id, event_type="transit.ticket_sold",
                entity_id=kid, payload={"trip_id": trip_id,
                                        "fare_kobo": int(trip["fare_kobo"])})
    return {"trip_ticket_id": kid, "serial_human": serial,
            "signed_code": code, "fare_kobo": trip["fare_kobo"],
            "replayed": False}


def board(db: Database, *, tenant_id: str, trip_id: str,
          serial_human: str) -> dict[str, Any]:
    """Conductor boards a passenger — once. Capacity and state enforced."""
    t = db.query_one(
        "SELECT id, state, trip_id FROM tr_trip_tickets"
        " WHERE tenant_id = :t AND serial_human = :s",
        {"t": tenant_id, "s": serial_human.strip().upper()})
    if not t or t["trip_id"] != trip_id:
        raise HTTPException(status_code=404, detail="ticket not on this trip")
    if not currency_mod.valid_serial(serial_human):
        raise HTTPException(status_code=422, detail="serial fails check digit")
    if t["state"] == "boarded":
        raise HTTPException(status_code=409, detail="already boarded")
    if t["state"] != "sold":
        raise HTTPException(status_code=409, detail=f"ticket is '{t['state']}'")
    db.execute(
        "UPDATE tr_trip_tickets SET state = 'boarded'"
        " WHERE id = :id AND state = 'sold'", {"id": t["id"]})
    outbox.emit(db, tenant_id=tenant_id, event_type="transit.boarded",
                entity_id=t["id"], payload={"trip_id": trip_id})
    return {"trip_ticket_id": t["id"], "state": "boarded"}


def manifest(db: Database, *, tenant_id: str, trip_id: str) -> dict[str, Any]:
    rows = db.query(
        "SELECT serial_human, state, fare_kobo FROM tr_trip_tickets"
        " WHERE tenant_id = :t AND trip_id = :tr ORDER BY created_at",
        {"t": tenant_id, "tr": trip_id})
    return {"trip_id": trip_id,
            "tickets": [dict(r) for r in rows],
            "boarded": sum(1 for r in rows if r["state"] == "boarded"),
            "revenue_kobo": sum(int(r["fare_kobo"]) for r in rows
                                if r["state"] != "voided")}
