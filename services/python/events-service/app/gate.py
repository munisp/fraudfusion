"""Gate scanning and gate-vs-sales reconciliation.

Gates may be offline (venue reality): scans carry a gate-side timestamp and
a client_scan_id dedup key; batches sync later. Reconciliation is the
control that turns wristband resale and guard/usher collusion from
invisible shrinkage into named, staffed anomalies.
"""

from __future__ import annotations

import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from .db import Database
from . import outbox
from . import pii


# ------------------------------------------------- device enrollment (W7)
def enroll_device(db: Database, *, tenant_id: str, label: str,
                  enrolled_by: str) -> dict[str, Any]:
    """Register a gate device. Only enrolled, active devices may fetch the
    signed offline manifest — a stolen phone or rogue laptop can't pull the
    full valid-ticket roster anymore."""
    did = f"dev_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO ev_gate_devices (id, tenant_id, label, status,"
        " enrolled_by, created_at) VALUES (:id, :t, :l, 'active', :e, :ts)",
        {"id": did, "t": tenant_id, "l": label, "e": enrolled_by,
         "ts": datetime.now(timezone.utc).isoformat()})
    return {"device_id": did, "status": "active"}


def set_device_status(db: Database, *, tenant_id: str, device_id: str,
                      status: str) -> dict[str, Any]:
    """suspend / wipe / reactivate a device (remote kill for lost phones)."""
    if status not in ("active", "suspended", "wiped"):
        raise HTTPException(status_code=422,
                            detail="status must be active|suspended|wiped")
    n = db.execute(
        "UPDATE ev_gate_devices SET status = :s"
        " WHERE id = :id AND tenant_id = :t",
        {"s": status, "id": device_id, "t": tenant_id})
    if not n:
        raise HTTPException(status_code=404, detail="device not found")
    return {"device_id": device_id, "status": status}


def require_device(db: Database, *, tenant_id: str,
                   device_id: str | None) -> None:
    """Fail-closed device check for offline-pack downloads. Devices table
    empty for the tenant = enrollment not adopted yet -> allow (explicit
    opt-in, not silent weak default); once any device is enrolled, unknown
    or non-active devices are refused."""
    count = db.query_one(
        "SELECT count(*) AS n FROM ev_gate_devices WHERE tenant_id = :t",
        {"t": tenant_id})
    if not count["n"]:
        return
    if not device_id:
        raise HTTPException(
            status_code=403,
            detail="X-Device-Id required — gate devices must be enrolled")
    row = db.query_one(
        "SELECT status FROM ev_gate_devices"
        " WHERE id = :id AND tenant_id = :t",
        {"id": device_id, "t": tenant_id})
    if not row:
        raise HTTPException(status_code=403, detail="unknown device")
    if row["status"] != "active":
        raise HTTPException(
            status_code=403,
            detail=f"device is '{row['status']}' — manifest refused")
    db.execute(
        "UPDATE ev_gate_devices SET last_seen_at = :ts"
        " WHERE id = :id",
        {"ts": datetime.now(timezone.utc).isoformat(), "id": device_id})


def _haversine_m(lat1: float, lng1: float, lat2: float,
                 lng2: float) -> float:
    """Great-circle distance in metres (WGS84 spherical approximation)."""
    import math
    r = 6_371_000.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lng2 - lng1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) \
        * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def record_scans(db: Database, *, tenant_id: str, event_id: str,
                 gate_id: str, staff_id: str,
                 scans: list[dict[str, Any]],
                 staff_name: str | None = None,
                 staff_phone: str | None = None) -> dict[str, Any]:
    """Record a batch of gate scans. Idempotent on client_scan_id (offline
    retries are safe). A scan on a SOLD ticket admits it (state -> scanned);
    scans on unknown/unsold/voided/refunded tickets are recorded and
    immediately raised as anomalies."""
    event = db.query_one(
        "SELECT id, status, venue_lat, venue_lng, geofence_m FROM ev_events"
        " WHERE id = :id AND tenant_id = :t",
        {"id": event_id, "t": tenant_id})
    if not event:
        raise HTTPException(status_code=404, detail="event not found")
    geofenced = (event.get("geofence_m") or 0) > 0 \
        and event.get("venue_lat") is not None \
        and event.get("venue_lng") is not None

    admitted, duplicates, anomalies = 0, 0, []
    for s in scans:
        client_id = str(s.get("client_scan_id") or "").strip()
        if not client_id:
            raise HTTPException(status_code=422,
                                detail="every scan needs a client_scan_id")
        serial = str(s.get("serial") or "").strip()
        scanned_at = str(s.get("scanned_at") or _utcnow())
        scan_type = str(s.get("scan_type") or "admission").strip()
        lane = str(s.get("lane") or "general").strip()
        if scan_type not in ("admission", "reentry"):
            raise HTTPException(status_code=422,
                                detail="scan_type must be admission|reentry")

        dup = db.query_one(
            "SELECT id FROM ev_gate_scans WHERE tenant_id = :t"
            " AND client_scan_id = :c", {"t": tenant_id, "c": client_id})
        if dup:
            duplicates += 1
            continue

        ticket = db.query_one(
            "SELECT id, state, tier FROM ev_ticket_assets"
            " WHERE tenant_id = :t"
            " AND (serial = :s OR serial_human = :s OR id = :s)",
            {"t": tenant_id, "s": serial})

        lat = s.get("latitude")
        lng = s.get("longitude")
        acc = s.get("accuracy_m")
        lat = float(lat) if lat is not None else None
        lng = float(lng) if lng is not None else None
        acc = float(acc) if acc is not None else None
        scan_id = f"scn_{secrets.token_hex(12)}"
        db.execute(
            "INSERT INTO ev_gate_scans (id, tenant_id, event_id, ticket_id,"
            " gate_id, staff_id, scanned_at, client_scan_id, scan_type, lane,"
            " latitude, longitude, accuracy_m, staff_name, staff_phone)"
            " VALUES (:id, :t, :e, :tk, :g, :st, :sa, :c, :k, :l,"
            " :lat, :lng, :acc, :sn, :sp)",
            {"id": scan_id, "t": tenant_id, "e": event_id,
             "tk": ticket["id"] if ticket else None, "g": gate_id,
             "st": staff_id, "sa": scanned_at, "c": client_id,
             "k": scan_type, "l": lane, "lat": lat, "lng": lng, "acc": acc,
             "sn": staff_name, "sp": pii.pii_hash(staff_phone)})

        if geofenced and lat is not None and lng is not None:
            dist = _haversine_m(event["venue_lat"], event["venue_lng"],
                                lat, lng)
            if dist > event["geofence_m"]:
                anomalies.append(_raise(
                    db, tenant_id, event_id, "outside_geofence",
                    ticket["id"] if ticket else None, gate_id, staff_id,
                    f"scan {int(dist)}m from venue"
                    f" (fence {event['geofence_m']}m)"))

        if ticket is None:
            anomalies.append(_raise(db, tenant_id, event_id,
                                    "admission_without_sale", None, gate_id,
                                    staff_id, f"unknown serial {serial!r}"))
            continue
        if scan_type == "reentry":
            # Re-entry is separate from first admission: valid only for a
            # ticket already admitted; never changes state, never double-
            # counts attendance.
            if ticket["state"] == "scanned":
                admitted += 0
            else:
                anomalies.append(_raise(db, tenant_id, event_id,
                                        "invalid_reentry", ticket["id"],
                                        gate_id, staff_id,
                                        f"re-entry on {ticket['state']} ticket"))
            continue
        if lane == "vip" and ticket["tier"] != "vip":
            # Separate check at the VIP entrance: informal upgrades die here.
            anomalies.append(_raise(db, tenant_id, event_id,
                                    "vip_lane_without_tier", ticket["id"],
                                    gate_id, staff_id,
                                    f"{ticket['tier']} ticket at VIP lane"))
            continue
        if ticket["state"] == "sold":
            db.execute(
                "UPDATE ev_ticket_assets SET state='scanned', scanned_at=:ts,"
                " updated_at=:ts WHERE id=:id AND state='sold'",
                {"ts": scanned_at, "id": ticket["id"]})
            admitted += 1
            outbox.emit(db, tenant_id=tenant_id,
                        event_type="gate.scan.admitted", entity_id=ticket["id"],
                        payload={"event_id": event_id, "gate_id": gate_id,
                                 "staff_id": staff_id, "lane": lane,
                                 "latitude": lat, "longitude": lng,
                                 "accuracy_m": acc})
            continue
        if ticket["state"] == "scanned":
            anomalies.append(_raise(db, tenant_id, event_id, "double_scan",
                                    ticket["id"], gate_id, staff_id,
                                    "ticket already admitted"))
            continue
        anomalies.append(_raise(db, tenant_id, event_id,
                                f"scan_on_{ticket['state']}", ticket["id"],
                                gate_id, staff_id,
                                f"ticket state is {ticket['state']}"))

    for a in anomalies:
        outbox.emit(db, tenant_id=tenant_id,
                    event_type=f"gate.anomaly.{a['type']}",
                    entity_id=a.get("ticket_id"),
                    payload={"event_id": event_id, "gate_id": gate_id,
                             "staff_id": staff_id})
    return {"recorded": len(scans) - duplicates, "duplicates": duplicates,
            "admitted": admitted, "anomalies": anomalies,
            "anomaly_count": len(anomalies)}


def _raise(db: Database, tenant_id: str, event_id: str, atype: str,
           ticket_id: str | None, gate_id: str, staff_id: str,
           detail: str) -> dict[str, Any]:
    aid = f"ano_{secrets.token_hex(12)}"
    db.execute(
        "INSERT INTO ev_recon_anomalies (id, tenant_id, event_id, type,"
        " ticket_id, gate_id, staff_id, detail)"
        " VALUES (:id, :t, :e, :ty, :tk, :g, :st, :d)"
        " ON CONFLICT (tenant_id, event_id, type, ticket_id, gate_id)"
        " DO NOTHING",
        {"id": aid, "t": tenant_id, "e": event_id, "ty": atype,
         "tk": ticket_id, "g": gate_id, "st": staff_id, "d": detail})
    return {"id": aid, "type": atype, "ticket_id": ticket_id}


def reconcile_event(db: Database, *, tenant_id: str,
                    event_id: str) -> dict[str, Any]:
    """Gate-vs-sales reconciliation for one event. Surfaces: admissions
    without a sale, double scans, scans on voided/refunded tickets, sold-but-
    unscanned tickets (attendance baseline), and per-gate/staff breakdown so
    a colluding gate stands out against its peers."""
    event = db.query_one(
        "SELECT * FROM ev_events WHERE id = :id AND tenant_id = :t",
        {"id": event_id, "t": tenant_id})
    if not event:
        raise HTTPException(status_code=404, detail="event not found")

    sales = db.query(
        "SELECT state, count(*) AS n FROM ev_ticket_assets"
        " WHERE tenant_id = :t AND event_id = :e GROUP BY state",
        {"t": tenant_id, "e": event_id})
    scans = db.query_one(
        "SELECT count(*) AS n FROM ev_gate_scans"
        " WHERE tenant_id = :t AND event_id = :e",
        {"t": tenant_id, "e": event_id})
    anomalies = db.query(
        "SELECT type, status, count(*) AS n FROM ev_recon_anomalies"
        " WHERE tenant_id = :t AND event_id = :e GROUP BY type, status",
        {"t": tenant_id, "e": event_id})
    per_gate = db.query(
        "SELECT gate_id, staff_id, count(*) AS n FROM ev_gate_scans"
        " WHERE tenant_id = :t AND event_id = :e"
        " GROUP BY gate_id, staff_id ORDER BY n DESC",
        {"t": tenant_id, "e": event_id})
    per_gate_anomalies = db.query(
        "SELECT gate_id, staff_id, type, count(*) AS n"
        " FROM ev_recon_anomalies"
        " WHERE tenant_id = :t AND event_id = :e"
        " GROUP BY gate_id, staff_id, type ORDER BY n DESC",
        {"t": tenant_id, "e": event_id})

    # Refund baseline: today's refund value for this event vs the same
    # day's average across the tenant's other events. A spike after
    # transfers is the documented refund-fraud signature.
    today_refunds = db.query_one(
        "SELECT count(*) AS n, coalesce(sum(r.amount_kobo),0) AS total"
        " FROM ev_refunds r JOIN ev_ticket_assets a ON a.id = r.ticket_id"
        " WHERE r.tenant_id = :t AND a.event_id = :e"
        " AND r.created_at >= date_trunc('day', now())",
        {"t": tenant_id, "e": event_id})
    peer_refunds = db.query(
        "SELECT a.event_id, coalesce(sum(r.amount_kobo),0) AS total"
        " FROM ev_refunds r JOIN ev_ticket_assets a ON a.id = r.ticket_id"
        " WHERE r.tenant_id = :t AND a.event_id <> :e"
        " AND r.created_at >= date_trunc('day', now()) GROUP BY a.event_id",
        {"t": tenant_id, "e": event_id})
    peer_avg = (sum(p["total"] for p in peer_refunds) / len(peer_refunds)
                if peer_refunds else 0)
    refund_alert = bool(today_refunds["total"] > 0
                        and today_refunds["total"] > 3 * max(peer_avg, 1))

    return {
        "event_id": event_id,
        "ticket_states": {r["state"]: r["n"] for r in sales},
        "total_scans": scans["n"],
        "anomalies": anomalies,
        "per_gate_scans": per_gate,
        "per_gate_anomalies": per_gate_anomalies,
        "refunds_today": {"count": today_refunds["n"],
                          "total_kobo": today_refunds["total"]},
        "peer_refund_avg_kobo": peer_avg,
        "refund_baseline_alert": refund_alert,
        "reconciled_at": _utcnow(),
    }
