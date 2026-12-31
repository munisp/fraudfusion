"""Ticket studio — planner-facing, self-serve ticket generation.

  * design templates (colors, tagline, footer) stored per tenant
  * per-ticket QR PNG rendering of the signed FF1 code
  * batch PDF sheet export for print runs (template-styled, one card per
    ticket: event, serial with check digit, QR of the signed code)
  * attendee list export (CSV) — the door list and the marketing list
"""

from __future__ import annotations

import io
import json
import secrets
from typing import Any

from fastapi import HTTPException
from fastapi.responses import Response

from .db import Database
from . import codes as codes_mod
from . import currency as currency_mod


def create_template(db: Database, *, tenant_id: str, name: str,
                    design: dict) -> dict[str, Any]:
    existing = db.query_one(
        "SELECT id, status FROM ev_templates"
        " WHERE tenant_id = :t AND name = :n", {"t": tenant_id, "n": name})
    if existing:
        return {"template_id": existing["id"], "replayed": True}
    tid = f"tpl_{secrets.token_hex(10)}"
    db.execute(
        "INSERT INTO ev_templates (id, tenant_id, name, design)"
        " VALUES (:id, :t, :n, cast(:d as jsonb))",
        {"id": tid, "t": tenant_id, "n": name, "d": json.dumps(design)})
    return {"template_id": tid, "replayed": False}


def list_templates(db: Database, *, tenant_id: str) -> dict[str, Any]:
    rows = db.query(
        "SELECT id, name, design, status FROM ev_templates"
        " WHERE tenant_id = :t ORDER BY created_at DESC", {"t": tenant_id})
    return {"templates": [
        {"template_id": r["id"], "name": r["name"], "design": r["design"],
         "status": r["status"]} for r in rows]}


def ticket_qr_png(db: Database, *, tenant_id: str,
                  ticket_id: str) -> Response:
    """Render the ticket's signed code as a QR PNG."""
    code = codes_mod.issue_ticket_code(db, tenant_id=tenant_id,
                                       ticket_id=ticket_id)["signed_code"]
    import qrcode
    img = qrcode.make(code, box_size=8, border=2)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return Response(content=buf.getvalue(), media_type="image/png")


def _ticket_rows(db: Database, tenant_id: str, event_id: str) -> list[dict]:
    return db.query(
        "SELECT id, state, serial, serial_human, unit_price_kobo,"
        " owner_kyc_id, signed_code FROM ev_ticket_assets"
        " WHERE tenant_id = :t AND event_id = :e ORDER BY created_at",
        {"t": tenant_id, "e": event_id})


def print_sheet_pdf(db: Database, *, tenant_id: str, event_id: str,
                    batch_key: str,
                    template_id: str | None = None) -> Response:
    """Batch PDF: one template-styled card per ticket in the batch —
    event header, human serial (check-digit), QR of the signed code."""
    batch = db.query_one(
        "SELECT ticket_ids, merkle_root FROM ev_mint_batches"
        " WHERE tenant_id = :t AND idempotency_key = :k",
        {"t": tenant_id, "k": batch_key})
    if not batch:
        raise HTTPException(status_code=404, detail="batch not found")
    ids = json.loads(batch["ticket_ids"])
    ev = db.query_one(
        "SELECT name, venue, starts_at FROM ev_events"
        " WHERE id = :e AND tenant_id = :t", {"e": event_id, "t": tenant_id})
    if not ev:
        raise HTTPException(status_code=404, detail="event not found")
    design: dict = {}
    if template_id:
        tpl = db.query_one(
            "SELECT design FROM ev_templates"
            " WHERE id = :id AND tenant_id = :t",
            {"id": template_id, "t": tenant_id})
        if tpl:
            design = tpl["design"] if isinstance(tpl["design"], dict) \
                else json.loads(tpl["design"])

    currency_mod.assign_serials(db, tenant_id=tenant_id)
    rows = db.query(
        "SELECT id, serial_human, unit_price_kobo FROM ev_ticket_assets"
        " WHERE tenant_id = :t AND id = ANY(:ids)",
        {"t": tenant_id, "ids": ids})

    import qrcode
    from fpdf import FPDF

    pdf = FPDF(unit="mm", format="A4")
    pdf.set_auto_page_break(True, margin=10)
    primary = design.get("primary", "#123B2F").lstrip("#")
    pr, pg, pb = (int(primary[i:i + 2], 16) for i in (0, 2, 4))

    # fpdf2 core fonts are latin-1 — sanitize design text to that charset
    def _l1(s: str) -> str:
        return s.encode("latin-1", "replace").decode("latin-1")

    tagline = design.get("tagline", "")
    footer = _l1(design.get("footer", "Verify at the gate - signed ticket"))

    per_row, per_col = 2, 4          # 8 cards per A4 page
    card_w, card_h = 95, 62
    for idx, row in enumerate(rows):
        if idx % (per_row * per_col) == 0:
            pdf.add_page()
        pos = idx % (per_row * per_col)
        x = 10 + (pos % per_row) * (card_w + 5)
        y = 10 + (pos // per_row) * (card_h + 6)

        code = codes_mod.issue_ticket_code(db, tenant_id=tenant_id,
                                           ticket_id=row["id"])["signed_code"]
        img = qrcode.make(code, box_size=4, border=1)
        buf = io.BytesIO()
        img.save(buf, format="PNG")

        pdf.set_draw_color(pr, pg, pb)
        pdf.rect(x, y, card_w, card_h)
        pdf.set_xy(x + 4, y + 4)
        pdf.set_text_color(pr, pg, pb)
        pdf.set_font("helvetica", "B", 13)
        pdf.cell(60, 6, _l1(ev["name"])[:34])
        pdf.set_font("helvetica", "", 9)
        pdf.set_xy(x + 4, y + 12)
        pdf.cell(60, 5, _l1(f"{ev.get('venue') or ''}  "
                            f"{str(ev.get('starts_at') or '')[:16]}"))
        if tagline:
            pdf.set_xy(x + 4, y + 18)
            pdf.cell(60, 5, _l1(tagline)[:40])
        pdf.set_xy(x + 4, y + card_h - 22)
        pdf.set_font("helvetica", "B", 10)
        pdf.cell(60, 5, f"Serial: {row['serial_human']}")
        pdf.set_font("helvetica", "", 8)
        pdf.set_xy(x + 4, y + card_h - 16)
        pdf.cell(60, 5, f"NGN {int(row['unit_price_kobo'] or 0) / 100:,.2f}")
        pdf.set_xy(x + 4, y + card_h - 11)
        pdf.set_text_color(100, 100, 90)
        pdf.cell(60, 5, footer[:44])
        pdf.image(buf, x=x + card_w - 30, y=y + 6, w=26, h=26)

    # provenance page — the batch merkle root, so any sheet can be audited
    pdf.add_page()
    pdf.set_font("helvetica", "B", 14)
    pdf.set_text_color(pr, pg, pb)
    pdf.cell(0, 10, "Print-run provenance")
    pdf.set_font("helvetica", "", 10)
    pdf.set_text_color(30, 30, 30)
    pdf.ln(12)
    pdf.multi_cell(0, 6,
                   f"Batch: {batch_key}\nTickets: {len(rows)}\n"
                   f"Merkle root: {batch['merkle_root']}\n\n"
                   "Any sheet from this run must contain exactly these "
                   "tickets. Verify via GET /v1/batches/{key}/provenance.")
    return Response(content=bytes(pdf.output()),
                    media_type="application/pdf")


def attendees_csv(db: Database, *, tenant_id: str,
                  event_id: str) -> Response:
    """Door list / marketing list export."""
    rows = _ticket_rows(db, tenant_id, event_id)
    out = io.StringIO()
    out.write("ticket_id,serial,state,owner_kyc_id,price_kobo\n")
    for r in rows:
        out.write(f"{r['id']},{r['serial_human'] or ''},{r['state']},"
                  f"{r['owner_kyc_id'] or ''},{r['unit_price_kobo']}\n")
    return Response(content=out.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition":
                             f"attachment; filename=attendees-{event_id}.csv"})
