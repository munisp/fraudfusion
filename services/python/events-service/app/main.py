"""FraudFusion Events & Hospitality service.

Ticket assets, gate reconciliation, and vendor payment integrity for the
events/hospitality vertical (ticket refund fraud, wristband resale, gate
collusion, fake receipts, fake vendor invoices).

Schema: database/20261231_events_hospitality.sql (PostgreSQL only — no
SQLite mirror; tests boot embedded PostgreSQL).

Auth: internal platform service. Every route requires X-Internal-Token
(matches INTERNAL_API_TOKEN env, fail-closed when unset) plus X-Tenant-ID;
all queries are tenant-scoped. Staff identity for SoD comes from the
X-Staff-Id header populated by the authenticated gateway.
"""

from __future__ import annotations

import os
import secrets
from typing import Any, Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from . import escrow as escrow_mod
from . import gate as gate_mod
from . import hospitality as hosp_mod
from . import integrity as integrity_mod
from . import tickets as tickets_mod
from . import transfers as transfers_mod
from . import vendors as vendors_mod
from . import whistleblower as wb_mod
from .db import Database, get_db


def _auth(x_internal_token: Optional[str] = Header(default=None)) -> None:
    expected = os.getenv("INTERNAL_API_TOKEN", "").strip()
    if not expected:
        raise HTTPException(status_code=503,
                            detail="INTERNAL_API_TOKEN not configured — "
                                   "service is fail-closed")
    if not x_internal_token or not secrets.compare_digest(
            x_internal_token, expected):
        raise HTTPException(status_code=401, detail="invalid internal token")


def _tenant(x_tenant_id: Optional[str] = Header(default=None)) -> str:
    t = (x_tenant_id or "").strip()
    if not t:
        raise HTTPException(status_code=400, detail="X-Tenant-ID required")
    return t


def _staff(x_staff_id: Optional[str] = Header(default=None)) -> str:
    s = (x_staff_id or "").strip()
    if not s:
        raise HTTPException(status_code=400, detail="X-Staff-Id required")
    return s


# --------------------------------------------------------------------------
# Request models
# --------------------------------------------------------------------------

class EventCreate(BaseModel):
    name: str = Field(min_length=1, max_length=300)
    venue: str | None = None
    starts_at: str | None = None
    capacity: int = Field(gt=0, le=5_000_000)


class MintRequest(BaseModel):
    count: int = Field(ge=1, le=100_000)
    unit_price_kobo: int = Field(ge=0)
    idempotency_key: str = Field(min_length=1, max_length=128)


class SellRequest(BaseModel):
    owner_kyc_id: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1, max_length=128)


class VoidRequest(BaseModel):
    reason: str = Field(default="", max_length=500)


class RefundRequest(BaseModel):
    reason: str = Field(default="", max_length=500)


class RefundDecision(BaseModel):
    approve: bool


class ScanItem(BaseModel):
    serial: str = Field(min_length=1)
    client_scan_id: str = Field(min_length=1, max_length=128)
    scanned_at: str | None = None
    scan_type: str = Field(default="admission")   # admission | reentry
    lane: str = Field(default="general")          # general | vip


class ScanBatch(BaseModel):
    gate_id: str = Field(min_length=1)
    scans: list[ScanItem] = Field(min_length=1, max_length=10_000)


class PayableSubmit(BaseModel):
    vendor_id: str = Field(min_length=1)
    vendor_kyb_status: str = Field(min_length=1)
    invoice_ref: str = Field(min_length=1, max_length=200)
    amount_kobo: int = Field(gt=0)
    currency: str = Field(default="NGN", max_length=8)
    payee_account: str = Field(min_length=1)
    payee_changed_at: str | None = None
    idempotency_key: str = Field(min_length=1, max_length=128)


class RejectRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


class AttestRequest(BaseModel):
    rail: str = Field(min_length=1)
    rail_ref: str = Field(min_length=1)
    settled_at: str
    attested_by: str = Field(min_length=1)


class TransferRequest(BaseModel):
    new_owner_kyc_id: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1, max_length=128)
    reason: str = Field(default="transfer", max_length=200)


class TabOpen(BaseModel):
    booking_ref: str = Field(min_length=1)
    deposit_kobo: int = Field(ge=0)
    deposit_verified: bool = False


class TabCharge(BaseModel):
    outlet: str = Field(min_length=1)
    amount_kobo: int = Field(gt=0)
    description: str = Field(default="", max_length=300)


class CollectionCreate(BaseModel):
    order_ref: str = Field(min_length=1)
    order_paid: bool
    collector_name: str = Field(min_length=1)
    items: str = Field(min_length=1)


class TerminalRegister(BaseModel):
    serial: str = Field(min_length=1)
    settlement_account: str = Field(min_length=1)
    label: str = Field(default="")


class TerminalVerify(BaseModel):
    serial: str = Field(min_length=1)
    settlement_account: str = Field(min_length=1)


class LotReceive(BaseModel):
    product: str = Field(min_length=1)
    lot_code: str = Field(min_length=1)
    supplier_id: str = Field(min_length=1)
    qty: int = Field(ge=1)


class LotQty(BaseModel):
    qty: int = Field(ge=1)


class LotIsolate(BaseModel):
    qty: int | None = Field(default=None, ge=1)


class CallbackRecord(BaseModel):
    verifier: str = Field(min_length=1)
    contact_source: str = Field(min_length=1)
    beneficiary_match: bool
    decision: str = Field(min_length=1)


class TipSubmit(BaseModel):
    category: str = Field(min_length=1)
    subject_area: str = Field(min_length=1)
    body: str = Field(min_length=20)


class TipStatusCheck(BaseModel):
    passphrase: str = Field(min_length=8)


class TipUpdate(BaseModel):
    status: str = Field(min_length=1)
    reviewer_note: str = Field(default="")


class EscrowCreate(BaseModel):
    buyer_ref: str = Field(min_length=1)
    seller_ref: str = Field(min_length=1)
    amount_kobo: int = Field(gt=0)
    condition_desc: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1, max_length=128)
    currency: str = Field(default="NGN", max_length=8)


class DisputeRequest(BaseModel):
    reason: str = Field(min_length=1)


class ResolveRequest(BaseModel):
    resolution: str = Field(min_length=1)      # released | refunded


class MintUnits(BaseModel):
    count: int = Field(ge=1, le=1_000_000)


class VerifyUnit(BaseModel):
    unit_code: str = Field(min_length=1)


class InventoryCount(BaseModel):
    counted_qty: int = Field(ge=0)


class BundleCompile(BaseModel):
    case_ref: str = Field(min_length=1)


def create_app() -> FastAPI:
    app = FastAPI(title="FraudFusion Events & Hospitality", version="1.0.0")
    deps = [Depends(_auth)]

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "events-service"}

    # -- events & ticket assets ------------------------------------------

    @app.post("/v1/events", dependencies=deps)
    def create_event(body: EventCreate,
                     tenant_id: str = Depends(_tenant),
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        eid = f"evt_{secrets.token_hex(12)}"
        db.execute(
            "INSERT INTO ev_events (id, tenant_id, name, venue, starts_at,"
            " capacity) VALUES (:id, :t, :n, :v, :sa, :c)",
            {"id": eid, "t": tenant_id, "n": body.name, "v": body.venue,
             "sa": body.starts_at, "c": body.capacity})
        return {"event_id": eid, "status": "open"}

    @app.post("/v1/events/{event_id}/tickets:mint", dependencies=deps)
    def mint(event_id: str, body: MintRequest,
             tenant_id: str = Depends(_tenant),
             db: Database = Depends(get_db)) -> dict[str, Any]:
        return tickets_mod.mint_tickets(
            db, tenant_id=tenant_id, event_id=event_id, count=body.count,
            unit_price_kobo=body.unit_price_kobo,
            idempotency_key=body.idempotency_key)

    @app.post("/v1/tickets/{ticket_id}:sell", dependencies=deps)
    def sell(ticket_id: str, body: SellRequest,
             tenant_id: str = Depends(_tenant),
             db: Database = Depends(get_db)) -> dict[str, Any]:
        return tickets_mod.sell_ticket(
            db, tenant_id=tenant_id, ticket_id=ticket_id,
            owner_kyc_id=body.owner_kyc_id,
            idempotency_key=body.idempotency_key)

    @app.post("/v1/tickets/{ticket_id}:void", dependencies=deps)
    def void(ticket_id: str, body: VoidRequest,
             tenant_id: str = Depends(_tenant),
             db: Database = Depends(get_db)) -> dict[str, Any]:
        return tickets_mod.void_ticket(db, tenant_id=tenant_id,
                                       ticket_id=ticket_id, reason=body.reason)

    @app.post("/v1/tickets/{ticket_id}:refund", dependencies=deps)
    def refund(ticket_id: str, body: RefundRequest,
               tenant_id: str = Depends(_tenant),
               staff_id: str = Depends(_staff),
               db: Database = Depends(get_db)) -> dict[str, Any]:
        return tickets_mod.request_refund(
            db, tenant_id=tenant_id, ticket_id=ticket_id, reason=body.reason,
            requested_by=staff_id)

    @app.post("/v1/refunds/{refund_id}:decide", dependencies=deps)
    def decide(refund_id: str, body: RefundDecision,
               tenant_id: str = Depends(_tenant),
               staff_id: str = Depends(_staff),
               db: Database = Depends(get_db)) -> dict[str, Any]:
        return tickets_mod.decide_refund(
            db, tenant_id=tenant_id, refund_id=refund_id,
            approve=body.approve, decided_by=staff_id)

    # -- gate & reconciliation -------------------------------------------

    @app.post("/v1/events/{event_id}/gate:scan", dependencies=deps)
    def scan(event_id: str, body: ScanBatch,
             tenant_id: str = Depends(_tenant),
             staff_id: str = Depends(_staff),
             db: Database = Depends(get_db)) -> dict[str, Any]:
        return gate_mod.record_scans(
            db, tenant_id=tenant_id, event_id=event_id, gate_id=body.gate_id,
            staff_id=staff_id,
            scans=[s.model_dump() for s in body.scans])

    @app.get("/v1/events/{event_id}/reconciliation", dependencies=deps)
    def reconcile(event_id: str, tenant_id: str = Depends(_tenant),
                  db: Database = Depends(get_db)) -> dict[str, Any]:
        return gate_mod.reconcile_event(db, tenant_id=tenant_id,
                                        event_id=event_id)

    # -- vendor payment integrity ----------------------------------------

    @app.post("/v1/payables", dependencies=deps)
    def submit_payable(body: PayableSubmit,
                       tenant_id: str = Depends(_tenant),
                       staff_id: str = Depends(_staff),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return vendors_mod.submit_payable(
            db, tenant_id=tenant_id, vendor_id=body.vendor_id,
            vendor_kyb_status=body.vendor_kyb_status,
            invoice_ref=body.invoice_ref, amount_kobo=body.amount_kobo,
            payee_account=body.payee_account, submitted_by=staff_id,
            idempotency_key=body.idempotency_key,
            payee_changed_at=body.payee_changed_at, currency=body.currency)

    @app.post("/v1/payables/{payable_id}:approve", dependencies=deps)
    def approve_payable(payable_id: str, tenant_id: str = Depends(_tenant),
                        staff_id: str = Depends(_staff),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return vendors_mod.approve_payable(db, tenant_id=tenant_id,
                                           payable_id=payable_id,
                                           approved_by=staff_id)

    @app.post("/v1/payables/{payable_id}:reject", dependencies=deps)
    def reject_payable(payable_id: str, body: RejectRequest,
                       tenant_id: str = Depends(_tenant),
                       staff_id: str = Depends(_staff),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return vendors_mod.reject_payable(db, tenant_id=tenant_id,
                                          payable_id=payable_id,
                                          rejected_by=staff_id,
                                          reason=body.reason)

    @app.post("/v1/payables/{payable_id}:attest", dependencies=deps)
    def attest(payable_id: str, body: AttestRequest,
               tenant_id: str = Depends(_tenant),
               db: Database = Depends(get_db)) -> dict[str, Any]:
        return vendors_mod.attest_payment(
            db, tenant_id=tenant_id, payable_id=payable_id, rail=body.rail,
            rail_ref=body.rail_ref, settled_at=body.settled_at,
            attested_by=body.attested_by)

    @app.post("/v1/payables/{payable_id}:callback", dependencies=deps)
    def callback(payable_id: str, body: CallbackRecord,
                 tenant_id: str = Depends(_tenant),
                 staff_id: str = Depends(_staff),
                 db: Database = Depends(get_db)) -> dict[str, Any]:
        return vendors_mod.record_callback(
            db, tenant_id=tenant_id, payable_id=payable_id,
            verifier=staff_id, contact_source=body.contact_source,
            beneficiary_match=body.beneficiary_match, decision=body.decision)

    # -- transfers & replacements ----------------------------------------

    @app.post("/v1/tickets/{ticket_id}:transfer", dependencies=deps)
    def transfer(ticket_id: str, body: TransferRequest,
                 tenant_id: str = Depends(_tenant),
                 db: Database = Depends(get_db)) -> dict[str, Any]:
        return transfers_mod.transfer_ticket(
            db, tenant_id=tenant_id, ticket_id=ticket_id,
            new_owner_kyc_id=body.new_owner_kyc_id,
            idempotency_key=body.idempotency_key, reason=body.reason)

    # -- hospitality ------------------------------------------------------

    @app.post("/v1/tabs", dependencies=deps)
    def open_tab(body: TabOpen, tenant_id: str = Depends(_tenant),
                 db: Database = Depends(get_db)) -> dict[str, Any]:
        return hosp_mod.open_tab(db, tenant_id=tenant_id,
                                 booking_ref=body.booking_ref,
                                 deposit_kobo=body.deposit_kobo,
                                 deposit_verified=body.deposit_verified)

    @app.post("/v1/tabs/{tab_id}:verify-deposit", dependencies=deps)
    def verify_deposit(tab_id: str, tenant_id: str = Depends(_tenant),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return hosp_mod.verify_deposit(db, tenant_id=tenant_id, tab_id=tab_id)

    @app.post("/v1/tabs/{tab_id}/charges", dependencies=deps)
    def charge_tab(tab_id: str, body: TabCharge,
                   tenant_id: str = Depends(_tenant),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        return hosp_mod.charge_tab(db, tenant_id=tenant_id, tab_id=tab_id,
                                   outlet=body.outlet,
                                   amount_kobo=body.amount_kobo,
                                   description=body.description)

    @app.get("/v1/tabs/{tab_id}", dependencies=deps)
    def get_tab(tab_id: str, tenant_id: str = Depends(_tenant),
                db: Database = Depends(get_db)) -> dict[str, Any]:
        return hosp_mod.get_tab(db, tenant_id=tenant_id, tab_id=tab_id)

    @app.post("/v1/collections", dependencies=deps)
    def create_collection(body: CollectionCreate,
                          tenant_id: str = Depends(_tenant),
                          db: Database = Depends(get_db)) -> dict[str, Any]:
        return hosp_mod.create_collection(
            db, tenant_id=tenant_id, order_ref=body.order_ref,
            order_paid=body.order_paid, collector_name=body.collector_name,
            items=body.items)

    @app.post("/v1/collections/{collection_id}:use", dependencies=deps)
    def use_collection(collection_id: str, tenant_id: str = Depends(_tenant),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return hosp_mod.use_collection(db, tenant_id=tenant_id,
                                       collection_id=collection_id)

    @app.post("/v1/terminals", dependencies=deps)
    def register_terminal(body: TerminalRegister,
                          tenant_id: str = Depends(_tenant),
                          db: Database = Depends(get_db)) -> dict[str, Any]:
        return hosp_mod.register_terminal(
            db, tenant_id=tenant_id, serial=body.serial,
            settlement_account=body.settlement_account, label=body.label)

    @app.post("/v1/terminals:verify", dependencies=deps)
    def verify_terminal(body: TerminalVerify,
                        tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return hosp_mod.verify_terminal(
            db, tenant_id=tenant_id, serial=body.serial,
            settlement_account=body.settlement_account)

    # -- lot traceability -------------------------------------------------

    @app.post("/v1/lots", dependencies=deps)
    def receive_lot(body: LotReceive, tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return hosp_mod.receive_lot(db, tenant_id=tenant_id,
                                    product=body.product,
                                    lot_code=body.lot_code,
                                    supplier_id=body.supplier_id,
                                    qty=body.qty)

    @app.post("/v1/lots/{lot_id}:sell", dependencies=deps)
    def sell_from_lot(lot_id: str, body: LotQty,
                      tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return hosp_mod.sell_from_lot(db, tenant_id=tenant_id, lot_id=lot_id,
                                      qty=body.qty)

    @app.post("/v1/lots/{lot_id}:isolate", dependencies=deps)
    def isolate_lot(lot_id: str, body: LotIsolate,
                    tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return hosp_mod.isolate_lot(db, tenant_id=tenant_id, lot_id=lot_id,
                                    qty=body.qty)

    @app.get("/v1/lots/{lot_id}/trace", dependencies=deps)
    def trace_lot(lot_id: str, tenant_id: str = Depends(_tenant),
                  db: Database = Depends(get_db)) -> dict[str, Any]:
        return hosp_mod.trace_lot(db, tenant_id=tenant_id, lot_id=lot_id)

    # -- confidential whistleblowing (no staff identity on submit/status) --

    @app.post("/v1/tips", dependencies=deps)
    def submit_tip(body: TipSubmit, tenant_id: str = Depends(_tenant),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        return wb_mod.submit_tip(db, tenant_id=tenant_id,
                                 category=body.category,
                                 subject_area=body.subject_area,
                                 body=body.body)

    @app.post("/v1/tips/{tip_id}:status", dependencies=deps)
    def tip_status(tip_id: str, body: TipStatusCheck,
                   tenant_id: str = Depends(_tenant),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        return wb_mod.check_tip_status(db, tenant_id=tenant_id, tip_id=tip_id,
                                       passphrase=body.passphrase)

    @app.get("/v1/tips", dependencies=deps)
    def list_tips(status: str | None = None,
                  tenant_id: str = Depends(_tenant),
                  staff_id: str = Depends(_staff),
                  db: Database = Depends(get_db)) -> dict[str, Any]:
        return wb_mod.list_tips(db, tenant_id=tenant_id, status=status)

    @app.post("/v1/tips/{tip_id}:update", dependencies=deps)
    def update_tip(tip_id: str, body: TipUpdate,
                   tenant_id: str = Depends(_tenant),
                   staff_id: str = Depends(_staff),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        return wb_mod.update_tip(db, tenant_id=tenant_id, tip_id=tip_id,
                                 status=body.status,
                                 reviewer_note=body.reviewer_note,
                                 reviewer=staff_id)

    # -- digital escrow ---------------------------------------------------

    @app.post("/v1/escrows", dependencies=deps)
    def create_escrow(body: EscrowCreate, tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return escrow_mod.create_escrow(
            db, tenant_id=tenant_id, buyer_ref=body.buyer_ref,
            seller_ref=body.seller_ref, amount_kobo=body.amount_kobo,
            condition_desc=body.condition_desc,
            idempotency_key=body.idempotency_key, currency=body.currency)

    @app.post("/v1/escrows/{escrow_id}:confirm-delivery", dependencies=deps)
    def confirm_delivery(escrow_id: str, tenant_id: str = Depends(_tenant),
                         staff_id: str = Depends(_staff),
                         db: Database = Depends(get_db)) -> dict[str, Any]:
        return escrow_mod.confirm_delivery(db, tenant_id=tenant_id,
                                           escrow_id=escrow_id,
                                           confirmed_by=staff_id)

    @app.post("/v1/escrows/{escrow_id}:refund", dependencies=deps)
    def refund_escrow(escrow_id: str, body: DisputeRequest,
                      tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return escrow_mod.refund_escrow(db, tenant_id=tenant_id,
                                        escrow_id=escrow_id,
                                        reason=body.reason)

    @app.post("/v1/escrows/{escrow_id}:dispute", dependencies=deps)
    def dispute_escrow(escrow_id: str, body: DisputeRequest,
                       tenant_id: str = Depends(_tenant),
                       staff_id: str = Depends(_staff),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return escrow_mod.dispute_escrow(db, tenant_id=tenant_id,
                                         escrow_id=escrow_id,
                                         disputed_by=staff_id,
                                         reason=body.reason)

    @app.post("/v1/escrows/{escrow_id}:resolve", dependencies=deps)
    def resolve_escrow(escrow_id: str, body: ResolveRequest,
                       tenant_id: str = Depends(_tenant),
                       staff_id: str = Depends(_staff),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return escrow_mod.resolve_dispute(db, tenant_id=tenant_id,
                                          escrow_id=escrow_id,
                                          resolution=body.resolution,
                                          resolved_by=staff_id)

    # -- product authentication & inventory counts -------------------------

    @app.post("/v1/lots/{lot_id}/units:mint", dependencies=deps)
    def mint_units(lot_id: str, body: MintUnits,
                   tenant_id: str = Depends(_tenant),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        return integrity_mod.mint_unit_codes(db, tenant_id=tenant_id,
                                             lot_id=lot_id, count=body.count)

    @app.post("/v1/units:verify", dependencies=deps)
    def verify_unit(body: VerifyUnit, tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return integrity_mod.verify_unit(db, tenant_id=tenant_id,
                                         unit_code=body.unit_code)

    @app.post("/v1/lots/{lot_id}:count", dependencies=deps)
    def record_count(lot_id: str, body: InventoryCount,
                     tenant_id: str = Depends(_tenant),
                     staff_id: str = Depends(_staff),
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        return integrity_mod.record_count(db, tenant_id=tenant_id,
                                          lot_id=lot_id,
                                          counted_qty=body.counted_qty,
                                          counted_by=staff_id)

    # -- insurance evidence bundles ----------------------------------------

    @app.post("/v1/evidence-bundles", dependencies=deps)
    def compile_bundle(body: BundleCompile, tenant_id: str = Depends(_tenant),
                       staff_id: str = Depends(_staff),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return integrity_mod.compile_evidence_bundle(
            db, tenant_id=tenant_id, case_ref=body.case_ref,
            compiled_by=staff_id)

    @app.get("/v1/evidence-bundles/{bundle_id}", dependencies=deps)
    def get_bundle(bundle_id: str, tenant_id: str = Depends(_tenant),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        return integrity_mod.get_evidence_bundle(db, tenant_id=tenant_id,
                                                 bundle_id=bundle_id)

    return app
