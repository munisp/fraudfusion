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

import json
import os
import secrets
from typing import Any, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

from . import adapters as adapters_mod
from . import aid as aid_mod
from . import codes as codes_mod
from . import credentials as cred_mod
from . import escrow as escrow_mod
from . import fortify as fortify_mod
from . import gate as gate_mod
from . import hospitality as hosp_mod
from . import importers as importers_mod
from . import integrity as integrity_mod
from . import network as network_mod
from . import payroll as payroll_mod
from . import procurement as proc_mod
from . import registry as registry_mod
from . import schemes as schemes_mod
from . import studio as studio_mod
from . import currency as currency_mod
from . import voting as voting_mod
from . import transit as transit_mod
from . import pharma as pharma_mod
from . import exams as exams_mod
from . import markets as markets_mod
from . import warehouse as warehouse_mod
from . import outbox as outbox_mod
from . import publisher as publisher_mod
from . import lakehouse as lakehouse_mod
from . import workflows as workflows_mod
from . import cv_guard as cv_mod
from . import behavioral as behavioral_mod
from . import triage as triage_mod
from . import rings as rings_mod
from . import forecast as forecast_mod
from . import innovations as innov_mod
from . import payments as payments_mod
from . import identity as identity_mod
from . import ratelimit as ratelimit_mod
from . import pii as pii_mod
from . import ussd as ussd_mod
from . import metrics as metrics_mod
from . import reputation as reputation_mod
from . import agents as agents_mod
from . import whatsapp as whatsapp_mod
from . import tickets as tickets_mod
from . import transfers as transfers_mod
from . import vendors as vendors_mod
from . import titles as titles_mod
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


def _identity_claims(authorization: Optional[str],
                     tenant_id: Optional[str]) -> Optional[dict]:
    """Verified identity from an ffid bearer token, if presented."""
    if not authorization or not authorization.startswith("Bearer ffid."):
        return None
    claims = identity_mod.verify_token(authorization[7:],
                                       tenant_id=tenant_id or "")
    return claims


def _privileged(
        x_staff_id: Optional[str] = Header(default=None),
        x_staff_role: Optional[str] = Header(default=None),
        authorization: Optional[str] = Header(default=None),
        x_tenant_id: Optional[str] = Header(default=None)) -> str:
    """Privileged actions (imports, dual-control decisions, workflow runs,
    analytics publishing) require a manager/admin role. Round 60: the role
    comes from a VERIFIED identity token (Bearer ffid.…) — raw X-Staff-Role
    headers are honoured only when FF_DEV_HEADER_AUTH=1 (tests/local dev),
    so a route that ever bypasses the gateway no longer hands admin to
    anyone who can set a header."""
    claims = _identity_claims(authorization, x_tenant_id)
    if claims is not None:
        if claims["role"] not in ("manager", "admin"):
            raise HTTPException(
                status_code=403,
                detail="privileged action requires staff role manager|admin")
        return claims["staff_id"]
    if not identity_mod.header_auth_allowed():
        raise HTTPException(
            status_code=403,
            detail="header-based staff identity disabled — present a"
                   " Bearer ffid identity token (POST /v1/identity/token)")
    if not x_staff_id:
        raise HTTPException(status_code=400, detail="X-Staff-Id required")
    if (x_staff_role or "").lower() not in ("manager", "admin"):
        raise HTTPException(
            status_code=403,
            detail="privileged action requires staff role manager|admin")
    return x_staff_id


def _staff(x_staff_id: Optional[str] = Header(default=None),
           authorization: Optional[str] = Header(default=None),
           x_tenant_id: Optional[str] = Header(default=None)) -> str:
    claims = _identity_claims(authorization, x_tenant_id)
    if claims is not None:
        return claims["staff_id"]
    if not identity_mod.header_auth_allowed():
        raise HTTPException(
            status_code=403,
            detail="header-based staff identity disabled — present a"
                   " Bearer ffid identity token (POST /v1/identity/token)")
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
    venue_lat: float | None = Field(default=None, ge=-90, le=90)
    venue_lng: float | None = Field(default=None, ge=-180, le=180)
    geofence_m: int = Field(default=0, ge=0, le=100_000)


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
    latitude: float | None = Field(default=None, ge=-90, le=90)
    longitude: float | None = Field(default=None, ge=-180, le=180)
    accuracy_m: float | None = Field(default=None, ge=0, le=100_000)


class ScanBatch(BaseModel):
    gate_id: str = Field(min_length=1)
    scans: list[ScanItem] = Field(min_length=1, max_length=10_000)
    staff_name: str | None = Field(default=None, max_length=160)
    staff_phone: str | None = Field(default=None, max_length=40)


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


class SourceRegister(BaseModel):
    kind: str = Field(min_length=1)
    name: str = Field(min_length=1)
    base_url: str = Field(min_length=8)


class RegistryCheck(BaseModel):
    kind: str = Field(min_length=1)
    subject: str = Field(min_length=4)


class VerdictHistory(BaseModel):
    subject: str = Field(min_length=4)


class AlertUpdate(BaseModel):
    status: str = Field(min_length=1)


class SchemeRegister(BaseModel):
    name: str = Field(min_length=1)
    operator_id: str | None = None
    promised_return_pct: float | None = Field(default=None, ge=0)
    promised_period_days: int | None = Field(default=None, ge=1)


class FlowRecord(BaseModel):
    investor_ref: str = Field(min_length=1)
    kind: str = Field(min_length=1)
    amount_kobo: int = Field(gt=0)


class SchemeLookup(BaseModel):
    name: str = Field(min_length=1)


class UnitCodeIssue(BaseModel):
    unit_code: str = Field(min_length=1)


class CodeVerify(BaseModel):
    code: str = Field(min_length=8)


class CsvImport(BaseModel):
    csv: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1, max_length=128)


class LiveCodeVerify(BaseModel):
    code: str = Field(min_length=8)


class EventControls(BaseModel):
    transfer_lock_hours: int | None = Field(default=None, ge=0, le=720)
    per_buyer_limit: int | None = Field(default=None, ge=0, le=1000)


class ElectionCreate(BaseModel):
    name: str = Field(min_length=1, max_length=300)
    starts_at: str | None = None


class DelegateAccredit(BaseModel):
    delegate_ref: str = Field(min_length=1)
    full_name: str = Field(min_length=1)
    phone: str = Field(min_length=4, max_length=40)


class BallotCast(BaseModel):
    credential_code: str = Field(min_length=8)
    choice: str = Field(min_length=1)


class RouteCreate(BaseModel):
    name: str = Field(min_length=1)
    origin: str = Field(min_length=1)
    destination: str = Field(min_length=1)
    fare_kobo: int = Field(ge=0)


class TripCreate(BaseModel):
    route_id: str = Field(min_length=1)
    vehicle_plate: str = Field(min_length=1)
    departs_at: str = Field(min_length=1)
    capacity: int = Field(gt=0, le=100_000)


class TripTicketSell(BaseModel):
    idempotency_key: str = Field(min_length=1)


class BoardRequest(BaseModel):
    serial_human: str = Field(min_length=1)


class ProductRegister(BaseModel):
    name: str = Field(min_length=1)
    regulator_no: str = Field(min_length=1)
    manufacturer: str = Field(min_length=1)


class ExamCreate(BaseModel):
    name: str = Field(min_length=1)
    starts_at: str = Field(min_length=1)
    capacity: int = Field(gt=0, le=5_000_000)


class CandidateRegister(BaseModel):
    candidate_no: str = Field(min_length=1)
    full_name: str = Field(min_length=1)
    phone: str | None = Field(default=None, max_length=40)


class ScriptSeal(BaseModel):
    batch_key: str = Field(min_length=1)
    script_ids: list[str] = Field(min_length=1, max_length=100_000)


class MarketCreate(BaseModel):
    name: str = Field(min_length=1)
    lga: str = Field(min_length=1)


class CollectorAdd(BaseModel):
    full_name: str = Field(min_length=1)
    phone: str = Field(min_length=4, max_length=40)


class ReceiptIssue(BaseModel):
    collector_id: str = Field(min_length=1)
    payer_ref: str = Field(min_length=1)
    amount_kobo: int = Field(gt=0)


class WarehouseCreate(BaseModel):
    name: str = Field(min_length=1)
    location: str = Field(min_length=1)
    capacity_bags: int = Field(gt=0)


class IntakeRequest(BaseModel):
    batch_key: str = Field(min_length=1)
    commodity: str = Field(min_length=1)
    grade: str | None = None
    bag_ids: list[str] = Field(min_length=1, max_length=1_000_000)


class WithdrawalRequest(BaseModel):
    bags: int = Field(gt=0)
    reason: str = Field(min_length=1)


class WithdrawalDecision(BaseModel):
    approve: bool


class TemplateCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    design: dict = Field(default_factory=dict)


class InspectRequest(BaseModel):
    code: str = Field(min_length=8)
    serial: str | None = None

class PersonRegister(BaseModel):
    person_ref: str = Field(min_length=1)
    identity_raw: str = Field(min_length=4)
    full_name: str = Field(min_length=1)


class PersonStatus(BaseModel):
    status: str = Field(min_length=1)


class EmploymentAdd(BaseModel):
    person_id: str = Field(min_length=1)
    agency: str = Field(min_length=1)
    role: str = Field(min_length=1)
    salary_account_raw: str = Field(min_length=4)
    monthly_kobo: int = Field(gt=0)


class PayrollRunCreate(BaseModel):
    period: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1, max_length=128)


class OperatorRegister(BaseModel):
    operator_type: str = Field(min_length=1)
    name: str = Field(min_length=1)
    license_ref: str = Field(min_length=1)


class OperatorStatus(BaseModel):
    status: str = Field(min_length=1)


class PolicyRegister(BaseModel):
    operator_id: str = Field(min_length=1)
    policy_code: str = Field(min_length=1)
    holder_name: str = Field(min_length=1)
    premium_kobo: int = Field(default=0, ge=0)


class PolicyVerify(BaseModel):
    policy_code: str = Field(min_length=1)


class BidderRegister(BaseModel):
    name: str = Field(min_length=1)
    beneficial_owners: str = Field(default="")


class TenderCreate(BaseModel):
    ref: str = Field(min_length=1)
    title: str = Field(min_length=1)
    budget_kobo: int = Field(gt=0)


class BidSubmit(BaseModel):
    bidder_id: str = Field(min_length=1)
    amount_kobo: int = Field(gt=0)


class AwardRequest(BaseModel):
    bid_id: str = Field(min_length=1)


class MilestoneAdd(BaseModel):
    seq: int = Field(ge=1)
    amount_kobo: int = Field(gt=0)


class EvidenceSubmit(BaseModel):
    evidence_hash: str = Field(min_length=16)


class TitleRegister(BaseModel):
    title_ref: str = Field(min_length=1)
    parcel_ref: str = Field(min_length=1)
    owner_name: str = Field(min_length=1)
    doc_hash: str = Field(min_length=16)


class TitleVerify(BaseModel):
    title_ref: str = Field(min_length=1)
    doc_hash: str = Field(min_length=1)


class CollateralPledge(BaseModel):
    title_id: str = Field(min_length=1)
    lender: str = Field(min_length=1)
    loan_ref: str = Field(min_length=1)
    doc_hash: str = Field(min_length=16)


class BeneficiaryRegister(BaseModel):
    identity_raw: str = Field(min_length=4)
    full_name: str = Field(min_length=1)
    program: str = Field(min_length=1)
    wallet_ref: str = Field(min_length=1)


class DistributionCreate(BaseModel):
    program: str = Field(min_length=1)
    idempotency_key: str = Field(min_length=1, max_length=128)


class DistributionPay(BaseModel):
    beneficiary_id: str = Field(min_length=1)
    amount_kobo: int = Field(gt=0)
    destination_wallet: str = Field(min_length=1)


class InstitutionRegister(BaseModel):
    name: str = Field(min_length=1)
    code: str = Field(min_length=1)


class InstitutionStatus(BaseModel):
    status: str = Field(min_length=1)


class CredentialIssue(BaseModel):
    institution_id: str = Field(min_length=1)
    credential_ref: str = Field(min_length=1)
    holder_identity_raw: str = Field(min_length=4)
    title: str = Field(min_length=1)
    year: int = Field(ge=1950, le=2100)


class CredentialVerify(BaseModel):
    credential_ref: str = Field(min_length=1)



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
            " capacity, venue_lat, venue_lng, geofence_m)"
            " VALUES (:id, :t, :n, :v, :sa, :c, :vlat, :vlng, :gf)",
            {"id": eid, "t": tenant_id, "n": body.name, "v": body.venue,
             "sa": body.starts_at, "c": body.capacity,
             "vlat": body.venue_lat, "vlng": body.venue_lng,
             "gf": body.geofence_m})
        return {"event_id": eid, "status": "open"}

    @app.get("/v1/events", dependencies=deps)
    def list_events(tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        rows = db.query(
            "SELECT id, name, venue, starts_at, capacity, status"
            " FROM ev_events WHERE tenant_id = :t ORDER BY starts_at DESC",
            {"t": tenant_id})
        return {"events": [
            {"event_id": r["id"], "name": r["name"], "venue": r["venue"],
             "starts_at": str(r["starts_at"]), "capacity": r["capacity"],
             "status": r["status"]} for r in rows]}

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
               staff_id: str = Depends(_privileged),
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
            scans=[s.model_dump() for s in body.scans],
            staff_name=body.staff_name, staff_phone=body.staff_phone)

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


    # -- Round 41: verified payroll registry (ghost-worker control) --------

    @app.post("/v1/payroll/persons", dependencies=deps)
    def register_person(body: PersonRegister,
                        tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return payroll_mod.register_person(
            db, tenant_id=tenant_id, person_ref=body.person_ref,
            identity_raw=body.identity_raw, full_name=body.full_name)

    @app.post("/v1/payroll/persons/{person_id}:status", dependencies=deps)
    def person_status(person_id: str, body: PersonStatus,
                      tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return payroll_mod.update_person_status(
            db, tenant_id=tenant_id, person_id=person_id, status=body.status)

    @app.post("/v1/payroll/employments", dependencies=deps)
    def add_employment(body: EmploymentAdd,
                       tenant_id: str = Depends(_tenant),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return payroll_mod.add_employment(
            db, tenant_id=tenant_id, person_id=body.person_id,
            agency=body.agency, role=body.role,
            salary_account_raw=body.salary_account_raw,
            monthly_kobo=body.monthly_kobo)

    @app.post("/v1/payroll/runs", dependencies=deps)
    def create_run(body: PayrollRunCreate,
                   tenant_id: str = Depends(_tenant),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        return payroll_mod.create_run(db, tenant_id=tenant_id,
                                      period=body.period,
                                      idempotency_key=body.idempotency_key)

    @app.post("/v1/payroll/runs/{run_id}:pay", dependencies=deps)
    def pay_run(run_id: str, tenant_id: str = Depends(_tenant),
                db: Database = Depends(get_db)) -> dict[str, Any]:
        return payroll_mod.pay_run(db, tenant_id=tenant_id, run_id=run_id)

    @app.get("/v1/payroll/ghost-report", dependencies=deps)
    def ghost_report(tenant_id: str = Depends(_tenant),
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        return payroll_mod.ghost_report(db, tenant_id=tenant_id)

    # -- Round 41: operator & policy verification ---------------------------

    @app.post("/v1/registry/operators", dependencies=deps)
    def register_operator(body: OperatorRegister,
                          tenant_id: str = Depends(_tenant),
                          db: Database = Depends(get_db)) -> dict[str, Any]:
        return registry_mod.register_operator(
            db, tenant_id=tenant_id, operator_type=body.operator_type,
            name=body.name, license_ref=body.license_ref)

    @app.post("/v1/registry/operators/{operator_id}:status",
              dependencies=deps)
    def operator_status(operator_id: str, body: OperatorStatus,
                        tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return registry_mod.set_operator_status(
            db, tenant_id=tenant_id, operator_id=operator_id,
            status=body.status)

    @app.post("/v1/registry/policies", dependencies=deps)
    def register_policy(body: PolicyRegister,
                        tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return registry_mod.register_policy(
            db, tenant_id=tenant_id, operator_id=body.operator_id,
            policy_code=body.policy_code, holder_name=body.holder_name,
            premium_kobo=body.premium_kobo)

    @app.post("/v1/registry/policies:verify", dependencies=deps)
    def verify_policy(body: PolicyVerify,
                      tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return registry_mod.verify_policy(db, tenant_id=tenant_id,
                                          policy_code=body.policy_code)

    # -- Round 41: procurement integrity -------------------------------------

    @app.post("/v1/procurement/bidders", dependencies=deps)
    def register_bidder(body: BidderRegister,
                        tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return proc_mod.register_bidder(
            db, tenant_id=tenant_id, name=body.name,
            beneficial_owners=body.beneficial_owners)

    @app.post("/v1/procurement/tenders", dependencies=deps)
    def create_tender(body: TenderCreate,
                      tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return proc_mod.create_tender(db, tenant_id=tenant_id, ref=body.ref,
                                      title=body.title,
                                      budget_kobo=body.budget_kobo)

    @app.post("/v1/procurement/tenders/{tender_id}/bids", dependencies=deps)
    def submit_bid(tender_id: str, body: BidSubmit,
                   tenant_id: str = Depends(_tenant),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        return proc_mod.submit_bid(db, tenant_id=tenant_id,
                                   tender_id=tender_id,
                                   bidder_id=body.bidder_id,
                                   amount_kobo=body.amount_kobo)

    @app.post("/v1/procurement/tenders/{tender_id}:award", dependencies=deps)
    def award_tender(tender_id: str, body: AwardRequest,
                     tenant_id: str = Depends(_tenant),
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        return proc_mod.award_tender(db, tenant_id=tenant_id,
                                     tender_id=tender_id, bid_id=body.bid_id)

    @app.post("/v1/procurement/tenders/{tender_id}/milestones",
              dependencies=deps)
    def add_milestone(tender_id: str, body: MilestoneAdd,
                      tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return proc_mod.add_milestone(db, tenant_id=tenant_id,
                                      tender_id=tender_id, seq=body.seq,
                                      amount_kobo=body.amount_kobo)

    @app.post("/v1/procurement/milestones/{milestone_id}:evidence",
              dependencies=deps)
    def milestone_evidence(milestone_id: str, body: EvidenceSubmit,
                           tenant_id: str = Depends(_tenant),
                           db: Database = Depends(get_db)) -> dict[str, Any]:
        return proc_mod.submit_milestone_evidence(
            db, tenant_id=tenant_id, milestone_id=milestone_id,
            evidence_hash=body.evidence_hash)

    @app.post("/v1/procurement/milestones/{milestone_id}:release",
              dependencies=deps)
    def milestone_release(milestone_id: str,
                          tenant_id: str = Depends(_tenant),
                          db: Database = Depends(get_db)) -> dict[str, Any]:
        return proc_mod.release_milestone(db, tenant_id=tenant_id,
                                          milestone_id=milestone_id)

    # -- Round 41: title & collateral registry --------------------------------

    @app.post("/v1/titles", dependencies=deps)
    def register_title(body: TitleRegister,
                       tenant_id: str = Depends(_tenant),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return titles_mod.register_title(
            db, tenant_id=tenant_id, title_ref=body.title_ref,
            parcel_ref=body.parcel_ref, owner_name=body.owner_name,
            doc_hash=body.doc_hash)

    @app.post("/v1/titles:verify", dependencies=deps)
    def verify_title(body: TitleVerify,
                     tenant_id: str = Depends(_tenant),
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        return titles_mod.verify_title(db, tenant_id=tenant_id,
                                       title_ref=body.title_ref,
                                       presented_doc_hash=body.doc_hash)

    @app.post("/v1/collateral", dependencies=deps)
    def pledge_collateral(body: CollateralPledge,
                          tenant_id: str = Depends(_tenant),
                          db: Database = Depends(get_db)) -> dict[str, Any]:
        return titles_mod.pledge_collateral(
            db, tenant_id=tenant_id, title_id=body.title_id,
            lender=body.lender, loan_ref=body.loan_ref,
            presented_doc_hash=body.doc_hash)

    @app.post("/v1/collateral/{collateral_id}:release", dependencies=deps)
    def release_collateral(collateral_id: str,
                           tenant_id: str = Depends(_tenant),
                           db: Database = Depends(get_db)) -> dict[str, Any]:
        return titles_mod.release_collateral(
            db, tenant_id=tenant_id, collateral_id=collateral_id)

    # -- Round 41: aid & subsidy distribution integrity ------------------------

    @app.post("/v1/aid/beneficiaries", dependencies=deps)
    def register_beneficiary(body: BeneficiaryRegister,
                             tenant_id: str = Depends(_tenant),
                             db: Database = Depends(get_db)) -> dict[str, Any]:
        return aid_mod.register_beneficiary(
            db, tenant_id=tenant_id, identity_raw=body.identity_raw,
            full_name=body.full_name, program=body.program,
            wallet_ref=body.wallet_ref)

    @app.post("/v1/aid/distributions", dependencies=deps)
    def create_distribution(body: DistributionCreate,
                            tenant_id: str = Depends(_tenant),
                            db: Database = Depends(get_db)) -> dict[str, Any]:
        return aid_mod.create_distribution(
            db, tenant_id=tenant_id, program=body.program,
            idempotency_key=body.idempotency_key)

    @app.post("/v1/aid/distributions/{distribution_id}:pay",
              dependencies=deps)
    def pay_beneficiary(distribution_id: str, body: DistributionPay,
                        tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return aid_mod.pay_beneficiary(
            db, tenant_id=tenant_id, distribution_id=distribution_id,
            beneficiary_id=body.beneficiary_id,
            amount_kobo=body.amount_kobo,
            destination_wallet=body.destination_wallet)

    @app.post("/v1/aid/distributions/{distribution_id}:reconcile",
              dependencies=deps)
    def reconcile_distribution(distribution_id: str,
                               tenant_id: str = Depends(_tenant),
                               db: Database = Depends(get_db)) -> dict[str, Any]:
        return aid_mod.reconcile_distribution(
            db, tenant_id=tenant_id, distribution_id=distribution_id)

    # -- Round 41: credential verification --------------------------------------

    @app.post("/v1/credentials/institutions", dependencies=deps)
    def register_institution(body: InstitutionRegister,
                             tenant_id: str = Depends(_tenant),
                             db: Database = Depends(get_db)) -> dict[str, Any]:
        return cred_mod.register_institution(db, tenant_id=tenant_id,
                                             name=body.name, code=body.code)

    @app.post("/v1/credentials/institutions/{institution_id}:status",
              dependencies=deps)
    def institution_status(institution_id: str, body: InstitutionStatus,
                           tenant_id: str = Depends(_tenant),
                           db: Database = Depends(get_db)) -> dict[str, Any]:
        return cred_mod.set_institution_status(
            db, tenant_id=tenant_id, institution_id=institution_id,
            status=body.status)

    @app.post("/v1/credentials", dependencies=deps)
    def issue_credential(body: CredentialIssue,
                         tenant_id: str = Depends(_tenant),
                         db: Database = Depends(get_db)) -> dict[str, Any]:
        return cred_mod.issue_credential(
            db, tenant_id=tenant_id, institution_id=body.institution_id,
            credential_ref=body.credential_ref,
            holder_identity_raw=body.holder_identity_raw,
            title=body.title, year=body.year)

    @app.post("/v1/credentials:verify", dependencies=deps)
    def verify_credential(body: CredentialVerify,
                          tenant_id: str = Depends(_tenant),
                          db: Database = Depends(get_db)) -> dict[str, Any]:
        return cred_mod.verify_credential(db, tenant_id=tenant_id,
                                          credential_ref=body.credential_ref)


    # -- Round 42: cross-vertical network -----------------------------------

    @app.post("/v1/network:sweep", dependencies=deps)
    def network_sweep(tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return network_mod.sweep(db, tenant_id=tenant_id)

    @app.get("/v1/network/alerts", dependencies=deps)
    def network_alerts(status: str | None = None,
                       tenant_id: str = Depends(_tenant),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return network_mod.list_alerts(db, tenant_id=tenant_id,
                                       status=status)

    @app.post("/v1/network/alerts/{alert_id}:update", dependencies=deps)
    def network_alert_update(alert_id: str, body: AlertUpdate,
                             tenant_id: str = Depends(_tenant),
                             db: Database = Depends(get_db)) -> dict[str, Any]:
        return network_mod.update_alert(db, tenant_id=tenant_id,
                                        alert_id=alert_id, status=body.status)

    # -- Round 42: external registry adapters --------------------------------

    @app.post("/v1/integrations/sources", dependencies=deps)
    def register_source(body: SourceRegister,
                        tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return adapters_mod.register_source(db, tenant_id=tenant_id,
                                            kind=body.kind, name=body.name,
                                            base_url=body.base_url)

    @app.post("/v1/integrations:check", dependencies=deps)
    def registry_check(body: RegistryCheck,
                       tenant_id: str = Depends(_tenant),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return adapters_mod.check_registry(db, tenant_id=tenant_id,
                                           kind=body.kind,
                                           subject=body.subject)

    @app.post("/v1/integrations:history", dependencies=deps)
    def verdict_history(body: VerdictHistory,
                        tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return adapters_mod.verdict_history(db, tenant_id=tenant_id,
                                            subject=body.subject)


    # -- Round 43: investment-scheme early warning ----------------------------

    @app.post("/v1/schemes", dependencies=deps)
    def register_scheme(body: SchemeRegister,
                        tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return schemes_mod.register_scheme(
            db, tenant_id=tenant_id, name=body.name,
            operator_id=body.operator_id,
            promised_return_pct=body.promised_return_pct,
            promised_period_days=body.promised_period_days)

    @app.post("/v1/schemes/{scheme_id}/flows", dependencies=deps)
    def record_flow(scheme_id: str, body: FlowRecord,
                    tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return schemes_mod.record_flow(db, tenant_id=tenant_id,
                                       scheme_id=scheme_id,
                                       investor_ref=body.investor_ref,
                                       kind=body.kind,
                                       amount_kobo=body.amount_kobo)

    @app.post("/v1/schemes/{scheme_id}:assess", dependencies=deps)
    def assess_scheme(scheme_id: str, tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return schemes_mod.assess_scheme(db, tenant_id=tenant_id,
                                         scheme_id=scheme_id)

    @app.post("/v1/schemes:lookup", dependencies=deps)
    def scheme_lookup(body: SchemeLookup,
                      tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return schemes_mod.public_lookup(db, tenant_id=tenant_id,
                                         name=body.name)


    # -- Round 46: signed codes (unforgeable QR/barcode payloads) -------------

    @app.post("/v1/keys:ensure", dependencies=deps)
    def keys_ensure(tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return codes_mod.ensure_key(db, tenant_id=tenant_id)

    @app.post("/v1/keys:rotate", dependencies=deps)
    def keys_rotate(tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return codes_mod.rotate_key(db, tenant_id=tenant_id)

    @app.get("/v1/keys/public", dependencies=deps)
    def keys_public(tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return codes_mod.public_keys(db, tenant_id=tenant_id)

    @app.post("/v1/tickets/{ticket_id}:code", dependencies=deps)
    def ticket_code(ticket_id: str, tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return codes_mod.issue_ticket_code(db, tenant_id=tenant_id,
                                           ticket_id=ticket_id)

    @app.post("/v1/units:signed-code", dependencies=deps)
    def unit_code(body: UnitCodeIssue, tenant_id: str = Depends(_tenant),
                  db: Database = Depends(get_db)) -> dict[str, Any]:
        return codes_mod.issue_unit_code(db, tenant_id=tenant_id,
                                         unit_code=body.unit_code)

    @app.post("/v1/codes:verify", dependencies=deps)
    def code_verify(body: CodeVerify, tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return codes_mod.verify_code(db, tenant_id=tenant_id, code=body.code)


    # -- Round 47: bulk CSV importers + ops console ----------------------------

    @app.post("/v1/imports/{kind}", dependencies=deps)
    def import_csv(kind: str, body: CsvImport,
                   staff_id: str = Depends(_privileged),
                   tenant_id: str = Depends(_tenant),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        return importers_mod.import_csv(db, tenant_id=tenant_id, kind=kind,
                                        csv_text=body.csv,
                                        idempotency_key=body.idempotency_key)

    @app.get("/admin", include_in_schema=False)
    def admin_console() -> Any:
        from pathlib import Path
        from fastapi.responses import HTMLResponse
        html = (Path(__file__).parent / "admin_console.html").read_text()
        return HTMLResponse(html)

    @app.get("/gate", include_in_schema=False)
    def gate_scanner() -> Any:
        from pathlib import Path
        from fastapi.responses import HTMLResponse
        html = (Path(__file__).parent / "gate_scanner.html").read_text()
        return HTMLResponse(html)


    # -- Round 48: ticket fortification ---------------------------------------

    @app.post("/v1/tickets/{ticket_id}:live-code", dependencies=deps)
    def live_code(ticket_id: str, tenant_id: str = Depends(_tenant),
                  db: Database = Depends(get_db)) -> dict[str, Any]:
        return fortify_mod.live_code(db, tenant_id=tenant_id,
                                     ticket_id=ticket_id)

    @app.post("/v1/codes:verify-live", dependencies=deps)
    def verify_live(body: LiveCodeVerify, tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return fortify_mod.verify_live_code(db, tenant_id=tenant_id,
                                            code=body.code)

    @app.get("/v1/events/{event_id}/manifest", dependencies=deps)
    def gate_manifest(event_id: str, tenant_id: str = Depends(_tenant),
                      x_device_id: Optional[str] = Header(default=None),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        # W7: once a tenant has enrolled devices, the offline roster only
        # ships to known, active devices.
        gate_mod.require_device(db, tenant_id=tenant_id,
                                device_id=x_device_id)
        return fortify_mod.gate_manifest(db, tenant_id=tenant_id,
                                         event_id=event_id)

    @app.post("/v1/events/{event_id}:controls", dependencies=deps)
    def event_controls(event_id: str, body: EventControls,
                       tenant_id: str = Depends(_tenant),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return fortify_mod.set_event_controls(
            db, tenant_id=tenant_id, event_id=event_id,
            transfer_lock_hours=body.transfer_lock_hours,
            per_buyer_limit=body.per_buyer_limit)

    @app.get("/v1/batches/{batch_key}/provenance", dependencies=deps)
    def batch_provenance(batch_key: str, tenant_id: str = Depends(_tenant),
                         db: Database = Depends(get_db)) -> dict[str, Any]:
        return fortify_mod.batch_provenance(db, tenant_id=tenant_id,
                                            batch_key=batch_key)

    # -- Round 49: planner ticket studio + currency-grade security ------------

    @app.post("/v1/studio/templates", dependencies=deps)
    def studio_create_template(body: TemplateCreate,
                               tenant_id: str = Depends(_tenant),
                               db: Database = Depends(get_db)) -> dict[str, Any]:
        return studio_mod.create_template(db, tenant_id=tenant_id,
                                          name=body.name, design=body.design)

    @app.get("/v1/studio/templates", dependencies=deps)
    def studio_list_templates(tenant_id: str = Depends(_tenant),
                              db: Database = Depends(get_db)) -> dict[str, Any]:
        return studio_mod.list_templates(db, tenant_id=tenant_id)

    @app.get("/v1/tickets/{ticket_id}/qr.png", dependencies=deps)
    def ticket_qr(ticket_id: str, tenant_id: str = Depends(_tenant),
                  db: Database = Depends(get_db)) -> Any:
        return studio_mod.ticket_qr_png(db, tenant_id=tenant_id,
                                        ticket_id=ticket_id)

    @app.get("/v1/events/{event_id}/print-sheet.pdf", dependencies=deps)
    def print_sheet(event_id: str, batch_key: str,
                    template_id: str | None = None,
                    tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> Any:
        return studio_mod.print_sheet_pdf(db, tenant_id=tenant_id,
                                          event_id=event_id,
                                          batch_key=batch_key,
                                          template_id=template_id)

    @app.get("/v1/events/{event_id}/attendees.csv", dependencies=deps)
    def attendees(event_id: str, tenant_id: str = Depends(_tenant),
                  db: Database = Depends(get_db)) -> Any:
        return studio_mod.attendees_csv(db, tenant_id=tenant_id,
                                        event_id=event_id)

    @app.post("/v1/codes:inspect", dependencies=deps)
    def code_inspect(body: InspectRequest, tenant_id: str = Depends(_tenant),
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        return currency_mod.inspect_code(db, tenant_id=tenant_id,
                                         code=body.code,
                                         serial=body.serial)

    @app.get("/v1/batches/{batch_key}/serial-audit", dependencies=deps)
    def serial_audit(batch_key: str, tenant_id: str = Depends(_tenant),
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        return currency_mod.serial_continuity_audit(
            db, tenant_id=tenant_id, batch_key=batch_key)


    # -- Round 51: adjacent verticals ----------------------------------------

    @app.post("/v1/elections", dependencies=deps)
    def election_create(body: ElectionCreate,
                        tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return voting_mod.create_election(db, tenant_id=tenant_id,
                                          name=body.name,
                                          starts_at=body.starts_at)

    @app.post("/v1/elections/{election_id}/delegates", dependencies=deps)
    def delegate_accredit(election_id: str, body: DelegateAccredit,
                          tenant_id: str = Depends(_tenant),
                          db: Database = Depends(get_db)) -> dict[str, Any]:
        return voting_mod.accredit_delegate(
            db, tenant_id=tenant_id, election_id=election_id,
            delegate_ref=body.delegate_ref, full_name=body.full_name,
            phone=body.phone)

    @app.post("/v1/delegates/{delegate_id}:revoke", dependencies=deps)
    def delegate_revoke(delegate_id: str, tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return voting_mod.revoke_delegate(db, tenant_id=tenant_id,
                                          delegate_id=delegate_id)

    @app.post("/v1/elections/{election_id}/ballots", dependencies=deps)
    def ballot_cast(election_id: str, body: BallotCast,
                    tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return voting_mod.cast_ballot(db, tenant_id=tenant_id,
                                      election_id=election_id,
                                      credential_code=body.credential_code,
                                      choice=body.choice)

    @app.get("/v1/elections/{election_id}/tally", dependencies=deps)
    def election_tally(election_id: str, tenant_id: str = Depends(_tenant),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return voting_mod.tally(db, tenant_id=tenant_id,
                                election_id=election_id)

    @app.post("/v1/routes", dependencies=deps)
    def route_create(body: RouteCreate, tenant_id: str = Depends(_tenant),
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        return transit_mod.create_route(
            db, tenant_id=tenant_id, name=body.name, origin=body.origin,
            destination=body.destination, fare_kobo=body.fare_kobo)

    @app.post("/v1/trips", dependencies=deps)
    def trip_create(body: TripCreate, tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return transit_mod.create_trip(
            db, tenant_id=tenant_id, route_id=body.route_id,
            vehicle_plate=body.vehicle_plate, departs_at=body.departs_at,
            capacity=body.capacity)

    @app.post("/v1/trips/{trip_id}/tickets", dependencies=deps)
    def trip_ticket_sell(trip_id: str, body: TripTicketSell,
                         tenant_id: str = Depends(_tenant),
                         db: Database = Depends(get_db)) -> dict[str, Any]:
        return transit_mod.sell_trip_ticket(
            db, tenant_id=tenant_id, trip_id=trip_id,
            idempotency_key=body.idempotency_key)

    @app.post("/v1/trips/{trip_id}:board", dependencies=deps)
    def trip_board(trip_id: str, body: BoardRequest,
                   tenant_id: str = Depends(_tenant),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        return transit_mod.board(db, tenant_id=tenant_id, trip_id=trip_id,
                                 serial_human=body.serial_human)

    @app.get("/v1/trips/{trip_id}/manifest", dependencies=deps)
    def trip_manifest(trip_id: str, tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return transit_mod.manifest(db, tenant_id=tenant_id, trip_id=trip_id)

    @app.post("/v1/products", dependencies=deps)
    def product_register(body: ProductRegister,
                         tenant_id: str = Depends(_tenant),
                         db: Database = Depends(get_db)) -> dict[str, Any]:
        return pharma_mod.register_product(
            db, tenant_id=tenant_id, name=body.name,
            regulator_no=body.regulator_no, manufacturer=body.manufacturer)

    @app.post("/v1/products/{product_id}:recall", dependencies=deps)
    def product_recall(product_id: str, tenant_id: str = Depends(_tenant),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return pharma_mod.recall_product(db, tenant_id=tenant_id,
                                         product_id=product_id)

    @app.get("/v1/products:lookup", dependencies=deps)
    def product_lookup(regulator_no: str, tenant_id: str = Depends(_tenant),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return pharma_mod.product_status(db, tenant_id=tenant_id,
                                         regulator_no=regulator_no)

    @app.post("/v1/exams", dependencies=deps)
    def exam_create(body: ExamCreate, tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return exams_mod.create_exam(db, tenant_id=tenant_id, name=body.name,
                                     starts_at=body.starts_at,
                                     capacity=body.capacity)

    @app.post("/v1/exams/{exam_id}/candidates", dependencies=deps)
    def candidate_register(exam_id: str, body: CandidateRegister,
                           tenant_id: str = Depends(_tenant),
                           db: Database = Depends(get_db)) -> dict[str, Any]:
        return exams_mod.register_candidate(
            db, tenant_id=tenant_id, exam_id=exam_id,
            candidate_no=body.candidate_no, full_name=body.full_name,
            phone=body.phone)

    @app.post("/v1/exams/{exam_id}:admit", dependencies=deps)
    def candidate_admit(exam_id: str, body: dict,
                        tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return exams_mod.admit_candidate(
            db, tenant_id=tenant_id, exam_id=exam_id,
            candidate_no=str(body.get("candidate_no", "")))

    @app.post("/v1/exams/{exam_id}/scripts:seal", dependencies=deps)
    def scripts_seal(exam_id: str, body: ScriptSeal,
                     tenant_id: str = Depends(_tenant),
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        return exams_mod.seal_script_batch(
            db, tenant_id=tenant_id, exam_id=exam_id,
            batch_key=body.batch_key, script_ids=body.script_ids)

    @app.post("/v1/markets", dependencies=deps)
    def market_create(body: MarketCreate, tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return markets_mod.create_market(db, tenant_id=tenant_id,
                                         name=body.name, lga=body.lga)

    @app.post("/v1/markets/{market_id}/collectors", dependencies=deps)
    def collector_add(market_id: str, body: CollectorAdd,
                      tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return markets_mod.add_collector(db, tenant_id=tenant_id,
                                         market_id=market_id,
                                         full_name=body.full_name,
                                         phone=body.phone)

    @app.post("/v1/markets/{market_id}/receipts", dependencies=deps)
    def receipt_issue(market_id: str, body: ReceiptIssue,
                      tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return markets_mod.issue_receipt(
            db, tenant_id=tenant_id, market_id=market_id,
            collector_id=body.collector_id, payer_ref=body.payer_ref,
            amount_kobo=body.amount_kobo)

    @app.get("/v1/markets/{market_id}/collections", dependencies=deps)
    def market_collections(market_id: str, tenant_id: str = Depends(_tenant),
                           db: Database = Depends(get_db)) -> dict[str, Any]:
        return markets_mod.collections(db, tenant_id=tenant_id,
                                       market_id=market_id)

    @app.post("/v1/warehouses", dependencies=deps)
    def warehouse_create(body: WarehouseCreate,
                         tenant_id: str = Depends(_tenant),
                         db: Database = Depends(get_db)) -> dict[str, Any]:
        return warehouse_mod.create_warehouse(
            db, tenant_id=tenant_id, name=body.name, location=body.location,
            capacity_bags=body.capacity_bags)

    @app.post("/v1/warehouses/{warehouse_id}/intakes", dependencies=deps)
    def warehouse_intake(warehouse_id: str, body: IntakeRequest,
                         tenant_id: str = Depends(_tenant),
                         db: Database = Depends(get_db)) -> dict[str, Any]:
        return warehouse_mod.intake(
            db, tenant_id=tenant_id, warehouse_id=warehouse_id,
            batch_key=body.batch_key, commodity=body.commodity,
            grade=body.grade, bag_ids=body.bag_ids)

    @app.get("/v1/warehouses/{warehouse_id}/stock", dependencies=deps)
    def warehouse_stock(warehouse_id: str, tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return {"warehouse_id": warehouse_id,
                "bags_in_stock": warehouse_mod.stock(db, tenant_id,
                                                     warehouse_id)}

    @app.post("/v1/warehouses/{warehouse_id}/withdrawals", dependencies=deps)
    def withdrawal_request(warehouse_id: str, body: WithdrawalRequest,
                           tenant_id: str = Depends(_tenant),
                           staff_id: str = Depends(_staff),
                           db: Database = Depends(get_db)) -> dict[str, Any]:
        return warehouse_mod.request_withdrawal(
            db, tenant_id=tenant_id, warehouse_id=warehouse_id,
            bags=body.bags, reason=body.reason, requested_by=staff_id)

    @app.post("/v1/withdrawals/{withdrawal_id}:decide", dependencies=deps)
    def withdrawal_decide(withdrawal_id: str, body: WithdrawalDecision,
                          tenant_id: str = Depends(_tenant),
                          staff_id: str = Depends(_privileged),
                          db: Database = Depends(get_db)) -> dict[str, Any]:
        return warehouse_mod.decide_withdrawal(
            db, tenant_id=tenant_id, withdrawal_id=withdrawal_id,
            approve=body.approve, decided_by=staff_id)

    # -- Round 52: outbox -> stream -> lakehouse ------------------------------

    @app.get("/v1/analytics/outbox", dependencies=deps)
    def outbox_status(tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        row = db.query_one(
            "SELECT count(*) FILTER (WHERE published_at IS NULL) AS pending,"
            " count(*) AS total FROM ff_outbox WHERE tenant_id = :t",
            {"t": tenant_id})
        return {"pending": row["pending"], "total": row["total"]}

    @app.post("/v1/analytics:publish", dependencies=deps)
    def outbox_publish(staff_id: str = Depends(_privileged),
                       tenant_id: str = Depends(_tenant),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        try:
            sender = publisher_mod.KafkaSender()
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc))
        return publisher_mod.publish_pending(db, sender=sender)

    @app.post("/v1/analytics:export", dependencies=deps)
    def lakehouse_export(body: dict,
                         staff_id: str = Depends(_privileged),
                         tenant_id: str = Depends(_tenant),
                         db: Database = Depends(get_db)) -> dict[str, Any]:
        out_dir = str(body.get("out_dir") or "")
        if not out_dir:
            raise HTTPException(status_code=422, detail="out_dir required")
        return lakehouse_mod.export_jsonl(db, tenant_id=tenant_id,
                                          out_dir=out_dir)

    # -- Round 53/54: workflow activities + AI/ML/CV detection ---------------

    @app.post("/v1/workflows:run", dependencies=deps)
    def workflow_run(body: dict, staff_id: str = Depends(_privileged),
                     tenant_id: str = Depends(_tenant),
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        activities = {
            "escalate_stale_refund_holds":
                workflows_mod.escalate_stale_refund_holds,
            "escalate_stale_withdrawals":
                workflows_mod.escalate_stale_withdrawals,
            "scheme_freeze_review": workflows_mod.scheme_freeze_review,
        }
        fn = activities.get(str(body.get("activity", "")))
        if not fn:
            raise HTTPException(status_code=422,
                                detail="unknown activity; known: "
                                + ", ".join(sorted(activities)))
        return fn(db, tenant_id=tenant_id, **(body.get("args") or {}))

    @app.post("/v1/tickets/{ticket_id}:verify-frame", dependencies=deps)
    async def verify_frame(ticket_id: str, request: Request,
                           tenant_id: str = Depends(_tenant),
                           db: Database = Depends(get_db)) -> dict[str, Any]:
        png = await request.body()
        if len(png) < 100:
            raise HTTPException(status_code=422,
                                detail="frame image body required")
        return cv_mod.verify_frame(db, tenant_id=tenant_id,
                                   ticket_id=ticket_id, png_bytes=png)

    @app.get("/v1/analytics/gates/{event_id}/anomalies", dependencies=deps)
    def gate_anomalies(event_id: str, tenant_id: str = Depends(_tenant),
                       db: Database = Depends(get_db)) -> dict[str, Any]:
        return behavioral_mod.gate_scan_anomalies(db, tenant_id=tenant_id,
                                                  event_id=event_id)

    @app.get("/v1/analytics/markets/{market_id}/collector-anomalies",
             dependencies=deps)
    def collector_anomalies(market_id: str,
                            tenant_id: str = Depends(_tenant),
                            db: Database = Depends(get_db)) -> dict[str, Any]:
        return behavioral_mod.collector_anomalies(db, tenant_id=tenant_id,
                                                  market_id=market_id)

    @app.post("/v1/analytics/rings:detect", dependencies=deps)
    def rings_detect(tenant_id: str = Depends(_tenant),
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        return rings_mod.detect_rings(db, tenant_id=tenant_id)

    @app.get("/v1/schemes/{scheme_id}/collapse-risk", dependencies=deps)
    def collapse_risk(scheme_id: str, tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return forecast_mod.collapse_probability(db, tenant_id=tenant_id,
                                                 scheme_id=scheme_id)

    @app.post("/v1/tips/{tip_id}:triage", dependencies=deps)
    def tip_triage(tip_id: str, tenant_id: str = Depends(_tenant),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        try:
            llm = triage_mod.OllamaClient()
        except RuntimeError as exc:
            raise HTTPException(status_code=503, detail=str(exc))
        return triage_mod.triage_tip(db, tenant_id=tenant_id,
                                     tip_id=tip_id, llm=llm)

    # -- Round 56: next-wave detection innovations ----------------------------

    @app.post("/v1/tips:dedup-scan", dependencies=deps)
    def tips_dedup(tenant_id: str = Depends(_tenant),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        return innov_mod.find_duplicate_tips(db, tenant_id=tenant_id)

    @app.get("/v1/analytics/refund-abuse", dependencies=deps)
    def refund_abuse(tenant_id: str = Depends(_tenant),
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        return innov_mod.refund_abuse_scores(db, tenant_id=tenant_id)

    @app.get("/v1/analytics/markets/{market_id}/seasonal", dependencies=deps)
    def levy_seasonal(market_id: str, tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return innov_mod.levy_seasonal_anomaly(db, tenant_id=tenant_id,
                                               market_id=market_id)

    @app.get("/v1/analytics/gates/{event_id}/impossible-travel",
             dependencies=deps)
    def gate_travel(event_id: str, tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return innov_mod.impossible_travel(db, tenant_id=tenant_id,
                                           event_id=event_id)

    @app.get("/v1/analytics/transit/leakage", dependencies=deps)
    def transit_leakage(tenant_id: str = Depends(_tenant),
                        db: Database = Depends(get_db)) -> dict[str, Any]:
        return innov_mod.transit_leakage(db, tenant_id=tenant_id)

    # -- Round 58: public verdict page ----------------------------------------

    @app.get("/v1/public/verify")
    def public_verify(code: str, request: Request,
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        """Public, read-only verdict oracle for anyone who scans a ticket
        QR with a generic browser. The tenant is taken from the signed
        payload itself; a forged payload fails signature verification, so
        the lookup can never be steered by attacker input. Rate limited
        in-process (R60 W4) so the oracle can't be used for mass
        enumeration of valid codes."""
        ratelimit_mod.check(request, "verify")
        try:
            _, body, _ = code.split(".")
            payload = json.loads(codes_mod._b64d(body))
            tenant = payload["tn"]
        except Exception:
            raise HTTPException(status_code=422, detail="malformed code")
        v = codes_mod.verify_code(db, tenant_id=tenant, code=code)
        metrics_mod.bump(db, tenant_id=tenant, metric="verify.served")
        metrics_mod.bump(
            db, tenant_id=tenant,
            metric="verify.genuine" if v.get("signature") == "valid"
                   and v.get("verdict") in ("admit", "genuine", "payee_ok")
                   else "verify.rejected")
        return v

    @app.get("/verify", include_in_schema=False)
    def verify_page(request: Request) -> Any:
        ratelimit_mod.check(request, "verify")
        from pathlib import Path
        from fastapi.responses import HTMLResponse
        html = (Path(__file__).parent / "verify_page.html").read_text()
        return HTMLResponse(html)

    # -- Round 59: cashless-venue payee codes (anti QR-swap) ------------------

    @app.post("/v1/merchants", dependencies=deps)
    def merchant_register(body: dict, tenant_id: str = Depends(_tenant),
                          db: Database = Depends(get_db)) -> dict[str, Any]:
        return payments_mod.register_merchant(
            db, tenant_id=tenant_id, name=str(body.get("name", "")),
            stall_ref=str(body.get("stall_ref", "")))

    @app.post("/v1/terminals/{terminal_id}:bind", dependencies=deps)
    def terminal_bind(terminal_id: str, body: dict,
                      tenant_id: str = Depends(_tenant),
                      db: Database = Depends(get_db)) -> dict[str, Any]:
        return payments_mod.bind_terminal(
            db, tenant_id=tenant_id, terminal_id=terminal_id,
            merchant_id=str(body.get("merchant_id", "")),
            event_id=body.get("event_id"))

    @app.post("/v1/terminals/{terminal_id}:payee-code", dependencies=deps)
    def payee_code(terminal_id: str, tenant_id: str = Depends(_tenant),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        return payments_mod.issue_payee_code(db, tenant_id=tenant_id,
                                             terminal_id=terminal_id)

    @app.get("/v1/public/pay")
    def public_pay(code: str, request: Request,
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        ratelimit_mod.check(request, "pay")
        v = payments_mod.public_payee_lookup(db, code=code)
        tenant = v.get("tenant_id")
        if tenant:
            metrics_mod.bump(db, tenant_id=tenant, metric="pay.served")
            if v.get("verdict") != "payee_ok":
                metrics_mod.bump(db, tenant_id=tenant,
                                 metric="pay.rejected")
        return v

    @app.post("/v1/public/pay/confirm")
    def public_pay_confirm(body: dict, request: Request,
                           db: Database = Depends(get_db)) -> dict[str, Any]:
        ratelimit_mod.check(request, "pay")
        return payments_mod.confirm_payment(
            db, terminal_id=str(body.get("terminal_id", "")),
            merchant_id=str(body.get("merchant_id", "")),
            tenant_id=str(body.get("tenant_id", "")),
            amount_kobo=int(body.get("amount_kobo", 0)))

    @app.post("/v1/public/pay/report-wrong-merchant")
    def public_pay_report(body: dict, request: Request,
                          db: Database = Depends(get_db)) -> dict[str, Any]:
        ratelimit_mod.check(request, "pay")
        # W5: keyed fingerprint of the reporter's source — corroboration is
        # counted across DISTINCT sources, so one actor can't smear a
        # merchant with a flood of reports.
        fp = pii_mod.pii_hash(
            ratelimit_mod.client_ip(request) + "|"
            + (request.headers.get("user-agent") or ""))
        return payments_mod.report_wrong_merchant(
            db, terminal_id=str(body.get("terminal_id", "")),
            merchant_id=str(body.get("merchant_id", "")),
            tenant_id=str(body.get("tenant_id", "")),
            reporter_fp=fp)

    @app.get("/v1/events/{event_id}/swap-alerts", dependencies=deps)
    def swap_alerts(event_id: str, tenant_id: str = Depends(_tenant),
                    db: Database = Depends(get_db)) -> dict[str, Any]:
        return payments_mod.swap_alerts(db, tenant_id=tenant_id,
                                        event_id=event_id)

    @app.get("/pay", include_in_schema=False)
    def pay_page(request: Request) -> Any:
        ratelimit_mod.check(request, "pay")
        from pathlib import Path
        from fastapi.responses import HTMLResponse
        html = (Path(__file__).parent / "pay_page.html").read_text()
        return HTMLResponse(html)

    # -- Round 60: security hardening ----------------------------------------

    @app.post("/v1/identity/token", dependencies=deps)
    def identity_token(body: dict,
                       tenant_id: str = Depends(_tenant)) -> dict[str, Any]:
        """Issue a signed staff identity token (W1). Gated by the internal
        service token — this is the bootstrap seam the SSO/IdP integration
        will replace; it never self-mints without the service credential."""
        tok = identity_mod.issue_token(
            staff_id=str(body.get("staff_id", "")),
            role=str(body.get("role", "staff")),
            tenant_id=tenant_id,
            ttl_seconds=int(body.get("ttl_seconds", 8 * 3600)))
        return {"identity_token": tok, "token_type": "Bearer"}

    @app.post("/v1/keys/{key_id}:revoke", dependencies=deps)
    def key_revoke(key_id: str, tenant_id: str = Depends(_tenant),
                   staff_id: str = Depends(_privileged),
                   db: Database = Depends(get_db)) -> dict[str, Any]:
        return codes_mod.revoke_key(db, tenant_id=tenant_id, key_id=key_id)

    @app.get("/v1/outbox/verify-chain", dependencies=deps)
    def outbox_verify_chain(staff_id: str = Depends(_privileged),
                            db: Database = Depends(get_db)
                            ) -> dict[str, Any]:
        return outbox_mod.verify_chain(db)

    @app.get("/v1/settlement/ready", dependencies=deps)
    def settlement_ready(tenant_id: str = Depends(_tenant),
                         staff_id: str = Depends(_privileged),
                         db: Database = Depends(get_db)) -> dict[str, Any]:
        return payments_mod.settlement_ready(db, tenant_id=tenant_id)

    @app.post("/v1/gate/devices", dependencies=deps)
    def gate_device_enroll(body: dict, tenant_id: str = Depends(_tenant),
                           staff_id: str = Depends(_privileged),
                           db: Database = Depends(get_db)) -> dict[str, Any]:
        return gate_mod.enroll_device(
            db, tenant_id=tenant_id, label=str(body.get("label", "")),
            enrolled_by=staff_id)

    @app.post("/v1/gate/devices/{device_id}:status", dependencies=deps)
    def gate_device_status(device_id: str, body: dict,
                           tenant_id: str = Depends(_tenant),
                           staff_id: str = Depends(_privileged),
                           db: Database = Depends(get_db)) -> dict[str, Any]:
        return gate_mod.set_device_status(
            db, tenant_id=tenant_id, device_id=device_id,
            status=str(body.get("status", "")))

    # -- Round 63: consumer offline verifier PWA ------------------------------

    @app.get("/v1/public/keys")
    def public_verification_keys(tenant: str, request: Request,
                                 db: Database = Depends(get_db)
                                 ) -> dict[str, Any]:
        """Public verification keys for offline verifiers. These are PUBLIC
        keys — publishing them is the point of asymmetric crypto; statuses
        (active/retired/revoked) let offline devices reject revoked-key
        codes. Rate limited like the other public oracles."""
        ratelimit_mod.check(request, "verify")
        t = (tenant or "").strip()
        if not t:
            raise HTTPException(status_code=400, detail="tenant required")
        return codes_mod.public_keys(db, tenant_id=t)

    @app.get("/verifier", include_in_schema=False)
    def verifier_pwa(request: Request) -> Any:
        ratelimit_mod.check(request, "verify")
        from pathlib import Path
        from fastapi.responses import HTMLResponse
        html = (Path(__file__).parent / "verifier_pwa.html").read_text()
        return HTMLResponse(html)

    @app.get("/verifier-sw.js", include_in_schema=False)
    def verifier_sw() -> Any:
        from pathlib import Path
        from fastapi.responses import Response
        js = (Path(__file__).parent / "verifier_sw.js").read_text()
        return Response(js, media_type="application/javascript")

    @app.get("/verifier.webmanifest", include_in_schema=False)
    def verifier_manifest() -> Any:
        from pathlib import Path
        from fastapi.responses import Response
        m = (Path(__file__).parent / "verifier.webmanifest").read_text()
        return Response(m, media_type="application/manifest+json")

    @app.get("/verifier-icon.svg", include_in_schema=False)
    def verifier_icon() -> Any:
        from pathlib import Path
        from fastapi.responses import Response
        svg = (Path(__file__).parent / "verifier_icon.svg").read_text()
        return Response(svg, media_type="image/svg+xml")

    # -- Round 64: trust layer for low-trust markets -------------------------

    @app.post("/v1/ussd")
    def ussd_webhook(body: dict, db: Database = Depends(get_db)) -> Any:
        """Africa's-Talking-style USSD webhook: sessionId, phoneNumber,
        text -> plain-text CON/END response. Feature-phone users get the
        same fraud verdicts as the PWA. Tenant via body or default header."""
        from fastapi.responses import PlainTextResponse
        tenant = str(body.get("tenant_id") or "default")
        return PlainTextResponse(ussd_mod.handle_ussd(
            db, session_id=str(body.get("sessionId", "")),
            phone=str(body.get("phoneNumber", "")),
            text=str(body.get("text", "")), tenant_id=tenant))

    @app.get("/v1/public/transparency")
    def transparency_json(tenant: str, request: Request,
                          db: Database = Depends(get_db)) -> dict[str, Any]:
        ratelimit_mod.check(request, "verify")
        return metrics_mod.dashboard(db, tenant_id=tenant)

    @app.get("/v1/public/merchants/{merchant_id}/reputation")
    def merchant_reputation(merchant_id: str, tenant: str,
                            request: Request,
                            db: Database = Depends(get_db)) -> dict[str, Any]:
        ratelimit_mod.check(request, "verify")
        return reputation_mod.merchant_reputation(
            db, tenant_id=tenant, merchant_id=merchant_id)

    @app.post("/v1/agents", dependencies=deps)
    def agent_enroll(body: dict, tenant_id: str = Depends(_tenant),
                     staff_id: str = Depends(_privileged),
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        return agents_mod.enroll_agent(
            db, tenant_id=tenant_id, name=str(body.get("name", "")),
            location=body.get("location"), phone=body.get("phone"),
            enrolled_by=staff_id)

    @app.post("/v1/public/agents/{agent_id}:attest")
    def agent_attest(agent_id: str, body: dict, request: Request,
                     db: Database = Depends(get_db)) -> dict[str, Any]:
        ratelimit_mod.check(request, "verify")
        return agents_mod.attest(
            db, tenant_id=str(body.get("tenant_id", "")),
            agent_id=agent_id, kind=str(body.get("kind", "")),
            subject_ref=body.get("subject_ref"))

    @app.get("/v1/public/agents/{agent_id}")
    def agent_public_card(agent_id: str, tenant: str, request: Request,
                          db: Database = Depends(get_db)) -> dict[str, Any]:
        ratelimit_mod.check(request, "verify")
        return agents_mod.public_agent(db, tenant_id=tenant,
                                       agent_id=agent_id)

    @app.post("/v1/escrows/{escrow_id}:collection-code", dependencies=deps)
    def escrow_collection_code(escrow_id: str,
                               tenant_id: str = Depends(_tenant),
                               db: Database = Depends(get_db)
                               ) -> dict[str, Any]:
        return escrow_mod.issue_collection_code(
            db, tenant_id=tenant_id, escrow_id=escrow_id)

    @app.post("/v1/escrows:release-with-code")
    def escrow_release_with_code(body: dict,
                                 tenant_id: str = Depends(_tenant),
                                 db: Database = Depends(get_db)
                                 ) -> dict[str, Any]:
        return escrow_mod.release_with_code(
            db, tenant_id=tenant_id, code=str(body.get("code", "")))

    # -- Round 65: WhatsApp channel + transparency page -----------------------

    @app.get("/v1/whatsapp")
    def whatsapp_verify_hook(request: Request) -> Any:
        """WhatsApp Cloud API webhook verification handshake."""
        from fastapi.responses import PlainTextResponse
        challenge = request.query_params.get("hub.challenge", "")
        expected = os.environ.get("FF_WHATSAPP_VERIFY_TOKEN", "")
        token = request.query_params.get("hub.verify_token", "")
        if expected and token != expected:
            raise HTTPException(status_code=403, detail="bad verify token")
        return PlainTextResponse(challenge)

    @app.post("/v1/whatsapp")
    def whatsapp_inbound(body: dict,
                         db: Database = Depends(get_db)) -> dict[str, Any]:
        """Inbound WhatsApp messages -> text replies. The deployment layer
        sends these via the Cloud API; we return the reply text per message
        so the channel logic is fully testable here."""
        replies = []
        for msg in whatsapp_mod.extract_messages(body):
            replies.append({
                "to": msg["from"],
                "text": whatsapp_mod.handle_message(
                    db, tenant_id=str(body.get("tenant_id") or "default"),
                    sender=msg["from"], text=msg["text"])})
        return {"replies": replies, "handled": len(replies)}

    @app.get("/transparency", include_in_schema=False)
    def transparency_page(request: Request) -> Any:
        ratelimit_mod.check(request, "verify")
        from pathlib import Path
        from fastapi.responses import HTMLResponse
        html = (Path(__file__).parent / "transparency.html").read_text()
        return HTMLResponse(html)

    return app
