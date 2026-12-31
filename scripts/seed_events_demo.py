#!/usr/bin/env python3
"""Seed a live events-service instance with a full demo story.

Exercises the whole Rounds 38-43 surface against a running service and
prints a human-readable summary. Safe to re-run: every create is
idempotent, so a second run replays cleanly.

Usage:
    EVENTS_URL=http://localhost:8950 \
    INTERNAL_API_TOKEN=... \
    python3 scripts/seed_events_demo.py
"""

from __future__ import annotations

import os
import sys
import urllib.request
import json

BASE = os.environ.get("EVENTS_URL", "http://localhost:8950").rstrip("/")
TOKEN = os.environ.get("INTERNAL_API_TOKEN", "")
TENANT = os.environ.get("TENANT_ID", "demo")

if not TOKEN:
    sys.exit("set INTERNAL_API_TOKEN (the service fails closed without it)")


def call(method: str, path: str, body: dict | None = None) -> dict:
    req = urllib.request.Request(
        BASE + path,
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Content-Type": "application/json",
            "X-Internal-Token": TOKEN,
            "X-Tenant-ID": TENANT,
            "X-Staff-Id": "demo-seed",
        })
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        return {"_status": exc.code, **json.loads(exc.read() or b"{}")}


def step(label: str, result: dict) -> None:
    print(f"  {label}: {json.dumps(result)[:140]}")


print("== Events & ticketing ==")
ev = call("POST", "/v1/events", {
    "name": "Lagos Tech Fest", "venue": "Eko Hotel",
    "starts_at": "2027-03-14T18:00:00Z", "capacity": 500,
    "price_kobo": 2500000, "idempotency_key": "demo-event-1"})
step("event", ev)
eid = ev.get("event_id")
if eid:
    step("mint", call("POST", f"/v1/events/{eid}/tickets:mint",
                      {"count": 10, "idempotency_key": "demo-mint-1"}))

print("== Vendor payment integrity ==")
pay = call("POST", "/v1/vendors/payables", {
    "vendor_id": "vendor-demo", "invoice_ref": "INV-DEMO-001",
    "amount_kobo": 15000000, "idempotency_key": "demo-pay-1"})
step("payable", pay)

print("== Payroll registry ==")
p = call("POST", "/v1/payroll/persons", {
    "person_ref": "EMP-001", "identity_raw": "DEMO-NIN-001",
    "full_name": "Demo Worker"})
step("person", p)
if p.get("person_id"):
    step("employment", call("POST", "/v1/payroll/employments", {
        "person_id": p["person_id"], "agency": "demo-agency",
        "role": "analyst", "salary_account_raw": "DEMO-ACC-001",
        "monthly_kobo": 35000000}))
step("ghost report", call("GET", "/v1/payroll/ghost-report"))

print("== Operator & policy verification ==")
op = call("POST", "/v1/registry/operators", {
    "operator_type": "insurer", "name": "Demo Insurance",
    "license_ref": "DEMO-NAICOM-001"})
step("operator", op)
if op.get("operator_id"):
    pol = call("POST", "/v1/registry/policies", {
        "operator_id": op["operator_id"], "policy_code": "DEMO-POL-001",
        "holder_name": "Demo Policyholder"})
    step("policy", pol)
    step("verify", call("POST", "/v1/registry/policies:verify",
                        {"policy_code": "DEMO-POL-001"}))

print("== Scheme watch ==")
scm = call("POST", "/v1/schemes", {
    "name": "Demo Doubler", "promised_return_pct": 45.0,
    "promised_period_days": 30})
step("scheme", scm)
if scm.get("scheme_id"):
    for i in range(6):
        call("POST", f"/v1/schemes/{scm['scheme_id']}/flows",
             {"investor_ref": f"demo-inv-{i}", "kind": "deposit",
              "amount_kobo": 1000000})
    for i in range(5):
        call("POST", f"/v1/schemes/{scm['scheme_id']}/flows",
             {"investor_ref": f"demo-inv-{i}", "kind": "payout",
              "amount_kobo": 1100000})
    step("assess", call("POST", f"/v1/schemes/{scm['scheme_id']}:assess"))
    step("public lookup", call("POST", "/v1/schemes:lookup",
                               {"name": "Demo Doubler"}))

print("== Cross-vertical network ==")
step("sweep", call("POST", "/v1/network:sweep"))
step("alerts", call("GET", "/v1/network/alerts"))

print("\nDone. Re-run any time — all creates are idempotent.")
