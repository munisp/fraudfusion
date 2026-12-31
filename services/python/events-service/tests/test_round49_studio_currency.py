"""Round 49 tests: planner ticket studio (templates, QR PNG, PDF print
sheets, attendee CSV) + currency-grade security (mod-97 serials,
denomination binding, serial continuity audit, multi-layer inspection)."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "integration"))

from embedded_pg import clone_migrated  # noqa: E402
from app.db import Database, reset_db_for_tests  # noqa: E402
from app.main import create_app  # noqa: E402
from app import currency  # noqa: E402

TOKEN = "test-internal-token"


@pytest.fixture()
def db():
    return Database(database_url=clone_migrated("events49"))


@pytest.fixture()
def client(db):
    reset_db_for_tests(db)
    return TestClient(create_app())


def H(tenant="acme", staff="staff-1"):
    return {"X-Internal-Token": TOKEN, "X-Tenant-ID": tenant,
            "X-Staff-Id": staff, "X-Staff-Role": "admin"}


def _sold(client, batch="r49"):
    ev = client.post("/v1/events", headers=H(), json={
        "name": "Lagos Tech Fest", "venue": "Eko Hotel",
        "starts_at": "2027-06-01T18:00:00Z", "capacity": 100}).json()
    mint = client.post(f"/v1/events/{ev['event_id']}/tickets:mint",
                       headers=H(), json={"count": 6, "unit_price_kobo": 2500,
                                          "idempotency_key": batch}).json()
    tid = mint["ticket_ids"][0]
    client.post(f"/v1/tickets/{tid}:sell", headers=H(), json={
        "owner_kyc_id": "kyc-ada", "idempotency_key": f"sell-{batch}"})
    return ev["event_id"], tid, mint


class TestHumanSerials:
    def test_serial_arithmetic_pass_and_fail(self):
        s = currency.human_serial()
        assert s.startswith("FF-") and currency.valid_serial(s)
        bad = s[:4] + ("A" if s[4] != "A" else "B") + s[5:]
        assert not currency.valid_serial(bad)
        assert not currency.valid_serial("FF-AAAA-AAAA-AAAA")
        assert not currency.valid_serial("garbage")

    def test_serials_assigned_at_mint(self, client):
        _, tid, _ = _sold(client)
        r = client.post(f"/v1/tickets/{tid}:code", headers=H())
        assert r.status_code == 200
        audit = client.get("/v1/batches/r49/serial-audit", headers=H()).json()
        assert audit["audit_pass"] is True
        assert audit["tickets"] == 6 and audit["serials_valid"] == 6
        assert audit["duplicates"] == 0

    def test_continuity_audit_unknown_batch_404(self, client):
        r = client.get("/v1/batches/nope/serial-audit", headers=H())
        assert r.status_code == 404


class TestDenominationBinding:
    def test_payload_binds_event_and_price(self, client):
        _, tid, _ = _sold(client)
        code = client.post(f"/v1/tickets/{tid}:code", headers=H()).json()[
            "signed_code"]
        import base64, json
        body = code.split(".")[1]
        pad = "=" * (-len(body) % 4)
        payload = json.loads(base64.urlsafe_b64decode(body + pad))
        assert "ev" in payload and payload["p"] == 2500
        v = client.post("/v1/codes:verify", headers=H(),
                        json={"code": code}).json()
        assert v["verdict"] == "admit"

    def test_price_change_breaks_binding(self, client, db):
        _, tid, _ = _sold(client)
        code = client.post(f"/v1/tickets/{tid}:code", headers=H()).json()[
            "signed_code"]
        db.execute(
            "UPDATE ev_ticket_assets SET unit_price_kobo = 100"
            " WHERE id = :id", {"id": tid})
        v = client.post("/v1/codes:verify", headers=H(),
                        json={"code": code}).json()
        assert v["verdict"] == "reject"
        assert "denomination" in v["detail"]


class TestStudio:
    def test_template_create_replay_list(self, client):
        r = client.post("/v1/studio/templates", headers=H(), json={
            "name": "Classic", "design": {"primary": "#AA0000",
                                          "tagline": "One night only"}})
        assert r.status_code == 200 and r.json()["replayed"] is False
        again = client.post("/v1/studio/templates", headers=H(), json={
            "name": "Classic", "design": {}}).json()
        assert again["replayed"] is True
        lst = client.get("/v1/studio/templates", headers=H()).json()
        assert lst["templates"][0]["name"] == "Classic"

    def test_qr_png(self, client):
        _, tid, _ = _sold(client)
        r = client.get(f"/v1/tickets/{tid}/qr.png", headers=H())
        assert r.status_code == 200
        assert r.headers["content-type"] == "image/png"
        assert r.content[:4] == b"\x89PNG"

    def test_print_sheet_pdf(self, client):
        ev_id, _, _ = _sold(client)
        tpl = client.post("/v1/studio/templates", headers=H(), json={
            "name": "Gold", "design": {"primary": "#8B6914"}}).json()
        r = client.get(f"/v1/events/{ev_id}/print-sheet.pdf",
                       headers=H(),
                       params={"batch_key": "r49",
                               "template_id": tpl["template_id"]})
        assert r.status_code == 200
        assert r.content[:4] == b"%PDF"

    def test_print_sheet_unknown_batch_404(self, client):
        ev_id, _, _ = _sold(client)
        r = client.get(f"/v1/events/{ev_id}/print-sheet.pdf",
                       headers=H(), params={"batch_key": "nope"})
        assert r.status_code == 404

    def test_attendees_csv(self, client):
        ev_id, tid, _ = _sold(client)
        r = client.get(f"/v1/events/{ev_id}/attendees.csv", headers=H())
        assert r.status_code == 200
        body = r.text
        assert body.startswith("ticket_id,serial,state,")
        assert tid in body and "kyc-ada" in body
        assert "FF-" in body


class TestInspection:
    def test_inspect_genuine(self, client):
        ev_id, tid, _ = _sold(client)
        code = client.post(f"/v1/tickets/{tid}:code", headers=H()).json()[
            "signed_code"]
        csv = client.get(f"/v1/events/{ev_id}/attendees.csv",
                         headers=H()).text
        serial = [ln.split(",")[1] for ln in csv.splitlines()
                  if ln.startswith(tid)][0]
        r = client.post("/v1/codes:inspect", headers=H(),
                        json={"code": code, "serial": serial}).json()
        assert r["overall"] == "genuine"
        assert r["inspection"]["serial_arithmetic"] == "pass"
        assert r["inspection"]["serial_registered"] == "pass"
        assert r["inspection"]["signature"] == "valid"
        assert r["inspection"]["batch_provenance"] == "pass"

    def test_inspect_forged_serial_suspect(self, client):
        _, tid, _ = _sold(client)
        code = client.post(f"/v1/tickets/{tid}:code", headers=H()).json()[
            "signed_code"]
        r = client.post("/v1/codes:inspect", headers=H(),
                        json={"code": code,
                              "serial": "FF-AAAA-AAAA-AAAA-00"}).json()
        assert r["overall"] == "suspect"
        assert r["inspection"]["serial_arithmetic"] == "fail"
