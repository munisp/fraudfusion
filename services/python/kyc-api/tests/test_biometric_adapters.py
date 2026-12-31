"""R1: biometric fallback chain contract tests — recorded vendor payloads."""

from __future__ import annotations

import httpx
import pytest

from app.biometric_adapters import (
    DojahAdapter,
    SmileIDAdapter,
    YouverifyAdapter,
    verify_biometric,
)

# --- recorded payloads (shape follows vendor docs; values synthetic) -------

SMILE_ID_MATCH = {
    "ResultCode": "0812", "ResultText": "ID Number Verified",
    "ConfidenceValue": "99.0",
    "PartnerParams": {"job_id": "ff-123", "job_type": 2, "user_id": "ff-7890"},
    "Actions": {"Verify_ID_Number": "Verified"},
}
SMILE_ID_NO_MATCH = {
    "ResultCode": "1012", "ResultText": "ID Number Not Verified",
    "ConfidenceValue": "20.0",
    "PartnerParams": {"job_id": "ff-124", "job_type": 2},
    "Actions": {"Verify_ID_Number": "Not Verified"},
}
DOJAH_VERIFIED = {"entity": {"selfie_verification": True,
                             "confidence_value": 97.5}}
YOUVERIFY_FOUND = {"success": True,
                   "data": {"status": "found", "confidence": 96.0}}


def _transport(payload: dict, status: int = 200) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, json=payload)
    return httpx.MockTransport(handler)


def _error_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")
    return httpx.MockTransport(handler)


@pytest.fixture
def smile_env(monkeypatch):
    monkeypatch.setenv("SMILE_ID_URL", "https://api.smileidentity.test/v1")
    monkeypatch.setenv("SMILE_ID_PARTNER_ID", "partner-001")
    monkeypatch.setenv("SMILE_ID_API_KEY", "test-api-key")


class TestSmileID:
    def test_verified(self, smile_env):
        a = SmileIDAdapter(transport=_transport(SMILE_ID_MATCH))
        r = a.verify("NIN_V2", "12345678901", "selfie-ref")
        assert r["status"] == "verified"
        assert r["adapter"] == "smile_id"
        assert r["result_code"] == "0812"
        assert r["confidence"] == "99.0"

    def test_mismatch(self, smile_env):
        a = SmileIDAdapter(transport=_transport(SMILE_ID_NO_MATCH))
        assert a.verify("BVN", "12345678901", "selfie-ref")["status"] == "mismatch"

    def test_unconfigured_is_honest_unavailable(self, monkeypatch):
        for v in ("SMILE_ID_URL", "SMILE_ID_PARTNER_ID", "SMILE_ID_API_KEY"):
            monkeypatch.delenv(v, raising=False)
        a = SmileIDAdapter()
        r = a.verify("NIN_V2", "x", "y")
        assert r["status"] == "unavailable"
        assert "not configured" in r["reason"]

    def test_non_200_is_unavailable(self, smile_env):
        a = SmileIDAdapter(transport=_transport({}, status=500))
        r = a.verify("NIN_V2", "x", "y")
        assert r["status"] == "unavailable"
        assert "HTTP 500" in r["reason"]

    def test_malformed_json_is_unavailable(self, smile_env):
        def handler(request):
            return httpx.Response(200, content=b"not json")
        a = SmileIDAdapter(transport=httpx.MockTransport(handler))
        assert a.verify("NIN_V2", "x", "y")["status"] == "unavailable"

    def test_unreachable_is_unavailable(self, smile_env):
        a = SmileIDAdapter(transport=_error_transport())
        r = a.verify("NIN_V2", "x", "y")
        assert r["status"] == "unavailable"
        assert "unreachable" in r["reason"]

    def test_signature_is_deterministic(self, smile_env):
        a = SmileIDAdapter()
        sig = a._signature("2026-12-11T00:00:00.000Z")
        assert sig == a._signature("2026-12-11T00:00:00.000Z")
        assert len(sig) == 64


class TestDojahAndYouverify:
    def test_dojah_verified(self, monkeypatch):
        monkeypatch.setenv("DOJAH_URL", "https://dojah.test")
        monkeypatch.setenv("DOJAH_APP_ID", "app")
        monkeypatch.setenv("DOJAH_API_KEY", "key")
        a = DojahAdapter(transport=_transport(DOJAH_VERIFIED))
        assert a.verify("NIN", "123", "s")["status"] == "verified"

    def test_youverify_found(self, monkeypatch):
        monkeypatch.setenv("YOUVERIFY_URL", "https://yv.test")
        monkeypatch.setenv("YOUVERIFY_API_KEY", "key")
        a = YouverifyAdapter(transport=_transport(YOUVERIFY_FOUND))
        assert a.verify("BVN", "123", "s")["status"] == "verified"

    def test_dojah_unconfigured(self, monkeypatch):
        for v in ("DOJAH_URL", "DOJAH_APP_ID", "DOJAH_API_KEY"):
            monkeypatch.delenv(v, raising=False)
        assert DojahAdapter().verify("NIN", "x", "y")["status"] == "unavailable"


class TestFallbackChain:
    def test_first_provider_wins_when_verified(self, smile_env):
        r = verify_biometric("NIN", "12345678901", "selfie",
                             transport=_transport(SMILE_ID_MATCH))
        assert r["status"] == "verified"
        assert r["adapter"] == "smile_id"
        assert len(r["fallback_chain"]) == 1

    def test_unavailable_provider_falls_through(self, smile_env, monkeypatch):
        # Smile ID unreachable; Dojah/Youverify unconfigured -> chain ends
        # with Dojah as next-configured? none — all must be recorded.
        monkeypatch.delenv("DOJAH_URL", raising=False)
        monkeypatch.delenv("DOJAH_APP_ID", raising=False)
        monkeypatch.delenv("DOJAH_API_KEY", raising=False)
        monkeypatch.delenv("YOUVERIFY_URL", raising=False)
        monkeypatch.delenv("YOUVERIFY_API_KEY", raising=False)
        r = verify_biometric("NIN", "123", "s", transport=_error_transport())
        assert r["status"] == "unavailable"
        names = [a["adapter"] for a in r["fallback_chain"]]
        assert names == ["smile_id", "dojah", "youverify"]

    def test_definitive_mismatch_stops_chain(self, smile_env):
        r = verify_biometric("BVN", "123", "s",
                             transport=_transport(SMILE_ID_NO_MATCH))
        assert r["status"] == "mismatch"
        assert len(r["fallback_chain"]) == 1

    def test_nothing_configured_is_honest(self, monkeypatch):
        for v in ("SMILE_ID_URL", "SMILE_ID_PARTNER_ID", "SMILE_ID_API_KEY",
                  "DOJAH_URL", "DOJAH_APP_ID", "DOJAH_API_KEY",
                  "YOUVERIFY_URL", "YOUVERIFY_API_KEY"):
            monkeypatch.delenv(v, raising=False)
        r = verify_biometric("NIN", "123", "s")
        assert r["status"] == "unavailable"
        assert "no configured biometric provider" in r["reason"]
