"""R9: credit-bureau adapter contract tests — recorded payloads."""

import httpx
import pytest

from app.bureau_adapters import (
    CrcBureauAdapter,
    FirstCentralAdapter,
    check_bureau,
)

CRC_REPORT = {"data": {
    "credit_score": 612,
    "facilities": [
        {"status": "performing"},
        {"status": "performing"},
        {"status": "closed"},
        {"status": "delinquent"},
    ],
}}
CRC_CLEAN = {"data": {"credit_score": 780,
                      "facilities": [{"status": "performing"}]}}
FC_SCORE = {"data": {"xScore": 705, "openFacilities": 2, "delinquent": False}}


def _transport(payload, status=200):
    return httpx.MockTransport(
        lambda request: httpx.Response(status, json=payload))


@pytest.fixture
def crc_env(monkeypatch):
    monkeypatch.setenv("CRC_BUREAU_URL", "https://crc.test")
    monkeypatch.setenv("CRC_BUREAU_TOKEN", "tok")


class TestCrc:
    def test_found_with_delinquency(self, crc_env):
        r = CrcBureauAdapter(transport=_transport(CRC_REPORT)).check(
            "12345678901", "Ada", "Obi")
        assert r["status"] == "found"
        assert r["score"] == 612
        assert r["open_facilities"] == 3  # closed facility excluded
        assert r["performing"] is False

    def test_clean_report(self, crc_env):
        r = CrcBureauAdapter(transport=_transport(CRC_CLEAN)).check(
            "12345678901", "Ada", "Obi")
        assert r["performing"] is True

    def test_not_found(self, crc_env):
        r = CrcBureauAdapter(transport=_transport({}, 404)).check("1", "a", "b")
        assert r["status"] == "not_found"

    def test_unconfigured(self, monkeypatch):
        monkeypatch.delenv("CRC_BUREAU_URL", raising=False)
        monkeypatch.delenv("CRC_BUREAU_TOKEN", raising=False)
        r = CrcBureauAdapter().check("1", "a", "b")
        assert r["status"] == "unavailable"
        assert "not configured" in r["reason"]

    def test_http_error_unavailable(self, crc_env):
        r = CrcBureauAdapter(transport=_transport({}, 502)).check("1", "a", "b")
        assert r["status"] == "unavailable"
        assert "502" in r["reason"]


class TestFirstCentral:
    def test_xscore(self, monkeypatch):
        monkeypatch.setenv("FIRSTCENTRAL_URL", "https://fc.test")
        monkeypatch.setenv("FIRSTCENTRAL_TOKEN", "tok")
        r = FirstCentralAdapter(transport=_transport(FC_SCORE)).check(
            "12345678901", "Ada", "Obi")
        assert r["status"] == "found"
        assert r["score"] == 705
        assert r["performing"] is True


class TestChain:
    def test_crc_first(self, crc_env):
        r = check_bureau("1", "a", "b", transport=_transport(CRC_CLEAN))
        assert r["adapter"] == "crc_bureau"
        assert len(r["fallback_chain"]) == 1

    def test_falls_through_to_firstcentral(self, crc_env, monkeypatch):
        monkeypatch.setenv("FIRSTCENTRAL_URL", "https://fc.test")
        monkeypatch.setenv("FIRSTCENTRAL_TOKEN", "tok")

        def handler(request: httpx.Request) -> httpx.Response:
            if "crc.test" in str(request.url):
                return httpx.Response(500, json={})
            return httpx.Response(200, json=FC_SCORE)

        r = check_bureau("1", "a", "b", transport=httpx.MockTransport(handler))
        assert r["adapter"] == "firstcentral"
        assert [a["status"] for a in r["fallback_chain"]] == ["unavailable", "found"]

    def test_nothing_configured(self, monkeypatch):
        for v in ("CRC_BUREAU_URL", "CRC_BUREAU_TOKEN",
                  "FIRSTCENTRAL_URL", "FIRSTCENTRAL_TOKEN"):
            monkeypatch.delenv(v, raising=False)
        r = check_bureau("1", "a", "b")
        assert r["status"] == "unavailable"
        assert "no configured credit bureau" in r["reason"]
