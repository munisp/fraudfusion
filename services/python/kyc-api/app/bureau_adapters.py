"""Concrete Nigerian credit-bureau adapters (Round 34, R9).

Implements the app/bureau.py interface for the two licensed bureaus a
Nigerian lender asks for first: CRC Credit Bureau and FirstCentral. Same
fail-closed contract as registry_adapters.py — no credentials, timeout,
non-200 or malformed payload all return status "unavailable" WITH the
reason; a credit decision is never made on fabricated data.

  CRC_BUREAU_URL / CRC_BUREAU_TOKEN
  FIRSTCENTRAL_URL / FIRSTCENTRAL_TOKEN

Bureau responses differ in shape; each adapter normalizes to:
  {"status": "found" | "not_found" | "unavailable",
   "score": int | None,                 # None when the bureau gives none
   "open_facilities": int | None,
   "performing": bool | None,           # any delinquent facility -> False
   "adapter": str, "source": str}
"""

from __future__ import annotations

import logging
import os
from typing import Any, Optional

import httpx

logger = logging.getLogger(__name__)

BUREAU_TIMEOUT = float(os.getenv("BUREAU_TIMEOUT_SECONDS", "15"))


def _env(name: str) -> str:
    return os.getenv(name, "").strip()


class _BureauHTTPAdapter:
    name = "abstract_bureau"
    url_env = ""
    token_env = ""

    def __init__(self, transport: Optional[httpx.BaseTransport] = None):
        self.base_url = _env(self.url_env).rstrip("/")
        self.token = _env(self.token_env)
        self._transport = transport

    @property
    def available(self) -> bool:
        return bool(self.base_url and self.token)

    def _unavailable(self, reason: str, **extra: Any) -> dict[str, Any]:
        return {"status": "unavailable", "adapter": self.name,
                "source": self.base_url or None, "reason": reason, **extra}

    def _post(self, path: str, payload: dict[str, Any],
              headers: dict[str, str]) -> httpx.Response:
        with httpx.Client(timeout=BUREAU_TIMEOUT,
                          transport=self._transport) as client:
            return client.post(f"{self.base_url}{path}", json=payload,
                               headers=headers)

    def check(self, bvn: str, first_name: str, last_name: str) -> dict:
        raise NotImplementedError


class CrcBureauAdapter(_BureauHTTPAdapter):
    """CRC Credit Bureau — consumer credit report by BVN."""

    name = "crc_bureau"
    url_env = "CRC_BUREAU_URL"
    token_env = "CRC_BUREAU_TOKEN"

    def check(self, bvn: str, first_name: str, last_name: str) -> dict:
        if not self.available:
            return self._unavailable(
                f"{self.url_env}/{self.token_env} not configured")
        try:
            resp = self._post(
                "/api/v1/consumer/search",
                {"bvn": bvn, "first_name": first_name, "last_name": last_name},
                {"Authorization": f"Bearer {self.token}"})
        except httpx.HTTPError as exc:
            logger.error("CRC bureau unreachable: %s", exc)
            return self._unavailable(
                f"bureau endpoint unreachable ({exc.__class__.__name__})")
        if resp.status_code == 404:
            return {"status": "not_found", "adapter": self.name,
                    "source": self.base_url, "score": None,
                    "open_facilities": None, "performing": None}
        if resp.status_code != 200:
            return self._unavailable(f"bureau returned HTTP {resp.status_code}")
        try:
            body = resp.json()
        except ValueError:
            return self._unavailable("bureau returned non-JSON body")
        report = body.get("data") or body.get("report") or {}
        facilities = report.get("facilities") or []
        delinquent = any(
            str(f.get("status", "")).lower() in ("delinquent", "default", "non-performing")
            for f in facilities if isinstance(f, dict))
        return {"status": "found", "adapter": self.name,
                "source": self.base_url,
                "score": report.get("credit_score"),
                "open_facilities": len([f for f in facilities
                                        if str((f or {}).get("status", "")).lower()
                                        not in ("closed", "settled")]),
                "performing": not delinquent}


class FirstCentralAdapter(_BureauHTTPAdapter):
    """FirstCentral Credit Bureau — X-score lookup by BVN."""

    name = "firstcentral"
    url_env = "FIRSTCENTRAL_URL"
    token_env = "FIRSTCENTRAL_TOKEN"

    def check(self, bvn: str, first_name: str, last_name: str) -> dict:
        if not self.available:
            return self._unavailable(
                f"{self.url_env}/{self.token_env} not configured")
        try:
            resp = self._post(
                "/api/v2/credit-score",
                {"bvn": bvn, "firstName": first_name, "lastName": last_name},
                {"Authorization": f"Bearer {self.token}"})
        except httpx.HTTPError as exc:
            logger.error("FirstCentral bureau unreachable: %s", exc)
            return self._unavailable(
                f"bureau endpoint unreachable ({exc.__class__.__name__})")
        if resp.status_code == 404:
            return {"status": "not_found", "adapter": self.name,
                    "source": self.base_url, "score": None,
                    "open_facilities": None, "performing": None}
        if resp.status_code != 200:
            return self._unavailable(f"bureau returned HTTP {resp.status_code}")
        try:
            body = resp.json()
        except ValueError:
            return self._unavailable("bureau returned non-JSON body")
        data = body.get("data") or {}
        score = data.get("score") or data.get("xScore")
        return {"status": "found", "adapter": self.name,
                "source": self.base_url,
                "score": score,
                "open_facilities": data.get("openFacilities"),
                "performing": data.get("delinquent") in (False, "false", "0", 0)
                if "delinquent" in data else None}


def check_bureau(bvn: str, first_name: str, last_name: str,
                 transport: Optional[httpx.BaseTransport] = None) -> dict:
    """Try bureaus in order (CRC first — widest Nigerian coverage); first
    definitive result wins, unavailability falls through."""
    attempts = []
    for cls in (CrcBureauAdapter, FirstCentralAdapter):
        result = cls(transport=transport).check(bvn, first_name, last_name)
        attempts.append({"adapter": result["adapter"], "status": result["status"]})
        if result["status"] in ("found", "not_found"):
            result["fallback_chain"] = attempts
            return result
    return {"status": "unavailable", "adapter": "bureau_chain", "source": None,
            "reason": "no configured credit bureau could be reached",
            "fallback_chain": attempts}
