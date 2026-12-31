"""Biometric-verification provider adapters with fallback (Round 34, R1).

NIMC/NIBSS registry checks confirm an ID exists and matches; the biometric
lane confirms the PRESENTING PERSON is the ID holder. That lane needs a
commercial provider (Smile ID, Dojah, Youverify), and a single provider is a
single point of failure — NIMC-side downtime is documented as the main
obstacle in Nigerian KYC. So the lane is a fail-closed fallback chain:

    verify_biometric() tries each configured provider in order; a provider
    that is unavailable (unconfigured/unreachable/error) is skipped WITH the
    reason recorded, and the next provider takes over. Only a definitive
    verified/mismatch result stops the chain. If every provider is
    unavailable the chain returns honest unavailable — never a guess.

Fail-closed contract (identical to registry_adapters.py):
  * no credentials -> status "unavailable" WITH the reason
  * timeout / non-200 / malformed JSON -> "unavailable" WITH the reason
  * provider+source provenance on every result; nothing fabricated

  SMILE_ID_URL / SMILE_ID_PARTNER_ID / SMILE_ID_API_KEY
  DOJAH_URL / DOJAH_APP_ID / DOJAH_API_KEY
  YOUVERIFY_URL / YOUVERIFY_API_KEY

Transport is injectable for the conformance harness (MockTransport).
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import time
from typing import Any, Optional

import httpx

logger = logging.getLogger(__name__)

BIOMETRIC_TIMEOUT = float(os.getenv("BIOMETRIC_TIMEOUT_SECONDS", "15"))


def _env(name: str) -> str:
    return os.getenv(name, "").strip()


class BiometricHTTPAdapter:
    """Base: availability honesty + POST-with-auth plumbing."""

    name = "abstract_biometric"
    url_env = ""

    def __init__(self, transport: Optional[httpx.BaseTransport] = None):
        self.base_url = _env(self.url_env).rstrip("/")
        self._transport = transport

    @property
    def available(self) -> bool:
        raise NotImplementedError

    @property
    def unavailable_reason(self) -> Optional[str]:
        return None if self.available else f"{self.url_env} not configured"

    def _post(self, path: str, payload: dict[str, Any],
              headers: dict[str, str]) -> httpx.Response:
        with httpx.Client(timeout=BIOMETRIC_TIMEOUT,
                          transport=self._transport) as client:
            return client.post(f"{self.base_url}{path}", json=payload,
                               headers=headers)

    def _unavailable(self, reason: str, **extra: Any) -> dict[str, Any]:
        return {"status": "unavailable", "adapter": self.name,
                "source": self.base_url or None, "reason": reason, **extra}

    def _parse(self, resp: httpx.Response) -> dict[str, Any] | None:
        if resp.status_code != 200:
            return self._unavailable(
                f"provider returned HTTP {resp.status_code}")
        try:
            resp.json()
        except ValueError:
            return self._unavailable("provider returned non-JSON body")
        return None


class SmileIDAdapter(BiometricHTTPAdapter):
    """Smile ID biometric KYC (job submit, synchronous result payload).

    Smile ID signs requests with HMAC-SHA256(timestamp + partner_id +
    request_type, api_key). Env: SMILE_ID_URL (e.g.
    https://api.smileidentity.com/v1), SMILE_ID_PARTNER_ID, SMILE_ID_API_KEY.
    """

    name = "smile_id"
    url_env = "SMILE_ID_URL"

    @property
    def partner_id(self) -> str:
        return _env("SMILE_ID_PARTNER_ID")

    @property
    def api_key(self) -> str:
        return _env("SMILE_ID_API_KEY")

    @property
    def available(self) -> bool:
        return bool(self.base_url and self.partner_id and self.api_key)

    def _signature(self, timestamp: str) -> str:
        msg = f"{timestamp}{self.partner_id}sid_request".encode()
        return hmac.new(self.api_key.encode(), msg, hashlib.sha256).hexdigest()

    def verify(self, id_type: str, id_value: str, selfie_ref: str,
               first_name: str = "", last_name: str = "") -> dict[str, Any]:
        """id_type: NIN_V2 | BVN. selfie_ref: image reference in the
        provider's media store (upload happens out-of-band)."""
        if not self.available:
            return self._unavailable(self.unavailable_reason or "unconfigured")
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())
        payload = {
            "partner_params": {"job_type": 2, "job_id": f"ff-{int(time.time())}",
                               "user_id": f"ff-{id_value[-4:]}"},
            "source_sdk": "fraudfusion",
            "timestamp": timestamp,
            "signature": self._signature(timestamp),
            "id_info": {"country": "NG", "id_type": id_type,
                        "id_number": id_value,
                        "first_name": first_name, "last_name": last_name},
            "images": [{"image_type_id": 2, "image": selfie_ref}],
        }
        try:
            resp = self._post("/verify", payload, {})
        except httpx.HTTPError as exc:
            logger.error("Smile ID unreachable: %s", exc)
            return self._unavailable(
                f"provider endpoint unreachable ({exc.__class__.__name__})")
        early = self._parse(resp)
        if early is not None:
            return early
        body = resp.json()
        # Smile ID result codes: 0812 exact match, 1012 partial/no match.
        code = str(body.get("ResultCode") or body.get("result_code") or "")
        matched = code in ("0812", "0810") or body.get("Actions", {}).get(
            "Verify_ID_Number") == "Verified"
        return {"status": "verified" if matched else "mismatch",
                "adapter": self.name, "source": self.base_url,
                "result_code": code,
                "job_id": body.get("PartnerParams", {}).get("job_id"),
                "confidence": body.get("ConfidenceValue")}


class DojahAdapter(BiometricHTTPAdapter):
    """Dojah biometric verification. Env: DOJAH_URL, DOJAH_APP_ID,
    DOJAH_API_KEY."""

    name = "dojah"
    url_env = "DOJAH_URL"

    @property
    def available(self) -> bool:
        return bool(self.base_url and _env("DOJAH_APP_ID")
                    and _env("DOJAH_API_KEY"))

    def verify(self, id_type: str, id_value: str, selfie_ref: str,
               first_name: str = "", last_name: str = "") -> dict[str, Any]:
        if not self.available:
            return self._unavailable(self.unavailable_reason or "unconfigured")
        headers = {"AppId": _env("DOJAH_APP_ID"),
                   "Authorization": _env("DOJAH_API_KEY")}
        payload = {"type": "nin" if "nin" in id_type.lower() else "bvn",
                   "id_number": id_value, "selfie_image": selfie_ref,
                   "first_name": first_name, "last_name": last_name}
        try:
            resp = self._post("/api/v1/kyc/biometric", payload, headers)
        except httpx.HTTPError as exc:
            logger.error("Dojah unreachable: %s", exc)
            return self._unavailable(
                f"provider endpoint unreachable ({exc.__class__.__name__})")
        early = self._parse(resp)
        if early is not None:
            return early
        body = resp.json()
        entity = body.get("entity") or {}
        verified = bool(entity.get("selfie_verification") or
                        entity.get("id_verification"))
        return {"status": "verified" if verified else "mismatch",
                "adapter": self.name, "source": self.base_url,
                "confidence": entity.get("confidence_value")}


class YouverifyAdapter(BiometricHTTPAdapter):
    """Youverify (Youverify OS) biometric check. Env: YOUVERIFY_URL,
    YOUVERIFY_API_KEY."""

    name = "youverify"
    url_env = "YOUVERIFY_URL"

    @property
    def available(self) -> bool:
        return bool(self.base_url and _env("YOUVERIFY_API_KEY"))

    def verify(self, id_type: str, id_value: str, selfie_ref: str,
               first_name: str = "", last_name: str = "") -> dict[str, Any]:
        if not self.available:
            return self._unavailable(self.unavailable_reason or "unconfigured")
        headers = {"token": _env("YOUVERIFY_API_KEY")}
        payload = {"id": id_value,
                   "type": "nin" if "nin" in id_type.lower() else "bvn",
                   "image": selfie_ref,
                   "firstName": first_name, "lastName": last_name}
        try:
            resp = self._post("/v2/api/identity/ng/biometric", payload,
                              headers)
        except httpx.HTTPError as exc:
            logger.error("Youverify unreachable: %s", exc)
            return self._unavailable(
                f"provider endpoint unreachable ({exc.__class__.__name__})")
        early = self._parse(resp)
        if early is not None:
            return early
        body = resp.json()
        data = body.get("data") or {}
        verified = (body.get("success") is True
                    and data.get("status") == "found")
        return {"status": "verified" if verified else "mismatch",
                "adapter": self.name, "source": self.base_url,
                "confidence": data.get("confidence")}


# Fallback order: Smile ID first (largest African coverage), then Dojah,
# then Youverify. Configured-only: an unconfigured provider is skipped, so
# a deployment with one vendor works unchanged.
CHAIN = (SmileIDAdapter, DojahAdapter, YouverifyAdapter)


def verify_biometric(id_type: str, id_value: str, selfie_ref: str,
                     first_name: str = "", last_name: str = "",
                     transport: Optional[httpx.BaseTransport] = None,
                     chain: tuple = CHAIN) -> dict[str, Any]:
    """Try providers in order. A definitive verified/mismatch stops the
    chain; unavailable providers are skipped and their reasons recorded."""
    attempts: list[dict[str, Any]] = []
    for cls in chain:
        adapter = cls(transport=transport)
        result = adapter.verify(id_type, id_value, selfie_ref,
                                first_name, last_name)
        attempts.append({"adapter": result["adapter"],
                         "status": result["status"]})
        if result["status"] in ("verified", "mismatch"):
            result["fallback_chain"] = attempts
            return result
        logger.warning("biometric provider %s unavailable: %s",
                       result["adapter"], result.get("reason"))
    return {"status": "unavailable", "adapter": "biometric_chain",
            "source": None,
            "reason": "no configured biometric provider could be reached",
            "fallback_chain": attempts}
