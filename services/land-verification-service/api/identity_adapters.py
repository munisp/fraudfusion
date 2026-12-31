"""Identity-registry adapters for the land vertical (Round 33, W3).

Closes audit finding W3: the land lanes asserted `id_verified` and
`developer_registered` as caller-fed booleans while live-capable NIBSS BVN,
NIMC NIN, and CAC adapters existed in kyc-api. This module gives the land
service the same fail-closed access to those registries, following the
kyc-api contract exactly (same env vars, same payload contract, same
honesty discipline — unavailable WITH the reason, never fabricated):

  NIBSS_BVN_URL / NIBSS_BVN_TOKEN   BVN lookup (NIBSS)
  NIMC_API_URL   / NIMC_API_TOKEN   NIN verification (NIMC)
  CAC_API_URL    / CAC_API_TOKEN    CAC public company search

The seller_identity lane consumes verify_seller_id(); the estate_pack lane
consumes verify_developer(). Transport is injectable for the contract-test
harness (W19). No credentials configured -> honest unavailable, and the
lanes keep their caller-fed path as fallback evidence (marked as such).
"""

from __future__ import annotations

import logging
import os
from typing import Any, Optional

import httpx

logger = logging.getLogger(__name__)

REGISTRY_TIMEOUT = float(os.getenv("REGISTRY_TIMEOUT_SECONDS", "10"))


def _env(name: str) -> str:
    return os.getenv(name, "").strip()


class _RegistryHTTPAdapter:
    """Base: availability honesty + GET-with-token plumbing (kyc-api parity)."""

    name = "abstract_registry"
    url_env = ""
    token_env = ""

    def __init__(self, transport: Optional[httpx.BaseTransport] = None):
        self.base_url = _env(self.url_env).rstrip("/")
        self.token = _env(self.token_env)
        self._transport = transport

    @property
    def available(self) -> bool:
        return bool(self.base_url)

    def _unavailable(self, reason: str) -> dict[str, Any]:
        return {"status": "unavailable", "adapter": self.name,
                "source": self.base_url or None, "reason": reason}

    def _get(self, path: str, params: dict[str, str]) -> dict[str, Any]:
        """Returns the parsed body, or a failure dict (status=unavailable)."""
        if not self.available:
            return self._unavailable(f"{self.url_env} not configured")
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        try:
            with httpx.Client(timeout=REGISTRY_TIMEOUT,
                              transport=self._transport) as client:
                resp = client.get(f"{self.base_url}{path}", params=params,
                                  headers=headers)
        except httpx.HTTPError as exc:
            logger.error("%s unreachable: %s", self.name, exc)
            return self._unavailable(
                f"registry endpoint unreachable ({exc.__class__.__name__})")
        if resp.status_code != 200:
            return self._unavailable(f"registry returned HTTP {resp.status_code}")
        try:
            body = resp.json()
        except ValueError:
            return self._unavailable("registry returned malformed JSON")
        if not isinstance(body, dict):
            return self._unavailable("registry returned an unexpected payload shape")
        return body


class NimcNinAdapter(_RegistryHTTPAdapter):
    name = "nimc_nin"
    url_env = "NIMC_API_URL"
    token_env = "NIMC_API_TOKEN"


class NibssBvnAdapter(_RegistryHTTPAdapter):
    name = "nibss_bvn"
    url_env = "NIBSS_BVN_URL"
    token_env = "NIBSS_BVN_TOKEN"


class CacRegistryAdapter(_RegistryHTTPAdapter):
    name = "cac_public"
    url_env = "CAC_API_URL"
    token_env = "CAC_API_TOKEN"


def verify_seller_id(id_type: str, id_value: str,
                     transport: Optional[httpx.BaseTransport] = None,
                     ) -> dict[str, Any]:
    """Verify a seller's ID against NIMC (NIN) or NIBSS (BVN).

    id_type: nin | bvn (national_id / passport / drivers_license are not
    verifiable against these registries -> unsupported, honestly).
    Returns {status: verified|mismatch|unsupported|unavailable, ...}.
    """
    kind = str(id_type or "").strip().lower()
    value = str(id_value or "").strip()
    if not value:
        return {"status": "unavailable", "reason": "no ID value supplied"}
    if kind in ("nin", "national_id"):
        adapter: _RegistryHTTPAdapter = NimcNinAdapter(transport=transport)
        path, params = "/nin/verify", {"nin": value}
    elif kind == "bvn":
        adapter = NibssBvnAdapter(transport=transport)
        path, params = "/bvn/verify", {"bvn": value}
    else:
        return {"status": "unsupported",
                "reason": f"id_type '{id_type}' is not verifiable against "
                          "NIMC/NIBSS — manual verification required",
                "adapter": None}

    body = adapter._get(path, params)
    if body.get("status") == "unavailable":
        return body
    return {"status": "verified" if body.get("match") else "mismatch",
            "adapter": adapter.name, "source": adapter.base_url,
            "verified_fields": body.get("verified_fields", []),
            "registry_reference": body.get("reference")}


def verify_developer(rc_number: str, developer_name: Optional[str] = None,
                     transport: Optional[httpx.BaseTransport] = None,
                     ) -> dict[str, Any]:
    """Verify an estate developer against the CAC public registry.

    developer_name, when supplied, is compared against the registered
    company name — a mismatch means the entity collecting payment is not
    the registered developer. Returns {status: found|not_found|mismatch|
    unavailable, ...}.
    """
    rc = str(rc_number or "").strip()
    if not rc:
        return {"status": "unavailable", "reason": "no RC number supplied"}
    adapter = CacRegistryAdapter(transport=transport)
    body = adapter._get("/company/lookup", {"rc": rc})
    if body.get("status") == "unavailable":
        return body
    company = body.get("company")
    if not company:
        return {"status": "not_found", "adapter": adapter.name,
                "source": adapter.base_url,
                "reason": "CAC returned no company for this RC number"}
    registered_name = str(company.get("name") or "").strip()
    status = str(company.get("status") or "").strip().lower()
    out: dict[str, Any] = {"status": "found", "adapter": adapter.name,
                           "source": adapter.base_url,
                           "company": {"rc_number": company.get("rc_number"),
                                       "name": registered_name,
                                       "status": company.get("status"),
                                       "registration_date":
                                           company.get("registration_date")}}
    if status and status not in ("active", "registered"):
        out["status"] = "inactive"
        out["reason"] = f"CAC company status is '{company.get('status')}'"
    if developer_name and registered_name and \
            developer_name.strip().lower() != registered_name.lower():
        out["name_mismatch"] = True
        out["reason"] = (f"developer '{developer_name}' does not match the "
                         f"CAC-registered name '{registered_name}'")
    return out
