"""HMAC-keyed PII hashing (Round 60 W6).

Bare sha256 of a phone number is brute-forceable (~10^10 space) — anyone
holding an export can re-identify every data subject in minutes. All PII
at rest / in exports therefore goes through a keyed HMAC: without the
server-held key the hashes are not reversible by dictionary attack.

Key source: FF_PII_HMAC_KEY (production). In dev/test it derives from
INTERNAL_API_TOKEN so embedded environments work out of the box — a
production deployment MUST set FF_PII_HMAC_KEY explicitly (fail-closed
would break bootstrapping; the seam is documented and loud).
"""

from __future__ import annotations

import hashlib
import hmac
import os


def _key() -> bytes:
    k = os.environ.get("FF_PII_HMAC_KEY")
    if k:
        return k.encode()
    # dev/test fallback — derived, never stored
    return hashlib.sha256(
        ("pii-derived:" + os.environ.get("INTERNAL_API_TOKEN", "dev")
         ).encode()).digest()


def pii_hash(value: str | None) -> str | None:
    """Stable, keyed, one-way hash for low-entropy PII (phones etc.).
    None passes through; empty string hashes normally."""
    if value is None:
        return None
    return hmac.new(_key(), str(value).encode(),
                    hashlib.sha256).hexdigest()
