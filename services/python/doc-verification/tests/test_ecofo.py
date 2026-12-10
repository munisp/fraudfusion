"""Round 33 tests (W16): e-C of O / digital-title cryptographic validation.

Covers QR payload parsing (JSON + verification URL + unsupported shapes),
Ed25519 signature verification against issuer keys, blockchain anchor hash
recomputation, and the honest-unavailable paths (no keys configured, no
crypto evidence). A forged signature or tampered content MUST verdict
'forged'; a paper-era title MUST route to manual review, never auto-reject.

Run: python3 -m pytest tests/test_ecofo.py -q
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ecofo  # noqa: E402

cryptography = pytest.importorskip("cryptography",
                                   reason="cryptography package required")
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey)


def _keypair():
    priv = Ed25519PrivateKey.generate()
    pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    return priv, {"lagos_lands": {"algorithm": "ed25519",
                                  "public_key_pem": pem}}


def _signed_payload(priv, **overrides):
    body = {"iss": "lagos_lands", "ref": "C of O 12/34/56",
            "holder": "Mr B", "issued": "2026-04-15", **overrides}
    msg = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    body["sig"] = base64.b64encode(priv.sign(msg)).decode()
    return body


class TestQrParsing:
    def test_json_payload(self):
        r = ecofo.parse_qr_payload(json.dumps(
            {"iss": "lagos_lands", "ref": "X"}))
        assert r["status"] == "parsed"
        assert r["format"] == "json"
        assert r["payload"]["ref"] == "X"

    def test_verification_url(self):
        r = ecofo.parse_qr_payload(
            "https://lands.ogunstate.gov.ng/verify/OG-2026-4451")
        assert r["status"] == "parsed"
        assert r["format"] == "verification_url"
        assert r["payload"]["ref"] == "OG-2026-4451"

    def test_unsupported_shape(self):
        r = ecofo.parse_qr_payload("GIBBERISH-123")
        assert r["status"] == "unsupported"

    def test_empty(self):
        r = ecofo.parse_qr_payload("")
        assert r["status"] == "no_crypto_evidence"

    def test_malformed_json(self):
        r = ecofo.parse_qr_payload("{iss: broken")
        assert r["status"] == "unsupported"


class TestSignature:
    def test_valid_signature(self):
        priv, keys = _keypair()
        body = _signed_payload(priv)
        r = ecofo.verify_signature(body, issuer_keys=keys)
        assert r["status"] == "valid"
        assert r["issuer"] == "lagos_lands"

    def test_forged_signature_rejected(self):
        priv, keys = _keypair()
        other = Ed25519PrivateKey.generate()
        body = _signed_payload(other)  # signed by the WRONG key
        r = ecofo.verify_signature(body, issuer_keys=keys)
        assert r["status"] == "invalid"
        assert "forged or tampered" in r["reason"]

    def test_tampered_payload_rejected(self):
        priv, keys = _keypair()
        body = _signed_payload(priv)
        body["holder"] = "Fraudster"  # alter AFTER signing
        r = ecofo.verify_signature(body, issuer_keys=keys)
        assert r["status"] == "invalid"

    def test_no_key_configured_unavailable(self):
        priv, _ = _keypair()
        body = _signed_payload(priv)
        r = ecofo.verify_signature(body, issuer_keys={})
        assert r["status"] == "unavailable"
        assert "no public key" in r["reason"]

    def test_no_signature_field(self):
        r = ecofo.verify_signature({"iss": "x", "ref": "y"}, issuer_keys={})
        assert r["status"] == "no_signature"


class TestAnchor:
    def _payload(self, doc: bytes):
        return {"iss": "lagos_lands", "ref": "X",
                "anchor": {"chain": "lagos-ledger", "tx": "0xabc",
                           "hash": hashlib.sha256(doc).hexdigest()}}

    def test_anchor_valid(self):
        doc = b"the actual e-title bytes"
        r = ecofo.verify_anchor(self._payload(doc), doc)
        assert r["status"] == "valid"
        assert r["chain"] == "lagos-ledger"

    def test_anchor_tampered(self):
        r = ecofo.verify_anchor(self._payload(b"original"), b"altered")
        assert r["status"] == "invalid"
        assert "altered after anchoring" in r["reason"]

    def test_anchor_no_bytes_unavailable(self):
        r = ecofo.verify_anchor(self._payload(b"x"), None)
        assert r["status"] == "unavailable"

    def test_no_anchor(self):
        r = ecofo.verify_anchor({"iss": "x", "ref": "y"})
        assert r["status"] == "no_anchor"


class TestValidateEtitle:
    def test_fully_valid(self):
        priv, keys = _keypair()
        doc = b"e-title content"
        body = _signed_payload(
            priv, anchor={"chain": "lagos-ledger", "tx": "0x1",
                          "hash": hashlib.sha256(doc).hexdigest()})
        r = ecofo.validate_etitle(json.dumps(body), doc, issuer_keys=keys)
        assert r["verdict"] == "cryptographically_valid"

    def test_forged(self):
        priv, keys = _keypair()
        other = Ed25519PrivateKey.generate()
        body = _signed_payload(other)
        r = ecofo.validate_etitle(json.dumps(body), issuer_keys=keys)
        assert r["verdict"] == "forged"

    def test_paper_era_title_routes_to_manual_review(self):
        r = ecofo.validate_etitle(None)
        assert r["verdict"] == "no_crypto_evidence"
        assert r["route"] == "ocr_only_manual_review"

    def test_verification_url_manual_review(self):
        r = ecofo.validate_etitle(
            "https://agis.fcta.gov.ng/verify/AG-99")
        assert r["verdict"] == "manual_review"
