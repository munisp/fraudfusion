"""KYC links SDK tests — offline via httpx.MockTransport."""

import json

import httpx
import pytest

from fraudfusion import FraudFusionClient
from test_client import API_KEY, BASE, Recorder, json_response


@pytest.fixture()
def rec():
    return Recorder()


def test_link_create_posts_payload_and_idempotency(rec):
    client = rec.queue(json_response({
        "link_id": "kyl_1", "token": "raw-token", "hosted_url": "/kyc/start/raw-token",
        "level": "basic", "max_uses": 1, "uses": 0, "remaining_uses": 1,
    }, 201))
    out = client.kyc_link_create(level="enhanced", label="branch-4",
                                 max_uses=3, ttl_hours=48)
    assert out["token"] == "raw-token"
    req = rec.requests[0]
    assert req.method == "POST" and req.url.path == "/api/v1/kyc/links"
    assert json.loads(req.content) == {
        "level": "enhanced", "label": "branch-4", "max_uses": 3, "ttl_hours": 48}
    assert req.headers.get("Idempotency-Key")


def test_link_list(rec):
    client = rec.queue(json_response([{"link_id": "kyl_1"}, {"link_id": "kyl_2"}]))
    out = client.kyc_link_list()
    assert len(out) == 2
    assert rec.requests[0].url.path == "/api/v1/kyc/links"


def test_link_revoke(rec):
    client = rec.queue(json_response({"link_id": "kyl_1", "revoked": True}))
    out = client.kyc_link_revoke("kyl_1")
    assert out["revoked"] is True
    assert rec.requests[0].url.path == "/api/v1/kyc/links/kyl_1/revoke"


def test_link_resolve_is_public_and_static():
    def handler(request: httpx.Request) -> httpx.Response:
        assert "Authorization" not in request.headers
        assert request.url.path == "/api/v1/kyc/link-session/tok123"
        return httpx.Response(200, json={"level": "basic", "remaining_uses": 1})

    out = FraudFusionClient.kyc_link_resolve(
        BASE, "tok123", transport=httpx.MockTransport(handler))
    assert out["remaining_uses"] == 1
