# External registry integrations — readiness guide

The adapter layer (`services/python/events-service/app/adapters.py`) is live
and **fail-closed**: every check against an unconfigured or unreachable
registry returns `unavailable`, never an assumed pass. This document is the
contract a registry endpoint must meet to go live — no code changes needed.

## Endpoint contract

For each configured source the adapter calls:

```
GET {base_url}/verify/{subject_hash}
Accept: application/json
```

- `subject_hash` = `sha256("ff-subject:" + lowercase(trimmed(subject)))` —
  the raw NIN/BVN/license/title reference never leaves our system.
- Expected response: HTTP 200, JSON `{"verified": true|false, "detail": "..."}`.
  Any non-200, timeout (8s), or non-JSON response → verdict `unavailable`.

## Going live with a registry

1. Obtain the registry's verification endpoint and credentials agreement
   (NIMC for NIN/BVN, NAICOM for insurers, SEC for investment operators,
   state land authorities, WAEC/NECO for exam credentials).
2. Register the source (one per kind per tenant):

```
POST /v1/integrations/sources
{"kind": "nin_bvn", "name": "NIMC", "base_url": "https://registry.example/api"}
```

3. Run checks: `POST /v1/integrations:check` — every call persists an
   evidence-grade verdict (sha256 of the raw response) retrievable via
   `POST /v1/integrations:history`.

## What is already proven

Contract behavior is covered by tests running against a real local HTTP
server: confirmed, rejected, unreachable (fail-closed), history persistence,
one-source-per-kind. See `tests/test_round42_network.py::TestAdapters`.
