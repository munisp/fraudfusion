"""Public-endpoint rate limiting (Round 60 W4).

The public verification oracles (/v1/public/verify, /v1/public/pay and the
/verify /pay pages) are deliberately token-free — which also makes them
free enumeration oracles for attackers probing which codes exist. This is
an in-process sliding-window limiter per (client IP, endpoint class) so
mass probing dies with 429 even when no edge gateway is in front.

Configured by FF_PUBLIC_RATE_LIMIT (requests/minute, default 30). The
gateway remains the first line (limit-req / limit-count); this is the
defense-in-depth layer that works when the service is exposed directly.
"""

from __future__ import annotations

import os
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request

_buckets: dict[tuple[str, str], deque] = defaultdict(deque)


def _limit() -> int:
    try:
        return max(1, int(os.environ.get("FF_PUBLIC_RATE_LIMIT", "30")))
    except ValueError:
        return 30


def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def check(request: Request, bucket: str) -> None:
    """Sliding 60s window; raises 429 when over the limit."""
    now = time.monotonic()
    key = (client_ip(request), bucket)
    q = _buckets[key]
    while q and q[0] < now - 60.0:
        q.popleft()
    if len(q) >= _limit():
        raise HTTPException(
            status_code=429,
            detail="rate limit exceeded — public verification is limited"
                   " per source; retry shortly")
    q.append(now)


def reset_for_tests() -> None:
    _buckets.clear()
