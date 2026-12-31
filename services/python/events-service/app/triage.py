"""LLM tip triage — free-text whistleblower tips (English, Pidgin, Yoruba,
Hausa, Igbo) into structured signals the network sweeps can act on.

Privacy contract: the LLM sees the tip TEXT ONLY; any names it extracts are
hashed before storage, and the raw tip never gains new identifiers from this
path. Fail-closed: no reachable model, no triage — the tip waits rather than
getting a fabricated extraction.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.request
from typing import Any, Protocol

from .db import Database

OLLAMA_URL = os.getenv("OLLAMA_URL", "").strip()
MODEL = os.getenv("TRIAGE_MODEL", "qwen2.5:3b")

_PROMPT = """Extract fraud signals from this tip. Reply with ONLY JSON:
{{"amounts_ngn": [numbers], "organizations": [names], "locations": [places],
 "scheme_type": one of [payroll, procurement, land, aid, ticketing, ponzi,
 market_levy, other], "urgency": 1-5, "summary_en": "one sentence"}}
Tip: """


class LLMClient(Protocol):
    def complete(self, prompt: str) -> str: ...


class OllamaClient:
    def __init__(self, url: str | None = None) -> None:
        self.url = (url or OLLAMA_URL).rstrip("/")
        if not self.url:
            raise RuntimeError("OLLAMA_URL not set — triage unavailable")

    def complete(self, prompt: str) -> str:
        req = urllib.request.Request(
            f"{self.url}/api/generate",
            data=json.dumps({"model": MODEL, "prompt": prompt,
                             "stream": False}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read())["response"]


def _h(text: str) -> str:
    return hashlib.sha256(text.strip().lower().encode()).hexdigest()


def triage_tip(db: Database, *, tenant_id: str, tip_id: str,
               llm: LLMClient) -> dict[str, Any]:
    """Run extraction on a stored tip and attach structured signals."""
    tip = db.query_one(
        "SELECT id, body FROM ev_whistleblower_tips"
        " WHERE id = :id AND tenant_id = :t",
        {"id": tip_id, "t": tenant_id})
    if not tip:
        from fastapi import HTTPException
        raise HTTPException(status_code=404, detail="tip not found")
    raw = llm.complete(_PROMPT + tip["body"][:4000])
    try:
        start = raw.index("{"); end = raw.rindex("}") + 1
        data = json.loads(raw[start:end])
    except (ValueError, json.JSONDecodeError):
        raise RuntimeError("model returned unparseable extraction")
    # names/orgs are hashed before they touch the record
    org_hashes = [_h(o) for o in data.get("organizations", []) if o]
    result = {
        "tip_id": tip_id,
        "scheme_type": data.get("scheme_type", "other"),
        "urgency": min(5, max(1, int(data.get("urgency", 3)))),
        "amounts_ngn": data.get("amounts_ngn", []),
        "locations": data.get("locations", []),
        "organization_hashes": org_hashes,
        "summary_en": data.get("summary_en", ""),
    }
    from . import outbox
    outbox.emit(db, tenant_id=tenant_id, event_type="triage.tip_scored",
                entity_id=tip_id, payload=result)
    return result
