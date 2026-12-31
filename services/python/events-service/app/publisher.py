"""Outbox publisher — moves ff_outbox rows onto the events stream.

Fail-closed by construction: the sender is injected, and the only real
sender is KafkaSender (Redpanda's Kafka API). No silent drops, no fake
success: if the broker rejects, rows stay unpublished and retry next pass.
"""

from __future__ import annotations

import json
import os
from typing import Any, Protocol

from .db import Database
from . import outbox

TOPIC = os.getenv("KAFKA_TOPIC", "fraudfusion-events")


class Sender(Protocol):
    def send(self, topic: str, key: str, value: bytes) -> None: ...


class KafkaSender:
    """Real sender: kafka-python against Redpanda. Raises on failure —
    the row simply stays unpublished (retried next pass)."""

    def __init__(self, bootstrap: str | None = None) -> None:
        servers = (bootstrap
                   or os.getenv("KAFKA_BOOTSTRAP_SERVERS", "")).strip()
        if not servers:
            raise RuntimeError("KAFKA_BOOTSTRAP_SERVERS not set")
        from kafka import KafkaProducer
        self._producer = KafkaProducer(bootstrap_servers=servers.split(","),
                                       acks="all", retries=3)

    def send(self, topic: str, key: str, value: bytes) -> None:
        self._producer.send(topic, key=key.encode(),
                            value=value).get(timeout=10)


def publish_pending(db: Database, *, sender: Sender,
                    limit: int = 500) -> dict[str, Any]:
    rows = outbox.pending(db, limit=limit)
    published, failed = [], 0
    for r in rows:
        try:
            sender.send(TOPIC, f"{r['tenant_id']}:{r['event_type']}",
                        json.dumps({
                            "id": r["id"], "tenant_id": r["tenant_id"],
                            "event_type": r["event_type"],
                            "entity_id": r["entity_id"],
                            "payload": r["payload"],
                            "occurred_at": str(r["occurred_at"]),
                        }, default=str).encode())
            published.append(r["id"])
        except Exception:
            failed += 1
    outbox.mark_published(db, published)
    return {"published": len(published), "failed": failed,
            "remaining": len(outbox.pending(db, limit=1))}
