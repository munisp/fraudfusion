"""Cross-vertical entity-risk sync — Round 33, W6.

FraudFusion's verticals (land, payments/AML, KYC, doc-verification) each
score entities in isolation. A seller flagged in a land deal who also
appears in structuring alerts is a far bigger risk than either signal alone
— but only if the knowledge graph carries BOTH facts on the same node.

This module is the single intake point: verticals emit RiskSignals, and the
sync upserts the entity, records the per-vertical signal, recomputes an
explainable combined risk, and links the entity to the vertical that
flagged it.

Aggregation rule (noisy-OR):
    combined = 1 - Π(1 - sᵢ)   over per-vertical scores sᵢ ∈ [0, 1]

Noisy-OR is used because it is explainable to an examiner ("each
independent signal raises the floor; it never lowers because another
vertical is quiet"), monotone, and bounded. A vertical that has never
reported is absent, not zero — the profile records which verticals have
reported, so "no land signal" never masquerades as "land is clean".

Storage is store-agnostic: any object implementing EntityRiskStore works
(FalkorDB-backed in production, in-memory in tests).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Protocol

# Verticals that currently emit risk signals. New verticals register here —
# an unknown vertical is rejected, never silently bucketed.
KNOWN_VERTICALS = frozenset({
    "land",
    "payments",
    "aml",
    "kyc",
    "doc-verification",
    "onboarding",
})


@dataclass(frozen=True)
class RiskSignal:
    entity_id: str
    entity_type: str           # person | business | parcel | account | device
    vertical: str              # one of KNOWN_VERTICALS
    signal_type: str           # e.g. "structuring", "registry_mismatch", "deal_blocked"
    score: float               # 0..1
    detail: str = ""
    occurred_at: float = field(default_factory=time.time)

    def validate(self) -> None:
        if not self.entity_id.strip():
            raise ValueError("entity_id is required")
        if self.vertical not in KNOWN_VERTICALS:
            raise ValueError(
                f"unknown vertical {self.vertical!r}; register it in KNOWN_VERTICALS first")
        if not 0.0 <= self.score <= 1.0:
            raise ValueError(f"score must be in [0, 1], got {self.score}")


def noisy_or(scores: list[float]) -> float:
    """1 - Π(1 - sᵢ). Empty input is 0 (nothing has reported)."""
    product = 1.0
    for s in scores:
        product *= 1.0 - s
    return 1.0 - product


class EntityRiskStore(Protocol):
    """Minimal store contract. The FalkorDB implementation issues Cypher;
    the test implementation is a dict."""

    def upsert_entity(self, entity_id: str, entity_type: str,
                      properties: dict[str, Any]) -> None: ...

    def set_vertical_signal(self, entity_id: str, vertical: str,
                            signal: dict[str, Any]) -> None: ...

    def set_combined_risk(self, entity_id: str, combined: float,
                          reported_verticals: list[str]) -> None: ...

    def link_flagged_in(self, entity_id: str, vertical: str,
                        signal_type: str, occurred_at: float) -> None: ...

    def get_entity_risk(self, entity_id: str) -> dict[str, Any] | None: ...


class InMemoryEntityRiskStore:
    """Test/dev implementation of EntityRiskStore."""

    def __init__(self) -> None:
        self.entities: dict[str, dict[str, Any]] = {}
        self.edges: list[tuple[str, str, str, float]] = []

    def upsert_entity(self, entity_id, entity_type, properties):
        ent = self.entities.setdefault(
            entity_id, {"entity_type": entity_type, "signals": {}, "combined": None})
        ent.update(properties)

    def set_vertical_signal(self, entity_id, vertical, signal):
        self.entities[entity_id]["signals"][vertical] = signal

    def set_combined_risk(self, entity_id, combined, reported_verticals):
        self.entities[entity_id]["combined"] = combined
        self.entities[entity_id]["reported_verticals"] = sorted(reported_verticals)

    def link_flagged_in(self, entity_id, vertical, signal_type, occurred_at):
        self.edges.append((entity_id, vertical, signal_type, occurred_at))

    def get_entity_risk(self, entity_id):
        return self.entities.get(entity_id)


class EntityRiskSync:
    """Applies risk signals to the graph and recomputes combined risk."""

    def __init__(self, store: EntityRiskStore):
        self.store = store

    def apply(self, signal: RiskSignal) -> dict[str, Any]:
        signal.validate()
        self.store.upsert_entity(
            signal.entity_id, signal.entity_type,
            {"last_signal_at": signal.occurred_at})
        # Per-vertical record keeps the LATEST signal (scores are point-in-
        # time; history belongs in the events archive, not the graph node).
        self.store.set_vertical_signal(signal.entity_id, signal.vertical, {
            "signal_type": signal.signal_type,
            "score": signal.score,
            "detail": signal.detail,
            "occurred_at": signal.occurred_at,
        })
        self.store.link_flagged_in(
            signal.entity_id, signal.vertical, signal.signal_type, signal.occurred_at)

        entity = self.store.get_entity_risk(signal.entity_id) or {}
        signals: dict[str, dict[str, Any]] = entity.get("signals", {})
        combined = noisy_or([float(s["score"]) for s in signals.values()])
        reported = sorted(signals.keys())
        self.store.set_combined_risk(signal.entity_id, combined, reported)
        return {
            "entity_id": signal.entity_id,
            "combined_risk": combined,
            "reported_verticals": reported,
            "multi_vertical": len(reported) > 1,
        }

    def apply_batch(self, signals: list[RiskSignal]) -> list[dict[str, Any]]:
        return [self.apply(s) for s in signals]
