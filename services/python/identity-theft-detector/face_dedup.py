"""Repeat-face identity deduplication (Round 34, R3).

The Smile Secure pattern, platform-native: every face that passes KYC is
hashed (perceptual hash of the face crop, not the raw image — raw biometrics
never persist). When the SAME face hash appears under a DIFFERENT identity,
that's the classic synthetic-identity / repeat-fraudster move, and it must
fire an alert even when the documents are perfect.

Design contract:
  * store: face_hash (perceptual, e.g. 64-bit pHash as 16 hex chars) ->
    identity records. Exact-hash match = same photo source. Hamming
    distance <= HAMMING_MATCH on 64-bit hashes = same face, different shot.
  * SAME face + SAME person (same NIN/BVN pseudonym) -> re-verification, OK.
  * SAME face + DIFFERENT person -> "conflict": alert-worthy, score by how
    many distinct identities carry the face.
  * nothing is guessed: a hash that matches nothing is simply new.

The store is injectable; production binds the Postgres table, tests use the
in-memory store. Hashes are one-way-ish (perceptual hashes cannot be
inverted into a face), which keeps this NDPA-defensible.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Protocol

# 64-bit perceptual hashes: <= 6 bits difference is the standard
# same-face-different-shot threshold (robust to re-encoding/lighting).
HAMMING_MATCH = 6
# Distinct identities sharing one face beyond which the score caps.
MAX_IDENTITY_SCORE = 3


def hamming(a: str, b: str) -> int:
    """Hamming distance between two equal-length hex hashes."""
    if len(a) != len(b):
        return 64  # incomparable -> never matches
    return bin(int(a, 16) ^ int(b, 16)).count("1")


@dataclass(frozen=True)
class FaceRecord:
    face_hash: str
    identity_pseudonym: str   # entity_id-style pseudonym, NEVER raw NIN/BVN
    verification_id: str
    tenant_id: str = "default"
    enrolled_at: float = field(default_factory=time.time)


class FaceStore(Protocol):
    def all(self, tenant_id: str) -> list[FaceRecord]: ...
    def add(self, record: FaceRecord) -> None: ...


class InMemoryFaceStore:
    def __init__(self) -> None:
        self._records: list[FaceRecord] = []

    def all(self, tenant_id: str) -> list[FaceRecord]:
        return [r for r in self._records if r.tenant_id == tenant_id]

    def add(self, record: FaceRecord) -> None:
        self._records.append(record)


def check_face(record: FaceRecord, store: FaceStore) -> dict[str, Any]:
    """Check a newly verified face against the tenant's enrolled faces."""
    if not record.face_hash or len(record.face_hash) < 8:
        return {"status": "unavailable",
                "reason": "no usable face hash supplied"}

    same_person: list[FaceRecord] = []
    conflicts: list[FaceRecord] = []
    for existing in store.all(record.tenant_id):
        if existing.verification_id == record.verification_id:
            continue
        d = hamming(record.face_hash, existing.face_hash)
        if d > HAMMING_MATCH:
            continue
        if existing.identity_pseudonym == record.identity_pseudonym:
            same_person.append(existing)
        else:
            conflicts.append(existing)

    distinct_identities = {c.identity_pseudonym for c in conflicts}
    if conflicts:
        severity = min(len(distinct_identities), MAX_IDENTITY_SCORE)
        return {
            "status": "conflict",
            "score": 25 * severity,  # 25 / 50 / 75
            "detail": (
                f"this face matches {len(conflicts)} enrolled face(s) under "
                f"{len(distinct_identities)} DIFFERENT identit"
                f"{'y' if len(distinct_identities) == 1 else 'ies'} — "
                "repeat-face synthetic-identity pattern"),
            "distinct_identities": len(distinct_identities),
            "matched_verifications": [c.verification_id for c in conflicts],
        }
    if same_person:
        return {"status": "known_face", "score": 0,
                "detail": "face matches this identity's prior verification"}
    return {"status": "new_face", "score": 0}


def enroll_face(record: FaceRecord, store: FaceStore) -> dict[str, Any]:
    """Check-then-enroll: the alert decision is made BEFORE the new face
    joins the pool, so a fraudster's second identity always compares against
    the first. Returns the check result; the record is enrolled unless the
    hash was unusable."""
    result = check_face(record, store)
    if result["status"] != "unavailable":
        store.add(record)
    return result
