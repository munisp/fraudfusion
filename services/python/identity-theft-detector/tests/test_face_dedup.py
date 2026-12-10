"""R3: repeat-face dedup tests."""

import os
import sys as _sys

_sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import face_dedup  # noqa: E402
from face_dedup import (  # noqa: E402
    FaceRecord,
    InMemoryFaceStore,
    check_face,
    enroll_face,
    hamming,
)


def _rec(hash_: str, person: str, vid: str, tenant: str = "default") -> FaceRecord:
    return FaceRecord(face_hash=hash_, identity_pseudonym=person,
                      verification_id=vid, tenant_id=tenant)


HASH_A = "ff00112233445566"
HASH_A_CLOSE = "ff00112233445567"   # 1 bit different — same face, other shot
HASH_B = "0011223344556677"


class TestHamming:
    def test_identical_is_zero(self):
        assert hamming(HASH_A, HASH_A) == 0

    def test_close_hash_within_threshold(self):
        assert hamming(HASH_A, HASH_A_CLOSE) <= face_dedup.HAMMING_MATCH

    def test_far_hash_exceeds_threshold(self):
        assert hamming(HASH_A, HASH_B) > face_dedup.HAMMING_MATCH

    def test_mismatched_length_never_matches(self):
        assert hamming("abcd", "abcdef") == 64


class TestCheckFace:
    def test_new_face(self):
        store = InMemoryFaceStore()
        assert check_face(_rec(HASH_A, "pii_ada", "v1"), store)["status"] == "new_face"

    def test_same_face_same_person_is_reverification(self):
        store = InMemoryFaceStore()
        enroll_face(_rec(HASH_A, "pii_ada", "v1"), store)
        r = check_face(_rec(HASH_A_CLOSE, "pii_ada", "v2"), store)
        assert r["status"] == "known_face"
        assert r["score"] == 0

    def test_same_face_different_person_is_conflict(self):
        store = InMemoryFaceStore()
        enroll_face(_rec(HASH_A, "pii_ada", "v1"), store)
        r = check_face(_rec(HASH_A, "pii_bola", "v2"), store)
        assert r["status"] == "conflict"
        assert r["score"] == 25
        assert r["distinct_identities"] == 1
        assert r["matched_verifications"] == ["v1"]

    def test_conflict_score_scales_with_identities(self):
        store = InMemoryFaceStore()
        enroll_face(_rec(HASH_A, "pii_ada", "v1"), store)
        enroll_face(_rec(HASH_A, "pii_bola", "v2"), store)
        enroll_face(_rec(HASH_A, "pii_chi", "v3"), store)
        r = check_face(_rec(HASH_A, "pii_dayo", "v4"), store)
        assert r["distinct_identities"] == 3
        assert r["score"] == 75  # capped at MAX_IDENTITY_SCORE

    def test_self_comparison_excluded(self):
        store = InMemoryFaceStore()
        enroll_face(_rec(HASH_A, "pii_ada", "v1"), store)
        r = check_face(_rec(HASH_A, "pii_bola", "v1"), store)  # same vid
        assert r["status"] == "new_face"

    def test_tenant_isolation(self):
        store = InMemoryFaceStore()
        enroll_face(_rec(HASH_A, "pii_ada", "v1", tenant="t1"), store)
        r = check_face(_rec(HASH_A, "pii_bola", "v2", tenant="t2"), store)
        assert r["status"] == "new_face"

    def test_missing_hash_is_unavailable(self):
        assert check_face(_rec("", "pii_ada", "v1"),
                          InMemoryFaceStore())["status"] == "unavailable"

    def test_unusable_hash_not_enrolled(self):
        store = InMemoryFaceStore()
        enroll_face(_rec("", "pii_ada", "v1"), store)
        assert store.all("default") == []
