"""Round 33, W10: kg_pipeline tests.

Covers the three behaviors an examiner or on-call engineer relies on:
  1. NDPA pseudonymization — raw identifiers NEVER enter the store, and the
     same raw id pseudonymizes identically across lanes (lakehouse join).
  2. Incremental semantics — watermarks and fingerprints make re-runs
     idempotent; relation counts never inflate on replay.
  3. Schema versioning — a store at the wrong version is REFUSED unless
     full_rebuild is explicit.
"""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest

from intelligence.kg_pipeline import executor, schema
from intelligence.kg_pipeline.pseudonymize import entity_id, pseudonymize


# --- pseudonymization ---------------------------------------------------------

class TestPseudonymize:
    def test_deterministic(self):
        assert pseudonymize("01234567890", "s") == pseudonymize("01234567890", "s")

    def test_salt_changes_output(self):
        assert pseudonymize("01234567890", "a") != pseudonymize("01234567890", "b")

    def test_prefixed_and_truncated(self):
        p = pseudonymize("bvn-22334455", "s")
        assert p.startswith("pii_") and len(p) == 4 + 32

    def test_entity_id_namespaces_kind(self):
        assert entity_id("Customer", "x", "s").startswith("customer_pii_")
        assert entity_id("TRANSACTION", "x", "s").startswith("transaction_pii_")

    def test_raw_id_never_substring(self):
        raw = "22334455667"  # a BVN-shaped identifier
        assert raw not in entity_id(schema.CUSTOMER, raw, "s")


# --- builder semantics ---------------------------------------------------------

class TestBuilder:
    def test_transaction_builds_pseudonymized_graph(self):
        from intelligence.kg_pipeline import builder
        entities, relations = builder.build({
            "transactions": [{
                "txn_id": "t-1", "sender_id": "ada-bvn", "receiver_id": "bola-bvn",
                "amount": 9_500_000, "channel": "transfer",
                "ts": "2026-12-01T10:00:00+00:00",
            }],
        }, salt="test-salt")
        kinds = {e["label"] for e in entities}
        assert schema.CUSTOMER in kinds and schema.TRANSACTION in kinds
        # No raw id leaks anywhere in entity ids.
        for e in entities:
            assert "ada-bvn" not in e["id"] and "bola-bvn" not in e["id"]
        types = {r["type"] for r in relations}
        assert schema.TRANSACTED_WITH in types

    def test_merchant_and_device_edges(self):
        from intelligence.kg_pipeline import builder
        entities, relations = builder.build({
            "transactions": [{
                "txn_id": "t-2", "sender_id": "ada", "receiver_id": "pos-1",
                "merchant_id": "shop-9", "device_id": "dev-7", "ts": None,
            }],
        }, salt="s")
        kinds = {e["label"] for e in entities}
        assert schema.MERCHANT in kinds and schema.DEVICE in kinds
        rel_types = {r["type"] for r in relations}
        assert schema.OWNS in rel_types


# --- executor incremental semantics --------------------------------------------

def _write_lakehouse(base: Path, name: str, rows: list[dict]) -> None:
    base.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_parquet(base / f"{name}.parquet", index=False)


TXN_ROWS = [
    {"txn_id": "t-1", "sender_id": "ada", "receiver_id": "bola",
     "amount": 100, "ts": "2026-12-01T10:00:00+00:00"},
    {"txn_id": "t-2", "sender_id": "ada", "receiver_id": "chi",
     "amount": 200, "ts": "2026-12-02T10:00:00+00:00"},
]


class TestExecutor:
    def test_first_run_builds_store(self, tmp_path):
        lh = tmp_path / "lakehouse"
        _write_lakehouse(lh, "transactions", TXN_ROWS)
        stats = executor.run(lh, tmp_path / "kg", salt="s")
        assert stats["delta_entities"] > 0
        assert (tmp_path / "kg" / schema.ENTITIES_FILE).exists()

    def test_rerun_is_idempotent(self, tmp_path):
        lh = tmp_path / "lakehouse"
        _write_lakehouse(lh, "transactions", TXN_ROWS)
        out = tmp_path / "kg"
        executor.run(lh, out, salt="s")
        again = executor.run(lh, out, salt="s")
        assert again.get("note") == "no new rows since last watermark"
        assert again["delta_entities"] == 0
        # Relation count did not inflate.
        rels = pd.read_parquet(out / schema.RELATIONS_FILE)
        first_total = int(rels["count"].sum())
        executor.run(lh, out, salt="s")
        rels = pd.read_parquet(out / schema.RELATIONS_FILE)
        assert int(rels["count"].sum()) == first_total

    def test_incremental_picks_up_only_new_rows(self, tmp_path):
        lh = tmp_path / "lakehouse"
        _write_lakehouse(lh, "transactions", TXN_ROWS[:1])
        out = tmp_path / "kg"
        executor.run(lh, out, salt="s")
        _write_lakehouse(lh, "transactions", TXN_ROWS)
        stats = executor.run(lh, out, salt="s")
        assert stats["datasets"]["transactions"] == 1  # only t-2 was new

    def test_schema_version_mismatch_refused(self, tmp_path):
        lh = tmp_path / "lakehouse"
        _write_lakehouse(lh, "transactions", TXN_ROWS)
        out = tmp_path / "kg"
        executor.run(lh, out, salt="s")
        state = json.loads((out / schema.STATE_FILE).read_text())
        state["schema_version"] = "0.0.1"
        (out / schema.STATE_FILE).write_text(json.dumps(state))
        with pytest.raises(RuntimeError, match="schema_version"):
            executor.run(lh, out, salt="s")
        # Explicit rebuild recovers.
        stats = executor.run(lh, out, salt="s", full_rebuild=True)
        assert stats["full_rebuild"] is True

    def test_missing_dataset_contributes_nothing(self, tmp_path):
        lh = tmp_path / "lakehouse"
        lh.mkdir(parents=True)
        stats = executor.run(lh, tmp_path / "kg", salt="s")
        assert stats["delta_entities"] == 0
