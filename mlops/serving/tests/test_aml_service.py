"""Tests for the AML ML inference service (mlops/serving/aml_service.py).

Covers the three honesty contracts:
  1. rule_fallback is never silent — /health and every response carry
     model_mode="rule_fallback" when the ONNX artifact is absent.
  2. feedback-loop persistence — scored transactions land in
     aml_scored_transactions (real embedded Postgres, migration
     database/20261102_aml_feedback_loop.sql) so retraining runs on real
     platform data; when DATABASE_URL is unset, /health honestly reports
     persistence "disabled".
  3. calibration honesty — without the posterior artifact, calibrated
     responses are labeled "uncalibrated_fallback" and ci95 collapses onto
     the raw score.

Run: python3 -m pytest tests -q   (from mlops/serving)
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

# --- environment must be pinned BEFORE importing aml_service ---------------
_REPO_ROOT = Path(__file__).resolve().parents[3]
_SERVING_DIR = Path(__file__).resolve().parents[1]
_TMP = Path("/tmp/aml-svc-test-artifacts")
(_TMP / "model").mkdir(parents=True, exist_ok=True)
(_TMP / "calib").mkdir(parents=True, exist_ok=True)
os.environ["AML_ARTIFACT_DIR"] = str(_TMP / "model")       # no ONNX -> rule_fallback
os.environ["AML_CALIBRATION_DIR"] = str(_TMP / "calib")    # no posterior -> uncalibrated
os.environ.pop("DATABASE_URL", None)                        # per-test via monkeypatch
os.environ.setdefault("XDG_RUNTIME_DIR", "/tmp/xdg")

sys.path.insert(0, str(_SERVING_DIR))
sys.path.insert(0, str(_REPO_ROOT / "services" / "python" / "integration"))

from fastapi.testclient import TestClient  # noqa: E402

import aml_service  # noqa: E402
from embedded_pg import fresh_database  # noqa: E402

MIGRATION = _REPO_ROOT / "database" / "20261102_aml_feedback_loop.sql"


def _feedback_db() -> str:
    """Fresh embedded Postgres with ONLY the feedback-loop migration."""
    import psycopg
    dsn = fresh_database("amlsvc")
    with psycopg.connect(dsn) as conn:
        conn.execute(MIGRATION.read_text())
        conn.commit()
    return dsn


def _client(database_url: str | None, monkeypatch) -> TestClient:
    if database_url is not None:
        monkeypatch.setenv("DATABASE_URL", database_url)
    else:
        monkeypatch.delenv("DATABASE_URL", raising=False)
    return TestClient(aml_service.app)


def _drain(client: TestClient, expected: int, timeout: float = 10.0) -> dict:
    """Poll /health until the async persistence worker drains the queue."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        h = client.get("/health").json()
        if h["persisted_count"] + h["persist_errors"] >= expected:
            return h
        time.sleep(0.05)
    return client.get("/health").json()


TXN = {"transaction_id": "tx-1", "user_id": "cust-1", "amount": 250_000.0,
       "features": {"sender_txns_24h": 12.0, "device_emulator": 1.0},
       "categoricals": {"channel": "ussd", "sender_bank": "gtb"}}


class TestRuleFallbackHonesty:
    def test_missing_artifact_is_loud_in_health(self, monkeypatch):
        with _client(None, monkeypatch) as client:
            h = client.get("/health").json()
        assert h["model_mode"] == "rule_fallback"
        assert "model_load_error" in h
        assert "artifact not found" in h["model_load_error"]

    def test_every_score_carries_fallback_label(self, monkeypatch):
        with _client(None, monkeypatch) as client:
            body = client.post("/v1/aml/score", json=TXN).json()
        assert body["model_mode"] == "rule_fallback"
        assert 0.0 <= body["risk_score"] <= 1.0
        assert body["risk_level"] in ("low", "medium", "high")

    def test_rule_scorer_is_deterministic_and_directional(self):
        low = aml_service.rule_based_score({"log_amount": 5.0})
        high = aml_service.rule_based_score({
            "log_amount": 20.0, "device_emulator": 1.0, "sim_swap_7d": 1.0,
            "sender_txns_24h": 15.0, "amount_vs_sender_avg": 12.0})
        assert high > low
        assert aml_service.rule_based_score({"log_amount": 5.0}) == low


class TestCalibrationHonesty:
    def test_missing_posterior_labeled_uncalibrated(self, monkeypatch):
        with _client(None, monkeypatch) as client:
            body = client.post("/v1/aml/score_calibrated", json=TXN).json()
        assert body["calibration_mode"] == "uncalibrated_fallback"
        assert body["posterior_version"] is None
        # ci95 collapses onto the raw score — callers must not mistake this
        # for calibration
        assert body["ci95"][0] == body["ci95"][1] == body["calibrated_probability"]
        h = client.get("/health").json()
        assert h["calibration_status"] == "unavailable"
        assert "calibration_load_error" in h


class TestFeedbackLoopPersistence:
    def test_disabled_without_database_url(self, monkeypatch):
        with _client(None, monkeypatch) as client:
            client.post("/v1/aml/score", json=TXN)
            h = client.get("/health").json()
        assert h["persistence"] == "disabled"
        assert h["persisted_count"] == 0

    def test_score_persists_to_postgres(self, monkeypatch):
        dsn = _feedback_db()
        with _client(dsn, monkeypatch) as client:
            resp = client.post("/v1/aml/score", json=TXN)
            assert resp.status_code == 200
            h = _drain(client, expected=1)
        assert h["persistence"] == "enabled"
        assert h["persisted_count"] == 1
        assert h["persist_errors"] == 0
        import psycopg
        with psycopg.connect(dsn) as conn:
            row = conn.execute(
                "SELECT transaction_id, customer_id, amount, risk_score,"
                " model_mode, channel, sender_bank, is_fraud, label_source"
                " FROM aml_scored_transactions").fetchone()
        assert row[0] == "tx-1" and row[1] == "cust-1"
        assert row[2] == 250_000.0
        assert 0.0 <= row[3] <= 1.0
        assert row[4] == "rule_fallback"
        assert row[5] == "ussd" and row[6] == "gtb"
        assert row[7] is None and row[8] is None  # unlabeled until investigator

    def test_batch_persists_every_row(self, monkeypatch):
        dsn = _feedback_db()
        txns = [{**TXN, "transaction_id": f"tx-b{i}"} for i in range(5)]
        with _client(dsn, monkeypatch) as client:
            resp = client.post("/v1/aml/score:batch",
                               json={"transactions": txns})
            assert resp.status_code == 200
            assert resp.json()["count"] == 5
            h = _drain(client, expected=5)
        assert h["persisted_count"] == 5
        import psycopg
        with psycopg.connect(dsn) as conn:
            n = conn.execute(
                "SELECT COUNT(*) FROM aml_scored_transactions").fetchone()[0]
        assert n == 5

    def test_duplicate_transaction_id_is_idempotent(self, monkeypatch):
        """ON CONFLICT DO NOTHING: re-scoring the same transaction_id must
        not error and must not duplicate the row."""
        dsn = _feedback_db()
        with _client(dsn, monkeypatch) as client:
            client.post("/v1/aml/score", json=TXN)
            client.post("/v1/aml/score", json=TXN)
            h = _drain(client, expected=2)
        assert h["persist_errors"] == 0
        import psycopg
        with psycopg.connect(dsn) as conn:
            n = conn.execute(
                "SELECT COUNT(*) FROM aml_scored_transactions"
                " WHERE transaction_id = 'tx-1'").fetchone()[0]
        assert n == 1
