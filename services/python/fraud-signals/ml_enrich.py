"""GNN mule-score enrichment for the fraud-signals service.

The app_scam detector scores ``payee_mule_score`` when supplied. Callers
should not have to know the GNN exists, so this layer attaches the score
service-side from the exported node-score artifact
(``ml/artifacts/gnn_mule/<version>/node_scores.csv``, produced by
``python -m ml.graph.export_node_scores``) when the payload names a payee
(``payee`` / ``counterparty`` / ``payee_account``) but carries no score.

Honesty rules:
  * a caller-supplied ``payee_mule_score`` always wins (never overwritten);
  * artifact missing / payee unknown → no score and a zero-weight
    ``ml_enrichment`` factor note — an honest skip, never a fabricated score;
  * scoring uses a copy of the payload; the audited event keeps the
    caller's original.

The artifact path is env-configurable (GNN_NODE_SCORES_CSV); the CSV is
loaded lazily and cached, and reloaded if the file's mtime changes (a fresh
export takes effect without a restart).
"""
from __future__ import annotations

import csv
import logging
import os
import threading
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("fraud-signals.ml-enrich")

_REPO = Path(__file__).resolve().parents[3]
DEFAULT_CSV = _REPO / "ml" / "artifacts" / "gnn_mule" / "v2" / "node_scores.csv"

_cache: dict[str, Any] = {"path": None, "mtime": None, "scores": None}
_lock = threading.Lock()

PAYEE_KEYS = ("payee", "counterparty", "payee_account")


def _scores_path() -> Path:
    return Path(os.getenv("GNN_NODE_SCORES_CSV", str(DEFAULT_CSV)))


def _load_scores() -> Optional[dict[str, float]]:
    """Load (or reload on mtime change) the node-score CSV. None if absent."""
    path = _scores_path()
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None
    with _lock:
        if _cache["scores"] is not None and _cache["path"] == path and _cache["mtime"] == mtime:
            return _cache["scores"]
        scores: dict[str, float] = {}
        with path.open(newline="", encoding="utf-8") as fh:
            reader = csv.reader(fh)
            header = next(reader, None)
            if not header or header[0] != "account_ref":
                log.warning("node-score CSV %s has unexpected header %r — ignored",
                            path, header)
                return None
            for row in reader:
                if len(row) < 2:
                    continue
                try:
                    scores[row[0]] = float(row[1])
                except ValueError:
                    continue
        _cache.update({"path": path, "mtime": mtime, "scores": scores})
        log.info("loaded %d GNN mule scores from %s", len(scores), path)
        return scores


def enrich_mule_score(payload: dict[str, Any]) -> tuple[dict[str, Any], Optional[str]]:
    """Return (payload_for_scoring, note). Never mutates the caller's dict."""
    if payload.get("payee_mule_score") is not None:
        return payload, None  # caller-supplied value always wins
    payee = next((payload[k] for k in PAYEE_KEYS if payload.get(k)), None)
    if not payee:
        return payload, None
    scores = _load_scores()
    if scores is None:
        return payload, (f"ml_unavailable: GNN node-score artifact not found at "
                         f"{_scores_path()} — payee_mule_score not attached")
    score = scores.get(str(payee))
    if score is None:
        return payload, (f"ml_unresolved: payee {payee!r} not in the GNN "
                         "node-score artifact — payee_mule_score not attached")
    enriched = dict(payload)
    enriched["payee_mule_score"] = score
    return enriched, None


def reset_ml_cache_for_tests() -> None:
    with _lock:
        _cache.update({"path": None, "mtime": None, "scores": None})
