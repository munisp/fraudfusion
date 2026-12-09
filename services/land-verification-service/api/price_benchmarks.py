"""Corridor price-benchmark deviation signal (Round 30).

The Lagos playbook's sharpest smell-test: "Price is 30-50% below neighbours
for the same title" means the title is almost certainly not what is claimed
— a ₦150m 'Lekki Phase 1 C of O' or a ₦3m 'Ibeju C of O near the expressway'
cannot be genuine. This is the land-domain twin of invoice-vs-benchmark
deviation in trade-based money laundering.

Benchmarks are data (data/lagos_price_benchmarks.json), not code, so the
corridor table can be refreshed without a deployment. The dataset carries
its own provenance (source, last_updated); both are surfaced in every
result. Unknown areas produce "unavailable" — a deviation is never invented.

Bands (on the benchmark low/high for a standard 600sqm plot):
  asking < 0.5 * low   -> below_suspicious  (penalty 25)
  asking < 0.7 * low   -> below_caution     (penalty 15)
  asking > 1.5 * high  -> above_review      (penalty 10)
  otherwise            -> within_band       (penalty 0)
"""

from __future__ import annotations

import json
import os
from typing import Any, Optional

_DEFAULT_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "..", "data", "lagos_price_benchmarks.json")
BENCHMARKS_PATH = os.getenv("PRICE_BENCHMARKS_PATH", _DEFAULT_PATH)

_cache: Optional[dict[str, Any]] = None


def _load() -> Optional[dict[str, Any]]:
    global _cache
    if _cache is not None:
        return _cache
    try:
        with open(BENCHMARKS_PATH, "r", encoding="utf-8") as fh:
            _cache = json.load(fh)
    except (OSError, ValueError):
        _cache = None
    return _cache


def _norm_area(area: str) -> str:
    return str(area or "").strip().lower().replace(" ", "_").replace("-", "_")


def check_asking_price(
    area: str,
    asking_ngn: float,
    plot_sqm: float = 600.0,
    title_tier: Optional[str] = None,
) -> dict[str, Any]:
    """Deviation-check an asking price against the corridor benchmark.

    plot_sqm scales the benchmark linearly when the plot is not the standard
    600sqm. title_tier ("statutory" | "excision" | "mixed") is compared with
    the area's typical tier for a mismatch advisory.
    """
    data = _load()
    if data is None:
        return {"status": "unavailable",
                "reason": f"benchmark dataset not readable at {BENCHMARKS_PATH}"}
    meta = data.get("meta", {})
    key = _norm_area(area)
    bench = (data.get("areas") or {}).get(key)
    if bench is None:
        return {"status": "unavailable",
                "reason": f"no benchmark for area '{area}' — deviation not "
                          "computable",
                "known_areas": sorted((data.get("areas") or {}).keys())}
    try:
        asking = float(asking_ngn)
    except (TypeError, ValueError):
        return {"status": "unavailable", "reason": "asking price not numeric"}
    scale = float(plot_sqm or 600.0) / 600.0
    low = bench["low"] * scale
    high = bench["high"] * scale

    if asking < 0.5 * low:
        band, penalty = "below_suspicious", 25
        detail = (f"asking price is >50% below the {bench['label']} floor "
                  f"(₦{low:,.0f} for {plot_sqm:.0f}sqm) — the title is "
                  "almost certainly not what is claimed")
    elif asking < 0.7 * low:
        band, penalty = "below_caution", 15
        detail = f"asking price is 30-50% below the {bench['label']} floor — verify title quality"
    elif asking > 1.5 * high:
        band, penalty = "above_review", 10
        detail = (f"asking price is >50% above the {bench['label']} ceiling "
                  f"(₦{high:,.0f}) — inflated or mis-surveyed plot")
    else:
        band, penalty = "within_band", 0
        detail = f"asking price within the {bench['label']} guide band"

    out = {
        "status": band,
        "area": key,
        "area_label": bench["label"],
        "asking_ngn": asking,
        "plot_sqm": plot_sqm,
        "benchmark_low_ngn": low,
        "benchmark_high_ngn": high,
        "typical_title_tier": bench["tier"],
        "penalty": penalty,
        "detail": detail,
        "provenance": {"source": meta.get("source"),
                       "last_updated": meta.get("last_updated"),
                       "caveat": meta.get("caveat")},
    }
    tier = str(title_tier or "").strip().lower()
    if tier and tier != bench["tier"]:
        out["tier_mismatch"] = (
            f"claimed title tier '{tier}' but the corridor benchmark assumes "
            f"'{bench['tier']}' ({bench['title_note']}) — claims of stronger "
            "title than the corridor norm warrant extra verification")
    return out
