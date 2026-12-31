"""CV guard — screen-recapture detection for gate QR frames.

A photographed/screen-shown QR betrays itself physically: LCD pixel grids
print a periodic moiré into the camera image (strong narrow spikes in the
FFT spectrum) and screens throw specular glare (blown-out highlights). A
printed ticket has neither. Pure numpy/PIL, CPU-only, no model download —
deployable on the cheapest gate hardware.
"""

from __future__ import annotations

import io
from typing import Any


def analyze_frame(png_bytes: bytes) -> dict[str, Any]:
    """Score a camera frame for screen-recapture signals.

    Returns screen_probability in [0,1] plus the two raw signals so an
    operator can see *why*. > 0.5 reads as 'presented on a screen'.
    """
    import numpy as np
    from PIL import Image

    img = Image.open(io.BytesIO(png_bytes)).convert("L").resize((256, 256))
    a = np.asarray(img, dtype=np.float64) / 255.0

    # Signal 1 — moiré: a periodic LCD grid concentrates high-frequency
    # energy into a few spectral peaks; a real print spreads it. The
    # discriminative metric is therefore the TOP PEAK'S SHARE of the band.
    f = np.fft.fftshift(np.fft.fft2(a - a.mean()))
    power = np.abs(f) ** 2
    h = power.shape[0]
    yy, xx = np.mgrid[0:h, 0:h]
    r = np.sqrt((yy - h / 2) ** 2 + (xx - h / 2) ** 2)
    high = power[r > h * 0.15]
    peak_share = float(np.max(high) / (np.sum(high) + 1e-9))
    moire_score = min(1.0, peak_share / 0.05)

    # Signal 2 — glare: fraction of blown-out pixels (screens wash out)
    glare_ratio = float((a > 0.97).mean())
    glare_score = min(1.0, glare_ratio / 0.08)

    prob = round(0.8 * moire_score + 0.2 * glare_score, 3)
    return {"screen_probability": prob,
            "moire_score": round(moire_score, 3),
            "glare_ratio": round(glare_ratio, 4),
            "verdict": "screen_suspected" if prob > 0.5 else "physical_print"}


def verify_frame(db: Any, *, tenant_id: str, ticket_id: str,
                 png_bytes: bytes) -> dict[str, Any]:
    """Analyze a frame and record a screen_recapture anomaly on suspicion."""
    result = analyze_frame(png_bytes)
    if result["verdict"] == "screen_suspected":
        from . import outbox
        outbox.emit(db, tenant_id=tenant_id,
                    event_type="gate.anomaly.screen_recapture",
                    entity_id=ticket_id,
                    payload={"screen_probability": result["screen_probability"]})
    return result
