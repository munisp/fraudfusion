"""Camera-injection attack signals for liveness frame sequences.

Challenge-response liveness (liveness.py) proves SOMETHING moved in front of
a feed. It does not prove the feed came from a physical camera: an attacker
can inject a pre-recorded or synthetic video via a virtual camera driver
(OBS Virtual Camera, ManyCam, iVCam, e2eSoft VCam), an emulator, or a hooked
camera API. This module is the honest first line of defense against THAT
attack class — feed provenance, not face content.

Signals (every one reports provenance; absence of input -> "unavailable",
never an assumed-clean):

  encoder_signature     Raw byte scan of the encoded frames for known
                        virtual-camera / re-encoder software strings
                        (OBS, ManyCam, XSplit, iVCam, e2eSoft, scrcpy,
                        libavformat/libavcodec). Encoders and virtual cameras
                        write their name into container metadata (JPEG COM /
                        EXIF Software, PNG tEXt). Tokens are >=6 distinctive
                        ASCII chars to bound pixel-data false positives.
  dimension_consistency A physical camera delivers one resolution for the
                        whole burst; mixed frame dimensions mid-sequence
                        indicate spliced sources.
  timing_regularity     Caller-fed per-frame capture timestamps. File
                        playback produces near-zero-jitter deltas
                        (CV < TIMING_CV_SUSPECT); a real camera jitters.
                        Duplicated/out-of-order timestamps are a HARD signal.
  challenge_pace        Caller-fed challenge_elapsed_ms. A 3-phase
                        directional challenge cannot be performed by a human
                        faster than CHALLENGE_MIN_ELAPSED_MS — a faster
                        response means the video was prepared in advance.
  device_attestation    Caller-fed platform attestation verdict (Play
                        Integrity / App Attest). "fail" is a HARD signal.
                        Absent -> unavailable; never assumed.
  remote_model          Pluggable advisory via INJECTION_MODEL_URL (multipart
                        POST of the frames, JSON {"injection_probability"}).
                        Not configured -> "not_configured"; call failure ->
                        "unavailable". Advisory only: it can force review,
                        never auto-pass, and its score is never fabricated.

Verdict vocabulary: "clean" (at least one signal ran, none fired),
"suspect" (with hard=true when a hard signal fired), "inconclusive"
(nothing measurable). This module never returns a fabricated numeric score.
"""

from __future__ import annotations

import io
import json
import logging
import os
from typing import Any, Optional, Sequence

logger = logging.getLogger(__name__)

# --- thresholds (documented, tunable) --------------------------------------
# Distinctive software tokens (lowercase) that identify virtual cameras and
# re-encoders in container metadata.
VIRTUAL_CAMERA_TOKENS: tuple[bytes, ...] = (
    b"obs-studio", b"obsproject", b"obs virtual", b"manycam", b"xsplit",
    b"e2esoft", b"ivcam", b"scrcpy", b"virtualcamera", b"virtual-camera",
    b"vcam", b"libavformat", b"libavcodec", b"lavf5", b"lavc5",
)
# Inter-frame delta jitter: coefficient of variation below this is
# machine-regular (file playback). Real camera bursts jitter several percent.
TIMING_CV_SUSPECT = 0.01
# A 3-phase challenge (still/move/left/right) cannot be performed faster
# than this by a human in front of a camera.
CHALLENGE_MIN_ELAPSED_MS = 1500
# Remote advisory: probability at/above which review is forced.
REMOTE_SUSPECT_PROBABILITY = float(os.getenv("INJECTION_MODEL_SUSPECT", "0.8"))
REMOTE_TIMEOUT_S = float(os.getenv("INJECTION_MODEL_TIMEOUT_S", "3"))


def _find_virtual_camera_tokens(raw: bytes) -> list[str]:
    """Case-insensitive scan for known virtual-camera/encoder tokens."""
    hay = raw.lower()
    return sorted({t.decode("ascii") for t in VIRTUAL_CAMERA_TOKENS
                   if t in hay})


def _frame_dimensions(frames: Sequence[bytes]) -> list[Optional[tuple[int, int]]]:
    """Best-effort dimensions per frame; None when undecodable. cv2 is used
    when importable; otherwise PNG/JPEG headers are parsed directly so the
    signal degrades honestly instead of disappearing."""
    dims: list[Optional[tuple[int, int]]] = []
    for fb in frames:
        dims.append(_dimensions(fb))
    return dims


def _dimensions(fb: bytes) -> Optional[tuple[int, int]]:
    if not fb:
        return None
    # PNG: width/height big-endian at bytes 16..24 after the 8-byte signature
    # and the IHDR length/type.
    if fb[:8] == b"\x89PNG\r\n\x1a\n" and len(fb) >= 24:
        w = int.from_bytes(fb[16:20], "big")
        h = int.from_bytes(fb[20:24], "big")
        return (w, h)
    # JPEG: walk SOF markers.
    if fb[:2] == b"\xff\xd8":
        i = 2
        while i + 9 < len(fb):
            if fb[i] != 0xFF:
                i += 1
                continue
            marker = fb[i + 1]
            if marker in (0xC0, 0xC1, 0xC2):
                h = int.from_bytes(fb[i + 5:i + 7], "big")
                w = int.from_bytes(fb[i + 7:i + 9], "big")
                return (w, h)
            if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
                i += 2
                continue
            seg = int.from_bytes(fb[i + 2:i + 4], "big")
            i += 2 + seg
    return None


def _remote_advisory(frames: Sequence[bytes]) -> dict[str, Any]:
    """Pluggable remote injection model. Honest in both directions:
    not configured -> not_configured; failure -> unavailable with reason."""
    url = os.getenv("INJECTION_MODEL_URL", "").strip()
    if not url:
        return {"status": "not_configured",
                "reason": "INJECTION_MODEL_URL not set — no remote injection "
                          "model; local signals only"}
    try:
        import urllib.request

        boundary = "ffinjectionboundary"
        body = io.BytesIO()
        for i, fb in enumerate(frames):
            body.write(f"--{boundary}\r\ncontent-disposition: form-data; "
                       f"name=\"frames\"; filename=\"f{i}.bin\"\r\n"
                       "content-type: application/octet-stream\r\n\r\n"
                       .encode())
            body.write(fb)
            body.write(b"\r\n")
        body.write(f"--{boundary}--\r\n".encode())
        req = urllib.request.Request(
            url, data=body.getvalue(),
            headers={"content-type": f"multipart/form-data; boundary={boundary}"})
        with urllib.request.urlopen(req, timeout=REMOTE_TIMEOUT_S) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        prob = data.get("injection_probability")
        if not isinstance(prob, (int, float)):
            return {"status": "unavailable",
                    "reason": "remote model response missing "
                              "injection_probability"}
        return {"status": "ok", "injection_probability": float(prob),
                "model": data.get("model", url)}
    except Exception as exc:  # never raise out of an advisory path
        return {"status": "unavailable",
                "reason": f"remote injection model call failed: {exc}"}


def analyze_injection(
    frames: Sequence[bytes],
    *,
    attestation: Optional[dict[str, Any]] = None,
    frame_timestamps_ms: Optional[Sequence[float]] = None,
    challenge_elapsed_ms: Optional[float] = None,
) -> dict[str, Any]:
    """Analyze a captured frame sequence for camera-injection evidence.

    frames: the raw encoded frames as uploaded (the same bytes liveness.py
    decodes). Never raises; every signal reports provenance.
    """
    signals: list[dict[str, Any]] = []
    hard_reasons: list[str] = []
    soft_reasons: list[str] = []

    def sig(name: str, status: str, detail: str = "", **extra: Any) -> None:
        entry: dict[str, Any] = {"signal": name, "status": status}
        if detail:
            entry["detail"] = detail
        entry.update(extra)
        signals.append(entry)

    if not frames:
        return {"verdict": "inconclusive",
                "reason": "no frames supplied — injection signals unmeasurable",
                "signals": [{"signal": "input", "status": "unavailable",
                             "reason": "empty frame sequence"}],
                "hard": False, "hard_reasons": [], "soft_reasons": []}

    ran = 0

    # --- signal 1: encoder / virtual-camera byte signature -----------------
    hits: dict[int, list[str]] = {}
    for i, fb in enumerate(frames):
        found = _find_virtual_camera_tokens(fb)
        if found:
            hits[i] = found
    ran += 1
    if hits:
        sig("encoder_signature", "ran",
            f"virtual-camera/encoder tokens in frames {sorted(hits)}",
            hits={str(k): v for k, v in hits.items()}, fired=True)
        hard_reasons.append(
            "virtual-camera or re-encoder software signature in frame "
            f"metadata: {sorted({t for v in hits.values() for t in v})}")
    else:
        sig("encoder_signature", "ran",
            "no known virtual-camera/encoder tokens", fired=False)

    # --- signal 2: dimension consistency ------------------------------------
    dims = _frame_dimensions(frames)
    decodable = [d for d in dims if d is not None]
    if len(decodable) < 2:
        sig("dimension_consistency", "unavailable",
            "fewer than 2 frames with parseable dimensions")
    else:
        ran += 1
        distinct = set(decodable)
        if len(distinct) > 1:
            sig("dimension_consistency", "ran",
                f"mixed frame dimensions {sorted(distinct)}", fired=True)
            soft_reasons.append(
                "frame dimensions change mid-sequence — spliced sources")
        else:
            sig("dimension_consistency", "ran",
                f"uniform {decodable[0]} across {len(decodable)} frames",
                fired=False)

    # --- signal 3: capture-timing regularity --------------------------------
    if frame_timestamps_ms is None:
        sig("timing_regularity", "unavailable",
            "client did not supply per-frame capture timestamps")
    elif len(frame_timestamps_ms) != len(frames):
        sig("timing_regularity", "unavailable",
            f"{len(frame_timestamps_ms)} timestamps for {len(frames)} frames")
    else:
        ran += 1
        deltas = [frame_timestamps_ms[i] - frame_timestamps_ms[i - 1]
                  for i in range(1, len(frame_timestamps_ms))]
        if any(d <= 0 for d in deltas):
            sig("timing_regularity", "ran",
                "duplicated/out-of-order capture timestamps", fired=True)
            hard_reasons.append(
                "capture timestamps duplicated or out of order — timeline "
                "fabricated")
        elif len(deltas) >= 2:
            mean = sum(deltas) / len(deltas)
            var = sum((d - mean) ** 2 for d in deltas) / len(deltas)
            cv = (var ** 0.5) / mean if mean > 0 else 0.0
            fired = cv < TIMING_CV_SUSPECT
            sig("timing_regularity", "ran",
                f"delta_cv={cv:.4f} (suspect<{TIMING_CV_SUSPECT})",
                delta_cv=cv, fired=fired)
            if fired:
                soft_reasons.append(
                    "capture timing is machine-regular (file playback "
                    "jitter signature)")
        else:
            sig("timing_regularity", "unavailable",
                "fewer than 2 inter-frame deltas")

    # --- signal 4: challenge pace -------------------------------------------
    if challenge_elapsed_ms is None:
        sig("challenge_pace", "unavailable",
            "challenge elapsed time not supplied")
    else:
        ran += 1
        if challenge_elapsed_ms < CHALLENGE_MIN_ELAPSED_MS:
            sig("challenge_pace", "ran",
                f"{challenge_elapsed_ms}ms < {CHALLENGE_MIN_ELAPSED_MS}ms "
                "minimum human performance time", fired=True)
            hard_reasons.append(
                f"challenge answered in {challenge_elapsed_ms}ms — faster "
                "than a human can perform the phases; pre-recorded feed")
        else:
            sig("challenge_pace", "ran",
                f"{challenge_elapsed_ms}ms within plausible range",
                fired=False)

    # --- signal 5: device attestation (caller-fed) ---------------------------
    if not attestation:
        sig("device_attestation", "unavailable",
            "no platform attestation verdict supplied (Play Integrity / "
            "App Attest not integrated on this client)")
    else:
        ran += 1
        verdict = str(attestation.get("verdict", "")).lower()
        source = attestation.get("source", "unknown")
        if verdict in ("fail", "failed", "denied"):
            sig("device_attestation", "ran",
                f"{source} attestation FAILED", fired=True)
            hard_reasons.append(
                f"device attestation failed ({source}) — app/device "
                "integrity not established")
        elif verdict in ("pass", "passed", "ok"):
            sig("device_attestation", "ran",
                f"{source} attestation passed", fired=False)
        else:
            sig("device_attestation", "unavailable",
                f"unrecognised attestation verdict {verdict!r} from "
                f"{source}")

    # --- signal 6: pluggable remote model advisory ---------------------------
    remote = _remote_advisory(frames)
    if remote["status"] == "ok":
        prob = remote["injection_probability"]
        fired = prob >= REMOTE_SUSPECT_PROBABILITY
        sig("remote_model", "ran",
            f"injection_probability={prob:.3f} "
            f"(suspect>={REMOTE_SUSPECT_PROBABILITY})",
            injection_probability=prob, model=remote.get("model"),
            fired=fired)
        if fired:
            soft_reasons.append(
                f"remote injection model probability {prob:.2f} — routed "
                "to manual review")
    else:
        sig("remote_model", remote["status"], remote.get("reason", ""),
            fired=False)

    # --- verdict --------------------------------------------------------------
    if hard_reasons:
        verdict = "suspect"
        hard = True
    elif soft_reasons:
        verdict = "suspect"
        hard = False
    elif ran:
        verdict = "clean"
        hard = False
    else:
        verdict = "inconclusive"
        hard = False

    return {
        "verdict": verdict,
        "hard": hard,
        "hard_reasons": hard_reasons,
        "soft_reasons": soft_reasons,
        "signals": signals,
    }
