"""Camera-injection attack signal tests.

Synthetic frames only (generated at test time). Asserts the extractor:
  * flags virtual-camera / re-encoder metadata signatures (HARD)
  * flags failed device attestation (HARD)
  * flags impossible challenge pace (HARD)
  * flags machine-regular capture timing (SOFT — forces review, not spoof)
  * flags mid-sequence dimension changes (SOFT)
  * reports honest "unavailable"/"not_configured" when inputs are absent
  * never raises on garbage input
"""

from __future__ import annotations

import cv2
import numpy as np

import injection


def _frame(seed: int = 0, size: tuple[int, int] = (64, 64)) -> bytes:
    rng = np.random.default_rng(seed)
    img = rng.integers(0, 255, (*size, 3), dtype=np.uint8)
    ok, buf = cv2.imencode(".png", img)
    assert ok
    return buf.tobytes()


def _frames(n: int = 4) -> list[bytes]:
    return [_frame(seed=i) for i in range(n)]


class TestEncoderSignature:
    def test_clean_frames_no_hit(self):
        r = injection.analyze_injection(_frames())
        sig = next(s for s in r["signals"] if s["signal"] == "encoder_signature")
        assert sig["status"] == "ran" and sig["fired"] is False
        assert r["hard"] is False

    def test_virtual_camera_token_is_hard(self):
        frames = _frames()
        # Simulate a virtual camera writing its name into the container.
        frames[1] = frames[1] + b"Software: obs-studio 30.0 Virtual Camera"
        r = injection.analyze_injection(frames)
        assert r["verdict"] == "suspect"
        assert r["hard"] is True
        assert any("obs-studio" in reason for reason in r["hard_reasons"])

    def test_ffmpeg_token_is_hard(self):
        frames = _frames()
        frames[0] = frames[0] + b"encoder: Lavf59.27.100 libavformat"
        r = injection.analyze_injection(frames)
        assert r["hard"] is True


class TestDimensionConsistency:
    def test_uniform_dimensions_clean(self):
        r = injection.analyze_injection(_frames())
        sig = next(s for s in r["signals"]
                   if s["signal"] == "dimension_consistency")
        assert sig["status"] == "ran" and sig["fired"] is False

    def test_mixed_dimensions_soft(self):
        frames = _frames(3)
        frames[2] = _frame(seed=9, size=(32, 32))
        r = injection.analyze_injection(frames)
        assert r["verdict"] == "suspect"
        assert r["hard"] is False
        assert any("dimensions" in reason for reason in r["soft_reasons"])


class TestTimingRegularity:
    def test_no_timestamps_unavailable(self):
        r = injection.analyze_injection(_frames())
        sig = next(s for s in r["signals"]
                   if s["signal"] == "timing_regularity")
        assert sig["status"] == "unavailable"

    def test_machine_regular_timing_soft(self):
        ts = [1000 + 33 * i for i in range(4)]  # perfectly regular 30fps
        r = injection.analyze_injection(_frames(), frame_timestamps_ms=ts)
        assert r["hard"] is False
        assert any("machine-regular" in reason for reason in r["soft_reasons"])

    def test_human_jitter_clean(self):
        ts = [1000, 1031, 1072, 1099]  # realistic jitter
        r = injection.analyze_injection(_frames(), frame_timestamps_ms=ts)
        sig = next(s for s in r["signals"]
                   if s["signal"] == "timing_regularity")
        assert sig["status"] == "ran" and sig["fired"] is False

    def test_out_of_order_timestamps_hard(self):
        ts = [1000, 1066, 1040, 1100]
        r = injection.analyze_injection(_frames(), frame_timestamps_ms=ts)
        assert r["hard"] is True


class TestChallengePace:
    def test_absent_unavailable(self):
        r = injection.analyze_injection(_frames())
        sig = next(s for s in r["signals"] if s["signal"] == "challenge_pace")
        assert sig["status"] == "unavailable"

    def test_impossible_pace_hard(self):
        r = injection.analyze_injection(_frames(), challenge_elapsed_ms=400)
        assert r["hard"] is True
        assert any("pre-recorded" in reason for reason in r["hard_reasons"])

    def test_plausible_pace_clean(self):
        r = injection.analyze_injection(_frames(), challenge_elapsed_ms=6000)
        sig = next(s for s in r["signals"] if s["signal"] == "challenge_pace")
        assert sig["fired"] is False


class TestDeviceAttestation:
    def test_absent_unavailable(self):
        r = injection.analyze_injection(_frames())
        sig = next(s for s in r["signals"]
                   if s["signal"] == "device_attestation")
        assert sig["status"] == "unavailable"

    def test_failed_attestation_hard(self):
        r = injection.analyze_injection(
            _frames(),
            attestation={"verdict": "fail", "source": "play_integrity"})
        assert r["hard"] is True

    def test_passed_attestation_clean(self):
        r = injection.analyze_injection(
            _frames(),
            attestation={"verdict": "pass", "source": "app_attest"})
        assert r["verdict"] == "clean"
        assert r["hard"] is False


class TestRemoteModel:
    def test_not_configured_by_default(self, monkeypatch):
        monkeypatch.delenv("INJECTION_MODEL_URL", raising=False)
        r = injection.analyze_injection(_frames())
        sig = next(s for s in r["signals"] if s["signal"] == "remote_model")
        assert sig["status"] == "not_configured"

    def test_remote_suspect_is_soft(self, monkeypatch):
        monkeypatch.setattr(injection, "_remote_advisory", lambda frames: {
            "status": "ok", "injection_probability": 0.95, "model": "t"})
        r = injection.analyze_injection(_frames())
        assert r["verdict"] == "suspect"
        assert r["hard"] is False  # advisory forces review, never spoof alone

    def test_remote_failure_unavailable(self, monkeypatch):
        monkeypatch.setattr(injection, "_remote_advisory", lambda frames: {
            "status": "unavailable", "reason": "timeout"})
        r = injection.analyze_injection(_frames())
        sig = next(s for s in r["signals"] if s["signal"] == "remote_model")
        assert sig["status"] == "unavailable"


class TestRobustness:
    def test_empty_frames_inconclusive(self):
        r = injection.analyze_injection([])
        assert r["verdict"] == "inconclusive"

    def test_garbage_frames_never_raise(self):
        r = injection.analyze_injection([b"not an image", b"\x00\x01"])
        assert r["verdict"] in ("clean", "suspect", "inconclusive")
