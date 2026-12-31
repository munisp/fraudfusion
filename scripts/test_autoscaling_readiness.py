"""Tests for the autoscaling readiness gate (Round 36)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_autoscaling_readiness as gate


def _dep(name: str, cpu_request: bool) -> dict:
    containers = [{"name": name, "resources": {}}]
    if cpu_request:
        containers[0]["resources"] = {"requests": {"cpu": "250m"}}
    return {
        "kind": "Deployment",
        "metadata": {"name": name},
        "spec": {
            "selector": {"matchLabels": {"app": name}},
            "template": {"spec": {"containers": containers}},
        },
    }


def _patch(name: str, cpu_request: bool = True) -> dict:
    """A strategic-merge overlay: Deployment kind, no spec.selector."""
    containers = [{"name": name,
                   "resources": {"requests": {"cpu": "100m"}}}]
    if not cpu_request:
        containers = [{"name": name}]
    return {
        "kind": "Deployment",
        "metadata": {"name": name},
        "spec": {"template": {"spec": {"containers": containers}}},
    }


def _hpa(name: str, target: str, cpu_metric: bool = True) -> dict:
    metrics = []
    if cpu_metric:
        metrics = [{"type": "Resource",
                    "resource": {"name": "cpu",
                                 "target": {"type": "Utilization",
                                            "averageUtilization": 70}}}]
    return {
        "kind": "HorizontalPodAutoscaler",
        "metadata": {"name": name},
        "spec": {"scaleTargetRef": {"name": target}, "metrics": metrics},
    }


def _manifests(*docs):
    return [(Path("test.yaml"), list(docs))]


def test_hpa_with_request_passes():
    assert gate.check(_manifests(_dep("svc", True), _hpa("svc", "svc"))) == []


def test_hpa_without_request_fails():
    violations = gate.check(_manifests(_dep("svc", False), _hpa("svc", "svc")))
    assert len(violations) == 1
    assert "no resources.requests.cpu" in violations[0]


def test_documented_gap_passes(monkeypatch):
    monkeypatch.setitem(gate.KNOWN_GAPS, "svc", "requests pending baseline")
    assert gate.check(_manifests(_dep("svc", False), _hpa("svc", "svc"))) == []


def test_unknown_target_fails():
    violations = gate.check(_manifests(_hpa("ghost", "ghost-svc")))
    assert any("unknown deployment" in v for v in violations)


def test_non_cpu_hpa_needs_no_request():
    assert gate.check(
        _manifests(_dep("svc", False), _hpa("svc", "svc", cpu_metric=False))) == []


def test_patch_provided_request_satisfies_gate():
    """resources-patch.yaml semantics: base manifest without requests +
    overlay patch with requests = ready."""
    assert gate.check(
        _manifests(_dep("svc", False), _patch("svc"), _hpa("svc", "svc"))) == []


def test_patch_does_not_shadow_canonical():
    """A selector-less overlay must not replace the full manifest."""
    hpas, deployments, patches = gate.collect(
        _manifests(_dep("svc", True), _patch("svc", cpu_request=False)))
    assert gate.has_cpu_request(deployments["svc"])
    assert "svc" in patches


def test_shipped_manifests_parse_and_pass():
    """The real deploy/kubernetes tree must pass its own gate — this is the
    CI assertion that keeps HPAs honest."""
    manifests = gate.load_manifests()
    assert manifests, "no manifests found"
    violations = gate.check(manifests)
    assert violations == [], "\n".join(violations)
    _, deployments, patches = gate.collect(manifests)
    # kyc-api got its requests in Round 36 — pin that so it never regresses.
    assert gate.has_cpu_request(deployments["kyc-api"], patches.get("kyc-api"))
