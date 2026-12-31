"""Round 57: middleware consistency is enforced, not asserted in prose.

Every Python service with a Dockerfile must have a k8s manifest; every
public-facing service must be gateway-routed; internal workers must be
explicitly justified; privileged routes must be role-guarded.
"""
from __future__ import annotations

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[4]

# Internal-only workers — legitimately absent from the gateway: they consume
# streams or call out, they do not serve partner traffic. Detectors are
# stream consumers; sandbox is a dev tool (no manifest by design).
INTERNAL_WORKERS = {"events-consumer", "webhook-service", "kg-qa",
                    "fraud-signals", "sandbox"}
NO_K8S_BY_DESIGN = {"sandbox"}  # developer tool, never deployed
DETECTOR_MANIFEST = "python-detectors.yaml"  # collective manifest


def _services():
    root = REPO / "services" / "python"
    return {d.name for d in root.iterdir()
            if (d / "Dockerfile").exists() and d.name != "integration"}


def test_every_service_has_k8s_manifest():
    k8s = REPO / "deploy" / "kubernetes"
    collective = (k8s / DETECTOR_MANIFEST).read_text()
    for svc in _services() - NO_K8S_BY_DESIGN:
        own = (k8s / f"{svc}.yaml").exists()
        in_collective = f"name: {svc}" in collective
        assert own or in_collective, \
            f"{svc} has a Dockerfile but no k8s manifest"


def test_every_public_service_gateway_routed():
    cfg = yaml.safe_load((REPO / "deploy" / "gateway"
                          / "apisix-routes.yaml").read_text())
    upstreams = {r["upstream_url"].split("//")[1].split(".")[0]
                 for r in cfg["routes"]}
    workers = INTERNAL_WORKERS | {s for s in _services()
                                  if s.endswith("-detector")}
    for svc in _services() - workers:
        assert svc in upstreams, f"public service {svc} missing gateway route"


def test_public_routes_have_auth_and_limits():
    cfg = yaml.safe_load((REPO / "deploy" / "gateway"
                          / "apisix-routes.yaml").read_text())
    for r in cfg["routes"]:
        if r.get("public") and "auth_exemption_reason" not in r:
            plugins = set(r.get("plugins", {}))
            assert plugins & {"key-auth", "openid-connect"}, r["id"]
            assert plugins & {"limit-req", "limit-count"}, r["id"]


def test_workflow_runner_exists_and_manifest_matches():
    runner = (REPO / "scripts" / "run_workflows.py").read_text()
    manifest = yaml.safe_load(
        (REPO / "deploy" / "kubernetes" / "temporal-workflows.yaml")
        .read_text())
    workflows = yaml.safe_load(manifest["data"]["workflows.yaml"])["workflows"]
    app_main = (REPO / "services" / "python" / "events-service"
                / "app" / "main.py").read_text()
    for wf in workflows:
        assert wf["activity"] in app_main, wf["activity"]
    assert "X-Staff-Role" in runner
