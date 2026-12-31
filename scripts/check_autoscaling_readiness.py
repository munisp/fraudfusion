#!/usr/bin/env python3
"""Autoscaling readiness gate (Round 36).

Cross-references every HorizontalPodAutoscaler in deploy/kubernetes against
the Deployments it targets and fails on the two mistakes that make HPAs
silently inert at national scale:

  1. HPA targets a Deployment that does not exist in the manifests
  2. HPA uses CPU utilization but the target container has no
     resources.requests.cpu (utilization is computed against requests —
     without them the HPA NEVER scales)

Also validates every manifest parses as YAML.

Exit 0 = ready (or gaps explicitly listed in KNOWN_GAPS with reasons).
Exit 1 = a readiness violation was found.

Run: python3 scripts/check_autoscaling_readiness.py
Test: python3 -m pytest scripts/test_autoscaling_readiness.py -q
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
DEPLOY = REPO / "deploy" / "kubernetes"

# Deployments with an HPA but intentionally no CPU request yet — each entry
# must carry the reason. The gate turns red the day someone adds an HPA
# without either a request or a documented entry here.
KNOWN_GAPS: dict[str, str] = {
    # Identity-edge HPAs introduced in Round 36 — requests ship with the
    # service Dockerfiles' load baselines; tracked per service. The Go
    # detector fleet + orchestrator + ledger are covered by
    # perf/resources-patch.yaml (patch-provided requests count).
    "onboarding-service": "requests pending k6 baseline",
    "billing-service": "requests pending k6 baseline",
    "intel-service": "requests pending k6 baseline",
    "land-verification-service": "requests pending k6 baseline",
}


def load_manifests() -> list[tuple[Path, list[dict]]]:
    """Every YAML document in deploy/kubernetes, parsed. Raises on bad YAML."""
    docs: list[tuple[Path, list[dict]]] = []
    for path in sorted(DEPLOY.rglob("*.yaml")):
        with path.open() as fh:
            parsed = [d for d in yaml.safe_load_all(fh) if isinstance(d, dict)]
        docs.append((path, parsed))
    return docs


def collect(manifests: list[tuple[Path, list[dict]]]):
    """Index HPAs and Deployments by name.

    A Deployment document WITHOUT spec.selector is a strategic-merge-patch
    overlay (e.g. resources-patch.yaml, registry-credentials.yaml). Patches
    must not shadow the canonical manifest, but their container resources
    DO count toward readiness — that is how the detector fleet gets its
    requests (perf/resources-patch.yaml)."""
    hpas, deployments = {}, {}
    patch_containers: dict[str, list[dict]] = {}
    for path, docs in manifests:
        for doc in docs:
            kind = doc.get("kind")
            name = (doc.get("metadata") or {}).get("name", "")
            if kind == "HorizontalPodAutoscaler":
                hpas[name] = (path, doc)
            elif kind == "Deployment":
                if (doc.get("spec") or {}).get("selector"):
                    deployments[name] = doc
                else:
                    containers = (((doc.get("spec") or {}).get("template") or {})
                                  .get("spec") or {}).get("containers") or []
                    patch_containers.setdefault(name, []).extend(containers)
    return hpas, deployments, patch_containers


def uses_cpu_utilization(hpa: dict) -> bool:
    for metric in (hpa.get("spec") or {}).get("metrics") or []:
        if metric.get("type") == "Resource" and \
                (metric.get("resource") or {}).get("name") == "cpu":
            return True
    return False


def target_name(hpa: dict) -> str:
    return ((hpa.get("spec") or {}).get("scaleTargetRef") or {}).get("name", "")


def has_cpu_request(deployment: dict, patch_containers: list[dict] | None = None) -> bool:
    containers = [(((deployment.get("spec") or {}).get("template") or {})
                   .get("spec") or {}).get("containers") or [],
                  patch_containers or []]
    for group in containers:
        for c in group:
            requests = (c.get("resources") or {}).get("requests") or {}
            if requests.get("cpu"):
                return True
    return False


def check(manifests: list[tuple[Path, list[dict]]]) -> list[str]:
    hpas, deployments, patch_containers = collect(manifests)
    violations: list[str] = []
    for hpa_name, (path, hpa) in hpas.items():
        target = target_name(hpa)
        if not target:
            violations.append(f"{path.name}: HPA {hpa_name} has no scaleTargetRef.name")
            continue
        if target not in deployments:
            violations.append(
                f"{path.name}: HPA {hpa_name} targets unknown deployment {target}")
            continue
        if uses_cpu_utilization(hpa) and not has_cpu_request(
                deployments[target], patch_containers.get(target)):
            if target in KNOWN_GAPS:
                continue  # documented gap
            violations.append(
                f"{path.name}: HPA {hpa_name} uses CPU utilization but deployment "
                f"{target} sets no resources.requests.cpu (base manifest or "
                f"strategic-merge patch) — the HPA would be inert. "
                f"Add a request or document the gap in KNOWN_GAPS.")
    return violations


def main() -> int:
    manifests = load_manifests()
    violations = check(manifests)
    hpas, _, _ = collect(manifests)
    print(f"scanned {len(manifests)} manifest files, {len(hpas)} HPAs")
    if violations:
        for v in violations:
            print(f"VIOLATION: {v}")
        return 1
    print("autoscaling readiness: all HPAs target real deployments; "
          "every CPU-utilization HPA has a request or a documented gap")
    return 0


if __name__ == "__main__":
    sys.exit(main())
