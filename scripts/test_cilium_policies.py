"""Cilium network policy validation (Round 36).

Structural gates on deploy/kubernetes/cilium/network-policies.yaml so the
battle-hardening posture cannot silently rot: default-deny present, no
wildcard egress anywhere, FQDN pinning only where expected, ledger
namespace locked down.
"""

from __future__ import annotations

from pathlib import Path

import yaml

POLICIES = (Path(__file__).resolve().parent.parent
            / "deploy/kubernetes/cilium/network-policies.yaml")

KNOWN_NAMESPACES = {
    "fraudfusion-services", "fraudfusion-gateway", "fraudfusion-data",
    "fraudfusion-identity", "fraudfusion-events", "fraudfusion-financial",
    "kube-system", "monitoring",
}


def _docs():
    with POLICIES.open() as fh:
        return [d for d in yaml.safe_load_all(fh) if isinstance(d, dict)]


def _namespaces_referenced(obj, found):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k == "k8s:io.kubernetes.pod.namespace":
                found.add(v)
            else:
                _namespaces_referenced(v, found)
    elif isinstance(obj, list):
        for item in obj:
            _namespaces_referenced(item, found)


def test_all_policies_are_cilium():
    docs = _docs()
    assert docs, "no policies found"
    for d in docs:
        assert d["kind"] == "CiliumNetworkPolicy"
        assert d["apiVersion"].startswith("cilium.io/")


def test_default_deny_baseline_exists():
    docs = _docs()
    baseline = [d for d in docs if d["metadata"]["name"] == "default-deny-all"]
    assert baseline, "default-deny-all policy missing"
    spec = baseline[0]["spec"]
    assert spec["endpointSelector"] == {}, "baseline must select every pod"
    assert "ingress" in spec and "egress" in spec


def test_no_world_egress_anywhere():
    """No policy may allow toEntities: world or an empty CIDR — egress is
    endpoint- or FQDN-pinned, always."""
    for d in _docs():
        text = yaml.dump(d)
        assert "world" not in text, f"{d['metadata']['name']} allows world egress"
        assert "0.0.0.0/0" not in text


def test_fqdn_egress_only_for_registry_adapters():
    """FQDN egress (external vendors) is allowed only on kyc-api — the one
    service with live-registry adapters."""
    for d in _docs():
        spec = d.get("spec", {})
        for rule in spec.get("egress") or []:
            if "toFQDNs" in rule:
                assert d["metadata"]["name"] == "kyc-api", (
                    f"FQDN egress on unexpected policy {d['metadata']['name']}")


def test_ledger_namespace_has_no_external_egress():
    for d in _docs():
        if d["metadata"].get("namespace") == "fraudfusion-financial":
            for rule in d["spec"].get("egress") or []:
                assert "toFQDNs" not in rule
                assert "toCIDR" not in rule


def test_referenced_namespaces_are_known():
    found: set[str] = set()
    _namespaces_referenced(_docs(), found)
    unknown = found - KNOWN_NAMESPACES
    assert not unknown, f"policies reference unknown namespaces: {unknown}"


def test_dns_exception_present_and_scoped():
    docs = _docs()
    dns = [d for d in docs if d["metadata"]["name"] == "allow-dns"]
    assert dns, "every pod needs the DNS exception"
    text = yaml.dump(dns[0])
    assert "kube-dns" in text and '"53"' in text.replace("'", '"') or "53" in text
