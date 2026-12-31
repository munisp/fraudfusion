# Cilium / eBPF Hardening — FraudFusion (Round 36)

## Why Cilium was adopted (the assessment)

| Requirement | Why eBPF/Cilium fits |
|---|---|
| Money-path latency | Kernel-level enforcement — no sidecar proxy adds ms per hop on settlement traffic |
| Ransomware/lateral-movement containment | Default-deny microsegmentation: a compromised pod cannot even open sockets east-west |
| Exfiltration control | L7/DNS-aware egress: kyc-api may reach `api.nibss-plc.com.ng`, `api.nimc.gov.ng`, `publicsearch.cac.gov.ng` — and nothing else on the internet |
| Audit-grade observability | Hubble flow logs: who talked to the ledger, when, allowed/denied by which policy — complementary to the notarized audit ledger (that logs *mutations*; Hubble logs *connections*) |
| Encryption gap | The kyc-api manifest honestly notes in-cluster Keycloak is plain HTTP; Cilium transparent WireGuard encryption closes that at the node level without touching app code |
| Cost discipline | Sidecar-free means no per-pod proxy CPU/memory tax — matters for developing-market infrastructure budgets |

## What shipped

- `deploy/kubernetes/cilium/network-policies.yaml` — default-deny baseline
  for `fraudfusion-services`, scoped DNS exception, per-service allowlists
  (kyc-api, aml-monitor, onboarding-service), Prometheus scrape confined to
  `/metrics` via L7 HTTP rules, and the strictest policy on the platform:
  `fraudfusion-financial` ledger isolation (only the ledger namespace itself
  and the orchestrator may connect; no external egress at all).
- `scripts/test_cilium_policies.py` — 7 structural gates: default-deny
  present, **no `world`/`0.0.0.0/0` egress anywhere**, FQDN egress confined
  to kyc-api, ledger namespace has zero external egress, referenced
  namespaces are known, DNS exception scoped to kube-dns.

## Operating it

1. **Prerequisite:** Cilium CNI ≥1.15 with Hubble enabled
   (`helm install cilium cilium/cilium --set hubble.enabled=true
   --set encryption.enabled=true --set encryption.type=wireguard`).
2. **Apply order:** namespaces → these policies → services. Deny-by-default
   means a missing allow breaks loudly, not silently.
3. **Debugging:** `hubble observe --verdict DROPPED --namespace
   fraudfusion-services` shows exactly which policy denied a flow.
4. **Change discipline:** policies are code — PR + the test gate, same as
   the gateway config. A new service with no policy gets default-deny and
   works only after its allowlist is reviewed in.

## Honest limits

- Policies are **manifests awaiting a Cilium-enabled cluster**; on a
  non-Cilium CNI they are inert (apply fails loudly — no false sense of
  security as long as apply is verified in the deploy pipeline).
- eBPF cannot see inside TLS payloads; L7 rules operate on
  metadata/SNI/path for terminated traffic. App-level auth stays
  fail-closed regardless.
- FQDN policies rely on DNS — the scoped kube-dns exception is load-bearing;
  do not broaden it.
