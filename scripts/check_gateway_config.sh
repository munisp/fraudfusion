#!/usr/bin/env bash
# CI gate for the declarative gateway config (Round 35).
# Validates the security contract and, when APISIX_ADMIN_URL is set,
# reports drift. Intended for PR pipelines.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="${REPO_ROOT}/deploy/gateway/apisix-routes.yaml"

cd "${REPO_ROOT}/orchestrator/go"
echo "== gateway config: validate =="
go run ./cmd/gateway-sync -config "${CONFIG}" -validate-only

echo "== gateway config: unit gates (incl. TestShippedConfigIsValid) =="
go test ./internal/apisix/...

if [[ -n "${APISIX_ADMIN_URL:-}" && -n "${APISIX_ADMIN_KEY:-}" ]]; then
  echo "== gateway config: drift check against live gateway =="
  go run ./cmd/gateway-sync -config "${CONFIG}" -diff || {
    echo "drift detected — merge this PR and run the sync pipeline to converge"
    exit 2
  }
else
  echo "== drift check skipped (APISIX_ADMIN_URL/APISIX_ADMIN_KEY unset) =="
fi
echo "gateway config checks passed"
