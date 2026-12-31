#!/usr/bin/env bash
# Round 33, W13: land rules/weights release gate.
#
# Usage (CI):
#   scripts/check_land_release_gate.sh <base-ref> [head-ref]
#
# Fails the build when a PR touches the guarded rule/weight paths (see
# deploy/kubernetes/land-slos.yaml ConfigMap) WITHOUT the
# "land-rules-reviewed" PR label, and always runs the golden-fixture suite
# when guarded paths change. Scoring drift cannot ship silently.
set -euo pipefail

BASE="${1:?usage: check_land_release_gate.sh <base-ref> [head-ref]}"
HEAD="${2:-HEAD}"

GUARDED=(
  services/land-verification-service/api/risk.py
  services/land-verification-service/api/seller_identity.py
  services/land-verification-service/api/estate_pack.py
  services/land-verification-service/api/deal_gate.py
  services/land-verification-service/api/red_flags.py
  services/land-verification-service/api/state_profiles.py
  services/land-verification-service/api/ground_rent.py
)

changed="$(git diff --name-only "$BASE" "$HEAD")"
touched=0
for path in "${GUARDED[@]}"; do
  if grep -qx "$path" <<<"$changed"; then
    echo "GATE: guarded path changed: $path"
    touched=1
  fi
done

if [[ "$touched" -eq 0 ]]; then
  echo "GATE: no guarded land rule/weight paths changed — pass."
  exit 0
fi

# Label check: GitHub Actions exposes PR labels as JSON in
# GITHUB_EVENT_PATH; outside Actions, LAND_RULES_REVIEWED=1 is the manual
# acknowledgement (e.g. release captain cutting a hotfix).
if [[ "${LAND_RULES_REVIEWED:-}" != "1" ]]; then
  if [[ -n "${GITHUB_EVENT_PATH:-}" && -f "$GITHUB_EVENT_PATH" ]]; then
    if ! grep -q '"land-rules-reviewed"' "$GITHUB_EVENT_PATH"; then
      echo "GATE: FAIL — land rule/weight changes require the PR label" >&2
      echo "      'land-rules-reviewed' (second land-domain reviewer)." >&2
      exit 1
    fi
  else
    echo "GATE: FAIL — set LAND_RULES_REVIEWED=1 after domain review," >&2
    echo "      or apply the 'land-rules-reviewed' PR label in CI." >&2
    exit 1
  fi
fi

echo "GATE: review label present — running golden-fixture suite."
python3 -m pytest services/land-verification-service/tests -q
echo "GATE: pass."
