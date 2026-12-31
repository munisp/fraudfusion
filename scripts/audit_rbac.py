#!/usr/bin/env python3
"""W7: RBAC route audit — finds HTTP routes with no visible auth guard.

Scans FastAPI route decorators in services/python and reports any route
whose handler shows neither an auth dependency (Depends(get_current_principal),
Depends(require_api_key), an internal-token check) nor an allow-listed
exemption. Run:

    python3 scripts/audit_rbac.py            # report
    python3 scripts/audit_rbac.py --strict   # exit 1 on findings

The allow-list exists so intentional public routes (health, the HMAC-signed
Paystack webhook) don't drown the signal. Add to it ONLY with a comment
justifying why the route is safe unauthenticated.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# Intentional unauthenticated routes: (path-suffix, reason).
ALLOW_LIST: list[tuple[str, str]] = [
    ("/health", "liveness/readiness probe — no data"),
    ("/", "version banner — no data"),
    ("/webhooks/paystack", "HMAC-SHA512 signature IS the auth (raw-body verified)"),
    ("/api/v1/auth/login", "the login endpoint cannot require a login"),
    ("/internal/api-keys/introspect", "X-Internal-Token header check inside handler body"),
    ("/internal/usage", "X-Internal-Token header check inside handler body"),
]

# Prefixes whose auth is enforced at the APISIX gateway (jwt-auth plugin on
# the route). The W13 deploy gate verifies the gateway route config carries
# the plugin; in-code auth would be defense-in-depth, tracked as follow-up.
GATEWAY_ENFORCED_PREFIXES = (
    "/api/v1/signals",       # fraud-signals (shadow+enforce)
    "/api/v1/integrations",  # fraud-signals integration status
    "/api/v1/documents",     # doc-verification document intelligence
    "/api/v1/document-types",
    "/calendar",             # intel-service cultural calendar
    "/ajo/",                 # intel-service ajo assessment
    "/v1/kgqa/",             # kg-qa question answering
    "/v1/kg/",               # kg-qa graph refresh
)

ROUTE_RE = re.compile(
    r'@(?:app|router)\.(get|post|put|patch|delete)\(\s*["\']([^"\']+)["\']')
AUTH_HINTS = (
    "get_current_principal",
    "require_api_key",
    "_check_internal_token",
    "Depends(require_",
    "verify_internal",
    "Depends(get_principal)",   # backoffice-api
    "Depends(authenticate)",    # detector services (tenant-scoped subject)
    "Depends(require_ops",
    "dependencies=_intel_auth",  # intel-service router-level scope guard
    "Depends(require_scope",     # intel-service API-key scope guard
    "require_scope(",            # webhook-service scope guard (wraps lines)
)

# Files whose routes inherit auth from a guarded include_router(...) mount
# (the dependency lives at the mount point, not per-route).
MOUNT_GUARDED_FILES = (
    "services/python/intel-service/app/cultural.py",           # mounted with _intel_auth
    "services/python/intel-service/app/request_legitimacy.py",  # mounted with _intel_auth
)

# Paths scanned, minus these directories.
SKIP_DIRS = (
    "services/python/sandbox/",  # developer sandbox: documented fake registries
)


def _exempt(path: str) -> str | None:
    for suffix, reason in ALLOW_LIST:
        if path == suffix or path.endswith(suffix):
            return reason
    for prefix in GATEWAY_ENFORCED_PREFIXES:
        if path.startswith(prefix):
            return "gateway-enforced (APISIX jwt-auth)"
    return None


def audit_file(path: Path) -> list[dict]:
    """Find route handlers in one file lacking an auth hint."""
    findings = []
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return findings
    lines = text.splitlines()
    for i, line in enumerate(lines):
        m = ROUTE_RE.search(line)
        if not m:
            continue
        method, route = m.group(1).upper(), m.group(2)
        if _exempt(route):
            continue
        # The auth guard appears either on the decorator line itself or in
        # the handler's signature (next ~12 lines; long signatures wrap).
        window = "\n".join(lines[i : i + 12])
        if not any(hint in window for hint in AUTH_HINTS):
            findings.append({
                "file": str(path.relative_to(REPO)),
                "line": i + 1,
                "method": method,
                "route": route,
            })
    return findings


def main() -> int:
    strict = "--strict" in sys.argv
    findings: list[dict] = []
    for py in sorted((REPO / "services" / "python").rglob("*.py")):
        rel = str(py.relative_to(REPO))
        if "/tests/" in rel or "__pycache__" in rel:
            continue
        if any(rel.startswith(d) for d in SKIP_DIRS):
            continue
        if rel in MOUNT_GUARDED_FILES:
            continue
        findings.extend(audit_file(py))

    if not findings:
        print("RBAC audit: no unguarded routes found.")
        return 0
    print(f"RBAC audit: {len(findings)} route(s) with no visible auth guard:\n")
    for f in findings:
        print(f"  {f['file']}:{f['line']}  {f['method']} {f['route']}")
    print("\nVerify each is intentional; if so, add an ALLOW_LIST entry with a reason.")
    return 1 if strict else 0


if __name__ == "__main__":
    raise SystemExit(main())
