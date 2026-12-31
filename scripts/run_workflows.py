#!/usr/bin/env python3
"""Workflow runner — executes the schedules in
deploy/kubernetes/temporal-workflows.yaml against the events-service
POST /v1/workflows:run endpoint. This is the honest bridge: until the
Temporal worker binds these activities, a CronJob running this script gives
the same durable-schedule semantics. Fail-closed: any HTTP failure exits
non-zero so the CronJob reports the miss.

Run: EVENTS_URL=http://events-service:8950 TOKEN=... \
     TENANT=... STAFF_ID=workflow-runner python3 scripts/run_workflows.py
"""
from __future__ import annotations

import json
import os
import sys
import urllib.request

import yaml  # pyyaml

MANIFEST = os.path.join(os.path.dirname(__file__), "..", "deploy",
                        "kubernetes", "temporal-workflows.yaml")


def main() -> int:
    base = os.environ["EVENTS_URL"].rstrip("/")
    token = os.environ["TOKEN"]
    tenant = os.environ.get("TENANT", "default")
    doc = yaml.safe_load(open(MANIFEST))
    workflows = yaml.safe_load(doc["data"]["workflows.yaml"])["workflows"]
    failures = 0
    for wf in workflows:
        body = json.dumps({"activity": wf["activity"],
                           "args": wf.get("args") or {}}).encode()
        req = urllib.request.Request(
            f"{base}/v1/workflows:run", data=body, headers={
                "Content-Type": "application/json",
                "X-Internal-Token": token,
                "X-Tenant-ID": tenant,
                "X-Staff-Id": os.environ.get("STAFF_ID", "workflow-runner"),
                "X-Staff-Role": "admin",
            })
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                print(wf["name"], r.status, r.read().decode()[:200])
        except Exception as exc:
            print(wf["name"], "FAILED:", exc)
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
