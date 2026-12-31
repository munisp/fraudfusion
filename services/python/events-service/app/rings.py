"""Collusion-ring detection over the cross-vertical graph.

Individual alerts are pairwise; fraud at scale is a RING — three payroll
ghosts sharing one account, a bidder cluster rotating wins, collectors
feeding one pocket. We build the sharing graph from the integrity tables and
surface connected components of size >= 3 as ring alerts.
"""

from __future__ import annotations

from typing import Any

from .db import Database


def _components(edges: list[tuple[str, str]]) -> list[list[str]]:
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for a, b in edges:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb
    groups: dict[str, list[str]] = {}
    for node in parent:
        groups.setdefault(find(node), []).append(node)
    return list(groups.values())


def detect_rings(db: Database, *, tenant_id: str,
                 min_size: int = 3) -> dict[str, Any]:
    """Shared-account rings across payroll persons, beneficiaries and
    vendors — any account claimed by 3+ distinct identities is a ring."""
    edges: list[tuple[str, str]] = []
    for table, id_col, acct_col in (
            ("iv_payroll_employments", "id", "salary_account_hash"),
            ("iv_beneficiaries", "id", "wallet_ref"),
            ("ev_vendor_payables", "id", "payee_account")):
        try:
            rows = db.query(
                f"SELECT {id_col} AS i, {acct_col} AS a FROM {table}"
                " WHERE tenant_id = :t AND " + acct_col + " IS NOT NULL",
                {"t": tenant_id})
        except Exception:
            continue  # table absent in this deployment — skip honestly
        for r in rows:
            edges.append((f"{table}:{r['i']}", f"acct:{r['a']}"))
    rings = [sorted(g) for g in _components(edges)
             if sum(1 for n in g if n.startswith("acct:")) >= 1
             and len([n for n in g if not n.startswith("acct:")])
             >= min_size]
    from . import outbox
    for ring in rings:
        outbox.emit(db, tenant_id=tenant_id,
                    event_type="network.ring_detected",
                    payload={"members": ring, "size": len(ring)})
    return {"rings": rings, "ring_count": len(rings), "min_size": min_size}
