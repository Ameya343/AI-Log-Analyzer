"""Tamper-evident, hash-chained audit trail (FR-ADM-1, NFR-10).

Each tenant has its own chain (``_platform`` for platform actions). Every entry stores the
hash of the previous one, so deleting, reordering or editing any row breaks verification.
Periodic *anchors* sign the chain head with the tenant's Ed25519 key so an auditor can
also detect a wholesale rewrite of the table.
"""
from __future__ import annotations

import hashlib
from typing import Any

from ..util.jsonutil import canonical_json
from ..util.timeutil import to_iso, utcnow
from .crypto import KeyManager

HASHED_FIELDS = ("chain", "ts", "actor", "action", "target", "details", "prev_hash")


def entry_hash(prev_hash: str, row: dict[str, Any]) -> str:
    body = {k: row.get(k) for k in HASHED_FIELDS}
    body["prev_hash"] = prev_hash
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, store, keys: KeyManager | None = None) -> None:  # noqa: ANN001
        self.store = store
        self.keys = keys

    def record(self, tenant: str | None, actor: str, action: str, target: str = "",
               details: dict[str, Any] | None = None) -> dict:
        chain = tenant or "_platform"
        row = {"ts": to_iso(utcnow()), "actor": (actor or "system")[:200], "action": action[:100],
               "target": (target or "")[:300], "details": details or {}}
        return self.store.audit_append(chain, row, entry_hash)

    def anchor(self, tenant: str | None) -> dict | None:
        """Sign the current chain head; call on a schedule and before every compliance report."""
        if self.keys is None:
            return None
        chain = tenant or "_platform"
        rows = self.store.audit_rows(chain)
        head = rows[-1]["hash"] if rows else "0" * 64
        signature = self.keys.sign_bytes(chain, head.encode())
        return self.record(tenant, "system", "audit.anchor", head, {"signature": signature, "entries": len(rows)})

    def verify(self, tenant: str | None) -> dict[str, Any]:
        chain = tenant or "_platform"
        rows = self.store.audit_rows(chain)
        prev = "0" * 64
        for i, row in enumerate(rows):
            if row["prev_hash"] != prev:
                return {"valid": False, "entries": len(rows), "broken_at": row["seq"],
                        "reason": "previous-hash link broken (row deleted or reordered)"}
            expected = entry_hash(prev, row)
            if expected != row["hash"]:
                return {"valid": False, "entries": len(rows), "broken_at": row["seq"],
                        "reason": "entry content does not match its hash (row edited)"}
            if row["action"] == "audit.anchor" and self.keys is not None:
                sig = (row.get("details") or {}).get("signature")
                if not self.keys.verify_bytes(chain, row["target"].encode(), sig):
                    return {"valid": False, "entries": len(rows), "broken_at": row["seq"],
                            "reason": "anchor signature invalid"}
                expected_head = rows[i - 1]["hash"] if i > 0 else "0" * 64
                if expected_head != row["target"]:
                    return {"valid": False, "entries": len(rows), "broken_at": row["seq"],
                            "reason": "anchor does not match chain head"}
            prev = row["hash"]
        return {"valid": True, "entries": len(rows), "head": prev}
