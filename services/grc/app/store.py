"""
GRC in-memory state: synthetic asset registry (M01-01), dynamic risk register
(M10-03/04), CISO sign-off state machine (M11-03), audit log (E04-01),
AI model governance registry (M08-04). Swap for PostgreSQL in production — the
API surface stays identical.
"""
from __future__ import annotations

import threading
from datetime import timezone

from aegis_shared.contracts import utcnow, new_id


class GrcStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.assets: dict[str, dict] = {}
        self.risks: dict[str, dict] = {}      # risk register entries
        self.signoffs: dict[str, dict] = {}   # M11-03 CISO approvals
        self.ai_models: dict[str, dict] = {}  # M08-04 governance registry
        self.audit: list[dict] = []           # E04-01 append-only
        self.incidents: list[dict] = []
        self.findings: list[dict] = []

    # ---- audit (append-only, tamper-evident-ish via prev hash) ----------- #
    def log(self, actor: str, action: str, detail: dict) -> None:
        with self._lock:
            prev = self.audit[-1]["entry_hash"] if self.audit else "GENESIS"
            payload = f"{prev}|{actor}|{action}|{utcnow().isoformat()}"
            entry = {
                "seq": len(self.audit),
                "ts": utcnow().isoformat(),
                "actor": actor,
                "action": action,
                "detail": detail,
                "prev_hash": prev,
                "entry_hash": str(abs(hash(payload))),
            }
            self.audit.append(entry)

    # ---- risk register --------------------------------------------------- #
    def upsert_risk(self, asset_id: str, **kw) -> dict:
        with self._lock:
            rid = kw.get("risk_id") or new_id("RISK")
            r = self.risks.get(rid, {"risk_id": rid, "asset_id": asset_id,
                                     "history": []})
            r.update(kw)
            r["asset_id"] = asset_id
            r["updated_at"] = utcnow().isoformat()
            self.risks[rid] = r
            return r

    def record_delta(self, rid: str, kind: str, before, after, cause: str) -> None:
        with self._lock:
            if rid in self.risks:
                self.risks[rid]["history"].append({
                    "ts": utcnow().isoformat(), "kind": kind,
                    "before": before, "after": after, "cause": cause,
                })


store = GrcStore()
