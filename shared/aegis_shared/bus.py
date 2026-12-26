"""
Cross-course integration bus + idempotency (SRS A-04 dual-mode, E08-01 resilience).

Every subsystem talks to its peers through PeerClient. Two modes:

  * STANDALONE  (AEGIS_MODE=standalone): peer calls are served from local JSON
    fixtures so each course can be built and graded in isolation (A-04).
  * INTEGRATED  (AEGIS_MODE=integrated): real HTTP/webhook calls over the
    isolated docker bridge network, with bounded retries + graceful fallback.

IdempotencyStore implements E08-01: duplicate (replayed) event IDs are detected
and acknowledged without double-processing.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

import httpx

MODE = os.environ.get("AEGIS_MODE", "standalone").lower()
FIXTURE_DIR = Path(os.environ.get("AEGIS_FIXTURES", "/app/fixtures"))

PEER_URLS = {
    "grc": os.environ.get("GRC_URL", "http://grc:8000"),
    "blue": os.environ.get("BLUE_URL", "http://blue:8000"),
    "red": os.environ.get("RED_URL", "http://red:8000"),
    "lab": os.environ.get("LAB_URL", "http://lab-target:8000"),
}


class IdempotencyStore:
    """Thread-safe bounded LRU-ish set of processed IDs (E08-01)."""

    def __init__(self, cap: int = 50_000) -> None:
        self._seen: dict[str, float] = {}
        self._cap = cap
        self._lock = threading.Lock()

    def seen_before(self, key: str) -> bool:
        with self._lock:
            if key in self._seen:
                return True
            if len(self._seen) >= self._cap:
                # drop oldest ~10%
                for k in sorted(self._seen, key=self._seen.get)[: self._cap // 10]:
                    self._seen.pop(k, None)
            self._seen[key] = time.time()
            return False


class PeerClient:
    """Resilient peer caller. Retries transient errors, falls back to fixtures."""

    def __init__(self, timeout: float = 5.0, retries: int = 2) -> None:
        self.timeout = timeout
        self.retries = retries

    # ---- fixtures (standalone) ------------------------------------------- #
    def _fixture(self, name: str) -> Any:
        fp = FIXTURE_DIR / f"{name}.json"
        if fp.exists():
            return json.loads(fp.read_text())
        return None

    # ---- HTTP (integrated) ----------------------------------------------- #
    def _request(self, method: str, peer: str, path: str,
                 json_body: Any = None, headers: dict | None = None) -> dict:
        url = f"{PEER_URLS[peer]}{path}"
        last_exc: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                with httpx.Client(timeout=self.timeout) as c:
                    r = c.request(method, url, json=json_body, headers=headers)
                    r.raise_for_status()
                    return r.json()
            except Exception as exc:  # noqa: BLE001  (resilience: catch-all by design)
                last_exc = exc
                time.sleep(0.4 * (2 ** attempt))  # exponential backoff
        raise RuntimeError(f"peer {peer} unreachable after retries: {last_exc}")

    # ---- public helpers -------------------------------------------------- #
    def get_asset_profiles(self) -> list[dict]:
        """API-01 consumer. GRC is the source of truth; fixtures back standalone."""
        if MODE == "integrated":
            try:
                return self._request("GET", "grc", "/api/v1/assets/profile")["assets"]
            except RuntimeError:
                pass  # graceful degradation -> stale fixture cache (E06/E08)
        return self._fixture("assets") or []

    def post_finding(self, peer: str, finding: dict, headers: dict | None = None) -> dict:
        if MODE == "integrated":
            return self._request("POST", peer, "/api/v1/findings", finding, headers)
        return {"ok": True, "id": finding.get("finding_id", ""), "message": "standalone-noop"}

    def post_incident(self, peer: str, incident: dict, headers: dict | None = None) -> dict:
        if MODE == "integrated":
            return self._request("POST", peer, "/api/v1/incidents", incident, headers)
        return {"ok": True, "id": incident.get("incident_id", ""), "message": "standalone-noop"}

    def post_telemetry(self, peer: str, logs: list[dict], headers: dict | None = None) -> int:
        """Emit attack-footprint telemetry to Blue (M01-03 tagged traffic).
        Returns how many logs were delivered. No-op in standalone mode."""
        if MODE != "integrated":
            return 0
        delivered = 0
        for lg in logs:
            try:
                self._request("POST", peer, "/api/v1/blue/ingest", lg, headers)
                delivered += 1
            except RuntimeError:
                pass  # Blue may be graded standalone; don't fail the campaign
        return delivered
