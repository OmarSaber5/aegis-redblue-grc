"""
M04-01 Hard-coded target allowlist + M03-04 loop/rate governor.

This is the Red subsystem's primary safety control. EVERY outbound request the
agent makes passes through `AllowlistGuard.check()` BEFORE a socket is opened.
Anything not explicitly in the lab allowlist is refused — university, public,
and arbitrary hosts can never be reached, by construction.
"""
from __future__ import annotations

import ipaddress
import threading
import time
from urllib.parse import urlparse

# Only these hosts are ever permitted. Frozen.
ALLOWED_HOSTS = {"localhost", "127.0.0.1", "lab-target", "::1"}
# Private lab subnets (docker bridge). Everything else is denied.
ALLOWED_CIDRS = [ipaddress.ip_network("127.0.0.0/8"),
                 ipaddress.ip_network("172.16.0.0/12"),  # docker default bridge
                 ipaddress.ip_network("10.20.0.0/16")]   # declared lab net


class ScopeViolation(RuntimeError):
    pass


class AllowlistGuard:
    def __init__(self) -> None:
        self.denied: list[str] = []

    def check(self, url: str) -> None:
        host = urlparse(url).hostname or ""
        if host in ALLOWED_HOSTS:
            return
        try:
            ip = ipaddress.ip_address(host)
            if any(ip in net for net in ALLOWED_CIDRS):
                return
        except ValueError:
            pass  # not an IP literal; only named ALLOWED_HOSTS pass
        self.denied.append(url)
        raise ScopeViolation(
            f"REFUSED: '{host}' is outside the lab allowlist (M04-01). "
            f"The autonomous agent may only touch the bundled lab target.")


class RateGovernor:
    """M03-04: cap request rate + total step budget; prevent self-DoS/loops."""

    def __init__(self, max_rps: float = 8.0, max_steps: int = 60) -> None:
        self.min_interval = 1.0 / max_rps
        self.max_steps = max_steps
        self._last = 0.0
        self._steps = 0
        self._seen_payloads: set[int] = set()  # duplicate payload hashing
        self._lock = threading.Lock()

    def gate(self, payload_signature: str = "") -> None:
        with self._lock:
            self._steps += 1
            if self._steps > self.max_steps:
                raise ScopeViolation(
                    f"step budget exhausted ({self.max_steps}) — halting to "
                    f"avoid loops/DoS (M03-04)")
            if payload_signature:
                h = hash(payload_signature)
                if h in self._seen_payloads:
                    raise ScopeViolation("duplicate payload suppressed (M03-04)")
                self._seen_payloads.add(h)
            dt = time.time() - self._last
            if dt < self.min_interval:
                time.sleep(self.min_interval - dt)
            self._last = time.time()

    @property
    def steps_used(self) -> int:
        return self._steps
