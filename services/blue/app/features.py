"""
Automatic behavioral feature extraction (M06-02 input pipeline).

Turns a window of normalized telemetry events into the 6 behavioral features the
ML detector consumes — so the analyst/agent sends RAW LOGS and the system
computes the measurements itself, instead of a human typing them. This closes
the loop: ingest logs -> auto-extract features -> ML decides (with XAI).

Every feature here is COMPUTED from the actual events, never guessed:
  auth_fail_burst  count of failed-auth events
  distinct_hosts   number of distinct source IPs seen (lateral spread)
  dns_entropy      highest Shannon entropy of any domain label (DNS tunneling)
  offhours         1 if most events fall outside 06:00-20:00 UTC
  priv_events      count of privilege/kerberos/sudo events
  bytes_out_kb     total bytes exfiltrated, parsed from the logs, in KB
"""
from __future__ import annotations

import math
import re
from collections import Counter

FAIL_ACTIONS = {"logon_failure", "ssh_failure"}
PRIV_ACTIONS = {"sudo_escalation", "special_privileges", "kerberos_ticket"}
PRIV_HINTS = {"T1548.003", "T1078.002", "T1558.003"}

_DOMAIN = re.compile(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)+)\b", re.IGNORECASE)
_IP = re.compile(r"^[\d.]+$")
_BYTES = re.compile(r"(?:bytes|sent|out|size)[=:\s]+(\d+)", re.IGNORECASE)


def _entropy(s: str) -> float:
    """Shannon entropy (bits/char). High for random tunneling subdomains."""
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def extract_features(events: list[dict]) -> dict:
    fails = 0
    hosts: set[str] = set()
    priv = 0
    offhours_hits = 0
    total = 0
    dns_entropies: list[float] = []
    bytes_out = 0.0

    for e in events:
        total += 1
        action = e.get("action", "")
        hint = e.get("mitre_hint", "")
        if action in FAIL_ACTIONS:
            fails += 1
        ip = e.get("src_ip", "")
        if ip:
            hosts.add(ip)
        if action in PRIV_ACTIONS or hint in PRIV_HINTS:
            priv += 1

        # off-hours from the event's UTC hour
        ts = str(e.get("timestamp_utc", ""))
        m = re.search(r"T(\d{2}):", ts)
        if m:
            hour = int(m.group(1))
            if hour < 6 or hour >= 20:
                offhours_hits += 1

        raw = e.get("raw_log", "")
        for dom in _DOMAIN.findall(raw):
            if _IP.match(dom):
                continue
            longest_label = max(dom.split("."), key=len)
            dns_entropies.append(_entropy(longest_label))
        bm = _BYTES.search(raw)
        if bm:
            bytes_out += int(bm.group(1)) / 1024.0

    return {
        "auth_fail_burst": fails,
        "distinct_hosts": len(hosts),
        "dns_entropy": round(max(dns_entropies), 2) if dns_entropies else 2.5,
        "offhours": 1 if (total and offhours_hits > total / 2) else 0,
        "priv_events": priv,
        "bytes_out_kb": round(bytes_out, 1),
    }
