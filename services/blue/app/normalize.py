"""
M05 Vendor-agnostic telemetry ingestion & normalization (ECS/OCSF-aligned).

Parsers map heterogeneous raw logs (FortiGate/Cisco syslog, Windows Security
Event IDs, Linux auth/auditd) into the single canonical NormalizedEvent schema
(M05-04). Correlation tags (X-Exercise-Run-ID / stage) are carried in dedicated
fields and are NEVER mixed into the ML feature space (DEP-02).
"""
from __future__ import annotations

import re

from aegis_shared.contracts import NormalizedEvent

_WIN_EVENT_HINT = {
    "4624": ("logon_success", "T1078"),
    "4625": ("logon_failure", "T1110"),
    "4688": ("process_creation", "T1059"),
    "4769": ("kerberos_ticket", "T1558.003"),
    "4672": ("special_privileges", "T1078.002"),
}


def parse_windows(raw: str, run_id: str = "", stage: str = "") -> NormalizedEvent:
    """Windows Security / Sysmon (M05-02)."""
    eid = (re.search(r"EventID[=:\s]+(\d+)", raw) or [None, ""])[1]
    user = (re.search(r"(?:Account Name|user)[=:\s]+([\\\w.$-]+)", raw) or [None, ""])[1]
    src = (re.search(r"(?:Source Network Address|src)[=:\s]+([\d.]+)", raw) or [None, ""])[1]
    proc = (re.search(r"(?:New Process Name|process)[=:\s]+([^\s,]+)", raw) or [None, ""])[1]
    action, hint = _WIN_EVENT_HINT.get(eid, ("windows_event", ""))
    return NormalizedEvent(source_vendor="windows", host_id="win-host",
                           src_ip=src, user=user, process=proc, action=action,
                           mitre_hint=hint, raw_log=raw,
                           exercise_run_id=run_id, attack_stage=stage)


def parse_linux(raw: str, run_id: str = "", stage: str = "") -> NormalizedEvent:
    """Linux auth.log / auditd (M05-03)."""
    user = (re.search(r"(?:user|USER)=?[=:\s]+([\w.-]+)", raw) or [None, ""])[1]
    src = (re.search(r"rhost=?([\d.]+)", raw) or [None, ""])[1]
    if "sudo" in raw.lower():
        action, hint = "sudo_escalation", "T1548.003"
    elif "Failed password" in raw:
        action, hint = "ssh_failure", "T1110"
    elif "Accepted password" in raw or "session opened" in raw:
        action, hint = "ssh_success", "T1078"
    elif "cron" in raw.lower() or "systemd" in raw.lower():
        action, hint = "persistence", "T1053"
    else:
        action, hint = "linux_event", ""
    return NormalizedEvent(source_vendor="linux", host_id="lnx-host",
                           src_ip=src, user=user, action=action, mitre_hint=hint,
                           raw_log=raw, exercise_run_id=run_id, attack_stage=stage)


def parse_network(raw: str, run_id: str = "", stage: str = "") -> NormalizedEvent:
    """FortiGate / Cisco / Suricata syslog (M05-01)."""
    src = (re.search(r"(?:srcip|src)[=\s]+([\d.]+)", raw) or [None, ""])[1]
    dst = (re.search(r"(?:dstip|dst)[=\s]+([\d.]+)", raw) or [None, ""])[1]
    vendor = "fortinet" if "devname" in raw or "FGT" in raw else (
        "cisco" if "%ASA" in raw or "%SEC" in raw else "suricata")
    if "deny" in raw.lower() or "blocked" in raw.lower():
        action, hint = "perimeter_block", ""
    elif "arp" in raw.lower():
        action, hint = "arp_anomaly", "T1557.002"
    else:
        action, hint = "network_flow", ""
    return NormalizedEvent(source_vendor=vendor, host_id="perimeter",
                           src_ip=src, dst_ip=dst, action=action, mitre_hint=hint,
                           raw_log=raw, exercise_run_id=run_id, attack_stage=stage)


def normalize(source: str, raw: str, run_id: str = "", stage: str = "") -> NormalizedEvent:
    src = source.lower()
    if src.startswith("win"):
        return parse_windows(raw, run_id, stage)
    if src.startswith(("lnx", "linux")):
        return parse_linux(raw, run_id, stage)
    return parse_network(raw, run_id, stage)
