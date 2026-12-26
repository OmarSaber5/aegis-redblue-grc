"""
M07 Vendor-neutral SOAR & safe automated containment.

High-level containment INTENTS ('block_ip', 'isolate_host', 'disable_user') are
decoupled from vendor drivers (M07-01). A tiered-autonomy gate auto-executes on
low-criticality assets but pauses for human approval on Tier-1/2 (M07-02). A
protected-infrastructure allowlist prevents self-inflicted DoS (M07-03).

Drivers here are SIMULATED (lab-only): they record the action they *would* send
to a FortiGate/Cisco/iptables/AD endpoint. No real device traffic leaves the lab.
"""
from __future__ import annotations

from aegis_shared.contracts import ContainmentStatus

# M07-03 never touch these — domain controllers, gateways, SIEM/GRC itself
PROTECTED_INFRA = {"10.20.0.1", "10.20.0.10", "grc", "blue", "127.0.0.1", "localhost"}

VENDOR_DRIVERS = {
    "fortinet": "POST /api/v2/cmdb/firewall/address (simulated)",
    "cisco": "conf t; access-list DENY ... (simulated netmiko)",
    "iptables": "iptables -A INPUT -s {ip} -j DROP (simulated)",
    "windows_firewall": "New-NetFirewallRule -Block (simulated)",
    "active_directory": "Disable-ADAccount (simulated LDAP)",
}


def _driver_for(intent: str, asset_kind: str) -> str:
    if intent == "disable_user":
        return "active_directory"
    if asset_kind == "firewall":
        return "fortinet"
    if asset_kind == "linux_host":
        return "iptables"
    if asset_kind == "windows_ad":
        return "windows_firewall"
    return "cisco"


def plan_containment(intent: str, target_ip: str, asset_id: str,
                     asset_kind: str, criticality_tier: int,
                     confidence: float, threshold: float = 0.75) -> dict:
    """
    Returns a containment plan with an execution decision:
      * blocked by self-DoS guard               -> status FAILED
      * Tier 1/2 or low confidence               -> PENDING_APPROVAL (HITL)
      * Tier 3/4 and confident                   -> auto CONTAINED
    """
    driver = _driver_for(intent, asset_kind)
    command = VENDOR_DRIVERS[driver].replace("{ip}", target_ip or "")

    # M07-03 self-DoS guardrail
    if target_ip in PROTECTED_INFRA or asset_id in ("AST-FW-01", "AST-AD-01"):
        return {"intent": intent, "driver": driver, "command": command,
                "status": ContainmentStatus.FAILED.value,
                "reason": "blocked by protected-infrastructure allowlist (M07-03)",
                "requires_human": True}

    # M07-02 tiered autonomy + HITL
    if criticality_tier <= 2 or confidence < threshold:
        return {"intent": intent, "driver": driver, "command": command,
                "status": ContainmentStatus.PENDING_APPROVAL.value,
                "reason": ("critical asset / low confidence — human approval "
                           "required before isolation (M07-02)"),
                "requires_human": True}

    return {"intent": intent, "driver": driver, "command": command,
            "status": ContainmentStatus.CONTAINED.value,
            "reason": f"auto-contained on Tier-{criticality_tier} asset "
                      f"(confidence {confidence:.2f} >= {threshold})",
            "requires_human": False}


def approve(plan: dict) -> dict:
    """Human approves a PENDING plan -> execute (simulated)."""
    if plan.get("status") != ContainmentStatus.PENDING_APPROVAL.value:
        return plan
    plan = dict(plan)
    plan["status"] = ContainmentStatus.CONTAINED.value
    plan["reason"] = "executed after human approval"
    plan["requires_human"] = False
    return plan
