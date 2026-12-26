"""
M06-04 LLM/RAG alert triage & MITRE ATT&CK mapping.

Builds a concise analyst incident brief by retrieving ATT&CK technique context
and weighting by GRC asset criticality. The MITRE knowledge is a small local
table (deterministic, defensible). `draft_brief()` is the LLM seam (OQ-01).
"""
from __future__ import annotations

MITRE = {
    "T1110": ("Brute Force", "Adversaries guess or spray credentials."),
    "T1110.003": ("Password Spraying", "Few passwords tried across many accounts."),
    "T1558.003": ("Kerberoasting", "Request TGS tickets to crack service creds offline."),
    "T1557.002": ("ARP Cache Poisoning", "AiTM on the local segment via spoofed ARP."),
    "T1548.003": ("Sudo/Setuid Abuse", "Privilege escalation via sudo misconfig."),
    "T1071.004": ("DNS C2", "Command-and-control tunneled over DNS."),
    "T1078": ("Valid Accounts", "Use of legitimate credentials."),
    "T1190": ("Exploit Public-Facing App", "Exploit an internet-facing weakness."),
    "T1059": ("Command & Scripting", "Execution via shells/interpreters."),
}


def enrich(mitre_id: str) -> dict:
    name, desc = MITRE.get(mitre_id, ("Unknown", "No ATT&CK context available."))
    return {"mitre_attack_id": mitre_id, "technique": name, "description": desc}


def draft_brief(rule_hits: list[dict], xai: dict, asset: dict,
                ml_conf: float) -> str:
    """LLM SEAM (OQ-01). A real LLM writes the analyst brief when configured;
    otherwise a deterministic template is used. The detection verdict,
    confidence and containment decision are computed elsewhere, deterministically."""
    tier = asset.get("criticality_tier", 4)
    techs = ", ".join(h.get("mitre", "") for h in rule_hits) or "behavioral-only"
    weight = "ELEVATED (Tier-1/2 asset)" if tier <= 2 else "standard"

    from aegis_shared import llm
    facts = (f"asset={asset.get('asset_id','?')} host={asset.get('hostname','?')} "
             f"criticality_tier={tier} techniques={techs} "
             f"ml_confidence={ml_conf:.2f} priority={weight} "
             f"evidence={xai.get('summary','')}")
    out = llm.chat(
        "You are a SOC analyst. Write a concise 2-sentence incident triage brief "
        "from these facts. Be concrete and actionable; no fluff.", facts,
        max_tokens=120)
    if out:
        return out
    return (f"Incident on {asset.get('asset_id','?')} ({asset.get('hostname','?')}). "
            f"Correlated techniques: {techs}. ML confidence {ml_conf:.2f}. "
            f"Priority weighting: {weight}. Rationale: {xai.get('summary','')}")
