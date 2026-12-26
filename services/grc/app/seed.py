"""Synthetic enterprise seed (M01-01): zero real PII (SRS A-01)."""
from __future__ import annotations

from .store import store

ASSETS = [
    dict(asset_id="AST-WEB-01", hostname="shop.acme.lab", ip_or_url="http://lab-target:8000",
         kind="web_app", criticality_tier=1, business_owner="e-commerce",
         mtd_minutes=60, rpo_minutes=15,
         applicable_standards=["PCI-DSS", "ISO27001", "GDPR"], in_lab_scope=True),
    dict(asset_id="AST-API-01", hostname="api.acme.lab", ip_or_url="http://lab-target:8000/api",
         kind="api", criticality_tier=2, business_owner="platform",
         mtd_minutes=120, rpo_minutes=30,
         applicable_standards=["ISO27001", "NIST-800-53"], in_lab_scope=True),
    dict(asset_id="AST-LLM-01", hostname="assistant.acme.lab", ip_or_url="http://lab-target:8000/chat",
         kind="llm_chatbot", criticality_tier=2, business_owner="support",
         mtd_minutes=240, rpo_minutes=60,
         applicable_standards=["ISO42001", "GDPR", "PDPL"], in_lab_scope=True),
    dict(asset_id="AST-AD-01", hostname="dc01.acme.lab", ip_or_url="10.20.0.10",
         kind="windows_ad", criticality_tier=1, business_owner="it-infra",
         mtd_minutes=30, rpo_minutes=5,
         applicable_standards=["ISO27001", "NIST-800-53"], in_lab_scope=False),
    dict(asset_id="AST-LNX-01", hostname="app01.acme.lab", ip_or_url="10.20.0.20",
         kind="linux_host", criticality_tier=3, business_owner="platform",
         mtd_minutes=480, rpo_minutes=120,
         applicable_standards=["ISO27001"], in_lab_scope=False),
    dict(asset_id="AST-FW-01", hostname="fw01.acme.lab", ip_or_url="10.20.0.1",
         kind="firewall", criticality_tier=1, business_owner="network",
         mtd_minutes=15, rpo_minutes=5,
         applicable_standards=["ISO27001", "NIST-800-53"], in_lab_scope=False),
]

SAFEGUARDS = [
    dict(id="SG-WAF", name="Managed WAF ruleset", cost=40, risk_reduction=28, strategy="mitigate"),
    dict(id="SG-MFA", name="Phishing-resistant MFA", cost=25, risk_reduction=22, strategy="mitigate"),
    dict(id="SG-EDR", name="EDR on endpoints", cost=55, risk_reduction=35, strategy="mitigate"),
    dict(id="SG-SEG", name="Network segmentation", cost=60, risk_reduction=30, strategy="mitigate"),
    dict(id="SG-INS", name="Cyber insurance", cost=30, risk_reduction=15, strategy="transfer"),
    dict(id="SG-BKP", name="Immutable backups", cost=20, risk_reduction=18, strategy="mitigate"),
    dict(id="SG-LOG", name="Centralized logging", cost=15, risk_reduction=12, strategy="mitigate"),
]

AI_MODELS = [
    dict(model_id="AIM-RED-PLANNER", owner="red", role="attack-planner",
         autonomy="plan-only", data_minimization=True, prompt_injection_controls=True,
         pii_exposure="none-synthetic", frameworks=["ISO42001", "PDPL"]),
    dict(model_id="AIM-BLUE-TRIAGE", owner="blue", role="alert-triage",
         autonomy="advisory", data_minimization=True, prompt_injection_controls=True,
         pii_exposure="none-synthetic", frameworks=["ISO42001", "GDPR"]),
]


def seed() -> None:
    for a in ASSETS:
        store.assets[a["asset_id"]] = dict(a)
        # baseline inherent risk per asset
        store.upsert_risk(a["asset_id"], risk_id=f"RISK-{a['asset_id']}",
                          title=f"Baseline risk for {a['asset_id']}",
                          inherent_score=20.0 + 15.0 * (5 - a["criticality_tier"]),
                          residual_score=20.0 + 15.0 * (5 - a["criticality_tier"]),
                          likelihood=2, impact=a["criticality_tier"],
                          treatment="none")
    for m in AI_MODELS:
        store.ai_models[m["model_id"]] = dict(m)
    store.log("system", "seed", {"assets": len(ASSETS), "ai_models": len(AI_MODELS)})
