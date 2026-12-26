"""
SARIF 2.1.0 exporter (M04-04 / 418-3).

Produces an OASIS SARIF 2.1.0 log from verified Findings so downstream tools
(and the Blue/GRC ingestion APIs) receive a standards-compliant artifact.
Spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
"""
from __future__ import annotations

from typing import Any

from .contracts import Finding, VerificationStatus

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SEV_TO_SARIF = {
    "info": "note", "low": "note", "medium": "warning",
    "high": "error", "critical": "error",
}


def _rule(f: Finding) -> dict[str, Any]:
    rid = f.cwe_id or f.mitre_attack_id or "AEGIS-GENERIC"
    return {
        "id": rid,
        "name": f.title.replace(" ", ""),
        "shortDescription": {"text": f.title},
        "properties": {"cwe": f.cwe_id, "mitre": f.mitre_attack_id, "stride": f.stride},
    }


def _result(f: Finding) -> dict[str, Any]:
    return {
        "ruleId": f.cwe_id or f.mitre_attack_id or "AEGIS-GENERIC",
        "level": _SEV_TO_SARIF.get(str(f.severity), "warning"),
        "message": {"text": f"{f.title} — {f.proof_summary}"},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": f.asset_id},
            }
        }],
        "codeFlows": [{
            "threadFlows": [{
                "locations": [
                    {"location": {"message": {"text": f"[{s.technique}] {s.description}"}}}
                    for s in f.chain_steps
                ] or [{"location": {"message": {"text": f.proof_summary}}}]
            }]
        }],
        "properties": {
            "finding_id": f.finding_id,
            "exercise_run_id": f.exercise_run_id,
            "cvss_vector": f.cvss_vector,
            "verification_status": str(f.verification_status),
            "securitySeverity": f"{f.severity.cvss_floor if hasattr(f.severity,'cvss_floor') else ''}",
        },
    }


def findings_to_sarif(findings: list[Finding], tool_version: str = "1.0.0") -> dict[str, Any]:
    """Only VERIFIED findings are serialized (M04-03 anti-hallucination gate)."""
    verified = [f for f in findings if str(f.verification_status) == VerificationStatus.VERIFIED.value]
    rules, results, seen = [], [], set()
    for f in verified:
        r = _rule(f)
        if r["id"] not in seen:
            rules.append(r)
            seen.add(r["id"])
        results.append(_result(f))
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "AEGIS-RedTeam",
                "version": tool_version,
                "informationUri": "https://aegis.lab/redteam",
                "rules": rules,
            }},
            "results": results,
        }],
    }
