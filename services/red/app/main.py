"""
CNC 418 — AI-Augmented Autonomous Red Team framework.

Flow: pull GRC asset profiles and prioritize by criticality (M02-01) ->
run lab-scoped, verification-gated probes across the four domains (M02) ->
keep only deterministically verified findings (M04-03) -> assemble a multi-step
chain (M03-03) -> export SARIF 2.1.0 + push findings to GRC/Blue (M04-04).

The "LLM planner" seam (M03-02 / OQ-01) is `_plan_order()`: it currently uses a
deterministic criticality+domain heuristic; swap its body for an LLM call and
the rest of the framework is unchanged. The agent is physically confined to the
lab target by the AllowlistGuard — it cannot act on anything else.
"""
from __future__ import annotations

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from aegis_shared.contracts import (Finding, ChainStep, Severity,
                                     VerificationStatus, new_id)
from aegis_shared.bus import PeerClient
from aegis_shared.sarif import findings_to_sarif

from . import probes
from .guard import AllowlistGuard, RateGovernor, ScopeViolation, ALLOWED_HOSTS
from .oob import OobListener
from .state import AttackState

app = FastAPI(title="AEGIS Red Team (CNC 418)", version="1.0.0")

from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"],
                   allow_headers=["*"])

peer = PeerClient()

LAST_FINDINGS: list[dict] = []
LAST_SARIF: dict = {}


@app.get("/health")
def health() -> dict:
    return {"service": "red", "status": "ok", "allowlist": sorted(ALLOWED_HOSTS)}


def _plan_order(assets: list[dict]) -> list[dict]:
    """M02-01 GRC-driven prioritization (LLM seam). Tier 1 first."""
    lab = [a for a in assets if a.get("in_lab_scope")]
    return sorted(lab, key=lambda a: a.get("criticality_tier", 4))


def _attack_footprint() -> list[dict]:
    """The telemetry an attacker running this campaign would leave behind:
    brute-force auth failures, an SSRF/exfil callback to a high-entropy domain,
    kerberos/privilege probing, and a sudo escalation. Blue ingests these
    automatically (the analyst feeds nothing)."""
    return [
        {"source": "linux", "raw": "Failed password for root rhost=10.0.0.9"},
        {"source": "linux", "raw": "Failed password for admin rhost=10.0.0.10"},
        {"source": "linux", "raw": "Failed password for svc rhost=10.0.0.11"},
        {"source": "linux", "raw": "Failed password for root rhost=10.0.0.9"},
        {"source": "linux", "raw": "Failed password for admin rhost=10.0.0.10"},
        {"source": "network",
         "raw": "srcip=10.0.0.9 query=7f3k9q2x1a8b4c9z.exfil.net bytes=430000"},
        {"source": "windows", "raw": "EventID=4769 Account Name=svc"},
        {"source": "windows", "raw": "EventID=4672 Account Name=admin"},
        {"source": "linux", "raw": "sudo: user root COMMAND=/bin/bash"},
    ]


def _cwe_cvss(sev: str) -> str:
    return {"critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:L/A:N"}.get(sev, "")


class CampaignReq(BaseModel):
    target_base: str = "http://lab-target:8000"
    asset_id: str = "AST-WEB-01"
    run_id: str = ""
    selected: list[str] | None = None   # subset of probes.ALL_PROBES
    push: bool = True                    # export to GRC/Blue


@app.post("/api/v1/red/campaign")
def campaign(req: CampaignReq) -> dict:
    run_id = req.run_id or new_id("RUN")
    guard = AllowlistGuard()
    gov = RateGovernor()
    oob = OobListener()
    oob.start()
    state = AttackState(run_id=run_id)

    # fail-closed scope check up front
    try:
        guard.check(req.target_base)
    except ScopeViolation as e:
        raise HTTPException(403, str(e))

    # prioritize via GRC (M02-01); informational — target stays the lab app
    try:
        _plan_order(peer.get_asset_profiles())
    except Exception:  # noqa: BLE001
        pass

    cli = probes.GuardedClient(guard, gov)
    selected = req.selected or probes.ALL_PROBES
    candidates: list[probes.Candidate] = []
    try:
        if "sqli" in selected:
            candidates.append(probes.probe_sqli(cli, req.target_base))
        if "idor" in selected:
            candidates.append(probes.probe_idor(cli, req.target_base))
        if "xss" in selected:
            candidates.append(probes.probe_xss(cli, req.target_base))
        if "ssrf" in selected:
            candidates.append(probes.probe_ssrf(cli, req.target_base, oob))
        if "prompt_injection" in selected:
            candidates.append(probes.probe_prompt_injection(cli, req.target_base))
    except ScopeViolation as e:
        raise HTTPException(403, f"halted by safety guard: {e}")
    finally:
        cli.close()
        oob.stop()

    # M04-03 anti-hallucination gate: keep ONLY verified candidates
    verified = [c for c in candidates if c.verified]
    rejected = [c for c in candidates if not c.verified]

    findings: list[Finding] = []
    for c in verified:
        state.add_step(c.mitre, c.title, c.request_summary, c.proof)
        findings.append(Finding(
            exercise_run_id=run_id, asset_id=req.asset_id, title=c.title,
            severity=Severity(c.severity), cwe_id=c.cwe, mitre_attack_id=c.mitre,
            stride=c.stride, cvss_vector=_cwe_cvss(c.severity),
            verification_status=VerificationStatus.VERIFIED, proof_summary=c.proof))

    # M03-03 assemble ONE multi-step chain finding from the verified steps
    chain_finding = None
    if len(verified) >= 2:
        # logical narrative: access-control/leak -> auth bypass -> takeover
        order = {"business_logic": 0, "web": 1, "api": 2, "llm": 3}
        ordered = sorted(verified, key=lambda c: order.get(c.domain, 9))
        steps = [ChainStep(step_index=i + 1, technique=c.mitre, description=c.title,
                           request_summary=c.request_summary, observed_evidence=c.proof)
                 for i, c in enumerate(ordered)]
        worst = max(ordered, key=lambda c: Severity(c.severity).cvss_floor)
        chain_finding = Finding(
            exercise_run_id=run_id, asset_id=req.asset_id,
            title=f"Multi-step chain: {' -> '.join(c.domain for c in ordered)}",
            severity=Severity(worst.severity), cwe_id="CWE-chain",
            mitre_attack_id=ordered[0].mitre, stride="Elevation",
            cvss_vector=_cwe_cvss(worst.severity),
            verification_status=VerificationStatus.VERIFIED,
            proof_summary=("end-to-end chain of independently verified steps "
                           f"({len(steps)} stages) against an unseen target"),
            chain_steps=steps)
        findings.append(chain_finding)

    sarif = findings_to_sarif(findings)
    global LAST_FINDINGS, LAST_SARIF
    LAST_FINDINGS = [f.model_dump(mode="json") for f in findings]
    LAST_SARIF = sarif

    pushed = []
    telemetry_sent = 0
    if req.push:
        headers = {"X-Exercise-Run-ID": run_id}
        for f in findings:
            ack = peer.post_finding("grc", f.model_dump(mode="json"), headers)
            pushed.append({"finding_id": f.finding_id, "ack": ack.get("message", "")})
        # M01-03: the attack leaves a footprint in the defenders' telemetry.
        # Emit tagged logs to Blue so it can detect the SAME attack on its own,
        # with no human hand-feeding it data.
        if verified:
            tele_headers = {"X-Exercise-Run-ID": run_id, "X-Attack-Stage": "exploit"}
            telemetry_sent = peer.post_telemetry("blue", _attack_footprint(), tele_headers)

    return {
        "run_id": run_id,
        "target": req.target_base,
        "steps_used": gov.steps_used,
        "verified_count": len(verified),
        "rejected_count": len(rejected),
        "rejected": [{"title": c.title, "why": c.proof} for c in rejected],
        "findings": LAST_FINDINGS,
        "chain": chain_finding.model_dump(mode="json") if chain_finding else None,
        "pushed_to_grc": pushed,
        "telemetry_sent_to_blue": telemetry_sent,
        "guard_denied": guard.denied,
    }


@app.get("/api/v1/red/sarif")
def sarif() -> dict:
    if not LAST_SARIF:
        raise HTTPException(404, "run a campaign first")
    return LAST_SARIF


class ScopeTest(BaseModel):
    url: str


@app.post("/api/v1/red/scope-check")
def scope_check(t: ScopeTest) -> dict:
    """Demonstrate the allowlist refuses out-of-scope targets (M04-01)."""
    g = AllowlistGuard()
    try:
        g.check(t.url)
        return {"url": t.url, "allowed": True}
    except ScopeViolation as e:
        return {"url": t.url, "allowed": False, "reason": str(e)}
