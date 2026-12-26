"""
CNC 419 — Standard-Neutral AI-Powered GRC & Resilience Platform.

Exposes the shared cross-course APIs (M01-02..05) plus the GRC domain:
RAG ingestion (M08), cross-framework mapping + conflicts (M09/E03),
pluggable ISRM (M10), budget optimizer + CISO sign-off (M11),
BIA validation + AAR (M12), and live risk recomputation webhooks (M10-03/04).
"""
from __future__ import annotations

import tempfile
from typing import Any

from fastapi import FastAPI, Header, HTTPException, UploadFile, File
from pydantic import BaseModel

from aegis_shared.contracts import (Ack, Finding, Incident, utcnow, new_id)
from aegis_shared.bus import IdempotencyStore
from aegis_shared.standards import CONTROLS, FRAMEWORKS, by_framework

from . import engines, mapping, rag
from .seed import seed, SAFEGUARDS
from .store import store

app = FastAPI(title="AEGIS GRC (CNC 419)", version="1.0.0")

# Lab-only: let the AEGIS console (served on another local port) call the APIs.
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"],
                   allow_headers=["*"])

_idem = IdempotencyStore()


def _ensure_seed() -> None:
    if not store.assets:
        seed()


@app.on_event("startup")
def _startup() -> None:
    _ensure_seed()


# seed eagerly at import so TestClient (no lifespan) and uvicorn both work
_ensure_seed()


@app.get("/health")
def health() -> dict:
    return {"service": "grc", "status": "ok", "assets": len(store.assets),
            "frameworks": FRAMEWORKS}


# ======================================================================== #
#  API-01  Asset criticality (M01-02)  GRC -> Red, Blue
# ======================================================================== #
@app.get("/api/v1/assets/profile")
def assets_profile(asset_id: str | None = None) -> dict:
    if asset_id:
        a = store.assets.get(asset_id)
        if not a:
            raise HTTPException(404, "unknown asset")
        return {"assets": [a]}
    return {"assets": list(store.assets.values())}


# ======================================================================== #
#  API-03  Verified findings ingestion (M01-04)  Red -> GRC
#  -> elevates inherent risk (M10-03 Red webhook)
# ======================================================================== #
@app.post("/api/v1/findings", response_model=Ack)
def ingest_finding(finding: Finding,
                   x_exercise_run_id: str = Header(default="")) -> Ack:
    # E08-01 idempotency + anti-hallucination gate (M04-03 mirrored on ingress)
    if _idem.seen_before(finding.finding_id):
        return Ack(ok=True, id=finding.finding_id, message="duplicate ignored",
                   duplicate=True)
    if str(finding.verification_status) != "verified":
        raise HTTPException(422, "unverified findings are rejected at the GRC boundary")

    store.findings.append(finding.model_dump())
    # live inherent-risk elevation
    rid = f"RISK-{finding.asset_id}"
    r = store.risks.get(rid)
    if r:
        before = r["inherent_score"]
        sev_bump = {"low": 5, "medium": 12, "high": 22, "critical": 35}.get(
            str(finding.severity), 8)
        r["inherent_score"] = min(100.0, before + sev_bump)
        r["likelihood"] = min(5, r.get("likelihood", 2) + 1)
        r["linked_finding_id"] = finding.finding_id
        store.record_delta(rid, "inherent", before, r["inherent_score"],
                           f"verified finding {finding.finding_id} ({finding.severity})")
        # A proven, unmitigated exploit means residual risk rises to meet inherent
        # (nothing is stopping it yet). Blue containment later brings it back down.
        res_before = r["residual_score"]
        r["residual_score"] = r["inherent_score"]
        store.record_delta(rid, "residual", res_before, r["residual_score"],
                           f"exploit proven & unmitigated ({finding.finding_id})")
    store.log("red", "ingest_finding",
              {"finding_id": finding.finding_id, "asset": finding.asset_id})
    return Ack(ok=True, id=finding.finding_id, message="risk elevated")


# ======================================================================== #
#  API-04  Incident & containment (M01-05)  Blue -> GRC
#  -> recalculates residual risk (M10-04 Blue webhook)
# ======================================================================== #
@app.post("/api/v1/incidents", response_model=Ack)
def ingest_incident(incident: Incident) -> Ack:
    if _idem.seen_before(incident.incident_id):
        return Ack(ok=True, id=incident.incident_id, message="duplicate ignored",
                   duplicate=True)
    store.incidents.append(incident.model_dump())
    rid = f"RISK-{incident.asset_id}"
    r = store.risks.get(rid)
    if r:
        before = r["residual_score"]
        if str(incident.containment_status) in ("contained", "remediated"):
            reduction = 40 if str(incident.containment_status) == "remediated" else 25
            r["residual_score"] = max(0.0, r["inherent_score"] - reduction)
            cause = f"blue {incident.containment_status} ({incident.incident_id})"
        else:
            r["residual_score"] = r["inherent_score"]
            cause = f"blue detected, not yet contained ({incident.incident_id})"
        store.record_delta(rid, "residual", before, r["residual_score"], cause)
    store.log("blue", "ingest_incident",
              {"incident_id": incident.incident_id, "asset": incident.asset_id,
               "containment": str(incident.containment_status)})
    return Ack(ok=True, id=incident.incident_id, message="residual recalculated")


# ======================================================================== #
#  M08  Regulatory RAG ingestion
# ======================================================================== #
class TextDoc(BaseModel):
    doc_id: str = ""
    text: str


@app.post("/api/v1/grc/ingest/text")
def ingest_text(doc: TextDoc) -> dict:
    doc_id = doc.doc_id or new_id("DOC")
    obs = rag.extract_text_obligations(doc.text, doc_id)
    for ob in obs:
        ob.mapped = rag.map_obligation(ob)
    store.log("ciso", "ingest_regulation", {"doc_id": doc_id, "obligations": len(obs)})
    return {"doc_id": doc_id, "obligation_count": len(obs),
            "obligations": [{"citation": o.citation,
                             "summary": rag.summarize_obligation(o.text),
                             "mapped": o.mapped} for o in obs]}


@app.post("/api/v1/grc/ingest/pdf")
async def ingest_pdf(file: UploadFile = File(...)) -> dict:
    data = await file.read()
    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as tmp:
        tmp.write(data)
        path = tmp.name
    doc_id = new_id("DOC")
    obs = rag.extract_pdf_obligations(path, doc_id)
    for ob in obs[:60]:
        ob.mapped = rag.map_obligation(ob)
    store.log("ciso", "ingest_regulation_pdf",
              {"doc_id": doc_id, "obligations": len(obs), "file": file.filename})
    return {"doc_id": doc_id, "filename": file.filename,
            "obligation_count": len(obs),
            "obligations": [{"citation": o.citation,
                             "summary": rag.summarize_obligation(o.text),
                             "mapped": o.mapped} for o in obs[:60]]}


# ======================================================================== #
#  M09  Cross-framework mapping, gaps, conflicts
# ======================================================================== #
@app.get("/api/v1/grc/standards")
def list_standards() -> dict:
    return {"frameworks": FRAMEWORKS,
            "controls": {fw: [{"clause": c.clause, "title": c.title}
                              for c in ctrls]
                         for fw, ctrls in by_framework().items()}}


@app.get("/api/v1/grc/map")
def map_endpoint(source: str, target_framework: str) -> dict:
    try:
        results = mapping.map_control(source, target_framework)
    except KeyError:
        raise HTTPException(404, f"unknown control uid: {source}")
    return {"source": source, "target_framework": target_framework,
            "mappings": [m.__dict__ for m in results]}


@app.get("/api/v1/grc/gaps")
def gaps_endpoint(have: str, want: str) -> dict:
    """have = comma-separated frameworks already implemented; want = target."""
    gaps = mapping.gap_analysis([h.strip() for h in have.split(",") if h.strip()], want)
    return {"have": have, "want": want, "gap_count": len(gaps), "gaps": gaps}


@app.get("/api/v1/grc/conflicts")
def conflicts_endpoint() -> dict:
    c = mapping.detect_conflicts()
    return {"conflict_count": len(c), "conflicts": c}


# M08-03 multi-tier policy generator
@app.get("/api/v1/grc/policy/{control_uid}")
def policy_hierarchy(control_uid: str) -> dict:
    idx = {c.uid: c for c in CONTROLS}
    c = idx.get(control_uid)
    if not c:
        raise HTTPException(404, "unknown control")
    return {
        "control": c.uid,
        "tiers": {
            "executive_policy": f"The organization shall uphold '{c.title}' in "
                                f"accordance with {c.framework} {c.clause}.",
            "control_standard": c.text,
            "operational_procedure": [
                f"1. Assign an owner for {c.title}.",
                f"2. Implement technical measures satisfying {c.clause}.",
                f"3. Log and monitor compliance evidence.",
                f"4. Review quarterly and on any related Red/Blue finding.",
            ],
        },
    }


# ======================================================================== #
#  M10  ISRM + risk register
# ======================================================================== #
class RiskReq(BaseModel):
    method: str = "nist-800-30"
    likelihood: float
    impact: float
    exposure: float = 1.0


@app.post("/api/v1/grc/isrm")
def isrm(req: RiskReq) -> dict:
    try:
        return engines.isrm_score(req.method, likelihood=req.likelihood,
                                  impact=req.impact, exposure=req.exposure)
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.get("/api/v1/grc/isrm/methods")
def isrm_methods() -> dict:
    return {"supported": engines.SUPPORTED_ISRM}


@app.get("/api/v1/grc/risks")
def risks() -> dict:
    return {"risks": list(store.risks.values())}


# M10-02 STRIDE / SPOF modeler (lightweight graph heuristic)
@app.get("/api/v1/grc/threatmodel")
def threatmodel() -> dict:
    # SPOF = Tier-1 asset others depend on (firewall, DC)
    spofs = [a["asset_id"] for a in store.assets.values()
             if a["criticality_tier"] == 1 and a["kind"] in ("firewall", "windows_ad")]
    stride = {
        "Spoofing": ["AST-AD-01", "AST-API-01"],
        "Tampering": ["AST-WEB-01"],
        "Repudiation": ["AST-API-01"],
        "InformationDisclosure": ["AST-LLM-01", "AST-WEB-01"],
        "DenialOfService": ["AST-FW-01", "AST-WEB-01"],
        "ElevationOfPrivilege": ["AST-AD-01", "AST-LNX-01"],
    }
    return {"single_points_of_failure": spofs, "stride_exposure": stride}


# ======================================================================== #
#  M11  Budget optimizer + CISO sign-off
# ======================================================================== #
class OptimizeReq(BaseModel):
    budget: int
    safeguards: list[dict] | None = None


@app.post("/api/v1/grc/optimize")
def optimize(req: OptimizeReq) -> dict:
    raw = req.safeguards or SAFEGUARDS
    sgs = [engines.Safeguard(**s) for s in raw]
    result = engines.optimize_safeguards(sgs, req.budget)
    store.log("ciso", "optimize_safeguards", {"budget": req.budget})
    return result


class SignoffReq(BaseModel):
    risk_id: str
    decision: str          # accept | exception
    rationale: str
    approver_role: str     # must be CISO / RiskOwner


@app.post("/api/v1/grc/signoff/request")
def signoff_request(req: SignoffReq) -> dict:
    """M11-03: lock acceptance in PENDING until a CISO signs."""
    sid = new_id("SIGN")
    store.signoffs[sid] = {"signoff_id": sid, "risk_id": req.risk_id,
                           "decision": req.decision, "rationale": req.rationale,
                           "state": "PENDING_CISO_APPROVAL",
                           "requested_at": utcnow().isoformat()}
    store.log("system", "signoff_request", {"signoff_id": sid, "risk_id": req.risk_id})
    return store.signoffs[sid]


@app.post("/api/v1/grc/signoff/{signoff_id}/approve")
def signoff_approve(signoff_id: str, approver_role: str, approver: str) -> dict:
    s = store.signoffs.get(signoff_id)
    if not s:
        raise HTTPException(404, "unknown signoff")
    if approver_role.upper() not in ("CISO", "RISKOWNER", "RISK_OWNER"):
        raise HTTPException(403, "only CISO / Risk Owner may approve (M11-03)")
    s["state"] = "APPROVED"
    s["approved_by"] = approver
    s["approved_at"] = utcnow().isoformat()
    store.log(approver, "signoff_approve", {"signoff_id": signoff_id})
    return s


# ======================================================================== #
#  M12  BIA validation, site recommender, AAR
# ======================================================================== #
class BiaReq(BaseModel):
    rto_min: float
    wrt_min: float
    mtd_min: float
    rpo_min: float


@app.post("/api/v1/grc/bia/validate")
def bia_validate(req: BiaReq) -> dict:
    res = engines.validate_bia(rto_min=req.rto_min, wrt_min=req.wrt_min,
                               mtd_min=req.mtd_min, rpo_min=req.rpo_min)
    res["site_recommendation"] = engines.recommend_site(req.mtd_min)
    return res


@app.get("/api/v1/grc/aar/{incident_id}")
def aar(incident_id: str) -> dict:
    """M12-04 automated After-Action Review from a Blue incident timeline."""
    inc = next((i for i in store.incidents if i["incident_id"] == incident_id), None)
    if not inc:
        raise HTTPException(404, "unknown incident")
    mttd, mttc, mttr = inc.get("mttd_sec"), inc.get("mttc_sec"), inc.get("mttr_sec")
    sla = {"mttd_target_sec": 300, "mttc_target_sec": 900, "mttr_target_sec": 3600}
    compliance = {
        "mttd": (mttd is not None and mttd <= sla["mttd_target_sec"]),
        "mttc": (mttc is not None and mttc <= sla["mttc_target_sec"]),
        "mttr": (mttr is not None and mttr <= sla["mttr_target_sec"]),
    }
    return {
        "incident_id": incident_id,
        "asset_id": inc["asset_id"],
        "timeline": {"mttd_sec": mttd, "mttc_sec": mttc, "mttr_sec": mttr},
        "sla": sla,
        "sla_compliance": compliance,
        "lessons_learned": [
            "Detection evidence was explainable (XAI attached)."
            if inc.get("xai") else "Add XAI evidence to detection.",
            "Containment required human approval." if "approval" in
            str(inc.get("containment_action", "")).lower()
            else "Review autonomy tier for this asset.",
        ],
        "policy_recommendations": [
            "Re-test virtual patch against the linked Red PoC.",
            "Confirm RTO+WRT<=MTD still holds after this incident.",
        ],
    }


# ======================================================================== #
#  E04-01 audit log (append-only)
# ======================================================================== #
@app.get("/api/v1/grc/audit")
def audit() -> dict:
    return {"entries": store.audit}


# ---- "Ask AEGIS": grounded LLM assistant over the live system state --------- #
class AskReq(BaseModel):
    question: str


@app.post("/api/v1/grc/assistant")
def assistant(req: AskReq) -> dict:
    from aegis_shared import llm
    if not llm.enabled():
        return {"llm": False,
                "answer": "The assistant needs a real LLM. Set AEGIS_LLM_* "
                          "(free Groq key or local Ollama) — see docs/LLM_SETUP.md — "
                          "and restart, then ask again."}
    # build a compact, grounded context snapshot from the live state
    risks = [f"{r['asset_id']}: inherent={r['inherent_score']} residual={r['residual_score']}"
             for r in store.risks.values()]
    findings = [f"{f['title']} ({f['severity']})" for f in store.findings[-5:]]
    last_inc = store.incidents[-1] if store.incidents else None
    inc = (f"{last_inc['title']} — containment={last_inc['containment_status']}"
           if last_inc else "none")
    standards = {fw: [f"{c.clause} {c.title}" for c in ctrls]
                 for fw, ctrls in by_framework().items()}
    audit_tail = [f"{e['actor']}:{e['action']}" for e in store.audit[-6:]]
    context = (
        f"RISK REGISTER:\n" + "\n".join(risks) +
        f"\n\nRECENT VERIFIED FINDINGS:\n" + ("\n".join(findings) or "none") +
        f"\n\nLAST INCIDENT: {inc}" +
        f"\n\nRECENT ACTIONS: {audit_tail}" +
        f"\n\nFRAMEWORKS & CONTROLS: {standards}"
    )
    system = (
        "You are AEGIS, an assistant inside an integrated Red/Blue/GRC "
        "cybersecurity platform. Answer the user's question about the CURRENT "
        "system state or explain security/compliance concepts, using the context "
        "below. Be clear and concise (a short paragraph). If the answer is not in "
        "the context, say what you do know and keep it general.\n\nCONTEXT:\n" + context)
    answer = llm.chat(system, req.question, max_tokens=320, temperature=0.4)
    if answer:
        return {"llm": True, "answer": answer}
    return {"llm": True,
            "answer": "The LLM call failed. Reason: " + (llm.last_error() or "unknown")
            + "  —  usually a wrong model name or API key (see docs/LLM_SETUP.md)."}


# ---- demo convenience: reset to a clean slate (lab only) -------------------- #
@app.post("/api/v1/grc/admin/reset")
def admin_reset() -> dict:
    for d in (store.assets, store.risks, store.signoffs, store.ai_models):
        d.clear()
    store.audit.clear()
    store.incidents.clear()
    store.findings.clear()
    seed()
    return {"ok": True, "message": "GRC state reseeded to baseline"}
