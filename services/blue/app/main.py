"""
CNC 411 — AI-Augmented Blue Team Detection, Investigation & Response.

Pipeline: ingest raw telemetry -> normalize (M05) -> correlate rules + behavioral
ML with XAI (M06) -> LLM/RAG triage (M06-04) -> vendor-neutral SOAR with HITL
(M07) -> export MTTD/MTTC/MTTR incident to GRC (M07-04 / M01-05).
"""
from __future__ import annotations

import time
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from aegis_shared.contracts import (Incident, XaiEvidence, NormalizedEvent,
                                     ContainmentStatus, Severity, utcnow)
from aegis_shared.bus import PeerClient, IdempotencyStore

from . import normalize, soar, triage, features
from .detect import detector, correlate, FEATURES

app = FastAPI(title="AEGIS Blue Team (CNC 411)", version="1.0.0")

from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"],
                   allow_headers=["*"])

peer = PeerClient()
_idem = IdempotencyStore()

# in-memory SOC state
EVENTS: list[dict] = []
ALERTS: list[dict] = []
PENDING_PLANS: dict[str, dict] = {}


@app.on_event("startup")
def _startup() -> None:
    detector.train()


@app.get("/health")
def health() -> dict:
    return {"service": "blue", "status": "ok",
            "model_trained": detector._trained, "events": len(EVENTS)}


# ---- M05 ingest + normalize ------------------------------------------------ #
class RawLog(BaseModel):
    source: str           # windows | linux | network
    raw: str


@app.post("/api/v1/blue/ingest")
def ingest(log: RawLog,
           x_exercise_run_id: str = Header(default=""),
           x_attack_stage: str = Header(default="")) -> dict:
    ev = normalize.normalize(log.source, log.raw, x_exercise_run_id, x_attack_stage)
    EVENTS.append(ev.model_dump())
    return {"normalized": ev.model_dump(), "ml_safe_features": ev.ml_safe_dict()}


@app.get("/api/v1/blue/events")
def events() -> dict:
    return {"count": len(EVENTS), "events": EVENTS[-100:]}


@app.post("/api/v1/blue/admin/reset")
def admin_reset() -> dict:
    EVENTS.clear()
    ALERTS.clear()
    PENDING_PLANS.clear()
    return {"ok": True, "message": "Blue telemetry/alerts cleared"}


# ---- M06-05 model evaluation (confusion matrix) ---------------------------- #
@app.get("/api/v1/blue/model/evaluation")
def model_eval() -> dict:
    return detector.evaluation


# ---- M06 detect on a behavioral feature window ----------------------------- #
class DetectReq(BaseModel):
    asset_id: str = "AST-WEB-01"
    features: dict[str, float]
    recent_events: list[dict] | None = None
    exercise_run_id: str = ""
    linked_finding_id: str = ""
    t0_epoch: float | None = None     # attack start, for MTTD


def _asset(asset_id: str) -> dict:
    for a in peer.get_asset_profiles():
        if a["asset_id"] == asset_id:
            return a
    return {"asset_id": asset_id, "criticality_tier": 4, "kind": "web_app",
            "hostname": asset_id, "ip_or_url": ""}


def _run_detection(asset_id: str, feats: dict, recent_events, run_id: str = "",
                   linked_finding_id: str = "", t0=None) -> dict:
    """Shared core: ML decision + XAI + correlation + SOAR plan. Used by both the
    manual /detect and the automatic /detect/auto."""
    t_detect = time.time()
    ml = detector.predict(feats)                               # M06-02/03
    rule_hits = correlate(recent_events or EVENTS[-50:])       # M06-01
    asset = _asset(asset_id)

    mitre_id = (rule_hits[0]["mitre"] if rule_hits else
                ("T1071.004" if feats.get("dns_entropy", 0) > 3.8 else "T1078"))
    brief = triage.draft_brief(rule_hits, ml["xai"], asset, ml["confidence"])
    enriched = triage.enrich(mitre_id)

    severity = (Severity.CRITICAL if asset["criticality_tier"] == 1 and ml["malicious"]
                else Severity.HIGH if ml["malicious"] else Severity.LOW)

    alert = {
        "asset_id": asset_id, "features_used": feats,
        "malicious": ml["malicious"], "confidence": ml["confidence"],
        "uncertain": ml["uncertain"], "mitre": enriched, "rule_hits": rule_hits,
        "xai": {**ml["xai"], "rule_hits": [h["rule"] for h in rule_hits]},
        "brief": brief, "severity": severity.value,
        "t_detect": t_detect, "t0": t0 or t_detect,
        "exercise_run_id": run_id, "linked_finding_id": linked_finding_id,
    }
    ALERTS.append(alert)

    # E02 safe fallback: never auto-contain on uncertain drift band
    if ml["malicious"] and not ml["safe_fallback"]:
        plan = soar.plan_containment(
            "isolate_host", asset.get("ip_or_url", ""), asset_id,
            asset.get("kind", "web_app"), asset["criticality_tier"], ml["confidence"])
    else:
        plan = {"status": ContainmentStatus.NONE.value,
                "reason": "benign or uncertain (drift safe-fallback) — monitoring",
                "requires_human": ml["safe_fallback"]}
    alert["containment"] = plan
    if plan.get("status") == ContainmentStatus.PENDING_APPROVAL.value:
        PENDING_PLANS[asset_id] = alert
    return alert


@app.post("/api/v1/blue/detect")
def detect(req: DetectReq) -> dict:
    """Manual: you supply the behavioral features directly."""
    return _run_detection(req.asset_id, req.features, req.recent_events,
                          req.exercise_run_id, req.linked_finding_id, req.t0_epoch)


class AutoDetectReq(BaseModel):
    asset_id: str = "AST-WEB-01"
    exercise_run_id: str = ""
    linked_finding_id: str = ""
    window: int = 50


@app.post("/api/v1/blue/detect/auto")
def detect_auto(req: AutoDetectReq) -> dict:
    """Automatic: the system computes the behavioral features from the telemetry
    you already ingested (no hand-typed numbers), then the ML decides."""
    recent = EVENTS[-req.window:]
    if not recent:
        raise HTTPException(400, "no telemetry yet — POST logs to /api/v1/blue/ingest first")
    feats = features.extract_features(recent)
    return _run_detection(req.asset_id, feats, recent,
                          req.exercise_run_id, req.linked_finding_id)


# ---- M07-02 human approves a pending containment --------------------------- #
@app.post("/api/v1/blue/approve/{asset_id}")
def approve(asset_id: str, approver: str = "soc-lead") -> dict:
    alert = PENDING_PLANS.get(asset_id)
    if not alert:
        raise HTTPException(404, "no pending containment for asset")
    alert["containment"] = soar.approve(alert["containment"])
    alert["containment"]["approved_by"] = approver
    PENDING_PLANS.pop(asset_id, None)
    return alert["containment"]


# ---- M07-04 / M01-05 export incident + KPIs to GRC ------------------------- #
class ExportReq(BaseModel):
    asset_id: str


@app.post("/api/v1/blue/export/{asset_id}")
def export_incident(asset_id: str) -> dict:
    alert = next((a for a in reversed(ALERTS) if a["asset_id"] == asset_id), None)
    if not alert:
        raise HTTPException(404, "no alert for asset")
    now = time.time()
    t0 = alert["t0"]
    contained = alert["containment"].get("status") in ("contained", "remediated")
    incident = Incident(
        exercise_run_id=alert["exercise_run_id"],
        asset_id=asset_id,
        title=f"{alert['mitre']['technique']} on {asset_id}",
        severity=Severity(alert["severity"]),
        mitre_attack_id=alert["mitre"]["mitre_attack_id"],
        linked_finding_id=alert["linked_finding_id"],
        xai=XaiEvidence(summary=alert["xai"]["summary"],
                        contributing_features=alert["xai"]["contributing_features"],
                        log_evidence=[e.get("raw_log", "")[:120] for e in EVENTS[-5:]],
                        rule_hits=[h["rule"] for h in alert["rule_hits"]]),
        mttd_sec=round(alert["t_detect"] - t0, 3),
        mttc_sec=round(now - t0, 3) if contained else None,
        mttr_sec=round(now - t0, 3) if contained else None,
        containment_status=ContainmentStatus(alert["containment"].get("status", "none")),
        containment_action=alert["containment"].get("command", ""),
    )
    headers = {"X-Exercise-Run-ID": alert["exercise_run_id"]}
    ack = peer.post_incident("grc", incident.model_dump(mode="json"), headers)
    note = ("" if contained else
            "NOTE: containment is still pending human approval — residual risk "
            "will NOT drop until you POST /api/v1/blue/approve/{asset_id} first.")
    return {"incident": incident.model_dump(mode="json"), "grc_ack": ack, "note": note}
