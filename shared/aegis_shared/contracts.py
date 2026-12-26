"""
AEGIS — Frozen Cross-Course Data Contract  (SRS DEP-01 "Schema Freeze", Week 4)
==============================================================================

This module is the SINGLE SOURCE OF TRUTH for every payload that crosses the
Red (CNC 418) <-> Blue (CNC 411) <-> GRC (CNC 419) boundary.

Design rules enforced here (traceable to the SRS):
  * M01-02  GET  /api/v1/assets/profile   -> AssetProfile
  * M01-03  X-Exercise-Run-ID / X-Attack-Stage correlation headers
  * M01-04  POST /api/v1/findings         -> Finding  (JSON + SARIF 2.1.0)
  * M01-05  POST /api/v1/incidents        -> Incident
  * All timestamps are RFC3339 / ISO-8601 in UTC with explicit offset.
  * DEP-02 "No-Cheating Rule": exercise_run_id is correlation metadata only.
            It is NEVER a model feature (the Blue ML pipeline strips it).

Freezing discipline: fields are append-only after Gate 1. Changing a field
name or type is a breaking change and must bump CONTRACT_VERSION major.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

CONTRACT_VERSION = "1.0.0"

# Correlation headers (M01-03). Names frozen; do not rename.
HDR_RUN_ID = "X-Exercise-Run-ID"
HDR_ATTACK_STAGE = "X-Attack-Stage"


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


# --------------------------------------------------------------------------- #
#  Enumerations shared across subsystems
# --------------------------------------------------------------------------- #
class CriticalityTier(int, Enum):
    """Tier 1 = most critical (crown jewels) ... Tier 4 = low."""
    TIER_1 = 1
    TIER_2 = 2
    TIER_3 = 3
    TIER_4 = 4


class AssetKind(str, Enum):
    WEB_APP = "web_app"
    API = "api"
    LLM_CHATBOT = "llm_chatbot"
    WINDOWS_AD = "windows_ad"
    LINUX_HOST = "linux_host"
    FIREWALL = "firewall"
    DATABASE = "database"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def cvss_floor(self) -> float:
        return {
            "info": 0.0, "low": 0.1, "medium": 4.0, "high": 7.0, "critical": 9.0,
        }[self.value]


class VerificationStatus(str, Enum):
    """M04-03 Anti-Hallucination Gate: only VERIFIED may be exported."""
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    REJECTED = "rejected"


class ContainmentStatus(str, Enum):
    NONE = "none"
    PENDING_APPROVAL = "pending_approval"
    CONTAINED = "contained"
    REMEDIATED = "remediated"
    FAILED = "failed"


# --------------------------------------------------------------------------- #
#  API-01  Asset Criticality  (GRC -> Red, Blue)   [M01-02]
# --------------------------------------------------------------------------- #
class AssetProfile(BaseModel):
    """Published by GRC (M01-01/02). Consumed by Red (M02-01) and Blue (alert weighting)."""
    asset_id: str
    hostname: str
    ip_or_url: str
    kind: AssetKind
    criticality_tier: CriticalityTier
    business_owner: str = "unassigned"
    mtd_minutes: int = Field(ge=0, description="Maximum Tolerable Downtime")
    rpo_minutes: int = Field(ge=0, description="Recovery Point Objective (data-loss bound)")
    applicable_standards: list[str] = Field(default_factory=list)
    # transport allowlist hint for the Red sandbox guard (M04-01)
    in_lab_scope: bool = False

    model_config = {"use_enum_values": True}


# --------------------------------------------------------------------------- #
#  API-03  Verified Findings  (Red -> GRC, Blue)   [M01-04 / M04-04]
# --------------------------------------------------------------------------- #
class ChainStep(BaseModel):
    """One ordered step of a multi-step attack chain (M03-03)."""
    step_index: int
    technique: str                       # MITRE ATT&CK id e.g. T1190
    description: str
    request_summary: str = ""            # sanitized; no raw weaponized payload stored verbatim
    observed_evidence: str = ""


class Finding(BaseModel):
    """
    Emitted ONLY after deterministic verification (M04-02/03). The raw exploit
    body is intentionally NOT a required field — we carry a reproducible,
    sanitized proof summary, keeping the contract safe to log and share.
    """
    finding_id: str = Field(default_factory=lambda: new_id("FND"))
    exercise_run_id: str
    asset_id: str
    title: str
    severity: Severity
    cwe_id: str = ""                     # e.g. CWE-89
    mitre_attack_id: str = ""            # e.g. T1190
    stride: str = ""                     # S/T/R/I/D/E category
    cvss_vector: str = ""
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED
    proof_summary: str = ""              # what the verifier deterministically observed
    chain_steps: list[ChainStep] = Field(default_factory=list)
    detected_at: datetime = Field(default_factory=utcnow)

    model_config = {"use_enum_values": True}

    @field_validator("detected_at")
    @classmethod
    def _tz(cls, v: datetime) -> datetime:
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)


# --------------------------------------------------------------------------- #
#  API-04  Incident & Containment telemetry  (Blue -> GRC)   [M01-05]
# --------------------------------------------------------------------------- #
class XaiEvidence(BaseModel):
    """M06-03 mandatory explainability — never a bare confidence score."""
    summary: str
    contributing_features: dict[str, float] = Field(default_factory=dict)  # SHAP-style
    log_evidence: list[str] = Field(default_factory=list)
    rule_hits: list[str] = Field(default_factory=list)


class Incident(BaseModel):
    incident_id: str = Field(default_factory=lambda: new_id("INC"))
    exercise_run_id: str
    asset_id: str
    title: str
    severity: Severity
    mitre_attack_id: str = ""
    linked_finding_id: str = ""          # back-reference to the Red finding, if correlated
    xai: XaiEvidence
    # KPI timestamps (M07-04 / M12-04). Epoch seconds since attack t0.
    mttd_sec: float | None = None        # mean time to detect
    mttc_sec: float | None = None        # mean time to contain
    mttr_sec: float | None = None        # mean time to remediate
    containment_status: ContainmentStatus = ContainmentStatus.NONE
    containment_action: str = ""
    created_at: datetime = Field(default_factory=utcnow)

    model_config = {"use_enum_values": True}


# --------------------------------------------------------------------------- #
#  Canonical normalized telemetry event (M05-04 ECS/OCSF-aligned)
# --------------------------------------------------------------------------- #
class NormalizedEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: new_id("EVT"))
    timestamp_utc: datetime = Field(default_factory=utcnow)
    source_vendor: str                   # fortinet | cisco | windows | linux | suricata
    host_id: str
    src_ip: str = ""
    dst_ip: str = ""
    user: str = ""
    process: str = ""
    action: str = ""
    mitre_hint: str = ""                 # soft hint only; never ground truth
    raw_log: str = ""
    # correlation tags are kept SEPARATELY and stripped before ML (DEP-02)
    exercise_run_id: str = ""
    attack_stage: str = ""

    model_config = {"use_enum_values": True}

    def ml_safe_dict(self) -> dict[str, Any]:
        """DEP-02: features exposed to ML must exclude correlation ground-truth."""
        d = self.model_dump()
        for leak in ("exercise_run_id", "attack_stage", "mitre_hint", "event_id"):
            d.pop(leak, None)
        return d


# --------------------------------------------------------------------------- #
#  Envelope + idempotency (E08-01)
# --------------------------------------------------------------------------- #
class Ack(BaseModel):
    ok: bool = True
    id: str = ""
    message: str = ""
    duplicate: bool = False              # idempotent replay detected
    contract_version: str = CONTRACT_VERSION
