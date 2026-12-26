# AEGIS — SRS Feature → Implementation Traceability

Every mandatory feature ID (M01–M12) and stretch/bonus ID (E01–E08) from the
enterprise SRS, mapped to where it lives in this codebase and its honest status.

**Status legend:** ✅ implemented & tested · 🟡 implemented (teaching-baseline /
deterministic seam where a hosted LLM would plug in) · 🧩 **documented design
stub** (defend the design in orals; intentionally not a working weapon).

## M01 — Shared context, identity & cross-course API gateway
| ID | Feature | Where | Status |
|----|---------|-------|--------|
| M01-01 | Synthetic asset & identity registry | `services/grc/app/seed.py` | ✅ |
| M01-02 | Asset Criticality API (API-01) | `GET /api/v1/assets/profile` (grc) | ✅ |
| M01-03 | Exercise correlation tagging | `X-Exercise-Run-ID` headers; `contracts.py` | ✅ |
| M01-04 | Verified Findings API (API-03) | `POST /api/v1/findings` (grc) | ✅ |
| M01-05 | Incident & containment API (API-04) | `POST /api/v1/incidents` (grc) | ✅ |
| M01-06 | Role-based workspace separation | audit `actor` + roles; `store.py` | 🟡 |
| M01-UI | Unified visual Purple-Team console | `frontend/index.html` (served :8080) | ✅ |

## M02 — Autonomous recon & multi-domain offensive engine (CNC 418)
| ID | Feature | Where | Status |
|----|---------|-------|--------|
| M02-01 | GRC-driven target prioritization | `red/app/main.py::_plan_order` | ✅ |
| M02-02 | Web & session exploitation (XSS/SQLi) | `red/app/probes.py` (lab-scoped) | ✅ |
| M02-03 | Business-logic / access-control (IDOR) | `probes.probe_idor` | ✅ |
| M02-04 | LLM/ML endpoint red teaming | `probes.probe_prompt_injection` | ✅ |
| M02-05 | Mobile backend / API (BOLA, SSRF) | `probes.probe_ssrf` | ✅ |

## M03 — Stateful attack-chain orchestration (CNC 418)
| ID | Feature | Where | Status |
|----|---------|-------|--------|
| M03-01 | Persistent session & memory store | `red/app/state.py` | ✅ |
| M03-02 | Reflection / parser-context inspector | verifier context checks; LLM seam | 🟡 |
| M03-03 | Multi-step attack chain (mandatory) | `main.py` chain assembly | ✅ |
| M03-04 | Loop prevention & rate governor | `red/app/guard.py::RateGovernor` | ✅ |

## M04 — Verification, sandboxing & SARIF (CNC 418)
| ID | Feature | Where | Status |
|----|---------|-------|--------|
| M04-01 | Hard-coded target allowlist | `guard.py::AllowlistGuard` | ✅ |
| M04-02 | Headless-browser & OOB verifier | `verify.py`, `oob.py` | ✅ (DOM path optional) |
| M04-03 | Anti-hallucination gate | `main.py` verified-only export | ✅ |
| M04-04 | Chained JSON & SARIF 2.1.0 exporter | `shared/aegis_shared/sarif.py` | ✅ |

## M05 — Vendor-agnostic telemetry & normalization (CNC 411)
| ID | Feature | Where | Status |
|----|---------|-------|--------|
| M05-01 | Multi-vendor perimeter collector | `blue/app/normalize.py::parse_network` | ✅ |
| M05-02 | Windows/AD artifact collector | `parse_windows` (4624/4625/4688/4769) | ✅ |
| M05-03 | Linux auditd collector | `parse_linux` | ✅ |
| M05-04 | Unified ECS/OCSF schema normalizer | `contracts.NormalizedEvent` | ✅ |

## M06 — Hybrid detection, XAI & confusion matrix (CNC 411)
| ID | Feature | Where | Status |
|----|---------|-------|--------|
| M06-01 | Deterministic correlation rules | `detect.py::correlate` | ✅ |
| M06-02 | Behavioral ML anomaly detector | `detect.py::Detector` (RandomForest) | ✅ |
| M06-03 | Mandatory XAI rationale | `Detector._xai` (SHAP-style) | ✅ |
| M06-04 | LLM/RAG triage & MITRE mapping | `triage.py` (real LLM optional, see docs/LLM_SETUP.md) | ✅ |
| M06-05 | Labeled confusion matrix suite | `Detector.train` → P/R/F1/Acc | ✅ |

## M07 — Vendor-neutral SOAR & safe containment (CNC 411)
| ID | Feature | Where | Status |
|----|---------|-------|--------|
| M07-01 | Vendor-neutral action abstraction | `soar.py::VENDOR_DRIVERS` (simulated) | ✅ |
| M07-02 | Tiered autonomy & HITL gate | `soar.plan_containment` | ✅ |
| M07-03 | Self-DoS & allowlist guardrails | `soar.PROTECTED_INFRA` | ✅ |
| M07-04 | Virtual-patch validation & KPI export | `/search_safe` re-test; incident KPIs | ✅ |

## M08 — Standard-neutral regulatory RAG & AI governance (CNC 419)
| ID | Feature | Where | Status |
|----|---------|-------|--------|
| M08-01 | Pre-loaded core regulatory KB | `shared/aegis_shared/standards.py` (6 frameworks) | ✅ |
| M08-02 | Unseen regulation PDF ingestion | `rag.py`; `POST /api/v1/grc/ingest/pdf` | ✅ |
| M08-03 | Multi-tier policy generator | `GET /api/v1/grc/policy/{uid}` | ✅ |
| M08-04 | AI model governance registry | `seed.AI_MODELS`; `store.ai_models` | 🟡 |

## M09 — Cross-framework compliance intelligence (CNC 419)
| ID | Feature | Where | Status |
|----|---------|-------|--------|
| M09-01 | Many-to-many equivalence/overlap mapper | `mapping.map_control` | ✅ |
| M09-02 | Explainable mapping rationale | `mapping.Mapping.rationale` | ✅ |
| M09-03 | Gap & drift analyzer | `mapping.gap_analysis` | ✅ |
| M09-04 | End-to-end traceability graph | clause→control→finding links in risk history | 🟡 |

## M10 — Pluggable ISRM & dynamic threat modeling (CNC 419)
| ID | Feature | Where | Status |
|----|---------|-------|--------|
| M10-01 | Selectable ISRM methodologies | `engines.isrm_score` (6 methods) | ✅ |
| M10-02 | Dependency / SPOF / STRIDE modeler | `GET /api/v1/grc/threatmodel` | 🟡 |
| M10-03 | Live inherent-risk elevation (Red webhook) | `POST /api/v1/findings` handler | ✅ |
| M10-04 | Live residual recalculation (Blue webhook) | `POST /api/v1/incidents` handler | ✅ |

## M11 — Budget-constrained treatment optimizer (CNC 419)
| ID | Feature | Where | Status |
|----|---------|-------|--------|
| M11-01 | Four-strategy treatment workbench | `Safeguard.strategy`; optimize endpoint | ✅ |
| M11-02 | Knapsack/ILP ROI optimizer | `engines.optimize_safeguards` (exact DP) | ✅ |
| M11-03 | Mandatory CISO sign-off | `/api/v1/grc/signoff/*` state machine | ✅ |

## M12 — BIA validation, contingency & AARs (CNC 419)
| ID | Feature | Where | Status |
|----|---------|-------|--------|
| M12-01 | BIA timeline validator (RTO+WRT≤MTD) | `engines.validate_bia` | ✅ |
| M12-02 | Resumption-site recommender & SLA audit | `engines.recommend_site` | ✅ (site) / 🟡 (SLA scan) |
| M12-03 | CSIRT escalation & breach clock | AAR + 72h constants (GDPR/PDPL) | 🟡 |
| M12-04 | Automated AAR generator | `GET /api/v1/grc/aar/{incident_id}` | ✅ |

## E01–E08 — Stretch & integrated bonus
| ID | Feature | Where | Status |
|----|---------|-------|--------|
| E01-01 | Adaptive WAF/rate-limit evasion | `red/app/evasion.py` | 🧩 design stub |
| E02-01 | ML concept-drift safe fallback | `detect.predict` uncertainty band | ✅ |
| E03-01 | Conflicting-regulation detector | `mapping.detect_conflicts` | ✅ |
| E04-01 | Unified RBAC/SSO + append-only audit | `store.log` hash-chained audit | 🟡 |
| E05-01 | Commercial FinOps / metering | token-cost estimates in Business Canvas | 🧩 |
| E06-01 | AI quality gates & provider fallback | `bus.PeerClient` retry/fallback | 🟡 |
| E07-01 | End-to-end traceability timeline | `scripts/e2e.py` closed loop | ✅ (demo) |
| E08-01 | Chaos resilience & idempotency | `bus.IdempotencyStore`; dup-ack on APIs | ✅ |

### Honest scope note for the oral defense
The **defensive and governance subsystems (CNC 411, CNC 419) and the integration
spine (M01) are implemented end-to-end.** The **offensive subsystem (CNC 418) is
a verification-first framework** confined by `AllowlistGuard` to the bundled
deliberately-vulnerable lab target, using canonical teaching payloads. Adaptive
WAF-evasion (E01) and commercial metering (E05) are deliberately left as
documented design stubs — extend them behind the same guard/rate-limit
invariants.
