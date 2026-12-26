# Frozen Cross-Course API Contract (DEP-01)

Source of truth: `shared/aegis_shared/contracts.py` · `CONTRACT_VERSION = 1.0.0`.
All timestamps are RFC3339/ISO-8601 **UTC with offset**. Correlation headers
`X-Exercise-Run-ID` / `X-Attack-Stage` propagate across Red traffic and Blue
telemetry and are **stripped before ML feature extraction** (DEP-02).

## API-01 — Asset criticality  (GRC → Red, Blue)
`GET /api/v1/assets/profile[?asset_id=…]` → `{ "assets": [AssetProfile] }`
```
AssetProfile = { asset_id, hostname, ip_or_url, kind, criticality_tier(1-4),
                 business_owner, mtd_minutes, rpo_minutes,
                 applicable_standards[], in_lab_scope }
```

## API-03 — Verified findings  (Red → GRC, Blue)
`POST /api/v1/findings` (header `X-Exercise-Run-ID`) → `Ack`
```
Finding = { finding_id, exercise_run_id, asset_id, title, severity,
            cwe_id, mitre_attack_id, stride, cvss_vector,
            verification_status(verified|unverified|rejected),
            proof_summary, chain_steps[ChainStep], detected_at }
ChainStep = { step_index, technique, description, request_summary, observed_evidence }
```
**Rule:** the GRC boundary rejects any finding whose `verification_status != verified` (HTTP 422).

## API-04 — Incident & containment  (Blue → GRC)
`POST /api/v1/incidents` → `Ack`
```
Incident = { incident_id, exercise_run_id, asset_id, title, severity,
             mitre_attack_id, linked_finding_id, xai:XaiEvidence,
             mttd_sec, mttc_sec, mttr_sec,
             containment_status(none|pending_approval|contained|remediated|failed),
             containment_action, created_at }
XaiEvidence = { summary, contributing_features{feature:weight}, log_evidence[], rule_hits[] }
```

## Idempotency & resilience (E08-01)
Both `POST` endpoints are idempotent on their `*_id`: a replayed id returns
`Ack{ duplicate: true }` and is not re-processed. Peer calls retry with
exponential backoff and fall back to the last fixture on outage.

## Canonical normalized event (M05-04, internal to Blue)
```
NormalizedEvent = { event_id, timestamp_utc, source_vendor, host_id, src_ip,
                    dst_ip, user, process, action, mitre_hint, raw_log,
                    exercise_run_id, attack_stage }
# .ml_safe_dict() removes exercise_run_id, attack_stage, mitre_hint, event_id (DEP-02)
```
