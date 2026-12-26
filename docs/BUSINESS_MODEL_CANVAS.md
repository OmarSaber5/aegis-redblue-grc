# AEGIS — Lean Business Model Canvas (SRS Section 5, Milestone 1)

> *One autonomous security nervous system that proves real exploitability,
> contains threats with explainable AI, and keeps board-level compliance and
> risk current in real time.*

### 1. Problem & status-quo pain
1. Static scanners miss logic flaws and flood AppSec with false positives.
2. Multi-vendor SOCs suffer alert fatigue and opaque black-box ML.
3. GRC spreadsheets go stale the moment a vulnerability is exploited.
Existing alternatives: Nessus/Burp + Splunk + ServiceNow GRC — siloed, manual, costly.

### 2. Customer segments & buyers
- **Economic buyer:** CISO, VP of Information Security, Enterprise Risk Committee.
- **Daily end-users:** Red operators, SOC analysts, GRC/compliance officers.
- **Beachhead:** mid-size regulated firms in MENA (PDPL + GDPR + PCI exposure).

### 3. Unique value proposition
Closed-loop evidence: a *verified* exploit automatically elevates inherent risk,
a *contained* incident recalculates residual risk, and every step is explainable
and audit-logged — no other stack links exploitation → detection → board risk in
one trace.

### 4. Solution & technical moat
1. Autonomous Red agent with deterministic PoC verification (M02–M04).
2. Vendor-agnostic XAI Blue pipeline with safe SOAR (M05–M07).
3. Standard-neutral RAG GRC with live risk recalculation (M08–M12).
Moat: the frozen cross-course contract + closed-loop telemetry tying verified
exploits directly to residual risk and budget ROI.

### 5. Key metrics
- Offensive (418): 0% unverified findings; chain depth ≥ 2.
- Defensive (411): F1 ≈ 0.96 on labeled set; MTTD/MTTC/MTTR tracked per incident.
- GRC (419): mapping accuracy vs gold; risk-update latency; optimizer ROI vs greedy.

### 6. Cost structure (AI FinOps)
- Red pentest campaign: ~45k in / 12k out tokens ≈ **$0.18/run**.
- Blue XAI triage: ~4k tokens ≈ **$0.01/incident**.
- GRC regulation ingestion: ~80k tokens ≈ **$0.30/document**.
- Infra: containers + vector store; local Ollama mode for air-gapped banks.

### 7. Revenue streams
- B2B SaaS annual subscription, tiered by monitored-asset count + SOAR connectors.
- Usage-based add-on per pentest campaign / per regulation ingested.

### 8. AI governance, trust & compliance
- Zero real PII to external LLMs (A-01); local-LLM mode for residency (PDPL/GDPR).
- Human-in-the-loop for high-impact containment (M07-02) and risk acceptance (M11-03).
- ISO 42001 AI model registry (M08-04); deterministic math, never LLM-authored (A-03).
