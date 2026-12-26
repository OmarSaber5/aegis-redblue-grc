# AEGIS — Integrated AI-Powered Red · Blue · GRC Cybersecurity Platform

> Integrated Cybersecurity Capstone — **CNC 418** (Software Security / Red),
> **CNC 411** (Fundamentals / Blue), **CNC 419** (IT Security & Risk / GRC).
> Instructor: Dr. Muhammad Hataba · E-JUST · Fall 2026.
>
> *Think like attackers. Engineer like defenders. Decide like risk owners.*

![Python](https://img.shields.io/badge/Python-3.13-blue)
![Tests](https://img.shields.io/badge/tests-37%20passing-brightgreen)
![SARIF](https://img.shields.io/badge/output-SARIF%202.1.0-informational)
![Deploy](https://img.shields.io/badge/deploy-Docker%20Compose-blue)
![License](https://img.shields.io/badge/license-MIT-green)

![AEGIS Purple-Team Console](docs/assets/console.png)

### Architecture — the closed Red · Blue · GRC loop
![Architecture](docs/assets/architecture.png)

AEGIS is one platform where an autonomous **Red** agent proves real
exploitability against a bundled lab target, a vendor-agnostic **Blue** pipeline
detects/explains/contains the attack, and a standard-neutral **GRC** platform
turns that live telemetry into board-level risk and compliance decisions — the
closed loop **GRC → Red → Blue → GRC**.

```
                 ┌───────────────────── GRC (CNC 419) ─────────────────────┐
   API-01 assets │  RAG ingest · cross-framework map · ISRM · knapsack ·    │
  ───────────────▶  BIA · CISO sign-off · dynamic risk register · AAR       │
                 └───▲───────────────────────────────────────────────┬─────┘
       API-03 verified findings                      API-04 incidents │ (residual risk)
   (inherent risk ▲)                                                  ▼
┌──────── Red (CNC 418) ────────┐                 ┌──────── Blue (CNC 411) ────────┐
│ allowlist guard · planner ·   │  tagged traffic │ normalize · correlate · ML+XAI │
│ probes → VERIFY → SARIF 2.1.0 │ ───────────────▶│ confusion-matrix · SOAR + HITL │
└───────────────┬───────────────┘   X-Exercise-   └────────────────────────────────┘
                ▼                     Run-ID
        ┌───────────────┐
        │  lab-target    │  deliberately vulnerable practice app (LAB-ONLY, A-02)
        └───────────────┘
```

## Quick start

### Option A — Docker (integrated, one command)
```bash
docker compose up --build
# >>> CONSOLE (the visual dashboard):  http://localhost:8080  <<<
# API docs: GRC :8019/docs · Blue :8011/docs · Red :8018/docs
# lab-target is internal to the isolated network (not published)
```

### The Console (visual dashboard)
Open **http://localhost:8080** (or :8080 with the no-Docker launcher). One screen
drives and visualizes the whole Purple-Team loop: a **Run full loop** button,
the live **risk gauge** for AST-WEB-01 (inherent/residual), the Red findings +
attack chain, the Blue auto-detection with its self-computed features and XAI,
the GRC risk register, and the compliance tools. A **Reset** button returns to a
clean slate for repeat demos.

### Option B — No Docker (any OS: Windows / macOS / Linux)
Only needs Python 3.11+. One command installs deps and starts everything
(the 4 services **plus the console on :8080**):
```bash
python scripts/run_local.py        # installs deps (first run) + starts everything
```
Then open **http://127.0.0.1:8080** in your browser. (Optional CLI demo in another
terminal: `python scripts/e2e.py`.)

### Run the tests
```bash
bash scripts/run_tests.sh      # 35 tests across shared + 3 services
```

## Optional: real LLM
AEGIS runs fully offline with deterministic text by default. To turn on a real
LLM for the natural-language parts (GRC regulation summaries, Blue analyst
briefs) — risk/detection stay deterministic — set three env vars (free Groq key
or local Ollama). See `docs/LLM_SETUP.md`.

## Dual mode (SRS A-04)
`AEGIS_MODE=standalone` grades each course alone (peer data from
`data/fixtures/`); `AEGIS_MODE=integrated` runs live cross-course webhooks.

## The demo (5–7 min Purple-Team script)
1. `GET /api/v1/assets/profile` — GRC publishes criticality (tier-1 shop app).
2. `POST /api/v1/red/campaign` — Red verifies 5 vulns on the lab target, emits
   SARIF, pushes findings → **GRC inherent risk 80 → 100**.
3. Blue `ingest` + `detect` — ML flags it with XAI; tier-1 asset ⇒ **human
   approval required**; approve ⇒ contained; `export` → GRC.
4. GRC recalculates **residual risk** and generates the **AAR**; show the
   hash-chained audit trail.
5. Show `POST /api/v1/red/scope-check` refusing `example.com` (allowlist).

`scripts/e2e.py` runs exactly this.

## Safety model (why this is safe to run and grade)
- **Hard-coded allowlist (M04-01):** every Red request is checked before a
  socket opens; only the bundled lab target / localhost / declared lab CIDRs
  pass. Public & university hosts are refused by construction.
- **Verification-first (M04-03):** no finding is reported without deterministic
  proof — the gate *rejects* the patched endpoint (tested).
- **Synthetic data only (A-01):** no real PII anywhere.
- **Human-in-the-loop:** high-impact containment (M07-02) and risk acceptance
  (M11-03) require a human/CISO.
- **Offensive scope is deliberately bounded:** canonical teaching payloads
  against an intentionally-vulnerable app; adaptive WAF-evasion (E01) and
  commercial metering (E05) are documented design stubs, not working weapons —
  see `docs/SRS_TRACEABILITY.md`.

## Layout
```
shared/aegis_shared/   frozen contracts, SARIF, integration bus, standards KB
services/grc/          CNC 419 — GRC & resilience
services/blue/         CNC 411 — detection, XAI, SOAR
services/red/          CNC 418 — verification-first offensive framework
services/lab_target/   deliberately vulnerable practice app (LAB-ONLY)
docs/                  SRS traceability · ADRs · Business Model Canvas · API freeze
scripts/               run_local.sh · e2e.py · run_tests.sh · smoke_*.py
```

## Documentation
- `docs/SRS_TRACEABILITY.md` — every M01–M12 / E01–E08 ID → code + status.
- `docs/API_CONTRACT_FREEZE.md` — the frozen DEP-01 contract.
- `docs/ADRs.md` — architecture decision records.
- `docs/BUSINESS_MODEL_CANVAS.md` — Milestone-1 lean canvas.

## Team
Team **Villans** / **Mission Impossible** — one retained team across CNC 418/411/419.
Each member owns one module area and reviews another's (see the team contract):
ingestion/RAG · mapping & conflicts · risk engine & threat modeling · optimizer/BIA/approvals · API/frontend/deployment.
