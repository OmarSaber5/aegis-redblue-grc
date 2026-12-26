# Architecture Decision Records (ADRs)

Gate 3 requires 3–4 ADRs. Each records a decision, its context and consequences.

## ADR-001 — A single frozen contract package, imported by all subsystems
**Context.** DEP-01 requires schemas to freeze in Week 4 so Red/Blue/GRC never
suffer field-name mismatches. **Decision.** Put every cross-boundary model in one
installable package (`aegis_shared`) that all three services depend on, rather
than copying JSON schemas per service. **Consequences.** A field change is one
edit in one place; a breaking change forces a `CONTRACT_VERSION` major bump that
is visible in every service. Downside: all services share a Python dependency
(acceptable — they are all Python/FastAPI).

## ADR-002 — Deterministic engines; the LLM is never the authority
**Context.** SRS A-03 forbids the LLM from being the sole authority for vuln
existence, risk math, or approvals. **Decision.** All risk scoring (ISRM), BIA
validation, the knapsack optimizer, and exploit verification are deterministic,
unit-tested Python. LLM usage is isolated to clearly marked *seams*
(`rag.summarize_obligation`, `triage.draft_brief`, `red/main._plan_order`) that
return explainable output and can be swapped for a hosted/local model without
touching callers. **Consequences.** Every graded number is reproducible and
defensible in orals; zero hallucinated findings reach a report (M04-03). Downside:
baseline NLP quality is modest until a real LLM is wired into the seams.

## ADR-003 — Offensive engine confined by a transport allowlist, lab target bundled
**Context.** M04-01 / A-02 demand strict sandboxing; an autonomous attacker must
never touch university or public infrastructure. **Decision.** Every outbound
request in the Red subsystem passes `AllowlistGuard.check()` before a socket
opens; only `localhost`/`lab-target`/declared lab CIDRs pass. A deliberately
vulnerable **lab target** is shipped as the sole authorized practice app, and
payloads are canonical teaching examples gated by a deterministic verifier.
Adaptive WAF-evasion is a documented stub. **Consequences.** The platform is safe
to run and grade, the "0% unverified findings" claim is testable, and the
offensive value is confined to intentionally-broken targets. Downside: the agent
cannot demonstrate against arbitrary real apps — by design.

## ADR-004 — Dual-mode (standalone fixtures vs integrated webhooks)
**Context.** A-04 requires each course to build and be graded independently, yet
also to run as one integrated platform. **Decision.** `bus.PeerClient` switches on
`AEGIS_MODE`: `standalone` serves peer data from JSON fixtures; `integrated` makes
live HTTP calls over the isolated bridge with bounded retries and graceful
fallback (E06/E08). **Consequences.** A single env var flips between "grade CNC
419 alone" and "run the full Purple-Team loop"; resilience is built in. Downside:
two code paths to keep in step (mitigated by the shared contract).
