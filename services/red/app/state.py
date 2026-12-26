"""
M03-01 Persistent session & memory store for the attack agent.

Tracks cookies/tokens, discovered endpoints, previously failed payloads and the
ordered steps of the in-progress chain, so later steps can reuse earlier context
(M03-03) without exceeding token/context limits (OQ-02 — we store compact
summaries, never whole HTTP bodies).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from aegis_shared.contracts import ChainStep


@dataclass
class AttackState:
    run_id: str
    cookies: dict[str, str] = field(default_factory=dict)
    tokens: dict[str, str] = field(default_factory=dict)
    discovered_endpoints: set[str] = field(default_factory=set)
    failed_payloads: set[str] = field(default_factory=set)
    chain: list[ChainStep] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def remember_endpoint(self, path: str) -> None:
        self.discovered_endpoints.add(path)

    def record_failure(self, sig: str) -> None:
        self.failed_payloads.add(sig)

    def add_step(self, technique: str, description: str,
                 request_summary: str, evidence: str) -> None:
        self.chain.append(ChainStep(
            step_index=len(self.chain) + 1, technique=technique,
            description=description,
            request_summary=request_summary[:200],   # compact (OQ-02)
            observed_evidence=evidence[:200]))

    def compact_context(self) -> str:
        """A token-bounded summary of state for the planner (OQ-02)."""
        return (f"run={self.run_id} endpoints={len(self.discovered_endpoints)} "
                f"tokens={list(self.tokens)} chain_len={len(self.chain)} "
                f"failed={len(self.failed_payloads)}")
