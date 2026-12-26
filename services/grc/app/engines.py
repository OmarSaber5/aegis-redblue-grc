"""
GRC deterministic engines (CNC 419).

All mathematics here is deterministic and auditable — the LLM is never the
authority for a risk number or a BIA verdict (SRS A-03). These functions are
what the oral defense will be examined on, so each carries its formula inline.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass

# --------------------------------------------------------------------------- #
#  M10-01  Pluggable ISRM methodologies
# --------------------------------------------------------------------------- #
# Each methodology maps (likelihood, impact, exposure) -> a normalized 0..100
# risk score plus a qualitative band, with transparent weights.

def _band(score: float) -> str:
    if score >= 80: return "critical"
    if score >= 60: return "high"
    if score >= 40: return "medium"
    if score >= 20: return "low"
    return "very_low"


def isrm_score(method: str, *, likelihood: float, impact: float,
               exposure: float = 1.0) -> dict:
    """
    likelihood, impact in 1..5 ; exposure in 0..1 (asset exposure multiplier).
    Returns {score, band, method, formula}. Deterministic and explainable.
    """
    m = method.lower()
    L, I, E = float(likelihood), float(impact), float(exposure)

    if m in ("nist", "nist-800-30", "iso27005", "iso-27005"):
        # Classic risk matrix: Risk = Likelihood x Impact, scaled to 100.
        raw = (L * I) / 25.0 * 100.0 * E
        formula = "risk = (likelihood x impact / 25) x 100 x exposure"
    elif m in ("octave", "octave-allegro"):
        # Allegro weights impact areas; here impact dominates (0.7) vs prob (0.3).
        raw = (0.3 * (L / 5) + 0.7 * (I / 5)) * 100.0 * E
        formula = "risk = (0.3*Lnorm + 0.7*Inorm) x 100 x exposure"
    elif m == "cramm":
        # CRAMM-style: geometric mean emphasises balance of threat & impact.
        raw = math.sqrt((L / 5) * (I / 5)) * 100.0 * E
        formula = "risk = sqrt(Lnorm x Inorm) x 100 x exposure"
    elif m == "mehari":
        # MEHARI separates intrinsic seriousness (impact) and potentiality (L).
        raw = (0.4 * (L / 5) + 0.6 * (I / 5)) * 100.0 * E
        formula = "risk = (0.4*Lnorm + 0.6*Inorm) x 100 x exposure"
    elif m == "ebios":
        # EBIOS: severity (impact) x likelihood on a 4-level feel, scaled.
        raw = ((L / 5) ** 0.8) * ((I / 5) ** 1.2) * 100.0 * E
        formula = "risk = Lnorm^0.8 x Inorm^1.2 x 100 x exposure"
    else:
        raise ValueError(f"unknown ISRM methodology: {method}")

    score = round(max(0.0, min(100.0, raw)), 2)
    return {"score": score, "band": _band(score), "method": m, "formula": formula,
            "inputs": {"likelihood": L, "impact": I, "exposure": E}}


SUPPORTED_ISRM = ["nist-800-30", "iso27005", "octave-allegro", "cramm", "mehari", "ebios"]


# --------------------------------------------------------------------------- #
#  M11-02  Budget-constrained ROI optimizer (0/1 knapsack via exact DP)
# --------------------------------------------------------------------------- #
@dataclass
class Safeguard:
    id: str
    name: str
    cost: int                 # integer currency units
    risk_reduction: float     # expected risk-points removed
    strategy: str = "mitigate"  # mitigate|transfer|avoid|accept


def optimize_safeguards(safeguards: list[Safeguard], budget: int) -> dict:
    """
    Exact 0/1 knapsack maximizing total risk_reduction under a hard budget cap
    (M11-02). Deterministic — returns the chosen portfolio and a greedy baseline
    for comparison (so the team can defend 'why optimal beats greedy').
    """
    n = len(safeguards)
    # scale reductions to ints for exact DP
    scale = 100
    w = [s.cost for s in safeguards]
    v = [int(round(s.risk_reduction * scale)) for s in safeguards]

    dp = [[0] * (budget + 1) for _ in range(n + 1)]
    for i in range(1, n + 1):
        ci, vi = w[i - 1], v[i - 1]
        for b in range(budget + 1):
            dp[i][b] = dp[i - 1][b]
            if ci <= b:
                dp[i][b] = max(dp[i][b], dp[i - 1][b - ci] + vi)

    # backtrack
    chosen, b = [], budget
    for i in range(n, 0, -1):
        if dp[i][b] != dp[i - 1][b]:
            chosen.append(safeguards[i - 1])
            b -= w[i - 1]
    chosen.reverse()

    opt_reduction = dp[n][budget] / scale
    opt_cost = sum(s.cost for s in chosen)

    # greedy baseline by ROI ratio
    greedy, spent = [], 0
    for s in sorted(safeguards, key=lambda s: s.risk_reduction / max(1, s.cost), reverse=True):
        if spent + s.cost <= budget:
            greedy.append(s)
            spent += s.cost
    greedy_reduction = sum(s.risk_reduction for s in greedy)

    return {
        "budget": budget,
        "optimal": {
            "safeguard_ids": [s.id for s in chosen],
            "total_cost": opt_cost,
            "total_risk_reduction": round(opt_reduction, 2),
            "roi": round(opt_reduction / max(1, opt_cost), 4),
        },
        "greedy_baseline": {
            "safeguard_ids": [s.id for s in greedy],
            "total_cost": spent,
            "total_risk_reduction": round(greedy_reduction, 2),
        },
        "optimal_beats_greedy_by": round(opt_reduction - greedy_reduction, 2),
    }


# --------------------------------------------------------------------------- #
#  M12-01  BIA timeline validator  (RTO + WRT <= MTD ; RPO independent)
# --------------------------------------------------------------------------- #
def validate_bia(*, rto_min: float, wrt_min: float, mtd_min: float,
                 rpo_min: float) -> dict:
    """
    Enforces RTO + WRT <= MTD as a hard invariant and tracks RPO separately as
    the maximum tolerable backward data-loss window. Rejects impossible inputs.
    """
    errors = []
    for name, val in (("rto", rto_min), ("wrt", wrt_min), ("mtd", mtd_min), ("rpo", rpo_min)):
        if val is None or val < 0:
            errors.append(f"{name} must be a non-negative number")
    if errors:
        return {"valid": False, "errors": errors}

    recovery = rto_min + wrt_min
    timeline_ok = recovery <= mtd_min
    slack = mtd_min - recovery
    return {
        "valid": timeline_ok,
        "rto_min": rto_min, "wrt_min": wrt_min, "mtd_min": mtd_min, "rpo_min": rpo_min,
        "rto_plus_wrt": recovery,
        "invariant": "RTO + WRT <= MTD",
        "timeline_ok": timeline_ok,
        "slack_min": slack,
        "rpo_independent_bound_min": rpo_min,
        "message": ("Recovery fits within MTD." if timeline_ok else
                    f"VIOLATION: RTO+WRT={recovery} exceeds MTD={mtd_min} by {-slack} min."),
    }


# M12-02 resumption-site recommender
def recommend_site(mtd_min: float, budget_hint: str = "medium") -> dict:
    if mtd_min <= 15:
        site = "mirrored"
    elif mtd_min <= 120:
        site = "hot"
    elif mtd_min <= 24 * 60:
        site = "warm"
    elif mtd_min <= 7 * 24 * 60:
        site = "cold"
    else:
        site = "shared"
    return {"recommended_site": site, "mtd_min": mtd_min,
            "rationale": f"MTD of {mtd_min} min maps to a {site} resumption strategy."}


# --------------------------------------------------------------------------- #
#  M09  Cross-framework mapping (explainable; TF-IDF cosine + tag overlap)
# --------------------------------------------------------------------------- #
_WORD = re.compile(r"[a-z0-9]+")


def _tokens(text: str) -> list[str]:
    return _WORD.findall(text.lower())
