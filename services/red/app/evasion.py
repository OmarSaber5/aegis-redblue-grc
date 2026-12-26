"""
E01-01  Adaptive WAF & Rate-Limit Evasion  —  P2 STRETCH (DESIGN STUB).

This capability is intentionally NOT implemented as a working engine. Shipping a
general-purpose, autonomous WAF-evasion / payload-mutation weapon is out of scope
for this educational platform: its value would not be confined to the bundled
lab target.

What IS defensible in the oral exam is the DESIGN. The intended control loop,
documented here for discussion, is:

    1. Detect blocking: observe HTTP 403/429 or a throttle signature on a probe
       that previously reached the app.
    2. Classify the barrier: signature WAF vs. rate limiter vs. path filter.
    3. Adapt ONE axis at a time against the LAB WAF only:
         - timing  (back off / jitter under the limiter's window)
         - encoding (URL / Unicode / hex normalization differences)
         - routing  (alternate but equivalent endpoint)
       never escalating beyond the allowlisted lab target (M04-01 still gates it).
    4. Stop conditions: step budget (M03-04), or N consecutive failures.

A full implementation would live behind the same AllowlistGuard and RateGovernor,
so it could never act outside the lab. Teams extending this must keep that
invariant and commit the evasion decision log for oral defense.
"""
from __future__ import annotations


class EvasionNotImplemented(NotImplementedError):
    pass


def adapt(_barrier: str, _payload: str) -> str:
    raise EvasionNotImplemented(
        "WAF-evasion is a documented design stub (E01). See module docstring for "
        "the control loop to defend in the oral exam.")
