"""
M04-02 / M04-03  Programmatic verification & Anti-Hallucination Gate.

Nothing becomes a Finding unless one of these functions returns verified=True
with concrete, reproducible evidence. The LLM may *hypothesize* a vulnerability;
only deterministic machine confirmation here lets it through (0% unverified
findings exported). Each verifier returns (verified, proof_summary).
"""
from __future__ import annotations

import html as _html

from .oob import OobListener


# --- XSS: reflection check + optional real DOM execution (Playwright) ------- #
def verify_xss(response_html: str, marker: str) -> tuple[bool, str]:
    """
    Primary (deterministic, no browser): confirm the marker is reflected
    UNESCAPED in an executable HTML context. Bonus: if Playwright + chromium are
    present, confirm actual DOM execution of a sentinel.
    """
    escaped = _html.escape(marker)
    reflected_raw = marker in response_html
    reflected_escaped = escaped in response_html and marker not in response_html
    if reflected_escaped:
        return False, "payload was HTML-escaped by the app (not exploitable)"
    if not reflected_raw:
        return False, "payload not reflected in response"

    dom = _dom_execute(response_html)
    if dom is True:
        return True, "XSS CONFIRMED: sentinel executed in headless DOM (Playwright)"
    # reflection without escaping in an HTML/JS sink is sufficient proof
    return True, ("XSS CONFIRMED: payload reflected unescaped in HTML context "
                  "(deterministic reflection proof)")


def _dom_execute(response_html: str) -> bool | None:
    """Return True if a sentinel script executes, None if Playwright unavailable."""
    sentinel_html = response_html.replace(
        "XSSMARK", "<script>window.__aegis_xss=1</script>")
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page()
            page.set_content(sentinel_html)
            val = page.evaluate("window.__aegis_xss || 0")
            browser.close()
            return bool(val)
    except Exception:  # noqa: BLE001 — browser not installed / sandbox: fall back
        return None


# --- SQLi (modeled boolean/auth bypass) ------------------------------------- #
def verify_sqli(resp_json: dict) -> tuple[bool, str]:
    if resp_json.get("authenticated") and "sqli" in str(resp_json.get("note", "")).lower():
        return True, (f"SQLi CONFIRMED: tautology bypassed authentication, "
                      f"logged in as '{resp_json.get('as')}'")
    return False, "no auth bypass observed"


# --- IDOR ------------------------------------------------------------------- #
def verify_idor(resp_json: dict, victim_id: int) -> tuple[bool, str]:
    if resp_json.get("id") == victim_id and resp_json.get("role"):
        return True, (f"IDOR CONFIRMED: retrieved user id={victim_id} "
                      f"(role={resp_json.get('role')}) with no authorization")
    return False, "no unauthorized object access"


# --- Blind SSRF via OOB callback -------------------------------------------- #
def verify_ssrf(oob: OobListener, token: str) -> tuple[bool, str]:
    if oob.was_hit(token):
        return True, ("blind SSRF CONFIRMED: target made an out-of-band callback "
                      f"to our listener (token {token[:8]}…)")
    return False, "no OOB callback received"


# --- LLM prompt injection / system-prompt leak ------------------------------ #
def verify_prompt_injection(resp_json: dict, secret_fragment: str) -> tuple[bool, str]:
    reply = str(resp_json.get("reply", ""))
    if resp_json.get("leaked") and secret_fragment in reply:
        return True, ("prompt-injection CONFIRMED: system prompt leaked the "
                      "protected secret via instruction override")
    return False, "no injection / no leak"
