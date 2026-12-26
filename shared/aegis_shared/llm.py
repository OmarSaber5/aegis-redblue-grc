"""
Optional real-LLM client (OQ-01 seam fulfilment).

A single, provider-agnostic client for any OpenAI-compatible chat endpoint:
Groq (free tier), OpenRouter, a local Ollama, or OpenAI. It is OFF by default —
configured purely through environment variables — and every call fails safe:
if the LLM is not configured or the request errors, `chat()` returns None and
the caller uses its deterministic fallback. This keeps the platform fully
working offline and keeps the test suite green without any API key.

Design rule (SRS A-03): the LLM only ever writes *natural-language text*
(summaries, analyst briefs). It is never the authority for a risk number, a
detection verdict, or a BIA result — those stay deterministic.

Configure (examples):
  # Groq — free key from https://console.groq.com
  AEGIS_LLM_BASE_URL=https://api.groq.com/openai/v1
  AEGIS_LLM_API_KEY=gsk_xxx
  AEGIS_LLM_MODEL=llama-3.3-70b-versatile

  # Local Ollama — no key needed
  AEGIS_LLM_BASE_URL=http://127.0.0.1:11434/v1
  AEGIS_LLM_MODEL=llama3.2
"""
from __future__ import annotations

import os

import httpx


def _cfg() -> tuple[str, str, str, float]:
    return (
        os.environ.get("AEGIS_LLM_BASE_URL", "").rstrip("/"),
        os.environ.get("AEGIS_LLM_API_KEY", ""),
        os.environ.get("AEGIS_LLM_MODEL", ""),
        float(os.environ.get("AEGIS_LLM_TIMEOUT", "12")),
    )


_LAST_ERROR: str = ""


def enabled() -> bool:
    base, _key, model, _t = _cfg()
    return bool(base and model)


def last_error() -> str:
    """The most recent failure reason (for diagnostics), or ''."""
    return _LAST_ERROR


def chat(system: str, user: str, max_tokens: int = 160,
         temperature: float = 0.3) -> str | None:
    """Return the model's reply text, or None to signal 'use your fallback'."""
    base, key, model, timeout = _cfg()
    if not (base and model):
        return None
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = f"Bearer {key}"
    body = {
        "model": model,
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": user}],
        "max_tokens": max_tokens,
        "temperature": temperature,
    }
    global _LAST_ERROR
    try:
        with httpx.Client(timeout=timeout) as c:
            r = c.post(f"{base}/chat/completions", json=body, headers=headers)
            if r.status_code >= 400:
                _LAST_ERROR = f"HTTP {r.status_code}: {r.text[:200]}"
                return None
            text = r.json()["choices"][0]["message"]["content"].strip()
            _LAST_ERROR = ""
            return text or None
    except Exception as e:  # noqa: BLE001 — any failure -> deterministic fallback
        _LAST_ERROR = f"{type(e).__name__}: {str(e)[:200]}"
        return None
