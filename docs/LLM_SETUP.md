# Enabling a real LLM (optional)

AEGIS works fully **without** any LLM — it uses deterministic text by default,
and all 37 tests pass offline. Turning on a real LLM only upgrades the
*natural-language* parts (regulatory summaries in GRC, analyst briefs in Blue).
Risk scores, detection verdicts and BIA results **stay deterministic** (SRS A-03).

You just set 3 environment variables **before** running the project. If they're
not set, nothing changes.

---

## Option 1 — Groq (free API key, easiest, cloud)

1. Go to **https://console.groq.com** → sign up (free) → **API Keys** → create one (`gsk_...`).
2. Set the variables, then start the project.

**Windows (PowerShell):**
```powershell
$env:AEGIS_LLM_BASE_URL="https://api.groq.com/openai/v1"
$env:AEGIS_LLM_API_KEY="gsk_your_key_here"
$env:AEGIS_LLM_MODEL="llama-3.3-70b-versatile"
python scripts/run_local.py --no-install
```

**macOS / Linux:**
```bash
export AEGIS_LLM_BASE_URL="https://api.groq.com/openai/v1"
export AEGIS_LLM_API_KEY="gsk_your_key_here"
export AEGIS_LLM_MODEL="llama-3.3-70b-versatile"
python scripts/run_local.py --no-install
```
> If that model name is retired, pick any current chat model from the Groq
> console and put its id in `AEGIS_LLM_MODEL`.

---

## Option 2 — Ollama (fully free, local, no key, works offline)

1. Install Ollama from **https://ollama.com**.
2. Pull a small model: `ollama pull llama3.2`
3. Set the variables (no API key needed):
```bash
export AEGIS_LLM_BASE_URL="http://127.0.0.1:11434/v1"
export AEGIS_LLM_MODEL="llama3.2"
python scripts/run_local.py --no-install
```

---

## Docker
The same three variables are passed through `docker-compose.yml`. Put them in a
`.env` file next to `docker-compose.yml`, then `docker compose up --build`:
```
AEGIS_LLM_BASE_URL=https://api.groq.com/openai/v1
AEGIS_LLM_API_KEY=gsk_your_key_here
AEGIS_LLM_MODEL=llama-3.3-70b-versatile
```

---

## How to tell it's working
Run the loop, then look at the **Blue analyst brief** (in the console detection
card, or the `brief` field from `/api/v1/blue/detect/auto`). With the LLM on it
reads like a written sentence from the model; with it off it's the fixed
template. GRC regulation summaries (`/api/v1/grc/ingest/text`) are the other
place it shows.

## Where it's wired (for the oral defense)
Any failure (no key, no network, timeout, bad response) silently falls back to
deterministic text — the platform never breaks because of the LLM.
- `shared/aegis_shared/llm.py` — the one provider-agnostic client.
- `services/grc/app/rag.py` → `summarize_obligation()`
- `services/blue/app/triage.py` → `draft_brief()`
