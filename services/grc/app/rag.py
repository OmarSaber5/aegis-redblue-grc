"""
M08 Standard-Neutral Regulatory RAG ingestion.

Parses an UNSEEN regulatory document (PDF or plain text) into structured
obligations with page/article citations, indexes them, and maps each obligation
against the pre-loaded frameworks using the explainable mapper (M09).

The retrieval + rationale here is deterministic (TF-IDF) so it is reproducible
and defensible. `summarize_obligation()` is the single, clearly-marked seam
where a hosted LLM would be plugged in (OQ-01): swap its body for an API call
and nothing else changes.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from aegis_shared.standards import CONTROLS

from .mapping import TfIdf, _classify
from .engines import _tokens

_CLAUSE_RE = re.compile(
    r"(?:^|\n)\s*((?:Article|Art\.?|Section|Sec\.?|Clause|Requirement|§)\s*[\w.\-]+)",
    re.IGNORECASE,
)


@dataclass
class Obligation:
    doc_id: str
    citation: str          # e.g. "Article 5" / "p.12"
    text: str
    page: int = 0
    mapped: list[dict] = field(default_factory=list)


def _split_clauses(text: str, doc_id: str, page: int = 0) -> list[Obligation]:
    """Split on clause markers; fall back to paragraph chunks."""
    out: list[Obligation] = []
    matches = list(_CLAUSE_RE.finditer(text))
    if matches:
        for i, m in enumerate(matches):
            start = m.start()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            body = text[start:end].strip()
            cite = m.group(1).strip()
            if len(body) > 25:
                out.append(Obligation(doc_id, cite, body, page))
    else:
        for i, para in enumerate(p.strip() for p in text.split("\n\n")):
            if len(para) > 40:
                out.append(Obligation(doc_id, f"p.{page or 1}#{i+1}", para, page))
    return out


def extract_pdf_obligations(pdf_path: str, doc_id: str) -> list[Obligation]:
    from pypdf import PdfReader
    reader = PdfReader(pdf_path)
    obligations: list[Obligation] = []
    for pnum, page in enumerate(reader.pages, start=1):
        txt = page.extract_text() or ""
        obligations.extend(_split_clauses(txt, doc_id, pnum))
    return obligations


def extract_text_obligations(text: str, doc_id: str) -> list[Obligation]:
    return _split_clauses(text, doc_id, page=1)


# index pre-loaded controls once for cross-mapping of unseen obligations
_KB = TfIdf({c.uid: f"{c.title} {c.text} {' '.join(c.tags)}" for c in CONTROLS})


def summarize_obligation(text: str) -> str:
    """
    LLM SEAM (OQ-01). If a real LLM is configured it writes a one-line summary;
    otherwise we fall back to a deterministic extractive summary (first sentence).
    Either way the mapping/risk math downstream stays deterministic.
    """
    from aegis_shared import llm
    out = llm.chat(
        "You are a compliance analyst. Summarize this regulatory obligation in "
        "one clear sentence. No preamble.", text, max_tokens=80)
    if out:
        return out[:240]
    first = re.split(r"(?<=[.!?])\s+", text.strip())[0]
    return first[:240]


def _infer_tags(text: str) -> set[str]:
    vocab = {
        "access-control": ["access", "authorization", "privilege", "authenticate"],
        "logging": ["log", "audit", "record"],
        "monitoring": ["monitor", "detect", "anomal"],
        "incident": ["incident", "breach", "respond"],
        "retention": ["retain", "retention", "store", "storage"],
        "erasure": ["eras", "delete", "deletion", "right to be forgotten"],
        "privacy": ["personal data", "privacy", "data subject", "consent"],
        "encryption": ["encrypt", "pseudonym", "cryptograph"],
        "vulnerability": ["vulnerab", "patch", "scan"],
        "notification": ["notify", "notification", "72"],
        "risk": ["risk", "assessment"],
    }
    low = text.lower()
    return {tag for tag, kws in vocab.items() if any(k in low for k in kws)}


def map_obligation(ob: Obligation, top_k: int = 3) -> list[dict]:
    """Map an unseen obligation to pre-loaded controls with rationale (M08+M09)."""
    ov = _KB.vec_for_text(ob.text)
    ob_tags = _infer_tags(ob.text)
    scored = []
    for c in CONTROLS:
        cos = TfIdf.cosine(ov, _KB.vecs[c.uid])
        shared = ob_tags & set(c.tags)
        rel = _classify(cos, shared)
        if rel == "FrameworkSpecific" and cos < 0.12:
            continue
        scored.append({
            "control": c.uid, "framework": c.framework, "title": c.title,
            "relationship": rel, "cosine": round(cos, 3),
            "shared_tags": sorted(shared),
            "rationale": (f"Unseen obligation '{ob.citation}' is **{rel}** to "
                          f"{c.uid}: cosine={cos:.2f}, shared concepts="
                          f"{sorted(shared) or ['none']}."),
        })
    scored.sort(key=lambda d: (d["cosine"], len(d["shared_tags"])), reverse=True)
    return scored[:top_k]
