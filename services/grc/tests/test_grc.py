"""CNC 419 GRC unit/API tests. Run: cd services/grc && PYTHONPATH=. pytest"""
import warnings; warnings.filterwarnings("ignore")
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app import engines


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_isrm_methods_all_bounded():
    for m in engines.SUPPORTED_ISRM:
        r = engines.isrm_score(m, likelihood=5, impact=5, exposure=1.0)
        assert 0 <= r["score"] <= 100
        assert r["band"] in ("very_low", "low", "medium", "high", "critical")


def test_isrm_unknown_method_rejected():
    with pytest.raises(ValueError):
        engines.isrm_score("astrology", likelihood=3, impact=3)


def test_knapsack_respects_budget_and_beats_or_ties_greedy(client):
    r = client.post("/api/v1/grc/optimize", json={"budget": 90}).json()
    assert r["optimal"]["total_cost"] <= 90
    assert r["optimal_beats_greedy_by"] >= 0  # exact DP never worse than greedy


def test_bia_invariant_enforced():
    ok = engines.validate_bia(rto_min=30, wrt_min=20, mtd_min=60, rpo_min=15)
    assert ok["valid"] and ok["timeline_ok"]
    bad = engines.validate_bia(rto_min=50, wrt_min=40, mtd_min=60, rpo_min=15)
    assert not bad["valid"]
    neg = engines.validate_bia(rto_min=-1, wrt_min=10, mtd_min=60, rpo_min=5)
    assert not neg["valid"] and neg["errors"]


def test_mapping_is_explainable(client):
    r = client.get("/api/v1/grc/map",
                   params={"source": "GDPR:Art.32", "target_framework": "PDPL"}).json()
    top = r["mappings"][0]
    assert top["relationship"] in ("Equivalent", "Overlapping", "PartiallyOverlapping")
    assert top["rationale"] and "cosine" in top["rationale"]  # never similarity-only claim


def test_conflict_detection_surfaces_retention_vs_erasure(client):
    r = client.get("/api/v1/grc/conflicts").json()
    assert r["conflict_count"] >= 1
    assert all(c["resolution"] == "ESCALATE_TO_HUMAN_LEGAL_REVIEW" for c in r["conflicts"])


def test_ciso_signoff_gate(client):
    req = client.post("/api/v1/grc/signoff/request",
                      json={"risk_id": "RISK-AST-WEB-01", "decision": "accept",
                            "rationale": "residual acceptable", "approver_role": "CISO"}).json()
    assert req["state"] == "PENDING_CISO_APPROVAL"
    sid = req["signoff_id"]
    # a non-CISO role must be refused
    bad = client.post(f"/api/v1/grc/signoff/{sid}/approve",
                      params={"approver_role": "intern", "approver": "x"})
    assert bad.status_code == 403
    good = client.post(f"/api/v1/grc/signoff/{sid}/approve",
                       params={"approver_role": "CISO", "approver": "jane"}).json()
    assert good["state"] == "APPROVED"


def test_findings_webhook_elevates_inherent_risk(client):
    before = next(x for x in client.get("/api/v1/grc/risks").json()["risks"]
                  if x["asset_id"] == "AST-API-01")["inherent_score"]
    client.post("/api/v1/findings", headers={"X-Exercise-Run-ID": "T"},
                json={"finding_id": "FND-test1", "exercise_run_id": "T",
                      "asset_id": "AST-API-01", "title": "x", "severity": "high",
                      "verification_status": "verified", "proof_summary": "p"})
    after = next(x for x in client.get("/api/v1/grc/risks").json()["risks"]
                 if x["asset_id"] == "AST-API-01")["inherent_score"]
    assert after > before


def test_unverified_finding_rejected_at_boundary(client):
    r = client.post("/api/v1/findings",
                    json={"finding_id": "FND-bad", "exercise_run_id": "T",
                          "asset_id": "AST-API-01", "title": "x", "severity": "low",
                          "verification_status": "unverified", "proof_summary": ""})
    assert r.status_code == 422


def test_rag_text_ingestion_maps_obligations(client):
    text = ("Article 5 The controller shall erase personal data upon request "
            "without undue delay.\n\nArticle 6 Access to systems shall be "
            "restricted to authorized users.")
    r = client.post("/api/v1/grc/ingest/text", json={"text": text}).json()
    assert r["obligation_count"] >= 2
    assert any(o["mapped"] for o in r["obligations"])
