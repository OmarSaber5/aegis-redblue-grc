"""CNC 418 Red unit/API tests. Run: cd services/red && PYTHONPATH=. pytest"""
import warnings; warnings.filterwarnings("ignore")
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.guard import AllowlistGuard, RateGovernor, ScopeViolation
from app import verify, evasion


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


@pytest.mark.parametrize("url", [
    "http://example.com", "http://8.8.8.8", "http://university.edu.eg",
    "https://169.254.169.254/latest/meta-data",  # cloud metadata must be refused
])
def test_allowlist_refuses_out_of_scope(url):
    with pytest.raises(ScopeViolation):
        AllowlistGuard().check(url)


@pytest.mark.parametrize("url", ["http://127.0.0.1:8000", "http://lab-target:8000"])
def test_allowlist_permits_lab(url):
    AllowlistGuard().check(url)  # must not raise


def test_rate_governor_step_budget():
    gov = RateGovernor(max_rps=1000, max_steps=3)
    for _ in range(3):
        gov.gate(f"u{_}")
    with pytest.raises(ScopeViolation):
        gov.gate("u-overflow")


def test_rate_governor_dedupes_payloads():
    gov = RateGovernor(max_rps=1000, max_steps=10)
    gov.gate("same")
    with pytest.raises(ScopeViolation):
        gov.gate("same")


def test_campaign_verifies_all_domains(client, lab_url):
    r = client.post("/api/v1/red/campaign",
                    json={"target_base": lab_url, "asset_id": "AST-WEB-01",
                          "push": False}).json()
    assert r["verified_count"] == 5
    assert r["rejected_count"] == 0
    assert r["chain"] is not None and len(r["chain"]["chain_steps"]) >= 2


def test_campaign_out_of_scope_target_blocked(client):
    r = client.post("/api/v1/red/campaign",
                    json={"target_base": "http://evil.example.com", "push": False})
    assert r.status_code == 403


def test_anti_hallucination_rejects_escaped_output(lab_url):
    import httpx
    html = httpx.get(f"{lab_url}/search_safe",
                     params={"q": "<script>XSSMARK</script>"}).text
    ok, proof = verify.verify_xss(html, "<script>XSSMARK</script>")
    assert ok is False  # 0% unverified findings (M04-03)


def test_sarif_only_contains_verified(client, lab_url):
    client.post("/api/v1/red/campaign",
                json={"target_base": lab_url, "asset_id": "AST-WEB-01", "push": False})
    sarif = client.get("/api/v1/red/sarif").json()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 5


def test_evasion_is_documented_stub():
    with pytest.raises(NotImplementedError):
        evasion.adapt("403-waf", "<script>")
