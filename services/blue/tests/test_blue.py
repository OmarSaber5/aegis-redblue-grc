"""CNC 411 Blue unit/API tests. Run: cd services/blue && PYTHONPATH=. pytest"""
import warnings; warnings.filterwarnings("ignore")
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.detect import detector, correlate
from app.normalize import normalize

MAL = {"auth_fail_burst": 14, "distinct_hosts": 9, "dns_entropy": 4.4,
       "offhours": 1, "priv_events": 3, "bytes_out_kb": 420}


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def test_confusion_matrix_realistic():
    ev = detector.evaluation
    cm = ev["confusion_matrix"]
    # a realistic detector has SOME error (perfectly separable = suspicious)
    assert cm["FP"] + cm["FN"] > 0
    assert 0.85 <= ev["f1"] <= 0.99
    assert cm["TP"] + cm["TN"] + cm["FP"] + cm["FN"] == ev["test_size"]


def test_every_prediction_has_xai_not_bare_score():
    out = detector.predict(MAL)
    assert "xai" in out and out["xai"]["contributing_features"]
    assert out["xai"]["summary"]  # evidence-backed, not just confidence


def test_dep02_correlation_tags_stripped_from_ml(client):
    r = client.post("/api/v1/blue/ingest",
                    json={"source": "windows", "raw": "EventID=4625 Account Name=a"},
                    headers={"X-Exercise-Run-ID": "R1", "X-Attack-Stage": "recon"}).json()
    assert "exercise_run_id" not in r["ml_safe_features"]
    assert "attack_stage" not in r["ml_safe_features"]


def test_normalizer_maps_vendors():
    assert normalize("windows", "EventID=4769 Account Name=svc").mitre_hint == "T1558.003"
    assert normalize("linux", "sudo: user root").action == "sudo_escalation"
    assert normalize("network", "srcip=1.2.3.4 arp anomaly").mitre_hint == "T1557.002"


def test_correlation_rules_fire():
    events = [{"action": "ssh_failure"} for _ in range(6)] + \
             [{"action": "", "mitre_hint": "T1558.003"}]
    rules = [h["rule"] for h in correlate(events)]
    assert "PASSWORD_SPRAY" in rules and "KERBEROASTING" in rules


def test_tier1_requires_human_approval(client, monkeypatch):
    d = client.post("/api/v1/blue/detect",
                    json={"asset_id": "AST-WEB-01", "features": MAL}).json()
    assert d["malicious"]
    assert d["containment"]["status"] == "pending_approval"
    assert d["containment"]["requires_human"] is True


def test_low_tier_autocontains(client):
    d = client.post("/api/v1/blue/detect",
                    json={"asset_id": "AST-LNX-01", "features": MAL}).json()
    assert d["containment"]["status"] == "contained"


def test_auto_feature_extraction_from_logs(client):
    # send attack-shaped raw logs; the system must compute features itself
    import app.main as m
    m.EVENTS.clear()
    attack = [
        ("network", "srcip=10.0.0.9 query=7f3k9q2x1a8b4c9z.tunnel.net bytes=430000"),
        ("linux", "Failed password for root rhost=10.0.0.9"),
        ("linux", "Failed password for admin rhost=10.0.0.10"),
        ("linux", "Failed password for svc rhost=10.0.0.11"),
        ("windows", "EventID=4769 Account Name=svc"),
        ("linux", "sudo: user root COMMAND=/bin/bash"),
    ]
    for src, raw in attack:
        client.post("/api/v1/blue/ingest", json={"source": src, "raw": raw})
    r = client.post("/api/v1/blue/detect/auto", json={"asset_id": "AST-LNX-01"}).json()
    f = r["features_used"]
    assert f["auth_fail_burst"] >= 3          # counted from the logs
    assert f["distinct_hosts"] >= 3           # distinct source IPs
    assert f["dns_entropy"] > 3.5             # high-entropy tunneling label
    assert f["bytes_out_kb"] > 100            # parsed exfil volume
    assert r["malicious"] is True


def test_auto_detect_requires_telemetry(client):
    import app.main as m
    m.EVENTS.clear()
    r = client.post("/api/v1/blue/detect/auto", json={"asset_id": "AST-LNX-01"})
    assert r.status_code == 400


def test_drift_uncertain_triggers_safe_fallback():
    # engineer a borderline vector near the 0.5 decision band
    border = {"auth_fail_burst": 5, "distinct_hosts": 4, "dns_entropy": 3.4,
              "offhours": 0, "priv_events": 1, "bytes_out_kb": 150}
    out = detector.predict(border)
    if out["uncertain"]:
        assert out["safe_fallback"] is True
