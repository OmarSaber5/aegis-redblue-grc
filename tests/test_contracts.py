"""Shared contract tests. Run: PYTHONPATH=shared pytest tests/"""
import warnings; warnings.filterwarnings("ignore")
from aegis_shared.contracts import (NormalizedEvent, Finding, Severity,
                                     VerificationStatus, CONTRACT_VERSION)
from aegis_shared.sarif import findings_to_sarif


def test_contract_version_frozen():
    assert CONTRACT_VERSION == "1.0.0"


def test_ml_safe_strips_correlation_ground_truth():
    e = NormalizedEvent(source_vendor="windows", host_id="h",
                        exercise_run_id="RUN", attack_stage="exfil", mitre_hint="T1078")
    safe = e.ml_safe_dict()
    for leak in ("exercise_run_id", "attack_stage", "mitre_hint"):
        assert leak not in safe   # DEP-02 no-cheating rule


def test_sarif_excludes_unverified():
    verified = Finding(exercise_run_id="R", asset_id="A", title="XSS",
                       severity=Severity.HIGH, cwe_id="CWE-79",
                       verification_status=VerificationStatus.VERIFIED,
                       proof_summary="confirmed")
    hallucinated = Finding(exercise_run_id="R", asset_id="A", title="maybe",
                           severity=Severity.LOW,
                           verification_status=VerificationStatus.UNVERIFIED)
    sarif = findings_to_sarif([verified, hallucinated])
    assert len(sarif["runs"][0]["results"]) == 1  # only the verified one


def test_severity_cvss_floor_ordering():
    assert Severity.CRITICAL.cvss_floor > Severity.HIGH.cvss_floor > Severity.LOW.cvss_floor
