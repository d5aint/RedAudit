#!/usr/bin/env python3
"""
tests/test_vulnrich.py - Unit tests for CISA Vulnrichment CVE lookup and engine enrichment
Target: Local Execution (filesystem mocked via tmp_path)
"""

import json
import pytest
from pathlib import Path
from unittest.mock import patch

from red_audit.utils.vulnrich import VulnrichDB, create_vulnrich_db, escalate_severity
from red_audit.reporting.engine import ReportEngine
from red_audit.reporting.finding import Finding


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _write_cve(db_root: Path, cve_id: str, payload: dict) -> None:
    """Helper — creates the year/prefix/CVE-*.json file structure."""
    _, year, num = cve_id.upper().split("-")
    prefix = str(int(num) // 1000) + "xxx"
    cve_dir = db_root / year / prefix
    cve_dir.mkdir(parents=True, exist_ok=True)
    (cve_dir / f"{cve_id.upper()}.json").write_text(json.dumps(payload))


@pytest.fixture
def db_root(tmp_path):
    """Empty but valid vulnrichment directory."""
    return tmp_path / "vulnrichment"


@pytest.fixture
def db(db_root):
    """VulnrichDB pointed at a real (empty) temp directory."""
    db_root.mkdir()
    return VulnrichDB(db_path=str(db_root))


@pytest.fixture
def engine(tmp_path):
    db_file = tmp_path / "test.db"
    out_dir = tmp_path / "output"
    out_dir.mkdir()
    eng = ReportEngine(target_name="10.0.0.1", module_name="nmap_vuln",
                       db_path=db_file, output_dir=out_dir)
    eng._init_db()
    return eng


def _finding(title="Open Port", severity="Info", evidence=None):
    return Finding(
        title=title, description="Test finding", severity=severity,
        module="nmap_vuln", affected_object="10.0.0.1", category="Vulnerability",
        evidence=evidence,
    )


# ---------------------------------------------------------------------------
# escalate_severity
# ---------------------------------------------------------------------------

def test_escalate_severity_upgrades():
    assert escalate_severity("Low", "Critical") == "Critical"
    assert escalate_severity("Info", "High") == "High"
    assert escalate_severity("Medium", "High") == "High"

def test_escalate_severity_no_downgrade():
    assert escalate_severity("Critical", "Low") == "Critical"
    assert escalate_severity("High", "Medium") == "High"

def test_escalate_severity_equal():
    assert escalate_severity("High", "High") == "High"

def test_escalate_severity_unknown_graceful():
    assert escalate_severity("High", "Unknown") == "High"


# ---------------------------------------------------------------------------
# VulnrichDB — availability
# ---------------------------------------------------------------------------

def test_db_unavailable_when_path_missing(tmp_path):
    vdb = VulnrichDB(db_path=str(tmp_path / "nonexistent"))
    assert vdb.available is False
    assert vdb.lookup("CVE-2024-1234") is None

def test_db_available_when_path_exists(db):
    assert db.available is True


# ---------------------------------------------------------------------------
# VulnrichDB — path construction
# ---------------------------------------------------------------------------

def test_cve_path_large_number(db, db_root):
    p = db._cve_path("2024", "25522")
    assert p == db_root / "2024" / "25xxx" / "CVE-2024-25522.json"

def test_cve_path_small_number(db, db_root):
    # WHY: CVE regex captures leading zeros ("0144" not "144") so _cve_path
    #      must be tested with the zero-padded form that lookup() actually passes.
    p = db._cve_path("2017", "0144")
    assert p == db_root / "2017" / "0xxx" / "CVE-2017-0144.json"

def test_cve_path_four_digit(db, db_root):
    p = db._cve_path("2023", "1234")
    assert p == db_root / "2023" / "1xxx" / "CVE-2023-1234.json"


# ---------------------------------------------------------------------------
# VulnrichDB — extract_cve_ids
# ---------------------------------------------------------------------------

def test_extract_cve_ids_single(db):
    assert db.extract_cve_ids("Exploit for CVE-2017-0144 found") == ["CVE-2017-0144"]

def test_extract_cve_ids_multiple(db):
    ids = db.extract_cve_ids("CVE-2021-44228 and cve-2017-5638 are both bad")
    assert ids == ["CVE-2021-44228", "CVE-2017-5638"]

def test_extract_cve_ids_none(db):
    assert db.extract_cve_ids("No CVE IDs here") == []

def test_extract_cve_ids_empty_string(db):
    assert db.extract_cve_ids("") == []

def test_extract_cve_ids_none_input(db):
    assert db.extract_cve_ids(None) == []


# ---------------------------------------------------------------------------
# VulnrichDB — lookup
# ---------------------------------------------------------------------------

def test_lookup_not_found(db):
    assert db.lookup("CVE-2099-9999") is None

def test_lookup_invalid_format(db):
    assert db.lookup("NOT-A-CVE") is None

def test_lookup_kev_flag(db, db_root):
    payload = {
        "containers": {
            "adp": [{"tags": ["exploited"], "metrics": [], "problemTypes": []}]
        }
    }
    _write_cve(db_root, "CVE-2017-0144", payload)
    result = db.lookup("CVE-2017-0144")
    assert result is not None
    assert result["kev"] is True

def test_lookup_no_kev(db, db_root):
    payload = {
        "containers": {
            "adp": [{"tags": [], "metrics": [], "problemTypes": []}]
        }
    }
    _write_cve(db_root, "CVE-2024-1111", payload)
    result = db.lookup("CVE-2024-1111")
    assert result["kev"] is False

def test_lookup_cvss_v31(db, db_root):
    payload = {
        "containers": {
            "adp": [{
                "tags": [],
                "metrics": [{"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}],
                "problemTypes": []
            }]
        }
    }
    _write_cve(db_root, "CVE-2021-1001", payload)
    result = db.lookup("CVE-2021-1001")
    assert result["cvss_score"] == 9.8
    assert result["cvss_severity"] == "Critical"

def test_lookup_ssvc_active_exploitation(db, db_root):
    payload = {
        "containers": {
            "adp": [{
                "tags": [],
                "metrics": [{
                    "other": {
                        "type": "ssvc",
                        "content": {
                            "options": [
                                {"Exploitation": "active"},
                                {"Automatable": "yes"},
                            ]
                        }
                    }
                }],
                "problemTypes": []
            }]
        }
    }
    _write_cve(db_root, "CVE-2023-5001", payload)
    result = db.lookup("CVE-2023-5001")
    assert result["exploitation"] == "active"
    assert result["automatable"] == "yes"

def test_lookup_ssvc_poc(db, db_root):
    payload = {
        "containers": {
            "adp": [{
                "tags": [],
                "metrics": [{
                    "other": {
                        "type": "ssvc",
                        "content": {"options": [{"Exploitation": "poc"}]}
                    }
                }],
                "problemTypes": []
            }]
        }
    }
    _write_cve(db_root, "CVE-2023-5002", payload)
    result = db.lookup("CVE-2023-5002")
    assert result["exploitation"] == "poc"

def test_lookup_cwe(db, db_root):
    payload = {
        "containers": {
            "adp": [{
                "tags": [],
                "metrics": [],
                "problemTypes": [
                    {"descriptions": [{"type": "CWE", "cweId": "CWE-78"}]}
                ]
            }]
        }
    }
    _write_cve(db_root, "CVE-2023-5003", payload)
    result = db.lookup("CVE-2023-5003")
    assert "CWE-78" in result["cwe"]

def test_lookup_is_case_insensitive(db, db_root):
    payload = {"containers": {"adp": [{"tags": ["exploited"], "metrics": [], "problemTypes": []}]}}
    _write_cve(db_root, "CVE-2022-9999", payload)
    assert db.lookup("cve-2022-9999")["kev"] is True

def test_lookup_caches_result(db, db_root):
    payload = {"containers": {"adp": [{"tags": [], "metrics": [], "problemTypes": []}]}}
    _write_cve(db_root, "CVE-2024-2222", payload)
    r1 = db.lookup("CVE-2024-2222")
    r2 = db.lookup("CVE-2024-2222")
    assert r1 is r2  # exact same object from cache

def test_lookup_caches_miss(db):
    db.lookup("CVE-2099-0001")
    db.lookup("CVE-2099-0001")
    assert "CVE-2099-0001" in db._cache
    assert db._cache["CVE-2099-0001"] is None


# ---------------------------------------------------------------------------
# engine.enrich_with_vulnrich
# ---------------------------------------------------------------------------

def test_enrich_db_unavailable_returns_zero(engine, tmp_path):
    vdb = VulnrichDB(db_path=str(tmp_path / "missing"))
    f = _finding(title="http-vuln-cve2017-0144")
    engine.findings = [f]
    assert engine.enrich_with_vulnrich(vdb) == 0

def test_enrich_no_cve_ids_returns_zero(engine, db):
    f = _finding(title="Open SSH Port")
    engine.findings = [f]
    assert engine.enrich_with_vulnrich(db) == 0
    assert f.severity == "Info"

def test_enrich_kev_escalates_to_critical(engine, db, db_root):
    payload = {"containers": {"adp": [{"tags": ["exploited"], "metrics": [], "problemTypes": []}]}}
    _write_cve(db_root, "CVE-2017-0144", payload)

    f = _finding(title="Confirmed Vulnerability: CVE-2017-0144 (http-vuln-cve2017-0144)", severity="Low")
    engine.findings = [f]

    with patch('red_audit.reporting.engine.send_c2_alert'):
        count = engine.enrich_with_vulnrich(db)

    assert count == 1
    assert f.severity == "Critical"
    assert "KEV" in f.evidence

def test_enrich_active_exploitation_escalates_to_critical(engine, db, db_root):
    payload = {
        "containers": {"adp": [{
            "tags": [],
            "metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "active"}]}}}],
            "problemTypes": []
        }]}
    }
    _write_cve(db_root, "CVE-2021-9999", payload)

    f = _finding(title="CVE-2021-9999 RCE", severity="Medium")
    engine.findings = [f]

    with patch('red_audit.reporting.engine.send_c2_alert'):
        engine.enrich_with_vulnrich(db)

    assert f.severity == "Critical"

def test_enrich_poc_escalates_to_high(engine, db, db_root):
    payload = {
        "containers": {"adp": [{
            "tags": [],
            "metrics": [{"other": {"type": "ssvc", "content": {"options": [{"Exploitation": "poc"}]}}}],
            "problemTypes": []
        }]}
    }
    _write_cve(db_root, "CVE-2022-1234", payload)

    f = _finding(title="CVE-2022-1234 issue", severity="Low")
    engine.findings = [f]

    engine.enrich_with_vulnrich(db)
    assert f.severity == "High"

def test_enrich_never_downgrades(engine, db, db_root):
    payload = {
        "containers": {"adp": [{
            "tags": [],
            "metrics": [{"cvssV3_1": {"baseScore": 3.1, "baseSeverity": "LOW"}}],
            "problemTypes": []
        }]}
    }
    _write_cve(db_root, "CVE-2024-5555", payload)

    f = _finding(title="CVE-2024-5555", severity="Critical")
    engine.findings = [f]

    with patch('red_audit.reporting.engine.send_c2_alert'):
        engine.enrich_with_vulnrich(db)

    assert f.severity == "Critical"

def test_enrich_appends_evidence_block(engine, db, db_root):
    payload = {
        "containers": {"adp": [{
            "tags": [],
            "metrics": [{"cvssV3_1": {"baseScore": 7.5, "baseSeverity": "HIGH"}}],
            "problemTypes": [{"descriptions": [{"type": "CWE", "cweId": "CWE-89"}]}]
        }]}
    }
    _write_cve(db_root, "CVE-2023-8888", payload)

    f = _finding(title="CVE-2023-8888 SQLi", severity="Info", evidence="Original evidence")
    engine.findings = [f]

    engine.enrich_with_vulnrich(db)

    assert "Vulnrichment" in f.evidence
    assert "CVSS 7.5" in f.evidence
    assert "CWE-89" in f.evidence
    assert "Original evidence" in f.evidence

def test_enrich_cve_in_description_detected(engine, db, db_root):
    payload = {"containers": {"adp": [{"tags": ["exploited"], "metrics": [], "problemTypes": []}]}}
    _write_cve(db_root, "CVE-2020-0601", payload)

    f = Finding(
        title="Windows CryptoAPI Spoofing",
        description="This maps to CVE-2020-0601 (CurveBall).",
        severity="High", module="nmap_vuln",
        affected_object="10.0.0.1", category="Vulnerability"
    )
    engine.findings = [f]

    with patch('red_audit.reporting.engine.send_c2_alert'):
        count = engine.enrich_with_vulnrich(db)

    assert count == 1
    assert f.severity == "Critical"
