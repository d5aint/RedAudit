#!/usr/bin/env python3
"""
tests/test_engine.py - Unit tests for Centralized Reporting Engine
Target: Local Execution (SQLite Database Mocked via tmp_path)
"""

import json
import sqlite3
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

from red_audit.reporting.engine import ReportEngine
from red_audit.reporting.finding import Finding

@pytest.fixture
def engine(tmp_path):
    """Provides a fresh ReportEngine with a temporary SQLite database."""
    db_file = tmp_path / "test_engagement.db"
    out_dir = tmp_path / "output"
    out_dir.mkdir()

    eng = ReportEngine(target_name="10.0.0.1", module_name="network", db_path=db_file, output_dir=out_dir)
    eng._init_db() # Explicitly initialize schema for testing
    return eng

def test_sanitize_strings(engine):
    """Verify removal of non-printable characters."""
    dirty_string = "Clean\x00Text\x0b"
    assert engine._sanitize(dirty_string) == "CleanText"
    assert engine._sanitize(123) == 123 # Should ignore non-strings

def test_generate_finding_hash(engine):
    """Verify deterministic SHA-256 hashing for deduplication."""
    f1 = Finding("Vuln A", "Desc", "High", "net", "10.0.0.1", "Cat")
    f2 = Finding("Vuln A", "Desc", "High", "net", "10.0.0.1", "Cat")
    f3 = Finding("Vuln B", "Desc", "High", "net", "10.0.0.1", "Cat")

    hash1 = engine._generate_finding_hash(f1)
    hash2 = engine._generate_finding_hash(f2)
    hash3 = engine._generate_finding_hash(f3)

    assert hash1 == hash2
    assert hash1 != hash3

# WHY: We strictly target send_c2_alert to match the updated engine.py imports.
@patch('red_audit.reporting.engine.send_c2_alert')
def test_add_finding_to_sqlite(mock_alert, engine):
    """Verify finding is written to SQLite and duplicates are ignored."""
    f = Finding("SQLi", "Desc", "Critical", "web", "10.0.0.1", "Cat")

    # First insert
    engine._add_finding(f)
    mock_alert.assert_called_once() # Should trigger alert for Critical

    # Second insert (Duplicate)
    engine._add_finding(f)

    # Verify DB only has 1 record
    with sqlite3.connect(engine.db_path) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM findings")
        count = cursor.fetchone()[0]

    assert count == 1

def test_load_previous_session(engine):
    """Verify memory cache reconstruction from SQLite disk."""
    f = Finding("XSS", "Desc", "Medium", "web", "10.0.0.1", "Cat")
    engine._add_finding(f)

    # Simulate an engine restart by wiping the memory arrays
    engine.findings = []
    engine.session_hashes = set()

    recovered = engine.load_previous_session()

    assert len(recovered) == 1
    assert recovered[0].title == "XSS"
    assert len(engine.session_hashes) == 1

def test_ingest_findings_preserves_raw_data_dict(engine):
    """
    Verify that raw_data dicts survive ingest_findings → DB → get_open_ports_from_db.
    Previously, _create_finding_object called str() on raw_data, turning the dict
    into a Python repr string that json.loads could not parse as a dict.
    """
    raw_findings = [
        {
            "title": "Open Port: 22/TCP",
            "description": "SSH open",
            "severity": "Info",
            "module": "network",
            "affected_object": "10.0.0.1",
            "raw_data": {"port": 22, "protocol": "TCP", "state": "open"},
        },
        {
            "title": "Open Port: 443/TCP",
            "description": "HTTPS open",
            "severity": "Info",
            "module": "network",
            "affected_object": "10.0.0.2",
            "raw_data": {"port": 443, "protocol": "TCP", "state": "open"},
        },
    ]

    with patch('red_audit.reporting.engine.send_c2_alert'):
        engine.ingest_findings(raw_findings, "network")

    ports = engine.get_open_ports_from_db()
    assert ports == [22, 443]

def test_get_open_ports_from_db(engine):
    """Verify that open ports are extracted from network-module findings."""
    with sqlite3.connect(engine.db_path) as conn:
        cursor = conn.cursor()
        cursor.executemany(
            "INSERT INTO findings (hash, timestamp, title, description, severity, module, category, affected_object, raw_data) VALUES (?,?,?,?,?,?,?,?,?)",
            [
                ("h1", "ts", "Open Port: 22/TCP",  "desc", "Info", "network", "Discovery", "10.0.0.1", json.dumps({"port": 22,  "protocol": "TCP", "state": "open"})),
                ("h2", "ts", "Open Port: 80/TCP",  "desc", "Info", "network", "Discovery", "10.0.0.2", json.dumps({"port": 80,  "protocol": "TCP", "state": "open"})),
                ("h3", "ts", "Open Port: 22/TCP",  "desc", "Info", "network", "Discovery", "10.0.0.2", json.dumps({"port": 22,  "protocol": "TCP", "state": "open"})),
                ("h4", "ts", "SQLi",               "desc", "High", "nmap_vuln","Vuln",     "10.0.0.1", json.dumps({"port": 443, "protocol": "TCP"})),
            ]
        )

    ports = engine.get_open_ports_from_db()

    assert ports == [22, 80]          # sorted, deduplicated, network-only
    assert 443 not in ports           # nmap_vuln findings excluded

def test_get_open_ports_from_db_no_db(tmp_path):
    """Verify graceful empty return when the database does not exist."""
    engine = ReportEngine(
        target_name="x", module_name="network",
        db_path=tmp_path / "nonexistent.db",
        output_dir=tmp_path
    )
    # Skip _init_db so the file is never created
    engine.db_path = tmp_path / "nonexistent.db"

    assert engine.get_open_ports_from_db() == []
