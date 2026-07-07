#!/usr/bin/env python3
"""
tests/test_nmap_vuln.py - Unit tests for Nmap Vulnerability Scanner
Target: Local Execution (Subprocesses Mocked)
"""

import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

from red_audit.scanners.nmap_vuln import NmapVulnScanner

@pytest.fixture
def scanner():
    return NmapVulnScanner(config={"timing": "-T3"})

def test_parse_nmap_xml(scanner, tmp_path):
    """Verify XML stream parser correctly isolates VULNERABLE NSE script outputs."""
    xml_content = """<?xml version="1.0" encoding="UTF-8"?>
    <nmaprun>
        <host>
            <address addr="10.0.0.50" addrtype="ipv4"/>
            <ports>
                <port protocol="tcp" portid="445">
                    <script id="smb-vuln-ms17-010" output="State: VULNERABLE\nRisk factor: HIGH"/>
                </port>
                <port protocol="tcp" portid="80">
                    <script id="http-title" output="Just a normal web server"/>
                </port>
            </ports>
        </host>
    </nmaprun>
    """
    fake_xml = tmp_path / "fake_scan.xml"
    fake_xml.write_text(xml_content)

    findings = list(scanner._parse_nmap_xml(fake_xml))

    # Should only flag the 445 port, ignoring the benign port 80 output
    assert len(findings) == 1
    assert findings[0]["affected_object"] == "10.0.0.50:445"
    assert "smb-vuln-ms17-010" in findings[0]["title"]
    assert "State: VULNERABLE" in findings[0]["evidence"]

@patch('subprocess.run')
def test_execute_flow(mock_run, scanner):
    """Verify execute generates command array correctly and calls parser."""
    payload = {"targets": ["192.168.1.100"], "ports": [445, 3389]}

    # Mock the internal parser to return a dummy finding instead of reading temp files
    dummy_finding = {"title": "Test Vuln", "severity": "High"}

    with patch.object(scanner, '_parse_nmap_xml', return_value=[dummy_finding]):
        results = scanner.execute(payload)

        assert len(results) == 1
        assert results[0]["title"] == "Test Vuln"

        # Verify subprocess was called to execute Nmap
        mock_run.assert_called_once()
        cmd_args = mock_run.call_args[0][0]
        assert "nmap" in cmd_args
        assert "-p" in cmd_args
        assert "445,3389" in cmd_args
