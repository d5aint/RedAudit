#!/usr/bin/env python3
"""
tests/test_nuclei_scan.py - Unit tests for Nuclei Vulnerability Scanner
Target: Local Execution (Subprocesses and Tempfiles Mocked)
"""

import pytest
from unittest.mock import MagicMock, patch, mock_open
from pathlib import Path
import json
import subprocess
from typing import Dict, Any

from red_audit.scanners.nuclei_scan import NucleiScanner

@pytest.fixture
def default_config() -> Dict[str, Any]:
    """Provides a standard configuration for testing."""
    return {
        "rate_limit": 100,
        "bulk_size": 20,
        "concurrency": 4,
        "severity": "critical,high",
        "nuclei_binary": "/usr/bin/nuclei"
    }

@pytest.fixture
def scanner(default_config):
    """Provides an instance of NucleiScanner with default config."""
    return NucleiScanner(config=default_config)

class TestNucleiScanner:

    def test_initialization(self, default_config):
        """Verify that configuration is correctly mapped to class attributes."""
        scanner = NucleiScanner(config=default_config)
        assert scanner.rate_limit == 100
        assert scanner.bulk_size == 20
        assert scanner.template_concurrency == 4
        assert "critical,high" in scanner.severities

    def test_parse_nuclei_json_success(self, scanner):
        """Verify that valid JSONL output is correctly parsed into findings."""
        mock_data = {
            "info": {
                "name": "Test Vulnerability",
                "severity": "high",
                "description": "A test description.",
                "remediation": "Patch it."
            },
            "template-id": "T123",
            "host": "example.com",
            "matched-at": "example.com:80",
            "extracted-results": ["data_point_1"],
            "curl-command": "curl http://example.com"
        }
        mock_content = json.dumps(mock_data) + "\n"

        with patch("builtins.open", mock_open(read_data=mock_content)):
            with patch("pathlib.Path.exists", return_value=True):
                findings = list(scanner._parse_nuclei_json(Path("fake_path.json")))

        assert len(findings) == 1
        assert findings[0]["title"] == "Nuclei: Test Vulnerability"
        assert findings[0]["severity"] == "High"
        assert "data_point_1" in findings[0]["evidence"]

    def test_parse_nuclei_json_empty(self, scanner):
        """Verify that an empty file returns no results."""
        with patch("builtins.open", mock_open(read_data="")):
            findings = list(scanner._parse_nuclei_json(Path("fake_path.json")))
            assert len(findings) == 0

    def test_execute_no_targets(self, scanner):
        """Verify that the scan returns early if no targets are provided."""
        payload = {"targets": []}
        results = scanner.execute(payload)
        assert results == []

    @patch("subprocess.run")
    def test_execute_success(self, mock_run, scanner):
        """Verify execute calls Nuclei with the correct command flags."""
        mock_run.return_value = MagicMock(returncode=0)
        dummy_finding = {"title": "Nuclei: Mock CVE", "severity": "High"}

        with patch.object(scanner, '_parse_nuclei_json', return_value=[dummy_finding]), \
             patch("red_audit.scanners.nuclei_scan.tempfile.NamedTemporaryFile") as mock_tf:

            mock_tf.return_value.__enter__.return_value.name = "/tmp/fake"

            results = scanner.execute({"targets": ["http://test.com"], "tags": "rce"})

        assert results == [dummy_finding]
        mock_run.assert_called_once()
        cmd_args = mock_run.call_args[0][0]

        assert any("nuclei" in arg for arg in cmd_args), (
            f"Expected 'nuclei' to appear in one of the command args, got: {cmd_args}"
        )
        assert "-tags" in cmd_args
        assert "rce" in cmd_args

    @patch("subprocess.run")
    def test_execute_binary_not_found(self, mock_run, scanner):
        """Verify that a missing Nuclei binary doesn't crash the script."""
        mock_run.side_effect = FileNotFoundError("[Errno 2] No such file or directory: 'nuclei'")
        payload = {"targets": ["http://test.com"]}

        with patch("red_audit.scanners.nuclei_scan.tempfile.NamedTemporaryFile"), \
             patch("pathlib.Path.exists", return_value=True), \
             patch("pathlib.Path.unlink"):

            results = scanner.execute(payload)
            assert results == []
