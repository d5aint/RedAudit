#!/usr/bin/env python3
"""
tests/test_main.py - Unit tests for the Core CLI Orchestrator
Target: Local Execution (Isolated via Mocking)
"""

import sys
import os
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

# WHY: We import the specific helper functions and the main loop.
# If your scanners/ directory is empty right now, this might throw a ModuleNotFoundError.
# You will need placeholder files (like network.py) in the scanners folder for main.py to import properly.
from red_audit.main import (
    _resolve_target_name,
    _live_ip_generator,
    _get_credential,
    main
)

# ==========================================
# TEST FIXTURES
# ==========================================
@pytest.fixture
def mock_env():
    """
    Mocks the OS environment and hardware dependencies to ensure
    safe, non-destructive test execution.
    """
    # WHY: Using Python 3.10+ parenthesized context managers removes
    # the need for fragile backslash line continuations.
    with (
        patch('os.geteuid', return_value=0),
        patch('red_audit.main.setup_logger'),
        patch('red_audit.main.flush_logs'),
        patch('red_audit.main.subprocess.run') as mock_subprocess,
        patch('red_audit.registry.EngagementRegistry.ensure_directories')
    ):

        # We don't want the tests actually running chown/chmod
        mock_subprocess.return_value = MagicMock(returncode=0)
        yield

@pytest.fixture
def mock_engines():
    """
    Mocks the Reporting and AI engines to prevent database writes and LLM network calls.
    """
    with (
        patch('red_audit.main.ReportEngine') as mock_report,
        patch('red_audit.main.DataMiner') as mock_miner,
        patch('red_audit.main.IntelligenceEngine') as mock_ai
    ):

        # Setup the AI to return a safe dummy response
        ai_instance = mock_ai.return_value
        ai_instance.execute.return_value = {"status": "completed", "summary": "Mocked AI Summary"}

        # Setup ReportEngine to return empty findings so it doesn't crash the finalizer
        report_instance = mock_report.return_value
        report_instance.get_findings.return_value = []

        yield {
            "report": mock_report,
            "miner": mock_miner,
            "ai": mock_ai
        }

# ==========================================
# UNIT TESTS: HELPER FUNCTIONS
# ==========================================
def test_resolve_target_name():
    """Verify that file paths and IPs are sanitized for safe output filenames."""
    # Mocking argparse namespace
    class Args:
        def __init__(self, target=None, interface=None, url=None):
            self.target = target
            self.interface = interface
            self.url = url

    # Test IP
    assert _resolve_target_name(Args(target="192.168.1.1")) == "192_168_1_1"

    # Test CIDR
    assert _resolve_target_name(Args(target="10.0.0.0/24")) == "10_0_0_0_24"

    # Test fallback to interface
    assert _resolve_target_name(Args(interface="eth0")) == "eth0"

    # Test default
    assert _resolve_target_name(Args()) == "general"

def test_live_ip_generator():
    """Verify the generator correctly extracts IP addresses from finding dictionaries."""
    mock_findings = [
        {"affected_object": "192.168.1.10"},
        {"affected_object": None},          # Should be skipped
        {"other_key": "192.168.1.11"},      # Should be skipped
        {"affected_object": "10.0.0.5"}
    ]

    # WHY: Using a generator saves RAM on the Pi 5. We evaluate it to a list to test it.
    ips = list(_live_ip_generator(mock_findings))
    assert len(ips) == 2
    assert "192.168.1.10" in ips
    assert "10.0.0.5" in ips

def test_get_credential():
    """Verify credential fallback logic prioritizes CLI over Registry."""
    assert _get_credential(cli_value="cli_pass", registry_key="reg_pass") == "cli_pass"
    assert _get_credential(cli_value="", registry_key="reg_pass") == "reg_pass"
    assert _get_credential(cli_value="", registry_key="") == ""

# ==========================================
# INTEGRATION TESTS: ORCHESTRATOR ROUTING
# ==========================================
@patch('os.geteuid', return_value=1000)
def test_main_aborts_if_not_root(mock_euid, capsys):
    """Verify the script halts immediately if not run with sudo."""
    # WHY: Running packet-level network scans without root will cause fatal crashes.
    with pytest.raises(SystemExit) as excinfo:
        main()

    assert excinfo.value.code == 1
    captured = capsys.readouterr()
    assert "must be run as root" in captured.out

def test_main_network_routing(mock_env, mock_engines):
    """
    Verify that calling the 'network' module successfully routes the command,
    instantiates the scanner, and completes the finalization block.
    """
    # Simulate: `python main.py network -t 192.168.1.0/24`
    test_args = ["main.py", "network", "-t", "192.168.1.0/24"]

    with (
        patch('sys.argv', test_args),
        patch('red_audit.main.network.NetworkScanner') as mock_scanner,
        patch('red_audit.main.parse_targets') as mock_parse
    ):

        # WHY: We strictly mock the return of parse_targets to return exactly 254 IPs.
        # This guarantees the math of 254 / 14 = 19 chunks remains perfectly stable.
        mock_parse.return_value = [f"192.168.1.{i}" for i in range(1, 255)]

        # Setup the mock scanner to return a dummy result
        instance = mock_scanner.return_value
        instance.execute.return_value = [{"affected_object": "192.168.1.50"}]

        # Ensure the finalization block runs by returning non-empty findings
        report_engine = mock_engines["report"].return_value
        report_engine.get_findings.return_value = [MagicMock()]

        # Run the main loop
        main()

        # Assertions
        mock_scanner.assert_called_once()

        # WHY: 254 IPs chunked by 14 equals 19 loop executions.
        assert instance.execute.call_count == 19

        # Verify the Report Engine finalization block ran
        report_engine.ingest_findings.assert_called()
        report_engine.generate_intelligence_report.assert_called_once()

def test_main_nmap_auto_uses_discovered_ports(mock_env, mock_engines):
    """
    Verify that '-t auto' with no -p reads DB-discovered ports from the prior
    network scan — the intended workflow for chaining network → nmap.
    """
    test_args = ["main.py", "nmap", "-t", "auto"]

    with (
        patch('sys.argv', test_args),
        patch('red_audit.main.nmap_vuln.execute') as mock_nmap_execute,
        patch('red_audit.main.parse_targets', return_value=["192.168.1.1"]),
        patch('red_audit.main._resolve_auto_targets', return_value=["192.168.1.1"]),
    ):
        mock_nmap_execute.return_value = []
        report_engine = mock_engines["report"].return_value
        report_engine.get_open_ports_from_db.return_value = [22, 80]

        main()

        mock_nmap_execute.assert_called_once()
        call_dict = mock_nmap_execute.call_args[0][0]
        assert call_dict["ports"] == [22, 80]

def test_main_nmap_cidr_ignores_db_ports(mock_env, mock_engines):
    """
    Verify that a direct CIDR target with no -p uses ports=None (broad top-ports
    scan) even when the DB has ports from a prior scan. DB ports are only used
    with '-t auto' to avoid silently narrowing an explicit fresh scan.
    """
    test_args = ["main.py", "nmap", "-t", "192.168.1.0/24"]

    with (
        patch('sys.argv', test_args),
        patch('red_audit.main.nmap_vuln.execute') as mock_nmap_execute,
        patch('red_audit.main.parse_targets', return_value=["192.168.1.1"]),
    ):
        mock_nmap_execute.return_value = []
        report_engine = mock_engines["report"].return_value
        report_engine.get_open_ports_from_db.return_value = [22, 80]

        main()

        mock_nmap_execute.assert_called_once()
        call_dict = mock_nmap_execute.call_args[0][0]
        assert call_dict["ports"] is None
        report_engine.get_open_ports_from_db.assert_not_called()

def test_main_nmap_fallback_no_ports(mock_env, mock_engines):
    """
    Verify that a direct IP target with no -p and an empty DB gets ports=None,
    falling through to nmap's top-ports behavior.
    """
    test_args = ["main.py", "nmap", "-t", "192.168.1.1"]

    with (
        patch('sys.argv', test_args),
        patch('red_audit.main.nmap_vuln.execute') as mock_nmap_execute,
        patch('red_audit.main.parse_targets', return_value=["192.168.1.1"]),
    ):
        mock_nmap_execute.return_value = []
        report_engine = mock_engines["report"].return_value
        report_engine.get_open_ports_from_db.return_value = []

        main()

        mock_nmap_execute.assert_called_once()
        call_dict = mock_nmap_execute.call_args[0][0]
        assert call_dict["ports"] is None


def test_main_nmap_explicit_ports_take_priority(mock_env, mock_engines):
    """
    Verify that explicit CLI -p ports win over DB-discovered ports,
    and that get_open_ports_from_db is never consulted in that case.
    """
    test_args = ["main.py", "nmap", "-t", "192.168.1.1", "-p", "22,443"]

    with (
        patch('sys.argv', test_args),
        patch('red_audit.main.nmap_vuln.execute') as mock_nmap_execute,
        patch('red_audit.main.parse_targets', return_value=["192.168.1.1"]),
    ):
        mock_nmap_execute.return_value = []
        report_engine = mock_engines["report"].return_value
        report_engine.get_open_ports_from_db.return_value = [80]  # should be ignored

        main()

        mock_nmap_execute.assert_called_once()
        call_dict = mock_nmap_execute.call_args[0][0]
        assert call_dict["ports"] == [22, 443]
        report_engine.get_open_ports_from_db.assert_not_called()
