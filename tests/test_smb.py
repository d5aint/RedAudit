#!/usr/bin/env python3
"""
tests/test_smb.py - Unit tests for NetExecRunner parsing and SMBScanner hybrid flow.
Target: Local execution (subprocess and SMBConnection mocked).
"""

import os
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, call, mock_open, patch

import pytest

from red_audit.scanners.smb import NetExecRunner, SMBScanner, _strip_prefix


# ---------------------------------------------------------------------------
# Helpers — nxc output fixtures
# ---------------------------------------------------------------------------

TARGET = "192.168.1.100"
PORT   = "445"
HOST   = "WINBOX"
PREFIX = f"SMB  {TARGET}  {PORT}  {HOST}  "


def _line(content: str) -> str:
    return PREFIX + content


NXC_HOST_INFO = "\n".join([
    _line(f"[*] Windows 10.0 Build 19041 x64 (name:{HOST})(domain:CORP)(signing:False)(SMBv1:True)"),
])

NXC_AUTH_SUCCESS = "\n".join([
    _line("[+] CORP\\admin:Password123!"),
])

NXC_AUTH_ADMIN = "\n".join([
    _line("[+] CORP\\admin:Password123! (Pwn3d!)"),
])

NXC_AUTH_FAIL = "\n".join([
    _line("[-] CORP\\admin:wrongpass STATUS_LOGON_FAILURE"),
])

NXC_SHARES = "\n".join([
    _line("[*] Enumerated shares"),
    _line("Share           Permissions     Remark"),
    _line("-----           -------         ------"),
    _line("C$              READ,WRITE      Default share"),
    _line("IPC$                            Remote IPC"),
    _line("Data            READ"),
    _line("Backup          "),
])

NXC_SESSIONS = "\n".join([
    _line("[*] Enumerated sessions"),
    _line("john"),
    _line("jane"),
])

NXC_PASS_POL_WEAK = "\n".join([
    _line("[*] Minimum password length: 6"),
    _line("[*] Account Lockout Threshold: None"),
    _line("[*] Domain Password Complex: Disabled"),
    _line("[*] Maximum password age: 42 days"),
])

NXC_PASS_POL_STRONG = "\n".join([
    _line("[*] Minimum password length: 12"),
    _line("[*] Account Lockout Threshold: 5"),
    _line("[*] Domain Password Complex: Enabled"),
])

NXC_FULL_PWND = "\n".join([
    NXC_HOST_INFO,
    NXC_AUTH_ADMIN,
    NXC_SHARES,
    NXC_SESSIONS,
    NXC_PASS_POL_WEAK,
])


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def nxc(tmp_path):
    return NetExecRunner(target=TARGET, username="admin", password="Password123!", domain="CORP")


@pytest.fixture
def scanner(tmp_path):
    return SMBScanner(
        target=TARGET, username="admin", password="Password123!", domain="CORP",
        config={"max_depth": 3, "loot_directory": str(tmp_path / "loot"), "out": 5.0},
    )


def _mock_entry(name: str, is_dir: bool = False, size: int = 0) -> MagicMock:
    """Create a mock SMB directory entry with pysmb attribute names."""
    e = MagicMock()
    e.filename    = name
    e.isDirectory = is_dir
    e.file_size   = size
    return e


# ---------------------------------------------------------------------------
# _strip_prefix
# ---------------------------------------------------------------------------

def test_strip_prefix_removes_smb_header():
    line = f"SMB  10.0.0.1  445  WINBOX  [+] some content"
    assert _strip_prefix(line) == "[+] some content"


def test_strip_prefix_no_match_passthrough():
    line = "[*] standalone line"
    assert _strip_prefix(line) == "[*] standalone line"


# ---------------------------------------------------------------------------
# NetExecRunner._parse_host_info
# ---------------------------------------------------------------------------

class TestParseHostInfo:

    def test_parses_hostname_and_domain(self, nxc):
        info = nxc._parse_host_info(NXC_HOST_INFO)
        assert info is not None
        assert info["hostname"] == HOST
        assert info["domain"]   == "CORP"

    def test_parses_smb_v1_true(self, nxc):
        info = nxc._parse_host_info(NXC_HOST_INFO)
        assert info["smb_v1"] is True

    def test_parses_signing_false(self, nxc):
        info = nxc._parse_host_info(NXC_HOST_INFO)
        assert info["signing"] is False

    def test_parses_signing_true(self, nxc):
        output = _line(f"[*] Windows (name:{HOST})(domain:CORP)(signing:True)(SMBv1:False)")
        info = nxc._parse_host_info(output)
        assert info["signing"] is True
        assert info["smb_v1"] is False

    def test_parses_os_string(self, nxc):
        info = nxc._parse_host_info(NXC_HOST_INFO)
        assert "Windows" in info["os"]

    def test_returns_none_on_no_match(self, nxc):
        assert nxc._parse_host_info("[*] Nothing here") is None


# ---------------------------------------------------------------------------
# NetExecRunner._parse_auth
# ---------------------------------------------------------------------------

class TestParseAuth:

    def test_auth_success_no_admin(self, nxc):
        ok, admin = nxc._parse_auth(NXC_AUTH_SUCCESS)
        assert ok   is True
        assert admin is False

    def test_auth_success_admin(self, nxc):
        ok, admin = nxc._parse_auth(NXC_AUTH_ADMIN)
        assert ok   is True
        assert admin is True

    def test_auth_failure(self, nxc):
        ok, admin = nxc._parse_auth(NXC_AUTH_FAIL)
        assert ok   is False
        assert admin is False

    def test_empty_output(self, nxc):
        ok, admin = nxc._parse_auth("")
        assert ok   is False
        assert admin is False


# ---------------------------------------------------------------------------
# NetExecRunner._parse_shares
# ---------------------------------------------------------------------------

class TestParseShares:

    def test_returns_named_shares(self, nxc):
        shares = nxc._parse_shares(NXC_SHARES)
        names = [s[0] for s in shares]
        assert "C$"   in names
        assert "IPC$" in names
        assert "Data"  in names

    def test_captures_permissions(self, nxc):
        shares = dict(nxc._parse_shares(NXC_SHARES))
        assert shares["C$"]  == "READ,WRITE"
        assert shares["Data"] == "READ"

    def test_empty_perms_captured(self, nxc):
        shares = dict(nxc._parse_shares(NXC_SHARES))
        assert shares["IPC$"] == ""

    def test_no_enumerated_shares_line_returns_empty(self, nxc):
        assert nxc._parse_shares("Some random nxc output") == []

    def test_skips_header_and_separator(self, nxc):
        shares = nxc._parse_shares(NXC_SHARES)
        names = [s[0] for s in shares]
        assert "Share" not in names
        assert "-----" not in names


# ---------------------------------------------------------------------------
# NetExecRunner._parse_sessions
# ---------------------------------------------------------------------------

class TestParseSessions:

    def test_returns_active_usernames(self, nxc):
        sessions = nxc._parse_sessions(NXC_SESSIONS)
        assert "john" in sessions
        assert "jane" in sessions

    def test_no_sessions_line_returns_empty(self, nxc):
        assert nxc._parse_sessions("No session info") == []


# ---------------------------------------------------------------------------
# NetExecRunner._parse_pass_pol
# ---------------------------------------------------------------------------

class TestParsePassPol:

    def test_min_length_parsed(self, nxc):
        pol = nxc._parse_pass_pol(NXC_PASS_POL_WEAK)
        assert pol["min_length"] == 6

    def test_lockout_none_parsed(self, nxc):
        pol = nxc._parse_pass_pol(NXC_PASS_POL_WEAK)
        assert pol["lockout_threshold"] is None

    def test_lockout_value_parsed(self, nxc):
        pol = nxc._parse_pass_pol(NXC_PASS_POL_STRONG)
        assert pol["lockout_threshold"] == "5"

    def test_complexity_disabled(self, nxc):
        pol = nxc._parse_pass_pol(NXC_PASS_POL_WEAK)
        assert pol["complexity"] is False

    def test_complexity_enabled(self, nxc):
        pol = nxc._parse_pass_pol(NXC_PASS_POL_STRONG)
        assert pol["complexity"] is True

    def test_max_age_parsed(self, nxc):
        pol = nxc._parse_pass_pol(NXC_PASS_POL_WEAK)
        assert "42 days" in pol["max_age"]

    def test_empty_returns_empty_dict(self, nxc):
        assert nxc._parse_pass_pol("") == {}


# ---------------------------------------------------------------------------
# NetExecRunner.run_all — finding generation
# ---------------------------------------------------------------------------

class TestRunAll:

    def _run_with(self, nxc, output: str) -> list[dict]:
        with patch.object(nxc, "_run", return_value=output):
            return nxc.run_all()

    def test_host_info_finding_generated(self, nxc):
        findings = self._run_with(nxc, NXC_HOST_INFO)
        titles = [f["title"] for f in findings]
        assert "SMB Host Enumerated" in titles

    def test_smb_v1_finding_high_severity(self, nxc):
        findings = self._run_with(nxc, NXC_HOST_INFO)
        smb1 = next((f for f in findings if "SMBv1" in f["title"]), None)
        assert smb1 is not None
        assert smb1["severity"] == "High"

    def test_signing_disabled_finding(self, nxc):
        findings = self._run_with(nxc, NXC_HOST_INFO)
        signing = next((f for f in findings if "Signing" in f["title"]), None)
        assert signing is not None
        assert signing["severity"] == "Medium"

    def test_pwnd_finding_critical(self, nxc):
        findings = self._run_with(nxc, NXC_FULL_PWND)
        pwnd = next((f for f in findings if "Pwn3d" in f["title"]), None)
        assert pwnd is not None
        assert pwnd["severity"] == "Critical"

    def test_auth_succeeded_sets_flag(self, nxc):
        self._run_with(nxc, NXC_FULL_PWND)
        assert nxc.auth_succeeded is True
        assert nxc.is_admin is True

    def test_accessible_shares_populated(self, nxc):
        self._run_with(nxc, NXC_FULL_PWND)
        assert "C$"   in nxc.accessible_shares
        assert "Data"  in nxc.accessible_shares
        assert "IPC$" not in nxc.accessible_shares

    def test_sessions_finding_generated(self, nxc):
        findings = self._run_with(nxc, NXC_FULL_PWND)
        sess = next((f for f in findings if "Sessions" in f["title"]), None)
        assert sess is not None
        assert sess["severity"] == "Medium"

    def test_weak_min_length_finding(self, nxc):
        findings = self._run_with(nxc, NXC_FULL_PWND)
        pol = next((f for f in findings if "Short Minimum Length" in f["title"]), None)
        assert pol is not None
        assert pol["severity"] == "High"

    def test_no_lockout_finding(self, nxc):
        findings = self._run_with(nxc, NXC_FULL_PWND)
        lock = next((f for f in findings if "Lockout Disabled" in f["title"]), None)
        assert lock is not None
        assert lock["severity"] == "High"

    def test_complexity_disabled_finding(self, nxc):
        findings = self._run_with(nxc, NXC_FULL_PWND)
        cplx = next((f for f in findings if "Complexity" in f["title"]), None)
        assert cplx is not None
        assert cplx["severity"] == "Medium"

    def test_auth_fail_no_share_findings(self, nxc):
        output = NXC_HOST_INFO + "\n" + NXC_AUTH_FAIL
        findings = self._run_with(nxc, output)
        assert all("Share" not in f["title"] for f in findings)
        assert nxc.auth_succeeded is False

    def test_empty_output_returns_empty(self, nxc):
        findings = self._run_with(nxc, "")
        assert findings == []

    def test_strong_password_policy_no_findings(self, nxc):
        output = "\n".join([NXC_HOST_INFO, NXC_AUTH_SUCCESS, NXC_SHARES, NXC_PASS_POL_STRONG])
        findings = self._run_with(nxc, output)
        pol_titles = [f["title"] for f in findings if "Password" in f["title"] or "Lockout" in f["title"]]
        assert pol_titles == []

    def test_admin_share_accessible_is_high(self, nxc):
        output = "\n".join([NXC_HOST_INFO, NXC_AUTH_SUCCESS, NXC_SHARES])
        findings = self._run_with(nxc, output)
        c_share = next((f for f in findings if "C$" in f["title"]), None)
        assert c_share is not None
        assert c_share["severity"] == "High"

    def test_non_admin_share_readable_is_low(self, nxc):
        output = "\n".join([NXC_HOST_INFO, NXC_AUTH_SUCCESS, NXC_SHARES])
        findings = self._run_with(nxc, output)
        data_share = next((f for f in findings if "Data" in f["title"]), None)
        assert data_share is not None
        assert data_share["severity"] == "Low"


# ---------------------------------------------------------------------------
# SMBScanner._is_loot
# ---------------------------------------------------------------------------

class TestIsLoot:

    @pytest.mark.parametrize("filename, expected", [
        ("id_rsa",            True),
        ("backup.config",     True),
        ("credentials.txt",   True),
        ("secret_id_RSA_key", True),
        ("normal_file.txt",   False),
        ("readme.md",         False),
    ])
    def test_loot_patterns(self, scanner, filename, expected):
        assert scanner._is_loot(filename) == expected


# ---------------------------------------------------------------------------
# SMBScanner.connect
# ---------------------------------------------------------------------------

class TestConnect:

    @patch("red_audit.scanners.smb.SMBConnection")
    def test_connect_password(self, mock_cls, scanner):
        mock_conn = mock_cls.return_value
        mock_conn.connect.return_value = True

        result = scanner.connect()

        assert result is True
        assert scanner.conn is mock_conn
        mock_conn.connect.assert_called_once_with(TARGET, 445, timeout=5.0)

    @patch("red_audit.scanners.smb.SMBConnection")
    def test_connect_ntlm_uses_hash_as_password(self, mock_cls):
        mock_conn = mock_cls.return_value
        mock_conn.connect.return_value = True
        s = SMBScanner(
            target=TARGET, username="user", ntlm_hash="AABBCCDD",
            config={"out": 5.0},
        )
        s.connect()
        _, kwargs = mock_cls.call_args
        assert mock_cls.call_args[0][1] == "AABBCCDD"

    @patch("red_audit.scanners.smb.SMBConnection")
    def test_connect_returns_false_on_false(self, mock_cls, scanner):
        mock_cls.return_value.connect.return_value = False
        assert scanner.connect() is False
        assert scanner.conn is None

    @patch("red_audit.scanners.smb.SMBConnection")
    def test_connect_returns_false_on_exception(self, mock_cls, scanner):
        mock_cls.return_value.connect.side_effect = Exception("refused")
        assert scanner.connect() is False
        assert scanner.conn is None


# ---------------------------------------------------------------------------
# SMBScanner._smart_crawl
# ---------------------------------------------------------------------------

class TestSmartCrawl:

    def test_depth_limit_stops_recursion(self, scanner):
        mock_conn = MagicMock()
        dir1 = _mock_entry("dir1", is_dir=True)
        sub  = _mock_entry("sub",  is_dir=True)
        dot  = _mock_entry(".")
        dot2 = _mock_entry("..")
        mock_conn.listPath.side_effect = [
            [dot, dot2, dir1],   # root → depth=0
            [dot, dot2, sub],    # dir1 → depth=1 (max reached, won't queue sub)
        ]
        scanner.conn = mock_conn
        findings = scanner._smart_crawl("share", max_depth=1)
        assert len(findings) == 0

    def test_loop_prevention_via_seen_paths(self, scanner):
        mock_conn = MagicMock()
        dir_a = _mock_entry("a", is_dir=True)
        mock_conn.listPath.side_effect = [
            [dir_a],             # root
            [dir_a],             # inside a — dir_a already in seen_paths
        ]
        scanner.conn = mock_conn
        findings = scanner._smart_crawl("share", max_depth=5)
        assert findings == []

    def test_loot_file_generates_critical_finding(self, scanner, tmp_path):
        mock_conn = MagicMock()
        key_file = _mock_entry("id_rsa", is_dir=False, size=2048)
        mock_conn.listPath.side_effect = [
            [key_file],
        ]
        scanner.conn = mock_conn
        with patch.object(scanner, "_exfiltrate_file"):
            findings = scanner._smart_crawl("secure", max_depth=3)
        assert len(findings) == 1
        assert findings[0].severity == "Critical"
        assert "id_rsa" in findings[0].description

    def test_loot_file_exfiltration_called(self, scanner):
        mock_conn = MagicMock()
        cred_file = _mock_entry("credentials.txt", is_dir=False, size=512)
        mock_conn.listPath.side_effect = [[cred_file]]
        scanner.conn = mock_conn
        with patch.object(scanner, "_exfiltrate_file") as mock_exfil:
            scanner._smart_crawl("data", max_depth=3)
        mock_exfil.assert_called_once()

    def test_access_denied_continues_silently(self, scanner):
        mock_conn = MagicMock()
        mock_conn.listPath.side_effect = Exception("Access denied")
        scanner.conn = mock_conn
        findings = scanner._smart_crawl("private", max_depth=2)
        assert findings == []

    def test_raises_when_no_connection(self, scanner):
        scanner.conn = None
        with pytest.raises(RuntimeError, match="connection must be established"):
            scanner._smart_crawl("share", max_depth=2)


# ---------------------------------------------------------------------------
# SMBScanner._exfiltrate_file
# ---------------------------------------------------------------------------

class TestExfiltrate:

    def test_file_written_with_correct_permissions(self, scanner, tmp_path):
        mock_conn = MagicMock()
        scanner.conn = mock_conn
        scanner.loot_dir = tmp_path / "loot"

        with patch("builtins.open", mock_open()) as m_open, \
             patch("os.chmod") as mock_chmod:
            scanner._exfiltrate_file("data", "/path/secret.txt", "secret.txt")

        expected = scanner.loot_dir / f"{TARGET}_data_secret.txt"
        mock_conn.retrieveFile.assert_called_once()
        mock_chmod.assert_called_with(expected, 0o644)

    def test_failure_does_not_raise(self, scanner, tmp_path):
        mock_conn = MagicMock()
        mock_conn.retrieveFile.side_effect = Exception("network error")
        scanner.conn = mock_conn
        scanner.loot_dir = tmp_path / "loot"
        scanner._exfiltrate_file("data", "/secret.txt", "secret.txt")

    def test_no_connection_returns_immediately(self, scanner):
        scanner.conn = None
        scanner._exfiltrate_file("data", "/secret.txt", "secret.txt")


# ---------------------------------------------------------------------------
# SMBScanner.run — hybrid flow
# ---------------------------------------------------------------------------

class TestRun:

    def test_no_target_returns_empty(self, scanner):
        findings = scanner.run({}, "")
        assert findings == []

    def test_nxc_unavailable_triggers_pysmb_fallback(self, scanner):
        mock_conn = MagicMock()
        share_obj = MagicMock()
        share_obj.name = "Data"
        mock_conn.listShares.return_value = [share_obj]

        with patch("red_audit.scanners.smb.NetExecRunner.is_available", return_value=False), \
             patch.object(scanner, "connect", return_value=True), \
             patch.object(scanner, "_smart_crawl", return_value=[]) as mock_crawl:
            scanner.conn = mock_conn
            scanner.run({"username": "u", "password": "p"}, TARGET)

        mock_crawl.assert_called()

    def test_nxc_available_runs_recon(self, scanner):
        with patch("red_audit.scanners.smb.NetExecRunner.is_available", return_value=True), \
             patch("red_audit.scanners.smb.NetExecRunner.run_all", return_value=[
                 {"title": "SMB Host Enumerated", "severity": "Info",
                  "module": "smb", "category": "Discovery",
                  "description": "Host found", "affected_object": TARGET,
                  "evidence": "", "raw_data": {}}
             ]) as mock_run_all:
            findings = scanner.run({"username": "admin", "password": "p"}, TARGET)

        mock_run_all.assert_called_once()
        assert any(f["title"] == "SMB Host Enumerated" for f in findings)

    def test_nxc_auth_succeeded_triggers_pysmb_crawl(self, scanner):
        def _run_all_side_effect(self_):
            self_.auth_succeeded    = True
            self_.is_admin          = True
            self_.accessible_shares = ["Data"]
            return []

        mock_conn = MagicMock()

        with patch("red_audit.scanners.smb.NetExecRunner.is_available", return_value=True), \
             patch("red_audit.scanners.smb.NetExecRunner.run_all",
                   lambda self_: _run_all_side_effect(self_) or []), \
             patch.object(scanner, "connect", return_value=True), \
             patch.object(scanner, "_smart_crawl", return_value=[]) as mock_crawl:
            scanner.conn = mock_conn
            scanner.run({"username": "admin", "password": "p"}, TARGET)

        mock_crawl.assert_called_once()
        call_args = mock_crawl.call_args[0]
        assert call_args[0] == "Data"

    def test_nxc_auth_failed_skips_crawl(self, scanner):
        def _run_all_no_auth(self_):
            self_.auth_succeeded    = False
            self_.accessible_shares = []
            return []

        with patch("red_audit.scanners.smb.NetExecRunner.is_available", return_value=True), \
             patch("red_audit.scanners.smb.NetExecRunner.run_all",
                   lambda self_: _run_all_no_auth(self_) or []), \
             patch.object(scanner, "_smart_crawl") as mock_crawl:
            scanner.run({"username": "admin", "password": "wrong"}, TARGET)

        mock_crawl.assert_not_called()

    def test_ipc_and_admin_shares_skipped_in_crawl(self, scanner):
        def _run_all_with_admin(self_):
            self_.auth_succeeded    = True
            self_.is_admin          = False
            self_.accessible_shares = ["IPC$", "ADMIN$", "Data"]
            return []

        crawled_shares: list[str] = []

        def _capture_crawl(share_name, **kwargs):
            crawled_shares.append(share_name)
            return []

        with patch("red_audit.scanners.smb.NetExecRunner.is_available", return_value=True), \
             patch("red_audit.scanners.smb.NetExecRunner.run_all",
                   lambda self_: _run_all_with_admin(self_) or []), \
             patch.object(scanner, "connect", return_value=True), \
             patch.object(scanner, "_smart_crawl", side_effect=_capture_crawl):
            scanner.run({"username": "admin", "password": "p"}, TARGET)

        assert "IPC$"  not in crawled_shares
        assert "ADMIN$" not in crawled_shares
        assert "Data"   in crawled_shares
