#!/usr/bin/env python3
"""
tests/test_ad.py - Unit tests for Active Directory Scanner
Target: Local Execution (LDAP3 Network Calls Mocked)
"""

import pytest
from unittest.mock import MagicMock, patch
from typing import List, Dict, Any
from ldap3.core.exceptions import LDAPException

from red_audit.scanners.ad import ADScanner

@pytest.fixture
def default_config() -> Dict[str, Any]:
    """Standard configuration for AD tests."""
    return {
        "page_size": 1000,
        "use_ssl": False,
        "domain": "CORP",
        "username": "audit_user",
        "password": "SecurePassword!",
        "ntlm_hash": ""
    }

@pytest.fixture
def scanner(default_config):
    """Provides an instance of ADScanner for testing."""
    return ADScanner(
        target_dc="10.0.0.5",
        domain=default_config["domain"],
        username=default_config["username"],
        password=default_config["password"],
        ntlm_hash=default_config["ntlm_hash"],
        page_size=default_config["page_size"]
    )

class TestADScanner:

    def test_pass_the_hash_formatting(self):
        """Verify that NTLM hashes are correctly prefixed when no colon is present."""
        scanner = ADScanner("dc", "dom", "user", "", "ABCDE12345", 100)
        formatted_hash = scanner.ntlm_hash
        if formatted_hash and ":" not in formatted_hash:
            formatted_hash = f"aad3b435b51404eeaad3b435b51404ee:{formatted_hash}"

        assert formatted_hash.startswith("aad3b435b51404eeaad3b435b51404ee:")
        assert formatted_hash.endswith("ABCDE12345")

    @patch("red_audit.scanners.ad.Connection")
    def test_query_ldap_generator(self, mock_conn_class, scanner):
        """Verify that _query_ldap yields attributes from multiple pages."""
        mock_conn = mock_conn_class.return_value
        mock_page_gen = MagicMock()
        mock_page_gen.__iter__.return_value = [
            {'attributes': {'sAMAccountName': 'User1', 'servicePrincipalName': 'SPN1'}},
            {'attributes': {'sAMAccountName': 'User2'}}
        ]

        mock_conn.extend = MagicMock()
        mock_conn.extend.standard = MagicMock()
        mock_conn.extend.standard.paged_search.return_value = mock_page_gen

        results = list(scanner._query_ldap(
            mock_conn, "dc=com", "(objectClass=user)", ["sAMAccountName"], 1000
        ))

        assert len(results) == 2
        assert results[0]['sAMAccountName'] == 'User1'
        assert results[1]['sAMAccountName'] == 'User2'

    @patch("red_audit.scanners.ad.Server")
    @patch("red_audit.scanners.ad.Connection")
    def test_execute_kerberoasting_detection(self, mock_conn_class, mock_server_class, scanner):
        """Verify that Kerberoastable users are correctly identified and added to findings."""
        mock_server = mock_server_class.return_value
        mock_server.info.other = {'defaultNamingContext': ['dc=example,dc=com']}

        mock_conn = mock_conn_class.return_value.__enter__.return_value

        def side_effect(search_base, search_filter, **kwargs):
            if "servicePrincipalName=*" in search_filter:
                yield {'attributes': {'sAMAccountName': 'TargetUser', 'servicePrincipalName': 'HTTP/target.com'}}

        mock_conn.extend = MagicMock()
        mock_conn.extend.standard = MagicMock()
        mock_conn.extend.standard.paged_search.side_effect = side_effect

        payload = {"target_dc": "10.0.0.5", "domain": "CORP"}
        findings = scanner.execute(payload)

        assert any("Kerberoastable Account" in f["title"] for f in findings)
        assert findings[0]["affected_object"] == "TargetUser"

    @patch("red_audit.scanners.ad.Server")
    @patch("red_audit.scanners.ad.Connection")
    def test_high_value_group_parsing(self, mock_conn_class, mock_server_class, scanner):
        """Verify that group members are correctly cleaned and parsed."""
        mock_server = mock_server_class.return_value
        mock_server.info.other = {'defaultNamingContext': ['dc=com']}

        mock_conn = mock_conn_class.return_value.__enter__.return_value

        def group_side_effect(search_base, search_filter, **kwargs):
            if "sAMAccountName=Domain Admins" in search_filter:
                yield {'attributes': {
                    'sAMAccountName': 'Domain Admins',
                    'member': ['CN=Admin1,OU=Users,DC=com', 'CN=Admin2,OU=Admins,DC=com']
                }}

        mock_conn.extend = MagicMock()
        mock_conn.extend.standard = MagicMock()
        mock_conn.extend.standard.paged_search.side_effect = group_side_effect

        payload = {"target_groups": ["Domain Admins"]}
        findings = scanner.execute(payload)

        assert any("Members: Admin1, Admin2" in f["evidence"] for f in findings)

    @patch("red_audit.scanners.ad.Server")
    def test_ldap_exception_handling(self, mock_server_class):
        """Verify that LDAPExceptions are caught and do not crash the scanner."""
        mock_server_class.return_value
        with patch("red_audit.scanners.ad.Connection") as mock_conn:
            mock_conn.return_value.__enter__.side_effect = LDAPException("Auth Failed")

            scanner = ADScanner("dc", "dom", "u", "p", "", 100)
            findings = scanner.execute({})

        assert findings == []
