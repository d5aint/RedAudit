#!/usr/bin/env python3
"""
tests/test_network.py - Unit tests for Stealth Network Discovery
Target: Local Execution (Sockets, SSL, and Scapy Mocked)
"""

import socket
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

from red_audit.scanners.network import NetworkScanner

@pytest.fixture
def scanner():
    return NetworkScanner(config={"default_timeout": 0.1})

@patch('socket.socket')
def test_grab_banner_success(mock_socket, scanner):
    """Verify banner extraction decodes payload correctly."""
    mock_sock_instance = MagicMock()
    # Simulate a web server returning an HTTP header
    mock_sock_instance.recv.return_value = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.41\r\n"

    # Python context managers (__enter__) must return the mocked instance
    mock_socket.return_value.__enter__.return_value = mock_sock_instance

    banner = scanner._grab_banner("127.0.0.1", 80)
    assert "Apache/2.4.41" in banner

@patch('socket.socket')
def test_grab_banner_timeout(mock_socket, scanner):
    """Verify banner extraction handles network timeouts gracefully."""
    mock_sock_instance = MagicMock()
    mock_sock_instance.recv.side_effect = socket.timeout("Timed out")
    mock_socket.return_value.__enter__.return_value = mock_sock_instance

    banner = scanner._grab_banner("127.0.0.1", 80)
    assert banner == "No Banner"

@patch('os.geteuid', return_value=0)
@patch('red_audit.scanners.network.scapy.sr1')
@patch('red_audit.scanners.network.scapy.send')
def test_syn_scan_host(mock_send, mock_sr1, mock_euid, scanner):
    """Verify stealth SYN logic correctly interprets SYN-ACK flags."""
    # Create a mock Scapy response packet indicating port is open (SYN-ACK = 0x12)
    mock_response = MagicMock()
    mock_tcp_layer = MagicMock()
    mock_tcp_layer.flags = 0x12

    mock_response.haslayer.return_value = True
    mock_response.getlayer.return_value = mock_tcp_layer
    mock_sr1.return_value = mock_response

    # We run the generator with a fake banner grab
    with patch.object(scanner, '_grab_banner', return_value="Fake SSH Banner"):
        results = list(scanner._syn_scan_host("10.0.0.1", [22], packet_delay=0.1))

    assert len(results) == 1
    assert results[0]["raw_data"]["port"] == 22
    assert results[0]["evidence"] == "Fake SSH Banner"
    # Verify the RST packet was sent to tear down the connection stealthily
    mock_send.assert_called_once()

@patch('os.geteuid', return_value=1000)
def test_execute_aborts_without_root(mock_euid, scanner):
    """Verify execute immediately halts if not run as root."""
    payload = {"targets": ["192.168.1.1"], "ports": [80]}
    results = scanner.execute(payload)
    assert results == []
