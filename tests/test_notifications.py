#!/usr/bin/env python3
"""
tests/test_notifications.py - Unit tests for OOB Webhook C2 Alerting
Target: Local Execution (Network Requests Mocked)
"""

import pytest
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch, MagicMock

from red_audit.utils.notifications import Notifications, send_c2_alert, send_c2_alerts

# Mocking the Finding class since it's an external dependency
@dataclass
class MockFinding:
    affected_object: str
    title: str
    description: str

@pytest.fixture
def finding():
    return MockFinding("192.168.1.100", "EternalBlue", "MS17-010 Detected.")

# ==========================================
# UNIT TESTS: NOTIFICATION WORKER
# ==========================================
@patch('red_audit.utils.notifications.requests.post')
def test_dispatch_webhook_success(mock_post, finding):
    """Verify standard dispatch succeeds and parses payload properly."""
    # WHY: Bounding max_workers to 1 during tests prevents thread bleeding
    # and keeps Pytest execution strictly synchronous and predictable.
    worker = Notifications(webhook_url="http://fake.c2/webhook", max_workers=1)

    mock_response = MagicMock()
    mock_response.raise_for_status.return_value = None
    mock_post.return_value = mock_response

    result = worker.send_alert(finding)
    worker.shutdown(wait=True)

    assert result is True
    mock_post.assert_called_once()

    # WHY: Use call_args.kwargs (Python 3.8+) instead of call_args[1] for
    # clarity and resilience against positional vs keyword argument changes.
    call_kwargs = mock_post.call_args.kwargs
    assert "EternalBlue" in call_kwargs["json"]["text"]

@patch('red_audit.utils.notifications.requests.post')
def test_dispatch_missing_url(mock_post, finding):
    """Verify alert fails safely if no webhook is configured."""
    worker = Notifications(webhook_url=None)

    result = worker.send_alert(finding)
    worker.shutdown(wait=True)

    assert result is False
    mock_post.assert_not_called()

# ==========================================
# INTEGRATION TESTS: ORCHESTRATOR HELPERS
# ==========================================
@patch('red_audit.utils.notifications.requests.post')
def test_send_c2_alerts_batch(mock_post, finding):
    """Verify batch sender tracks successes properly."""
    mock_response = MagicMock()
    mock_response.raise_for_status.return_value = None
    mock_post.return_value = mock_response

    findings_list = [finding, finding, finding]

    success_count = send_c2_alerts(findings_list, webhook_url="http://fake.c2")

    assert success_count == 3
    assert mock_post.call_count == 3
