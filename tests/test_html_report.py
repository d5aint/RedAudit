#!/usr/bin/env python3
"""
tests/test_html_report.py - Unit tests for Standalone HTML Report Generation
Target: Local Execution (Disk Writes Mocked via tmp_path)
"""

import pytest
from pathlib import Path

from red_audit.reporting import html_report
from red_audit.reporting.finding import Finding

@pytest.fixture
def sample_findings():
    return [
        Finding("Vuln 1", "Desc", "Critical", "net", "10.0.0.1", "Cat"), # Weight 10
        Finding("Vuln 2", "Desc", "High", "net", "10.0.0.2", "Cat"),     # Weight 8
    ]

def test_calculate_risk_score(sample_findings):
    """Verify logarithmic risk score math."""
    score = html_report._calculate_risk_score(sample_findings)
    assert isinstance(score, int)
    assert 0 <= score <= 100
    # math.log(1 + 18) * 20 ≈ 58
    assert score == 58

def test_linkify_cves():
    """Verify regex correctly wraps CVEs in HTML anchor tags."""
    text = "Found CVE-2021-44228 in Log4j."
    result = html_report._linkify_cves(text)
    assert "<a href=\"https://nvd.nist.gov/vuln/detail/CVE-2021-44228\"" in result
    assert result.endswith("in Log4j.")

def test_format_ai_markdown():
    """Verify mechanical enforcement of Markdown newline rules."""
    bad_md = "Executive Summary\n- Point 1\n- Point 2"
    fixed_md = html_report._format_ai_markdown(bad_md)
    assert "### Executive Summary" in fixed_md
    assert "Summary\n\n- Point 1" in fixed_md

def test_format_ai_markdown_network_section():
    """Verify network IP/port section header is promoted to H3 and list gets a blank line."""
    bad_md = "Target IPs and their open ports:\n- 192.168.1.1 - 22, 80 (TCP)\n- 192.168.1.2 - 443 (TCP)"
    fixed_md = html_report._format_ai_markdown(bad_md)
    assert "### Target IPs and their open ports:" in fixed_md
    assert "ports:\n\n- 192.168.1.1" in fixed_md

def test_generate_html_report(sample_findings, tmp_path):
    """Verify HTML template generation to virtual disk."""
    out_file = tmp_path / "report_network_target.html"

    result_path = html_report.generate_html_report(
        findings=sample_findings,
        output_path=str(out_file),
        ai_summary="Test Summary"
    )

    assert Path(result_path).exists()
    content = Path(result_path).read_text(encoding="utf-8")

    assert "Vuln 1" in content
    assert "Vuln 2" in content
    assert "Test Summary" in content
    assert "#dc3545" in content # Critical badge color
