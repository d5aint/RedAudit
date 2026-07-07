"""
src/red_audit/reporting/html_report.py - Standalone HTML Report Generation
Optimized for: Raspberry Pi 5 | 16GB RAM
"""

__version__ = "1.0.0"

import contextlib
import html
import math
import re
from datetime import UTC, datetime
from pathlib import Path

import markdown

from red_audit.reporting.finding import Finding
from red_audit.utils.logger import log

# Colour palette for severity badges
SEVERITY_COLOURS = {
    "Critical": "#dc3545",
    "High": "#fd7e14",
    "Medium": "#ffc107",
    "Low": "#17a2b8",
    "Info": "#6c757d",
}

def _calculate_risk_score(findings: list[Finding]) -> int:
    """
    Calculates a 0-100 risk score based on finding severities.
    Provides immediate, high-level business impact context to management.
    """

    if not findings:
        return 0
    raw = sum(f.severity_weight for f in findings)
    score = int(min(100, 20 * math.log(1 + raw)))
    return max(0, min(100, score))

def _linkify_cves(text: str) -> str:
    """
    Finds CVE strings and converts them into clickable NIST links.
    """

    cve_pattern = r'(CVE-\d{4}-\d{4,7})'
    replacement = (
        r'<a href="https://nvd.nist.gov/vuln/detail/\1" '
        r'target="_blank" style="color: #0056b3; font-weight: bold;">\1</a>'
    )
    return re.sub(cve_pattern, replacement, text, flags=re.IGNORECASE)

def _format_ai_markdown(text: str) -> str:
    """
    Small offline LLMs often output dense text. The Python 'markdown' library requires blank lines
    before lists to correctly render HTML tags. This mechanically enforces proper Markdown syntax.
    """

    if not text:
        return ""

    # 1. Ensure the required sections are formatted as proper Markdown headers
    text = re.sub(
        r'(?im)^(Executive Summary:?|Critical Attack Path:?|Target IPs and their open ports:?)',
        r'### \1',
        text
    )

    # 2. Force a blank line before numbered lists if following text
    text = re.sub(r'([^\n])\n(\s*\d+\.\s)', r'\1\n\n\2', text)

    # 3. Force a blank line before bullet lists if following text
    text = re.sub(r'([^\n])\n(\s*[\-\*]\s)', r'\1\n\n\2', text)

    return text

def generate_html_report(findings: list[Finding], output_path: str, ai_summary: str = "") -> str:
    """
    Generates a polished HTML report from a list of findings.
    """

    target_name = "Multiple Targets"
    out_path_obj = Path(output_path)
    out_filename = out_path_obj.name

    if out_filename.startswith("report_") and out_filename.endswith(".html"):
        with contextlib.suppress(Exception):
            target_name = out_filename.replace("report_", "").rsplit("_", 1)[0]

    rows_html = ""
    for i, f in enumerate(findings, 1):

        # Color code severity badges
        badge_color = SEVERITY_COLOURS.get(f.severity, "#6c757d")

        # Clean formatting and prevent XSS/rendering issues with raw payload data
        safe_title = _linkify_cves(html.escape(f.title))
        safe_desc = _linkify_cves(html.escape(f.description)).replace("\n", "<br>")

        evidence_html = (
            f"<span class='evidence'>{html.escape(str(f.evidence))}</span>"
            if f.evidence else ""
        )
        remediation_html = (
            f"<span class='remediation'>Remediation: {html.escape(f.remediation)}</span>"
            if f.remediation else ""
        )

        rows_html += f"""
        <tr>
            <td>{i}</td>
            <td><span class='badge' style='background:{badge_color}'>{f.severity}</span></td>
            <td>{f.module}</td>
            <td><strong>{safe_title}</strong><br><small>{safe_desc}</small>{evidence_html}{remediation_html}</td>
            <td><code>{f.affected_object}</code></td>
            <td>{f.mitre_attack_id or ''} {f.mitre_attack_name or ''}</td>
        </tr>
        """

    # Compute stats for the dashboard cards
    total = len(findings)
    crit  = sum(1 for f in findings if f.severity == "Critical")
    high  = sum(1 for f in findings if f.severity == "High")
    med   = sum(1 for f in findings if f.severity == "Medium")
    low   = sum(1 for f in findings if f.severity == "Low")
    info  = sum(1 for f in findings if f.severity == "Info")

    risk_score = _calculate_risk_score(findings)

    clean_ai_summary = _format_ai_markdown(ai_summary)
    rendered_ai_html = markdown.markdown(clean_ai_summary) if clean_ai_summary else "<p>No critical findings to summarize.</p>"

    current_time = datetime.now(UTC).strftime('%Y-%m-%d %H:%M:%S UTC')

    html_template = f"""<!DOCTYPE html>
<html lang='en'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width, initial-scale=1'>
<title>Red Audit Report - {current_time}</title>
<style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
               background: #f4f6f9; color: #333; padding: 20px; line-height: 1.5; }}
        .header {{ background: #8b0000; color: #fff; padding: 24px 32px; border-radius: 8px;
                  margin-bottom: 24px; box-shadow: 0 4px 6px rgba(0,0,0,0.3); }}
        .header h1 {{ font-size: 1.6em; margin-bottom: 4px; }}
        .header p {{ opacity: 0.85; font-size: 0.95em; }}

        /* --- AI SUMMARY STYLING --- */
        .ai-summary {{ background: #fff; border-left: 5px solid #8b0000; padding: 20px 30px;
                      margin-bottom: 24px; border-radius: 4px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
        .ai-summary h2 {{ margin-top: 0; color: #8b0000; font-size: 1.4em; margin-bottom: 15px; }}
        .ai-summary h3 {{ margin-top: 24px; margin-bottom: 8px; font-size: 1.15em; border-bottom: 1px solid #eee; padding-bottom: 4px; color: #444; }}

        .ai-summary strong {{ color: #111; font-size: 1.05em; display: block; margin-top: 14px; margin-bottom: 2px; }}
        .ai-summary p {{ margin-bottom: 12px; margin-left: 10px; color: #333; }}

        /* Ordered List Styling for CVEs */
        .ai-summary ol {{ margin-top: 10px; margin-bottom: 16px; margin-left: 30px; color: #333; }}
        .ai-summary ol li {{ margin-bottom: 16px; padding-left: 8px; }}
        .ai-summary ol li strong {{ display: inline-block; margin-top: 0; margin-bottom: 4px; color: #8b0000; font-size: 1.05em; }}
        .ai-summary ol li strong a {{ color: #8b0000; text-decoration: none; }}
        .ai-summary ol li strong a:hover {{ text-decoration: underline; }}
        .ai-summary ol li p {{ margin-bottom: 6px; margin-left: 0; }}

        /* Unordered List Styling for IP/port summaries */
        .ai-summary ul {{ margin-top: 8px; margin-bottom: 16px; margin-left: 30px; color: #333; list-style-type: disc; }}
        .ai-summary ul li {{ margin-bottom: 6px; padding-left: 4px; font-family: monospace; font-size: 0.95em; }}

        .summary {{ display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 24px; }}
        .card {{ background: #fff; border-radius: 8px; padding: 16px 24px; min-width: 120px;
                text-align: center; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
        .card h2 {{ font-size: 1.8em; }}
        .card p {{ font-size: 0.85em; color: #666; }}
        .card.total {{ border-top: 4px solid #333; }}
        .card.risk {{ border-top: 4px solid #6f42c1; }}
        h2 {{ margin: 20px 0 12px 0; color: #333; }}

        /* Fixed Table Layout */
        table {{ width: 100%; border-collapse: collapse; background: #fff;
                border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.1);
                margin-bottom: 24px; table-layout: fixed; }}
        th {{ background: #333; color: #fff; padding: 10px 12px; text-align: left;
             font-size: 0.85em; text-transform: uppercase; }}
        td {{ padding: 10px 12px; border-bottom: 1px solid #e9ecef; font-size: 0.9em;
             vertical-align: top; word-wrap: break-word; }}
        tr:hover {{ background: #f8f9fa; }}

        /* Explicit Column Widths */
        .col-id {{ width: 4%; }}
        .col-sev {{ width: 8%; }}
        .col-mod {{ width: 16%; }}
        .col-desc {{ width: 42%; }}
        .col-obj {{ width: 14%; }}
        .col-mitre {{ width: 16%; }}

        .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; color: #fff;
                 font-size: 0.8em; font-weight: 600; }}
        .remediation {{ color: #28a745; font-size: 0.85em; display: block; margin-top: 5px; }}
        .evidence {{ background: #2d2d2d; color: #f8f8f2; padding: 8px; border-radius: 4px;
                    font-family: monospace; font-size: 0.85em; display: block; margin-top: 8px;
                    white-space: pre-wrap; word-wrap: break-word; overflow-x: auto; }}
        small {{ color: #555; display: block; margin-top: 4px; }}
        .footer {{ text-align: center; color: #999; font-size: 0.8em; padding: 16px 0;
                  border-top: 1px solid #dee2e6; margin-top: 24px; }}

</style></head><body>
<div class='header'>
<h1>🔴 Red Audit Engagement Report</h1>
<p>Target Environment: {target_name} | Completion Time: {current_time}</p></div>

<div class='ai-summary'>
<h2>🤖 AI Executive Summary & Attack Path</h2>
<div>{rendered_ai_html}</div>
</div>

<div class='summary'>
<div class='card total'><h2>{total}</h2><p>Total Findings</p></div>
<div class='card risk'><h2>{risk_score}/100</h2><p>Risk Score</p></div>
<div class='card' style='border-top:4px solid #dc3545'><h2>{crit}</h2><p>Critical</p></div>
<div class='card' style='border-top:4px solid #fd7e14'><h2>{high}</h2><p>High</p></div>
<div class='card' style='border-top:4px solid #ffc107'><h2>{med}</h2><p>Medium</p></div>
<div class='card' style='border-top:4px solid #17a2b8'><h2>{low}</h2><p>Low</p></div>
<div class='card' style='border-top:4px solid #6c757d'><h2>{info}</h2><p>Info</p></div>
</div>

<h2>Detailed Findings</h2>
<table>
    <tr>
        <th class="col-id">#</th>
        <th class="col-sev">Severity</th>
        <th class="col-mod">Module</th>
        <th class="col-desc">Title & Description</th>
        <th class="col-obj">Affected Object</th>
        <th class="col-mitre">MITRE ATT&CK</th>
    </tr>
    {rows_html}
</table>
<div class='footer'>Generated by Red Audit Physical Implant | {current_time}</div>
</body></html>"""

    with out_path_obj.open("w", encoding="utf-8") as html_file:
        html_file.write(html_template)

    log.info(f"[+] HTML Report generated: '{out_filename}'")
    return str(out_path_obj.resolve())
