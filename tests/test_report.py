from __future__ import annotations

import json

from netscan.report import write_reports


def test_markdown_has_the_sections_a_reader_needs(sample_report):
    md = sample_report.to_markdown()
    for heading in (
        "# Network scan report",
        "## Summary",
        "## Hosts",
        "## Findings",
        "## Scope and method",
    ):
        assert heading in md
    assert "CRITICAL" in md and "LOW" in md
    assert "10.0.0.5:23" in md
    assert "Disable Telnet" in md


def test_json_is_parseable_and_carries_the_findings(sample_report):
    data = json.loads(sample_report.to_json())
    assert data["tool"] == "netscan"
    assert data["risk_score"] > 0
    assert data["severity_counts"]["critical"] == 1
    assert data["hosts"][0]["open_ports"] == [22, 23]
    assert data["hosts"][0]["banners"]["22"] == "SSH-2.0-OpenSSH_9.6"
    assert data["findings"][0]["remediation"]


def test_write_reports_creates_both_files(sample_report, tmp_path):
    written = write_reports(sample_report, tmp_path / "r.json", tmp_path / "r.md")
    assert {p.name for p in written} == {"r.json", "r.md"}
    assert (tmp_path / "r.md").read_text().startswith("# Network scan report")


def test_empty_report_says_so(sample_report):
    sample_report.findings = []
    assert "No findings." in sample_report.to_markdown()
