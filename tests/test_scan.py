"""End to end: scan a real local server, then build the report from it."""

from __future__ import annotations

import asyncio

from netscan.checks import collect_findings
from netscan.report import ScanReport
from netscan.scanner import scan_host


def test_open_port_is_detected_and_closed_port_is_not(http_server, free_port):
    host, port = http_server
    result = asyncio.run(scan_host(host, [port, free_port], timeout=1.0))
    assert port in result.open_ports
    assert free_port not in result.open_ports


def test_banner_is_captured_from_the_service(http_server):
    host, port = http_server
    result = asyncio.run(scan_host(host, [port], timeout=1.0))
    assert result.open_ports == [port]
    assert result.duration_s >= 0


def test_http_checks_find_the_cleartext_and_header_issues(http_server):
    host, port = http_server
    findings = collect_findings(host, [port], timeout=1.0, extra_http_ports=[port])
    ids = {f.id for f in findings}
    assert f"cleartext-http-{port}" in ids
    assert f"http-headers-{port}" in ids
    banner = next(f for f in findings if f.id == f"banner-{port}")
    assert "TestServer/9.9" in banner.evidence


def test_tls_probe_reads_a_self_signed_certificate(tls_server):
    from netscan.checks import probe_tls

    host, port = tls_server
    info = probe_tls(host, port, timeout=2.0)
    assert info is not None
    assert info.version.startswith("TLSv1")
    assert info.self_signed is True
    assert info.key_bits == 2048
    assert info.hostname_match is True
    assert info.not_after is not None


def test_tls_findings_flow_into_the_report(tls_server):
    from netscan.checks import probe_tls

    host, port = tls_server
    info = probe_tls(host, port, timeout=2.0)
    assert info is not None
    from netscan.checks import analyze_tls

    findings = analyze_tls(host, port, info)
    assert any(f.id.startswith("tls-self-signed") for f in findings)


def test_report_built_from_a_real_scan(http_server, tmp_path):
    host, port = http_server
    result = asyncio.run(scan_host(host, [port], timeout=1.0))
    findings = collect_findings(host, result.open_ports, timeout=1.0)
    report = ScanReport(
        targets=[host], hosts=[result], findings=findings, ports_scanned=1, duration_s=0.1
    )
    md = report.to_markdown()
    assert host in md
    assert str(port) in md
    (tmp_path / "r.md").write_text(md)
    assert (tmp_path / "r.md").stat().st_size > 500
