from __future__ import annotations

from datetime import datetime, timedelta, timezone

from netscan.checks import (
    HttpInfo,
    TlsInfo,
    analyze_http,
    analyze_tls,
    assess_open_ports,
    risk_score,
)


def test_dangerous_ports_become_findings_with_severity():
    findings = assess_open_ports("10.0.0.5", [22, 23, 445, 8080])
    ids = {f.id: f.severity for f in findings}
    assert ids["port-23"] == "critical"
    assert ids["port-445"] == "critical"
    assert "port-22" not in ids  # SSH is expected, no finding
    assert "port-8080" not in ids


def test_risk_score_saturates_at_100():
    findings = assess_open_ports("10.0.0.5", [23, 445, 6379, 2375, 512, 513])
    assert risk_score(findings) == 100


def test_http_headers_grouped_into_one_finding():
    info = HttpInfo(status="HTTP/1.1 200 OK", headers={"Server": "nginx/1.18.0"})
    findings = analyze_http("10.0.0.5", 80, info, is_tls=False)
    titles = [f.title for f in findings]
    assert "Missing HTTP security headers" in titles
    assert "Software version disclosed in HTTP headers" in titles
    assert "HTTP served without transport encryption" in titles
    header_finding = next(f for f in findings if f.title == "Missing HTTP security headers")
    assert "CSP" in header_finding.evidence


def test_http_headers_on_tls_only_check_hsts():
    info = HttpInfo(
        status="HTTP/1.1 200 OK",
        headers={
            "Content-Security-Policy": "default-src 'self'",
            "X-Frame-Options": "DENY",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        },
    )
    findings = analyze_http("10.0.0.5", 443, info, is_tls=True)
    header_finding = next(f for f in findings if f.title == "Missing HTTP security headers")
    assert "HSTS" in header_finding.evidence
    assert "CSP" not in header_finding.evidence


def test_tls_flags_old_protocol_self_signed_and_weak_key():
    info = TlsInfo(
        version="TLSv1",
        cipher="AES128-SHA",
        subject="CN=router.local",
        issuer="CN=router.local",
        not_after=datetime.now(timezone.utc) + timedelta(days=300),
        key_type="RSA",
        key_bits=1024,
        hostname_match=True,
        self_signed=True,
    )
    ids = {f.id for f in analyze_tls("10.0.0.5", 443, info)}
    assert ids == {"tls-version-443", "tls-self-signed-443", "tls-weak-key-443"}


def test_tls_flags_expired_and_expiring_certificates():
    expired = TlsInfo(
        version="TLSv1.3",
        cipher="TLS_AES_128_GCM_SHA256",
        not_after=datetime.now(timezone.utc) - timedelta(days=2),
    )
    assert [f.id for f in analyze_tls("10.0.0.5", 443, expired)] == ["tls-expired-443"]

    expiring = TlsInfo(
        version="TLSv1.3",
        cipher="TLS_AES_128_GCM_SHA256",
        not_after=datetime.now(timezone.utc) + timedelta(days=7),
    )
    assert [f.id for f in analyze_tls("10.0.0.5", 443, expiring)] == ["tls-expiring-443"]


def test_tls_hostname_mismatch_is_reported():
    info = TlsInfo(version="TLSv1.3", cipher="TLS_AES_128_GCM_SHA256", hostname_match=False)
    assert [f.id for f in analyze_tls("10.0.0.5", 443, info)] == ["tls-hostname-443"]


def test_clean_tls_produces_no_findings():
    info = TlsInfo(
        version="TLSv1.3",
        cipher="TLS_AES_128_GCM_SHA256",
        subject="CN=example.com",
        issuer="CN=R3",
        not_after=datetime.now(timezone.utc) + timedelta(days=200),
        key_type="RSA",
        key_bits=2048,
        hostname_match=True,
    )
    assert analyze_tls("10.0.0.5", 443, info) == []
