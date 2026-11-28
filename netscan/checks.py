"""Turn scan results into findings.

Every check here is read-only. The tool opens a TCP connection, reads what the
service announces, asks for an HTTP response head, and inspects the TLS
certificate. It never authenticates, never sends an exploit, and never writes
anything to the target. That keeps it usable on a production host you own, and
it keeps the report honest: a finding means "this is exposed", not "this is
proven exploitable".
"""

from __future__ import annotations

import contextlib
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime, timezone

from netscan.ports import risk_for

SEVERITY_WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS (forces HTTPS)",
    "content-security-policy": "CSP (limits injected script)",
    "x-frame-options": "X-Frame-Options (blocks clickjacking)",
    "x-content-type-options": "X-Content-Type-Options (blocks MIME sniffing)",
    "referrer-policy": "Referrer-Policy (limits URL leakage)",
}


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    host: str
    port: int | None
    evidence: str
    remediation: str
    category: str = "exposure"
    cwe: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "host": self.host,
            "port": self.port,
            "category": self.category,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cwe": self.cwe,
        }


@dataclass
class HttpInfo:
    status: str
    headers: dict[str, str] = field(default_factory=dict)
    server: str = ""


@dataclass
class TlsInfo:
    version: str
    cipher: str
    subject: str = ""
    issuer: str = ""
    not_after: datetime | None = None
    key_type: str = ""
    key_bits: int = 0
    hostname_match: bool = True
    self_signed: bool = False


def severity_rank(severity: str) -> int:
    return SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else len(SEVERITY_ORDER)


def risk_score(findings: list[Finding]) -> int:
    """0-100, saturating. A rough priority number, not a CVSS score."""
    total = sum(SEVERITY_WEIGHT.get(f.severity, 0) for f in findings)
    return min(100, total)


def assess_open_ports(host: str, open_ports: list[int]) -> list[Finding]:
    """Map every open port that has a known risk onto a finding."""
    findings: list[Finding] = []
    for port in open_ports:
        risk = risk_for(port)
        if risk is None:
            continue
        service, severity, why, fix = risk
        findings.append(
            Finding(
                id=f"port-{port}",
                title=f"{service} reachable on the network",
                severity=severity,
                host=host,
                port=port,
                evidence=why,
                remediation=fix,
                category="exposed-service",
            )
        )
    return findings


def analyze_http(host: str, port: int, info: HttpInfo, is_tls: bool) -> list[Finding]:
    """Header hygiene findings from one HTTP response head."""
    findings: list[Finding] = []
    present = {key.lower(): value for key, value in info.headers.items()}
    missing = [label for header, label in SECURITY_HEADERS.items() if header not in present]
    if is_tls:
        missing = [m for m in missing if "HSTS" in m]

    if missing:
        findings.append(
            Finding(
                id=f"http-headers-{port}",
                title="Missing HTTP security headers",
                severity="low",
                host=host,
                port=port,
                evidence=f"response did not set: {', '.join(missing)}",
                remediation=(
                    "Set the missing headers at the web server or reverse proxy. "
                    "Start with HSTS on the HTTPS listener, then CSP and X-Frame-Options."
                ),
                category="misconfiguration",
                cwe="CWE-693",
            )
        )

    disclosure = []
    for header in ("server", "x-powered-by", "x-aspnet-version"):
        if header in present:
            disclosure.append(f"{header}: {present[header]}")
    if disclosure:
        findings.append(
            Finding(
                id=f"banner-{port}",
                title="Software version disclosed in HTTP headers",
                severity="info",
                host=host,
                port=port,
                evidence="; ".join(disclosure),
                remediation="Trim version strings from Server and X-Powered-By responses.",
                category="information-disclosure",
                cwe="CWE-200",
            )
        )

    if not is_tls and info.status:
        findings.append(
            Finding(
                id=f"cleartext-http-{port}",
                title="HTTP served without transport encryption",
                severity="medium",
                host=host,
                port=port,
                evidence=f"plain HTTP answered with {info.status}",
                remediation=(
                    "Serve this listener over TLS, redirect the cleartext port to it, and "
                    "make sure cookies are only set on the encrypted side."
                ),
                category="transport",
                cwe="CWE-319",
            )
        )
    return findings


def analyze_tls(host: str, port: int, info: TlsInfo) -> list[Finding]:
    """Certificate and protocol findings from one TLS handshake."""
    findings: list[Finding] = []

    if info.version in {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}:
        findings.append(
            Finding(
                id=f"tls-version-{port}",
                title=f"Obsolete TLS version negotiated ({info.version})",
                severity="high",
                host=host,
                port=port,
                evidence=f"handshake settled on {info.version} with cipher {info.cipher}",
                remediation="Require TLS 1.2 or newer in the server configuration.",
                category="transport",
                cwe="CWE-327",
            )
        )

    if info.self_signed:
        findings.append(
            Finding(
                id=f"tls-self-signed-{port}",
                title="Self-signed or privately issued certificate",
                severity="medium",
                host=host,
                port=port,
                evidence=f"issuer equals subject: {info.subject or 'unknown'}",
                remediation=(
                    "Issue the certificate from a public CA for anything a user or client "
                    "outside your network connects to."
                ),
                category="transport",
                cwe="CWE-295",
            )
        )

    if info.not_after is not None:
        now = datetime.now(timezone.utc)
        days = (info.not_after - now).days
        if days < 0:
            findings.append(
                Finding(
                    id=f"tls-expired-{port}",
                    title="TLS certificate has expired",
                    severity="high",
                    host=host,
                    port=port,
                    evidence=f"expired on {info.not_after.date().isoformat()}",
                    remediation="Renew the certificate and automate the renewal.",
                    category="transport",
                    cwe="CWE-298",
                )
            )
        elif days <= 30:
            findings.append(
                Finding(
                    id=f"tls-expiring-{port}",
                    title="TLS certificate expires soon",
                    severity="low",
                    host=host,
                    port=port,
                    evidence=f"expires on {info.not_after.date().isoformat()} ({days} days)",
                    remediation="Renew before it expires, and automate the renewal.",
                    category="transport",
                    cwe="CWE-298",
                )
            )

    if info.key_type.upper() == "RSA" and 0 < info.key_bits < 2048:
        findings.append(
            Finding(
                id=f"tls-weak-key-{port}",
                title=f"Weak certificate key ({info.key_bits}-bit RSA)",
                severity="high",
                host=host,
                port=port,
                evidence=f"public key is {info.key_bits}-bit RSA",
                remediation="Reissue the certificate with at least a 2048-bit RSA or P-256 key.",
                category="transport",
                cwe="CWE-326",
            )
        )

    if not info.hostname_match:
        findings.append(
            Finding(
                id=f"tls-hostname-{port}",
                title="Certificate does not match the hostname",
                severity="medium",
                host=host,
                port=port,
                evidence=f"no SAN matched {host}",
                remediation=(
                    "Issue a certificate whose subject alternative names include this host."
                ),
                category="transport",
                cwe="CWE-295",
            )
        )
    return findings


def probe_http(
    host: str, port: int, timeout: float = 2.0, use_tls: bool = False
) -> HttpInfo | None:
    """Read the response head for ``/``. Returns None when nothing answers."""
    request = (
        f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: netscan/1.0\r\nConnection: close\r\n\r\n"
    )
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None
    try:
        if use_tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            raw = context.wrap_socket(raw, server_hostname=host)
        raw.settimeout(timeout)
        raw.sendall(request.encode())
        chunks: list[bytes] = []
        while sum(len(c) for c in chunks) < 16384:
            try:
                data = raw.recv(4096)
            except TimeoutError:
                break
            if not data:
                break
            chunks.append(data)
            if b"\r\n\r\n" in data:
                break
    except OSError:
        return None
    finally:
        with contextlib.suppress(OSError):
            raw.close()

    payload = b"".join(chunks).decode("iso-8859-1", errors="replace")
    if not payload:
        return None
    head, _, _ = payload.partition("\r\n\r\n")
    lines = head.split("\r\n")
    status = lines[0].strip() if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        if name and value:
            headers[name.strip()] = value.strip()
    return HttpInfo(status=status, headers=headers, server=headers.get("Server", ""))


def probe_tls(host: str, port: int, timeout: float = 2.0) -> TlsInfo | None:
    """Handshake and read the certificate. Returns None when TLS is not spoken."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with (
            socket.create_connection((host, port), timeout=timeout) as sock,
            context.wrap_socket(sock, server_hostname=host) as tls_sock,
        ):
            der = tls_sock.getpeercert(binary_form=True)
            version = tls_sock.version() or ""
            cipher = tls_sock.cipher()[0] if tls_sock.cipher() else ""
    except (OSError, ssl.SSLError):
        return None

    info = TlsInfo(version=version, cipher=cipher)
    if not der:
        return info
    return _parse_certificate(der, info, host)


def _parse_certificate(der: bytes, info: TlsInfo, host: str) -> TlsInfo:
    """Fill in the certificate details with `cryptography` when it is installed."""
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
    except ImportError:  # pragma: no cover - dependency is declared
        return info

    certificate = x509.load_der_x509_certificate(der)
    subject = certificate.subject.rfc4514_string()
    issuer = certificate.issuer.rfc4514_string()
    info.subject = subject
    info.issuer = issuer
    info.self_signed = subject == issuer
    info.not_after = certificate.not_valid_after_utc
    public_key = certificate.public_key()
    info.key_type = type(public_key).__name__.replace("_", " ").replace("PublicKey", "").strip()
    if isinstance(public_key, rsa.RSAPublicKey):
        info.key_bits = public_key.key_size

    names: list[str] = []
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names = san.value.get_values_for_type(x509.DNSName)
        names += [str(ip) for ip in san.value.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        names = []
    if not names:
        cn = certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        names = [attr.value for attr in cn]

    info.hostname_match = _hostname_matches(host, names)
    return info


def _hostname_matches(host: str, names: list[str]) -> bool:
    """Wildcard-aware match of a hostname against certificate names."""
    host = host.lower().rstrip(".")
    for name in names:
        name = name.lower().rstrip(".")
        if name == host:
            return True
        if name.startswith("*.") and host.count(".") >= name.count("."):
            suffix = name[1:]  # ".example.com"
            if host.endswith(suffix):
                prefix = host[: -len(suffix)]
                if prefix and "." not in prefix:
                    return True
    return False


def collect_findings(
    host: str,
    open_ports: list[int],
    timeout: float = 2.0,
    extra_http_ports: list[int] | None = None,
    extra_tls_ports: list[int] | None = None,
) -> list[Finding]:
    """Run every check against one host's open ports.

    ``extra_http_ports`` / ``extra_tls_ports`` let a caller point the HTTP and TLS
    checks at a port that is not in the usual list, which is how the tests drive
    them against a local server on an ephemeral port.
    """
    findings = assess_open_ports(host, open_ports)

    http_known = {80, 8000, 8008, 8080, 8081, 8888, 3000, 5000, 9000, 9090}
    tls_known = {443, 8443, 9443, 6443, 2376, 465, 993, 995}
    http_ports = [p for p in open_ports if p in http_known | set(extra_http_ports or [])]
    tls_ports = [p for p in open_ports if p in tls_known | set(extra_tls_ports or [])]

    for port in http_ports:
        info = probe_http(host, port, timeout=timeout)
        if info is not None:
            findings.extend(analyze_http(host, port, info, is_tls=False))

    for port in tls_ports:
        tls_info = probe_tls(host, port, timeout=timeout)
        if tls_info is None:
            continue
        findings.extend(analyze_tls(host, port, tls_info))
        http_info = probe_http(host, port, timeout=timeout, use_tls=True)
        if http_info is not None:
            findings.extend(analyze_http(host, port, http_info, is_tls=True))

    return sorted(findings, key=lambda f: (severity_rank(f.severity), f.host, f.port or 0))
