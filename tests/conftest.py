"""Local servers so the scan tests never touch the network."""

from __future__ import annotations

import http.server
import ssl
import subprocess
import threading

import pytest


class _QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):  # noqa: N802 - http.server naming
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "TestServer/9.9")
        self.end_headers()

    def do_GET(self):  # noqa: N802
        self.do_HEAD()

    def log_message(self, *args):  # keep the test output clean
        return


def _serve(tls_context: ssl.SSLContext | None = None):
    server = http.server.HTTPServer(("127.0.0.1", 0), _QuietHandler)
    if tls_context is not None:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


@pytest.fixture(scope="session")
def http_server():
    server, _ = _serve()
    yield "127.0.0.1", server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture(scope="session")
def tls_server(tmp_path_factory):
    """An HTTPS server with a freshly generated self-signed certificate."""
    if subprocess.run(["which", "openssl"], capture_output=True).returncode != 0:
        pytest.skip("openssl not available to generate a test certificate")

    workdir = tmp_path_factory.mktemp("tls")
    cert = workdir / "cert.pem"
    key = workdir / "key.pem"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(key),
            "-out",
            str(cert),
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=cert, keyfile=key)
    server, _ = _serve(context)
    yield "127.0.0.1", server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture
def free_port() -> int:
    """A port nothing is listening on."""
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


@pytest.fixture
def sample_report():
    from netscan.checks import Finding
    from netscan.report import ScanReport
    from netscan.scanner import HostResult, PortResult

    host = HostResult(
        address="10.0.0.5",
        ports=[
            PortResult(port=22, open=True, latency_ms=1.2, banner="SSH-2.0-OpenSSH_9.6"),
            PortResult(port=23, open=True, latency_ms=1.4),
            PortResult(port=80, open=False, latency_ms=0.0, error="ConnectionRefusedError"),
        ],
        duration_s=0.4,
    )
    findings = [
        Finding(
            id="port-23",
            title="telnet reachable on the network",
            severity="critical",
            host="10.0.0.5",
            port=23,
            evidence="cleartext remote shell",
            remediation="Disable Telnet and use SSH instead.",
            category="exposed-service",
        ),
        Finding(
            id="http-headers-80",
            title="Missing HTTP security headers",
            severity="low",
            host="10.0.0.5",
            port=80,
            evidence="response did not set: CSP",
            remediation="Set CSP.",
            category="misconfiguration",
        ),
    ]
    return ScanReport(
        targets=["10.0.0.5"],
        hosts=[host],
        findings=findings,
        ports_scanned=3,
        duration_s=0.4,
    )
