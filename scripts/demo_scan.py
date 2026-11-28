"""Reproduce the sample report: start a few local listeners, scan them, write the report.

    python scripts/demo_scan.py

Nothing leaves the machine: the targets are 127.0.0.1 and the services are
started by this script on high ports.
"""

from __future__ import annotations

import http.server
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

HTTP_PORT = 8888
BARE_PORTS = (3306, 6379, 9200)  # stand-ins for a database, a cache and a search node
SCAN_PORTS = "22,443,3306,6379,8888,9200"


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):  # noqa: N802
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "Apache/2.4.29 (Ubuntu)")
        self.end_headers()

    def log_message(self, *args):
        return


def _serve_http(server: http.server.HTTPServer) -> None:
    server.serve_forever()


def _serve_bare(sock: socket.socket) -> None:
    while True:
        try:
            conn, _ = sock.accept()
            conn.close()
        except OSError:
            return


def main() -> int:
    httpd = http.server.HTTPServer(("127.0.0.1", HTTP_PORT), _Handler)
    bare = []
    for port in BARE_PORTS:
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))
        sock.listen(5)
        bare.append(sock)

    threads = [threading.Thread(target=_serve_http, args=(httpd,), daemon=True)]
    threads += [threading.Thread(target=_serve_bare, args=(s,), daemon=True) for s in bare]
    for thread in threads:
        thread.start()
    time.sleep(0.5)

    root = Path(__file__).resolve().parents[1]
    command = [
        sys.executable,
        "-m",
        "netscan.cli",
        "scan",
        "127.0.0.1",
        "--ports",
        SCAN_PORTS,
        "--timeout",
        "0.5",
        "--md",
        str(root / "examples" / "sample-report.md"),
        "--json",
        str(root / "examples" / "sample-report.json"),
    ]
    try:
        completed = subprocess.run(command, check=False)
    finally:
        httpd.shutdown()
        for sock in bare:
            sock.close()
    return completed.returncode


if __name__ == "__main__":
    sys.exit(main())
