"""Command line entry point.

netscan scan 192.168.1.10
netscan scan 192.168.1.0/28 --ports top --md report.md --json report.json
netscan scan 10.0.0.5 --ports 22,80,443,8000-8100 --timeout 0.5
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import time
from pathlib import Path

from netscan import __version__
from netscan.checks import SEVERITY_ORDER, collect_findings, risk_score, severity_rank
from netscan.ports import PortSpecError, parse_ports
from netscan.report import ScanReport, write_reports
from netscan.scanner import scan_hosts
from netscan.targets import TargetError, expand_all

BANNER = (
    "netscan: only scan hosts you own or have written permission to test. "
    "The tool refuses public addresses unless you pass --allow-public."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netscan",
        description="TCP port scanner with a read-only vulnerability report.",
    )
    parser.add_argument("--version", action="version", version=f"netscan {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="scan one or more targets and write a report")
    scan.add_argument(
        "targets", nargs="+", help="IP, CIDR or hostname (private addresses by default)"
    )
    scan.add_argument(
        "--ports",
        default="top",
        help="ports to scan: 'top' (default), '22,80,443' or a range like '8000-8100'",
    )
    scan.add_argument(
        "--timeout", type=float, default=1.0, help="per-connection timeout in seconds"
    )
    scan.add_argument("--concurrency", type=int, default=200, help="parallel connections per host")
    scan.add_argument("--max-hosts", type=int, default=256, help="cap on hosts in one scan")
    scan.add_argument("--json", dest="json_path", type=Path, help="write the JSON report here")
    scan.add_argument("--md", dest="md_path", type=Path, help="write the Markdown report here")
    scan.add_argument(
        "--allow-public",
        action="store_true",
        help="permit public addresses (only for hosts you are authorised to test)",
    )
    scan.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low"],
        default=None,
        help="exit with status 2 when a finding at or above this severity is present",
    )
    return parser


def _print_summary(report: ScanReport, written: list[Path], fail_on: str | None) -> int:
    counts = report.counts()
    print()
    print(
        f"netscan {__version__}  |  {len(report.hosts)} host(s)  |  "
        f"{report.ports_scanned} ports each  |  {report.duration_s:.1f}s"
    )
    print("-" * 72)
    for host in report.hosts:
        ports = ", ".join(str(p) for p in host.open_ports) or "no open ports"
        host_findings = [f for f in report.findings if f.host == host.address]
        print(f"{host.address:<16} {ports}")
        for finding in host_findings:
            where = f" (port {finding.port})" if finding.port else ""
            print(f"    [{finding.severity.upper():<8}] {finding.title}{where}")
    print("-" * 72)
    summary = "  ".join(
        f"{severity}={counts[severity]}" for severity in SEVERITY_ORDER if counts[severity]
    )
    score = risk_score(report.findings)
    print(f"findings: {len(report.findings)}  ({summary or 'none'})   risk score: {score}/100")
    for path in written:
        print(f"report written: {path}")

    if fail_on:
        threshold = severity_rank(fail_on)
        worst = min(
            (severity_rank(f.severity) for f in report.findings), default=len(SEVERITY_ORDER)
        )
        if worst <= threshold:
            print(f"failing: a finding at or above {fail_on} is present", file=sys.stderr)
            return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "scan":  # pragma: no cover - argparse enforces this
        parser.error("unknown command")

    print(BANNER)
    try:
        addresses = expand_all(
            args.targets, allow_public=args.allow_public, max_hosts=args.max_hosts
        )
        ports = parse_ports(args.ports)
    except (TargetError, PortSpecError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.allow_public:
        print("WARNING: --allow-public set. Only continue on hosts you are authorised to test.")

    started = time.perf_counter()
    hosts = asyncio.run(
        scan_hosts(addresses, ports, timeout=args.timeout, concurrency=args.concurrency)
    )
    findings = []
    for host in hosts:
        if host.open_ports:
            findings.extend(collect_findings(host.address, host.open_ports, timeout=args.timeout))

    report = ScanReport(
        targets=args.targets,
        hosts=hosts,
        findings=findings,
        ports_scanned=len(ports),
        duration_s=time.perf_counter() - started,
        allow_public=args.allow_public,
    )

    json_path = args.json_path
    md_path = args.md_path
    if json_path is None and md_path is None:
        json_path = Path("netscan-report.json")
        md_path = Path("netscan-report.md")
    written = write_reports(report, json_path, md_path)
    return _print_summary(report, written, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
