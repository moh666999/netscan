"""Asynchronous TCP connect scan.

Connect scan, not SYN scan: it needs no root and no raw sockets, so the tool runs
anywhere Python runs. The cost is that a full connection is made and logged by the
target, which is fine for the authorised, small-scope scans this tool is for.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import time
from dataclasses import dataclass, field


@dataclass
class PortResult:
    port: int
    open: bool
    latency_ms: float
    banner: str = ""
    error: str = ""


@dataclass
class HostResult:
    address: str
    ports: list[PortResult] = field(default_factory=list)
    duration_s: float = 0.0

    @property
    def open_ports(self) -> list[int]:
        return sorted(p.port for p in self.ports if p.open)

    def banner_for(self, port: int) -> str:
        for result in self.ports:
            if result.port == port:
                return result.banner
        return ""


async def _read_banner(reader: asyncio.StreamReader, timeout: float) -> str:
    """Some services announce themselves before the client says anything."""
    try:
        data = await asyncio.wait_for(reader.read(256), timeout=timeout)
    except (asyncio.TimeoutError, OSError):
        return ""
    text = data.decode("utf-8", errors="replace")
    return " ".join(text.split())[:200]


async def scan_port(
    address: str, port: int, timeout: float = 1.0, semaphore: asyncio.Semaphore | None = None
) -> PortResult:
    """Try one TCP connection. Open means the handshake completed."""
    sem = semaphore or asyncio.Semaphore(1)
    async with sem:
        started = time.perf_counter()
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(address, port), timeout=timeout
            )
            latency = (time.perf_counter() - started) * 1000
            banner = await _read_banner(reader, min(timeout, 0.5))
            return PortResult(port=port, open=True, latency_ms=round(latency, 1), banner=banner)
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError) as exc:
            return PortResult(port=port, open=False, latency_ms=0.0, error=type(exc).__name__)
        finally:
            if writer is not None:
                writer.close()
                with contextlib.suppress(OSError):
                    await writer.wait_closed()


async def scan_host(
    address: ipaddress.IPv4Address | str,
    ports: list[int],
    timeout: float = 1.0,
    concurrency: int = 200,
) -> HostResult:
    """Scan one host over the given ports, bounded by a concurrency limit."""
    host = str(address)
    started = time.perf_counter()
    semaphore = asyncio.Semaphore(max(1, concurrency))
    results = await asyncio.gather(
        *(scan_port(host, port, timeout=timeout, semaphore=semaphore) for port in ports)
    )
    return HostResult(
        address=host,
        ports=sorted(results, key=lambda r: r.port),
        duration_s=round(time.perf_counter() - started, 2),
    )


async def scan_hosts(
    addresses: list[ipaddress.IPv4Address],
    ports: list[int],
    timeout: float = 1.0,
    concurrency: int = 200,
) -> list[HostResult]:
    """Scan hosts one after another so a single host never floods the network."""
    return [
        await scan_host(address, ports, timeout=timeout, concurrency=concurrency)
        for address in addresses
    ]
