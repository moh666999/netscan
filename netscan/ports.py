"""Port list handling and the risk table used to turn open ports into findings."""

from __future__ import annotations

# Curated list of ports worth checking on a normal host. Not a full 65535 sweep:
# a connect scan of every port is slow and noisy, and these are the services that
# actually show up in a report.
TOP_PORTS = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    111,
    135,
    139,
    143,
    161,
    389,
    443,
    445,
    465,
    587,
    631,
    993,
    995,
    1080,
    1433,
    1521,
    2049,
    2375,
    2376,
    3000,
    3306,
    3389,
    5000,
    5432,
    5601,
    5900,
    6379,
    6443,
    7001,
    8000,
    8008,
    8080,
    8081,
    8443,
    8888,
    9000,
    9090,
    9200,
    9300,
    10250,
    11211,
    27017,
    27018,
]

# port -> (service, severity, why it matters, how to fix it)
PORT_RISK: dict[int, tuple[str, str, str, str]] = {
    21: (
        "ftp",
        "high",
        "FTP sends the username and password in cleartext, and anonymous access is "
        "common on old installs.",
        "Replace FTP with SFTP or FTPS, or block the port at the firewall.",
    ),
    23: (
        "telnet",
        "critical",
        "Telnet is a cleartext remote shell: anyone on the path can read the session "
        "and the credentials.",
        "Disable Telnet and use SSH instead.",
    ),
    69: (
        "tftp",
        "high",
        "TFTP has no authentication at all and is often used to pull router and "
        "device configuration files.",
        "Disable TFTP unless a device genuinely needs it, and restrict it by source IP.",
    ),
    111: (
        "rpcbind",
        "high",
        "rpcbind exposes which RPC services are registered and is a classic "
        "amplification and enumeration target.",
        "Block port 111 at the firewall and expose only the RPC services that are needed.",
    ),
    135: (
        "msrpc",
        "high",
        "The Windows RPC endpoint mapper should never be reachable from an untrusted network.",
        "Block 135 at the perimeter; keep it on the internal management network only.",
    ),
    139: (
        "netbios-ssn",
        "high",
        "NetBIOS session service leaks host and share information and is abused for relay attacks.",
        "Disable NetBIOS over TCP/IP and block 139 at the perimeter.",
    ),
    445: (
        "smb",
        "critical",
        "SMB exposed to an untrusted network is how ransomware spreads laterally.",
        "Block 445 at the perimeter, disable SMBv1, and require signing.",
    ),
    512: (
        "exec",
        "critical",
        "The r-services trust host-based authentication and are trivially spoofed.",
        "Disable rexec/rlogin/rsh and use SSH.",
    ),
    513: (
        "login",
        "critical",
        "The r-services trust host-based authentication and are trivially spoofed.",
        "Disable rexec/rlogin/rsh and use SSH.",
    ),
    514: (
        "shell",
        "critical",
        "The r-services trust host-based authentication and are trivially spoofed.",
        "Disable rexec/rlogin/rsh and use SSH.",
    ),
    1433: (
        "mssql",
        "high",
        "A database port reachable from the network widens the attack surface to "
        "credential brute force and SQL injection chains.",
        "Restrict 1433 to application hosts, or put the database behind a private subnet.",
    ),
    1521: (
        "oracle",
        "high",
        "A database listener reachable from the network exposes the SID list and the "
        "login surface.",
        "Restrict the listener by source IP and keep it off the perimeter.",
    ),
    2049: (
        "nfs",
        "high",
        "NFS exports are frequently mounted without authentication or with world-readable shares.",
        "Restrict exports by host and use Kerberos (sec=krb5) where possible.",
    ),
    2375: (
        "docker-api",
        "critical",
        "An unauthenticated Docker API is remote root on the host: it can start a "
        "privileged container and mount the host filesystem.",
        "Never expose 2375. Use the TLS port 2376 with client certificates, or a socket only.",
    ),
    3306: (
        "mysql",
        "high",
        "A database port reachable from the network widens the attack surface to "
        "credential brute force.",
        "Bind MySQL to localhost or a private interface and restrict it by source IP.",
    ),
    3389: (
        "rdp",
        "high",
        "Exposed RDP is the most common entry point for ransomware operators.",
        "Put RDP behind a VPN or a zero-trust gateway, and require MFA.",
    ),
    5432: (
        "postgres",
        "high",
        "A database port reachable from the network widens the attack surface to "
        "credential brute force.",
        "Restrict pg_hba.conf to application hosts and block 5432 at the perimeter.",
    ),
    5900: (
        "vnc",
        "high",
        "VNC often runs with a weak or absent password and no transport encryption.",
        "Tunnel VNC over SSH or a VPN, and set a strong password.",
    ),
    6379: (
        "redis",
        "critical",
        "Redis has no authentication by default, and an open instance is routinely "
        "used to write SSH keys or cron jobs on the host.",
        "Bind Redis to localhost, set requirepass, and block 6379 at the firewall.",
    ),
    6443: (
        "kubernetes-api",
        "high",
        "The Kubernetes API server should not be reachable from untrusted networks.",
        "Restrict the API server to a management network and enable authorization.",
    ),
    9200: (
        "elasticsearch",
        "high",
        "Elasticsearch has no authentication in its default configuration and often "
        "holds sensitive indices.",
        "Enable security features, bind to a private interface, and restrict by source IP.",
    ),
    10250: (
        "kubelet",
        "critical",
        "The kubelet API allows command execution in pods when anonymous auth is on.",
        "Disable anonymous auth on the kubelet and restrict 10250 to the control plane.",
    ),
    11211: (
        "memcached",
        "high",
        "Memcached has no authentication and is a well-known reflection and amplification vector.",
        "Bind Memcached to localhost and block UDP/11211 at the perimeter.",
    ),
    27017: (
        "mongodb",
        "high",
        "MongoDB historically ships with no authentication, and open instances are "
        "mass-scraped and ransomed.",
        "Enable authorization, bind to a private interface, and restrict by source IP.",
    ),
    27018: (
        "mongodb",
        "high",
        "The second MongoDB port carries the same exposure as 27017.",
        "Enable authorization, bind to a private interface, and restrict by source IP.",
    ),
}


class PortSpecError(ValueError):
    """Raised when a --ports value cannot be parsed."""


def parse_ports(spec: str | None, top: bool = False) -> list[int]:
    """Parse ``"22,80,8000-8010"`` into a sorted list of ports.

    ``top=True`` or an empty spec returns the curated TOP_PORTS list.
    """
    if top or not spec or spec.strip().lower() in {"top", "default"}:
        return list(TOP_PORTS)

    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start_s, _, end_s = chunk.partition("-")
            try:
                start, end = int(start_s), int(end_s)
            except ValueError as exc:
                raise PortSpecError(f"bad port range {chunk!r}") from exc
            if start > end:
                start, end = end, start
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise PortSpecError(f"port out of range in {chunk!r}")
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(chunk)
            except ValueError as exc:
                raise PortSpecError(f"bad port {chunk!r}") from exc
            if not 1 <= port <= 65535:
                raise PortSpecError(f"port out of range: {port}")
            ports.add(port)

    if not ports:
        raise PortSpecError("no ports selected")
    if len(ports) > 4096:
        raise PortSpecError(
            f"{len(ports)} ports selected; cap is 4096 per scan. Use --ports top or a range."
        )
    return sorted(ports)


def risk_for(port: int) -> tuple[str, str, str, str] | None:
    """Return the risk entry for a port, if it has one."""
    return PORT_RISK.get(port)
