"""Target parsing with a hard guard against scanning things you do not own.

The default policy is deliberate: private, loopback and link-local addresses only.
Scanning the public internet from a script is how people end up on the wrong side
of a network abuse policy, so it takes an explicit --allow-public flag and prints
a warning that stays in the report.
"""

from __future__ import annotations

import ipaddress
import socket


class TargetError(ValueError):
    """Raised when a target is malformed or outside the allowed scope."""


def is_private(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified
    )


def expand(
    target: str, allow_public: bool = False, max_hosts: int = 256
) -> list[ipaddress.IPv4Address]:
    """Turn one target (IP, CIDR or hostname) into a list of addresses."""
    target = target.strip()
    if not target:
        raise TargetError("empty target")

    try:
        network = ipaddress.ip_network(target, strict=False)
        is_network = "/" in target
    except ValueError:
        network = None
        is_network = False

    if is_network and network is not None:
        hosts = list(network.hosts()) or [network.network_address]
        if len(hosts) > max_hosts:
            raise TargetError(
                f"{target} expands to {len(hosts)} hosts; the cap is {max_hosts}. "
                "Split it into smaller ranges."
            )
        addresses = hosts
    else:
        try:
            addresses = [ipaddress.ip_address(target)]
        except ValueError:
            try:
                resolved = socket.gethostbyname(target)
            except OSError as exc:
                raise TargetError(f"cannot resolve {target!r}") from exc
            addresses = [ipaddress.ip_address(resolved)]

    if not allow_public:
        public = [str(a) for a in addresses if not is_private(a)]
        if public:
            raise TargetError(
                f"{public[0]} is a public address. This tool refuses to scan it without "
                "--allow-public, and you should only pass that flag for hosts you are "
                "authorised to test."
            )
    return addresses


def expand_all(
    targets: list[str], allow_public: bool = False, max_hosts: int = 256
) -> list[ipaddress.IPv4Address]:
    """Expand several targets, de-duplicated and in input order."""
    seen: dict[str, ipaddress.IPv4Address] = {}
    for target in targets:
        for address in expand(target, allow_public=allow_public, max_hosts=max_hosts):
            seen.setdefault(str(address), address)
    if not seen:
        raise TargetError("no targets")
    if len(seen) > max_hosts:
        raise TargetError(f"{len(seen)} hosts in total; the cap is {max_hosts}")
    return list(seen.values())
