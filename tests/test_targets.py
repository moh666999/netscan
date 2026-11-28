from __future__ import annotations

import ipaddress

import pytest

from netscan.targets import TargetError, expand, expand_all, is_private


def test_private_addresses_are_allowed():
    assert [str(a) for a in expand("192.168.1.10")] == ["192.168.1.10"]
    assert [str(a) for a in expand("127.0.0.1")] == ["127.0.0.1"]


def test_public_address_needs_the_flag():
    with pytest.raises(TargetError, match="public address"):
        expand("8.8.8.8")
    assert [str(a) for a in expand("8.8.8.8", allow_public=True)] == ["8.8.8.8"]


def test_cidr_expands_to_hosts():
    assert [str(a) for a in expand("10.0.0.0/30")] == ["10.0.0.1", "10.0.0.2"]


def test_cidr_over_the_cap_is_refused():
    with pytest.raises(TargetError, match="cap"):
        expand("10.0.0.0/16")


def test_hostname_resolves():
    assert str(expand("localhost")[0]) == "127.0.0.1"


def test_bad_target_is_refused():
    with pytest.raises(TargetError):
        expand("not a host at all")


def test_expand_all_deduplicates():
    hosts = expand_all(["127.0.0.1", "127.0.0.1", "10.1.1.1"])
    assert [str(h) for h in hosts] == ["127.0.0.1", "10.1.1.1"]


def test_is_private_covers_loopback_and_link_local():
    assert is_private(ipaddress.ip_address("10.0.0.1"))
    assert is_private(ipaddress.ip_address("169.254.1.1"))
    assert not is_private(ipaddress.ip_address("1.1.1.1"))
