from __future__ import annotations

import pytest

from netscan.ports import TOP_PORTS, PortSpecError, parse_ports, risk_for


def test_top_is_the_default():
    assert parse_ports("top") == TOP_PORTS
    assert parse_ports(None) == TOP_PORTS
    assert parse_ports("") == TOP_PORTS


def test_single_ports_are_sorted_and_deduplicated():
    assert parse_ports("443,80,80,22") == [22, 80, 443]


def test_ranges_expand():
    assert parse_ports("8000-8003") == [8000, 8001, 8002, 8003]


def test_reversed_range_is_normalised():
    assert parse_ports("90-88") == [88, 89, 90]


@pytest.mark.parametrize("spec", ["abc", "22,xyz", "0", "70000", "80-70000"])
def test_bad_specs_are_rejected(spec):
    with pytest.raises(PortSpecError):
        parse_ports(spec)


def test_huge_ranges_are_capped():
    with pytest.raises(PortSpecError):
        parse_ports("1-5000")


def test_risk_table_covers_the_dangerous_services():
    for port in (23, 445, 6379, 2375, 10250):
        assert risk_for(port) is not None
    assert risk_for(65000) is None
