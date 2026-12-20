import pytest

from src.cli import parse_ports
from src.validator import expand_targets, validate_ip


def test_public_ipv4():
    res = validate_ip("8.8.8.8")
    assert res.version == 4
    assert res.is_global is True


def test_private_ipv4_blocked_by_default():
    with pytest.raises(ValueError):
        expand_targets("192.168.1.1", allow_private=False)


def test_private_cidr_allowed_when_flagged():
    hosts = expand_targets("192.168.1.0/30", allow_private=True)
    assert [h.ip for h in hosts] == ["192.168.1.1", "192.168.1.2"]


def test_parse_ports_ranges_and_csv():
    assert parse_ports(["443", "80-82,22"]) == [22, 80, 81, 82, 443]
  
