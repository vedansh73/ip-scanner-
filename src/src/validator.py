from __future__ import annotations

import ipaddress
from dataclasses import dataclass


@dataclass(frozen=True)
class IPClassification:
    ip: str
    version: int
    is_private: bool
    is_loopback: bool
    is_multicast: bool
    is_reserved: bool
    is_link_local: bool
    is_global: bool


def classify_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> IPClassification:
    return IPClassification(
        ip=str(addr),
        version=addr.version,
        is_private=addr.is_private,
        is_loopback=addr.is_loopback,
        is_multicast=addr.is_multicast,
        is_reserved=addr.is_reserved,
        is_link_local=addr.is_link_local,
        is_global=addr.is_global,
    )


def validate_ip(raw_ip: str) -> IPClassification:
    addr = ipaddress.ip_address(raw_ip.strip())
    return classify_ip(addr)


def expand_targets(
    target: str,
    *,
    allow_private: bool = False,
    max_hosts: int = 256,
) -> list[IPClassification]:
    cleaned = target.strip()
    results: list[IPClassification] = []

    if "/" in cleaned:
        network = ipaddress.ip_network(cleaned, strict=False)
        hosts = list(network.hosts()) if network.num_addresses > 2 else [network.network_address]
        if len(hosts) > max_hosts:
            raise ValueError(
                f"Target expansion ({len(hosts)} hosts) exceeds --max-hosts ({max_hosts})."
            )
        candidates = hosts
    else:
        candidates = [ipaddress.ip_address(cleaned)]

    for addr in candidates:
        info = classify_ip(addr)
        if (info.is_private or info.is_loopback or info.is_link_local) and not allow_private:
            raise ValueError(
                f"Target {info.ip} is non-public/local. Pass --allow-private for authorized lab scans."
            )
        results.append(info)

    return results
  
