from __future__ import annotations

import argparse
import json
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

from .passive_intel import check_tcp_port, fetch_rdap_summary, reverse_dns
from .reporter import build_report, write_json_report, write_markdown_report
from .validator import expand_targets


def parse_ports(raw_ports: list[str]) -> list[int]:
    ports: set[int] = set()
    for item in raw_ports:
        for token in item.split(","):
            token = token.strip()
            if not token:
                continue
            if "-" in token:
                start_s, end_s = token.split("-", 1)
                start, end = int(start_s), int(end_s)
                if not (1 <= start <= end <= 65535):
                    raise ValueError(f"Invalid port range: {token}")
                ports.update(range(start, end + 1))
            else:
                port = int(token)
                if not (1 <= port <= 65535):
                    raise ValueError(f"Invalid port: {port}")
                ports.add(port)
    return sorted(ports)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Advanced Authorized IP Scope & Recon Scanner")
    parser.add_argument("target", help="Target IPv4/IPv6 address or CIDR (e.g., 8.8.8.8 or 192.168.1.0/29)")
    parser.add_argument(
        "--ports",
        nargs="+",
        default=["80,443"],
        help="Ports/ranges to check (e.g., --ports 22 80-85 443 or 22,80,443)",
    )
    parser.add_argument("--allow-private", action="store_true", help="Allow RFC1918/local lab targets")
    parser.add_argument("--max-hosts", type=int, default=256, help="Max hosts from CIDR expansion")
    parser.add_argument("--timeout", type=float, default=1.5, help="Socket timeout in seconds")
    parser.add_argument("--workers", type=int, default=16, help="Max concurrent port workers")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay in seconds between host scans")
    parser.add_argument("--banners", action="store_true", help="Attempt lightweight service banner grab")
    parser.add_argument("--rdap", action="store_true", help="Fetch passive RDAP metadata for IPv4")
    parser.add_argument("--output", default=None, help="Optional JSON report path")
    parser.add_argument("--md", default=None, help="Optional Markdown report path")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    targets = expand_targets(
        args.target,
        allow_private=args.allow_private,
        max_hosts=args.max_hosts,
    )
    ports = parse_ports(args.ports)

    hosts_report: list[dict[str, object]] = []
    for idx, info in enumerate(targets):
        if idx > 0 and args.delay > 0:
            time.sleep(args.delay)

        ptr = reverse_dns(info.ip, timeout=args.timeout)
        rdap = fetch_rdap_summary(info.ip) if (args.rdap and info.version == 4) else None

        port_results: list[dict[str, object]] = []
        workers = max(1, min(args.workers, len(ports) or 1))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {
                pool.submit(
                    check_tcp_port,
                    info.ip,
                    port,
                    timeout=args.timeout,
                    grab_banner=args.banners,
                ): port
                for port in ports
            }
            for future in as_completed(futures):
                res = future.result()
                port_results.append(
                    {
                        "port": res.port,
                        "service": res.service,
                        "open": res.open,
                        "latency_ms": res.latency_ms,
                        "banner": res.banner,
                    }
                )

        port_results.sort(key=lambda item: int(item["port"]))
        hosts_report.append(
            {
                "target": {
                    "ip": info.ip,
                    "version": info.version,
                    "is_global": info.is_global,
                    "is_private": info.is_private,
                    "is_loopback": info.is_loopback,
                    "is_link_local": info.is_link_local,
                    "is_reserved": info.is_reserved,
                },
                "reverse_dns": ptr,
                "rdap": rdap,
                "ports": port_results,
            }
        )

    report = build_report(hosts_report)

    if args.output:
        saved = write_json_report(report, args.output)
        print(f"JSON report saved to {saved}")
    if args.md:
        saved_md = write_markdown_report(report, args.md)
        print(f"Markdown report saved to {saved_md}")
    if not args.output and not args.md:
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
  
