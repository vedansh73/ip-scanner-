from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __author__, __discord__, __website__


def build_report(hosts: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "developer": {
            "name": __author__,
            "website": __website__,
            "discord": __discord__,
        },
        "host_count": len(hosts),
        "hosts": hosts,
    }


def write_json_report(report: dict[str, Any], output_path: str | Path) -> Path:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return path


def write_markdown_report(report: dict[str, Any], output_path: str | Path) -> Path:
    dev = report["developer"]
    lines = [
        "# IP Scope Scan Report",
        "",
        f"- **Generated:** {report['generated_at']}",
        f"- **Developer:** {dev['name']} ({dev['website']} | {dev['discord']})",
        f"- **Hosts Scanned:** {report['host_count']}",
        "",
    ]

    for host in report["hosts"]:
        target = host["target"]
        lines.append(f"## {target['ip']} (PTR: {host.get('reverse_dns') or 'N/A'})")
        rdap = host.get("rdap")
        if rdap:
            lines.append(
                f"- **RDAP:** {rdap.get('name') or 'N/A'} | Country: {rdap.get('country') or 'N/A'} | "
                f"Range: {rdap.get('start_address') or '?'} - {rdap.get('end_address') or '?'}"
            )
        open_ports = [p for p in host["ports"] if p["open"]]
        if not open_ports:
            lines.append("- **Open Ports:** None observed")
        else:
            lines.append("| Port | Service | Latency (ms) | Banner |")
            lines.append("| --- | --- | --- | --- |")
            for p in open_ports:
                banner = (p.get("banner") or "-").replace("|", "\\|")
                lines.append(f"| {p['port']} | {p['service']} | {p['latency_ms']} | {banner} |")
        lines.append("")

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines), encoding="utf-8")
    return path
  
