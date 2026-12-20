from __future__ import annotations

import json
import socket
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

COMMON_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
}


@dataclass
class PortCheckResult:
    port: int
    service: str
    open: bool
    latency_ms: float | None
    banner: str | None = None


def reverse_dns(ip: str, timeout: float = 2.0) -> str | None:
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except (socket.herror, socket.gaierror, TimeoutError, OSError):
        return None
    finally:
        socket.setdefaulttimeout(old_timeout)


def fetch_rdap_summary(ip: str, timeout: float = 4.0) -> dict[str, object] | None:
    url = f"https://rdap.arin.net/registry/ip/{ip}"
    req = urllib.request.Request(url, headers={"Accept": "application/rdap+json, application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        return {
            "handle": payload.get("handle"),
            "name": payload.get("name"),
            "country": payload.get("country"),
            "start_address": payload.get("startAddress"),
            "end_address": payload.get("endAddress"),
        }
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return None


def _grab_banner(conn: socket.socket, ip: str, port: int, timeout: float) -> str | None:
    conn.settimeout(min(timeout, 1.5))
    try:
        if port in (80, 8080):
            req = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode("ascii", errors="ignore")
            conn.sendall(req)
        data = conn.recv(256)
        if not data:
            return None
        text = data.decode("utf-8", errors="replace").strip()
        first_line = text.splitlines()[0] if text.splitlines() else ""
        return first_line[:120] or None
    except OSError:
        return None


def check_tcp_port(
    ip: str,
    port: int,
    *,
    timeout: float = 1.5,
    grab_banner: bool = False,
) -> PortCheckResult:
    service = COMMON_SERVICES.get(port, "unknown")
    start = time.perf_counter()
    try:
        with socket.create_connection((ip, port), timeout=timeout) as conn:
            elapsed = (time.perf_counter() - start) * 1000
            banner = _grab_banner(conn, ip, port, timeout) if grab_banner else None
            return PortCheckResult(
                port=port,
                service=service,
                open=True,
                latency_ms=round(elapsed, 2),
                banner=banner,
            )
    except (TimeoutError, ConnectionRefusedError, OSError):
        return PortCheckResult(port=port, service=service, open=False, latency_ms=None)
      
