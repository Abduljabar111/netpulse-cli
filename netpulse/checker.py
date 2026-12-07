"""Core network, DNS, and TLS inspection helpers."""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class CheckResult:
    target: str
    port: int
    reachable: bool
    healthy: bool
    latency_ms: float | None = None
    ssl_days_remaining: int | None = None
    resolved_ips: list[str] = field(default_factory=list)
    error: str | None = None


def resolve_dns(host: str) -> list[str]:
    """Resolve IPv4/IPv6 addresses for a hostname."""
    ips: list[str] = []
    addr_info = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    for entry in addr_info:
        ip = entry[4][0]
        if ip not in ips:
            ips.append(ip)
    return ips


def get_ssl_expiry_days(host: str, port: int, timeout: float) -> int | None:
    """Return days until TLS certificate expires, or None if not TLS."""
    if port not in (443, 8443):
        return None

    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            cert = tls_sock.getpeercert()
            if not cert or "notAfter" not in cert:
                return None
            expires_at = datetime.strptime(
                cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=timezone.utc)
            delta = expires_at - datetime.now(timezone.utc)
            return delta.days


def inspect_target(
    host: str,
    port: int = 443,
    timeout: float = 3.0,
    ssl_warn_days: int = 14,
) -> CheckResult:
    """Run DNS resolution, TCP reachability check, and optional TLS expiry check."""
    start = time.perf_counter()
    try:
        ips = resolve_dns(host)
        with socket.create_connection((host, port), timeout=timeout):
            elapsed_ms = (time.perf_counter() - start) * 1000.0

        ssl_days: int | None = None
        healthy = True
        error: str | None = None

        try:
            ssl_days = get_ssl_expiry_days(host, port, timeout)
            if ssl_days is not None and ssl_days < 0:
                healthy = False
                error = "SSL certificate expired"
            elif ssl_days is not None and ssl_days <= ssl_warn_days:
                healthy = False
                error = f"SSL expires in {ssl_days} days"
        except ssl.SSLError as exc:
            healthy = False
            error = f"TLS error: {exc.reason or exc}"

        return CheckResult(
            target=host,
            port=port,
            reachable=True,
            healthy=healthy,
            latency_ms=round(elapsed_ms, 2),
            ssl_days_remaining=ssl_days,
            resolved_ips=ips,
            error=error,
        )
    except OSError as exc:
        return CheckResult(
            target=host,
            port=port,
            reachable=False,
            healthy=False,
            latency_ms=None,
            ssl_days_remaining=None,
            resolved_ips=[],
            error=str(exc),
        )