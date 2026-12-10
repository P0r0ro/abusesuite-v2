"""Guard for outbound requests to admin-configured URLs (webhooks, CRM).

Blocks loopback, link-local (cloud metadata), multicast/reserved, the Docker
bridge range and the compose service names, so an integration URL cannot be
used to reach the suite's own internals. Private LAN ranges are allowed only
when listed in WEBHOOK_ALLOWED_NETWORKS (company CRM / ticketing hosts).
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import List
from urllib.parse import urlparse

from app.config import settings

INTERNAL_HOSTNAMES = {
    "localhost", "postgres", "redis", "api", "worker", "beat", "web", "nginx", "postfix",
    "uptime-kuma", "kuma", "pg-backup",
    # legacy compose names
    "abusecve-postgres", "abusecve-redis", "abusecve-backend", "master-nginx",
}


class OutboundBlocked(ValueError):
    pass


def _allowed_networks() -> List[ipaddress._BaseNetwork]:
    nets = []
    for part in (settings.webhook_allowed_networks or "").split(","):
        part = part.strip()
        if part:
            nets.append(ipaddress.ip_network(part, strict=False))
    return nets


def _check_ip(ip: ipaddress._BaseAddress) -> None:
    if any(ip in net for net in _allowed_networks()):
        return
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        raise OutboundBlocked(f"Destination {ip} is not allowed")
    if ip.is_private:
        raise OutboundBlocked(
            f"Private address {ip} is not in WEBHOOK_ALLOWED_NETWORKS")


async def validate_url(url: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise OutboundBlocked("Only http and https URLs are allowed")
    host = (parsed.hostname or "").lower()
    if not host:
        raise OutboundBlocked("URL has no host")
    if host in INTERNAL_HOSTNAMES or host.endswith(".internal") and host.split(".")[0] in INTERNAL_HOSTNAMES:
        raise OutboundBlocked(f"Host {host} is an internal service")
    try:
        _check_ip(ipaddress.ip_address(host))
        return
    except ValueError:
        pass  # hostname
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80),
                                       type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise OutboundBlocked(f"Cannot resolve {host}")
    for info in infos:
        _check_ip(ipaddress.ip_address(info[4][0]))
