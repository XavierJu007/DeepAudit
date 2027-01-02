"""SSRF validation, DNS public-IP resolution, and IP-pinned httpx transport."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Any
from urllib.parse import urlsplit

import httpx

from . import _on_attr
from .constants import (
    _BLOCKED_HOST_SUFFIXES,
    _CGNAT_NET,
    _UNICODE_DOTS,
    ResolverFn,
)


def _is_blocked_ip(raw_ip: str) -> bool:
    if "%" in raw_ip:
        return True
    ip = ipaddress.ip_address(raw_ip)
    if isinstance(ip, ipaddress.IPv6Address) and ip.scope_id is not None:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
        or (isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local)
        or (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET)
    )


def _parse_webhook_host(
    raw_host: str,
) -> tuple[str, ipaddress.IPv4Address | ipaddress.IPv6Address | None]:
    if not raw_host or any(ord(ch) <= 32 or ord(ch) == 127 for ch in raw_host):
        raise ValueError("Webhook URL contains invalid characters")
    if "%" in raw_host:
        raise ValueError(f"Webhook host must not contain IPv6 zone identifier: {raw_host}")
    if any(dot in raw_host for dot in _UNICODE_DOTS):
        raise ValueError(f"Webhook host contains disallowed Unicode dot separator: {raw_host}")

    raw_lower = raw_host.lower().rstrip(".")
    if not raw_lower:
        raise ValueError("Webhook URL must include a hostname")

    if ":" in raw_lower:
        host = raw_lower
    else:
        try:
            host = raw_lower.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            raise ValueError(f"Webhook host is not a valid domain name: {raw_host}") from None
        if not host:
            raise ValueError("Webhook URL must include a hostname")

    if host in {"localhost", "localhost.localdomain"} or host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise ValueError(f"Webhook host is not allowed: {host}")

    try:
        ip_literal = ipaddress.ip_address(host)
    except ValueError:
        ip_literal = None

    if ip_literal is not None:
        is_blocked_fn = _on_attr("_is_blocked_ip", _is_blocked_ip)
        if raw_lower != host or is_blocked_fn(str(ip_literal)):
            raise ValueError(f"Webhook IP address is not allowed: {raw_host}")
        return host, ip_literal

    if ":" not in host:
        socket_mod = _on_attr("socket", socket)
        try:
            socket_mod.inet_aton(host)
        except OSError:
            pass
        else:
            raise ValueError(f"Webhook IP address is not allowed: {raw_host}")

    return host, None


def _extract_resolved_ip(entry: Any) -> str | None:
    if isinstance(entry, str):
        return entry
    if isinstance(entry, (tuple, list)) and len(entry) >= 5:
        sockaddr = entry[4]
        if isinstance(sockaddr, (tuple, list)) and sockaddr and isinstance(sockaddr[0], str):
            return sockaddr[0]
    return None


def _resolve_public_ips(
    host: str,
    port: int,
    *,
    resolver: ResolverFn | None = None,
) -> list[str]:
    socket_mod = _on_attr("socket", socket)
    extract_fn = _on_attr("_extract_resolved_ip", _extract_resolved_ip)
    is_blocked_fn = _on_attr("_is_blocked_ip", _is_blocked_ip)

    try:
        records = (
            list(resolver(host, port))
            if resolver is not None
            else socket_mod.getaddrinfo(host, port, type=socket_mod.SOCK_STREAM)
        )
    except OSError as exc:
        raise ValueError(f"Failed to resolve webhook host {host}: {exc}") from None

    resolved_ips: list[str] = []
    for record in records:
        ip_str = extract_fn(record)
        if ip_str:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise ValueError(f"Webhook host resolved to no addresses: {host}")

    for ip_str in resolved_ips:
        try:
            blocked = is_blocked_fn(ip_str)
        except ValueError:
            raise ValueError(f"Invalid resolved IP address for host {host}") from None
        if blocked:
            raise ValueError(f"Webhook host {host} resolves to a disallowed IP address")
    return resolved_ips


def validate_outbound_webhook_url(
    url: str,
    *,
    resolver: ResolverFn | None = None,
    resolve_dns: bool = True,
) -> str:
    """Validate an outbound HTTPS webhook URL against SSRF targets.

    Rejects non-HTTPS schemes, embedded credentials, localhost/internal hosts,
    non-public IP literals, and DNS resolutions containing private, loopback,
    link-local, multicast, reserved, unspecified, or CGNAT (100.64.0.0/10) IPs.
    """
    if not isinstance(url, str):
        raise ValueError("Webhook URL must be a string")
    if any(ch in url for ch in ("\t", "\r", "\n")):
        raise ValueError("Webhook URL contains invalid characters")
    cleaned = url.strip(" ")
    if not cleaned:
        raise ValueError("Webhook URL is required")
    if "\\" in cleaned or any(ord(ch) <= 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Webhook URL contains invalid characters")

    parts = urlsplit(cleaned)
    if parts.scheme.lower() != "https":
        raise ValueError("Webhook URL must use https://")
    if parts.username is not None or parts.password is not None:
        raise ValueError("Webhook URL must not embed credentials")

    raw_host = parts.hostname
    if not raw_host:
        raise ValueError("Webhook URL must include a hostname")
    raw_port = parts.port
    if raw_port is not None and raw_port == 0:
        raise ValueError("Webhook URL port must be between 1 and 65535")
    port = raw_port if raw_port is not None else 443
    parse_host_fn = _on_attr("_parse_webhook_host", _parse_webhook_host)
    host, ip_literal = parse_host_fn(raw_host)
    if ip_literal is not None:
        return cleaned

    if not resolve_dns:
        return cleaned

    resolve_ips_fn = _on_attr("_resolve_public_ips", _resolve_public_ips)
    resolve_ips_fn(host, port, resolver=resolver)
    return cleaned


def build_pinned_public_transport(
    *,
    resolver: ResolverFn | None = None,
) -> httpx.AsyncHTTPTransport:
    """Build an httpx transport that validates DNS once per TCP connect and pins the IP."""
    import httpcore
    from httpcore._backends.anyio import AnyIOBackend

    class _PinnedPublicNetworkBackend(AnyIOBackend):
        async def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Any = None,
        ) -> Any:
            if port <= 0 or port > 65535:
                raise ValueError("Webhook URL port must be between 1 and 65535")
            parse_host_fn = _on_attr("_parse_webhook_host", _parse_webhook_host)
            resolve_ips_fn = _on_attr("_resolve_public_ips", _resolve_public_ips)
            clean_host, ip_literal = parse_host_fn(host)
            if ip_literal is not None:
                pinned_ip = str(ip_literal)
            else:
                pinned_ip = (
                    await asyncio.to_thread(resolve_ips_fn, clean_host, port, resolver=resolver)
                )[0]
            return await super().connect_tcp(
                pinned_ip,
                port,
                timeout=timeout,
                local_address=local_address,
                socket_options=socket_options,
            )

    httpx_mod = _on_attr("httpx", httpx)
    transport: httpx.AsyncHTTPTransport = httpx_mod.AsyncHTTPTransport(trust_env=False)
    transport._pool = httpcore.AsyncConnectionPool(
        ssl_context=httpx_mod.create_ssl_context(verify=True, trust_env=False),
        network_backend=_PinnedPublicNetworkBackend(),
    )
    return transport


__all__ = [
    "_extract_resolved_ip",
    "_is_blocked_ip",
    "_parse_webhook_host",
    "_resolve_public_ips",
    "build_pinned_public_transport",
    "validate_outbound_webhook_url",
]
