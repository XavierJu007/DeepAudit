"""SSRF policy enforcement and DNS-pinning transport for HTTP target PoC replay."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit

import httpx

from . import _rw_attr

_CLOUD_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)
_LOCAL_REPLAY_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home.arpa",
)
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_UNICODE_DOTS: tuple[str, ...] = ("\u3002", "\uff0e", "\uff61")
_EMBEDDED_IPV4_PREFIXES: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("64:ff9b:1::/48"),
    ipaddress.IPv6Network("::/96"),
    ipaddress.IPv6Network("::ffff:0:0:0/96"),
)


class _ReplaySSRFBlockedError(Exception):
    """Raised when an HTTP replay target or redirect hop violates SSRF policy."""


def _normalize_replay_ip(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if "%" in raw:
        raise ValueError("IPv6 zone identifiers are not allowed")
    ip = ipaddress.ip_address(raw)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def _embedded_ipv4_addresses(ip: ipaddress.IPv6Address) -> tuple[ipaddress.IPv4Address, ...]:
    embedded: list[ipaddress.IPv4Address] = []
    if ip.ipv4_mapped is not None:
        embedded.append(ip.ipv4_mapped)
    if any(ip in net for net in _EMBEDDED_IPV4_PREFIXES):
        embedded.append(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
    if ip.sixtofour is not None:
        embedded.append(ip.sixtofour)
    if ip.teredo is not None:
        embedded.extend(ip.teredo)
    return tuple(embedded)


def _is_cloud_metadata_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if str(ip).lower() in _CLOUD_METADATA_HOSTS:
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        return any(str(v4) in _CLOUD_METADATA_HOSTS for v4 in _embedded_ipv4_addresses(ip))
    return False


def _is_non_public_replay_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and any(
        _is_non_public_replay_ip(v4) for v4 in _embedded_ipv4_addresses(ip)
    ):
        return True
    return (
        (isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK)
        or (isinstance(ip, ipaddress.IPv6Address) and ip.is_site_local)
        or not ip.is_global
        or ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def _validate_and_resolve_replay_url_sync(
    url: str,
    *,
    allow_private: bool,
    resolve_dns: bool = True,
) -> list[str]:
    """Validate replay target URL against SSRF policy and return validated IP addresses."""
    if "\\" in url or any(ord(ch) <= 32 or ord(ch) == 127 for ch in url):
        raise ValueError("目标 URL 包含非法字符")
    parsed = urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("目标 URL 必须是有效的 http:// 或 https:// 地址")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("目标 URL 不允许包含内嵌凭据")
    raw_port = parsed.port
    if raw_port is not None and raw_port == 0:
        raise ValueError("目标 URL 端口无效")
    raw_host = parsed.hostname.strip()
    if "%" in raw_host:
        raise _ReplaySSRFBlockedError("目标 URL 不允许包含 IPv6 区域标识符")
    if any(dot in raw_host for dot in _UNICODE_DOTS):
        raise _ReplaySSRFBlockedError("目标 URL 主机名包含非法 Unicode 分隔符")
    raw_lower = raw_host.lower().rstrip(".")
    if not raw_lower:
        raise ValueError("目标 URL 必须是有效的 http:// 或 https:// 地址")
    if ":" in raw_lower:
        host = raw_lower
    else:
        try:
            host = raw_lower.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            raise ValueError("目标 URL 主机名格式无效") from None
        if not host:
            raise ValueError("目标 URL 必须是有效的 http:// 或 https:// 地址")

    if host in _CLOUD_METADATA_HOSTS:
        raise _ReplaySSRFBlockedError("禁止访问云元数据服务地址")

    try:
        literal_ip = _normalize_replay_ip(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if raw_lower != host:
            raise _ReplaySSRFBlockedError("目标 URL 不允许使用非规范 IP 字面量")
        if _is_cloud_metadata_ip(literal_ip):
            raise _ReplaySSRFBlockedError("禁止访问云元数据服务地址")
        if _is_non_public_replay_ip(literal_ip) and not allow_private:
            raise _ReplaySSRFBlockedError(
                "仅系统管理员或启用 SHADOWLENS_ALLOW_PRIVATE_STAGING=1 的服务实例允许重放本地、内网、链路本地或 CGNAT 目标"
            )
        return [str(literal_ip)]

    socket_mod = _rw_attr("socket", socket)
    if ":" not in host:
        try:
            socket_mod.inet_aton(host)
        except OSError:
            pass
        else:
            raise _ReplaySSRFBlockedError("目标 URL 不允许使用非规范 IPv4 字面量")

    if (
        host in {"localhost", "localhost.localdomain"} or host.endswith(_LOCAL_REPLAY_SUFFIXES)
    ) and not allow_private:
        raise _ReplaySSRFBlockedError(
            "仅系统管理员或启用 SHADOWLENS_ALLOW_PRIVATE_STAGING=1 的服务实例允许重放本地或内网目标"
        )

    if not resolve_dns:
        return []

    port = raw_port if raw_port is not None else (443 if scheme == "https" else 80)
    try:
        records = socket_mod.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"无法解析目标主机: {host}") from exc

    resolved_ips: list[str] = []
    for record in records:
        sockaddr = record[4]
        raw_ip = sockaddr[0] if sockaddr else None
        if not isinstance(raw_ip, str) or not raw_ip:
            continue
        if "%" in raw_ip:
            raise _ReplaySSRFBlockedError("目标域名解析到包含区域标识符的 IPv6 地址，已拒绝访问")
        try:
            ip = _normalize_replay_ip(raw_ip)
        except ValueError:
            continue
        ip_str = str(ip)
        if _is_cloud_metadata_ip(ip):
            raise _ReplaySSRFBlockedError("禁止访问云元数据服务地址")
        if _is_non_public_replay_ip(ip) and not allow_private:
            raise _ReplaySSRFBlockedError(
                "目标域名解析到受限的本地、内网、链路本地或 CGNAT 地址，已拒绝访问"
            )
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)
    if not resolved_ips:
        raise ValueError(f"无法解析目标主机: {host}")
    return resolved_ips


class _PinnedReplayTransport(httpx.AsyncBaseTransport):
    """SSRF-enforcing, DNS-pinning transport that validates every hop including redirects."""

    def __init__(
        self,
        *,
        allow_private: bool,
        inner: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._allow_private = allow_private
        self._owns_inner = inner is None
        self._inner: httpx.AsyncBaseTransport = (
            inner
            if inner is not None
            else httpx.AsyncHTTPTransport(limits=httpx.Limits(max_keepalive_connections=0))
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        raw_url = str(request.url)
        validate_url_fn = _rw_attr(
            "_validate_and_resolve_replay_url_sync", _validate_and_resolve_replay_url_sync
        )
        resolved_ips = await _rw_attr("asyncio", asyncio).to_thread(
            validate_url_fn,
            raw_url,
            allow_private=self._allow_private,
            resolve_dns=self._owns_inner,
        )
        orig_host = (request.url.host or "").strip().lower().rstrip(".")
        try:
            ipaddress.ip_address(orig_host)
            is_literal = True
        except ValueError:
            is_literal = False

        target_url = request.url
        headers = request.headers.copy()
        extensions = dict(request.extensions)
        if self._owns_inner and resolved_ips and not is_literal:
            pinned_ip = resolved_ips[0]
            if "host" not in headers:
                headers["Host"] = request.url.netloc.decode("ascii")
            if request.url.scheme == "https":
                extensions["sni_hostname"] = orig_host.encode("idna").decode("ascii")
            else:
                extensions.pop("sni_hostname", None)
            target_url = request.url.copy_with(host=pinned_ip)
        elif is_literal or request.url.scheme != "https":
            extensions.pop("sni_hostname", None)

        pinned_request = httpx.Request(
            request.method,
            target_url,
            headers=headers,
            stream=request.stream,
            extensions=extensions,
        )
        return await self._inner.handle_async_request(pinned_request)

    async def aclose(self) -> None:
        if self._owns_inner:
            await self._inner.aclose()


__all__ = [
    "_CGNAT_NETWORK",
    "_CLOUD_METADATA_HOSTS",
    "_EMBEDDED_IPV4_PREFIXES",
    "_LOCAL_REPLAY_SUFFIXES",
    "_PinnedReplayTransport",
    "_ReplaySSRFBlockedError",
    "_UNICODE_DOTS",
    "_embedded_ipv4_addresses",
    "_is_cloud_metadata_ip",
    "_is_non_public_replay_ip",
    "_normalize_replay_ip",
    "_validate_and_resolve_replay_url_sync",
]
