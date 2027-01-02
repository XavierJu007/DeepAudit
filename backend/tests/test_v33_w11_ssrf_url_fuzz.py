"""Wave 11 deterministic SSRF & URL parser security fuzz/stress suite.

Covers all six outbound/repository/replay URL validation surfaces:
1. ``app/api/v1/endpoints/research_workbench.py`` (+ ``poc_replay_service.py``)
2. ``app/utils/repo_utils.py``
3. ``app/utils/git_transport.py`` (+ ``app/utils/network.py``)
4. ``app/services/llm/model_discovery.py`` & ``base_adapter.py`` (+ ``types.py``)
5. ``app/services/outbound_notify.py``
6. ``app/services/pr_review_service.py``

Invariants:
- 100% deterministic via ``random.Random(20270102)`` (and derived per-test salts)
- Zero external dependencies beyond existing repo deps
- Zero real network/DNS calls (guarded by an autouse socket blocker)
- Fast execution (<= 15s) and zero warnings
"""

from __future__ import annotations

import gzip
import ipaddress
import random
import socket
import zlib
from collections.abc import Callable
from typing import Any
from unittest.mock import patch
from urllib.parse import urlsplit

import httpx
import pytest

from app.api.v1.endpoints.research_workbench import (
    _PinnedReplayTransport,
    _ReplaySSRFBlockedError,
    _validate_and_resolve_replay_url_sync,
)
from app.core.config import settings
from app.services.audit_engine.poc_replay_service import validate_http_replay_request
from app.services.llm import model_discovery
from app.services.llm.base_adapter import _reject_redirect, model_http_client
from app.services.llm.types import (
    LLMConfig,
    LLMProvider,
    normalize_allowlist_endpoint,
    parse_custom_headers,
    resolve_public_endpoint,
    set_runtime_allowed_endpoints,
    trusted_model_endpoint,
    validate_outbound_endpoint_ip,
)
from app.services.outbound_notify import (
    build_pinned_public_transport,
    mask_webhook_url,
    send_alert_channel,
    validate_outbound_webhook_url,
)
from app.services.pr_review_service import (
    is_trusted_pr_api_base,
    publish_pr_review,
)
from app.utils.git_transport import (
    GitHTTPTransport,
    git_http_client,
    gitblit_http_remote,
    parse_git_target,
    resolve_git_host,
    ssh_target,
    validate_git_url,
)
from app.utils.network import public_ip
from app.utils.repo_utils import (
    bitbucket_api_base,
    bitbucket_auth_header,
    parse_repository_url,
    trusted_repository_origin,
)

SEED = 20270102


def _rng(salt: int) -> random.Random:
    return random.Random(SEED ^ salt)


def _dns_records(
    ips: list[str], port: int = 443
) -> list[tuple[int, int, int, str, tuple[Any, ...]]]:
    records: list[tuple[int, int, int, str, tuple[Any, ...]]] = []
    for raw in ips:
        if ":" in raw:
            records.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (raw, port, 0, 0)))
        else:
            records.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (raw, port)))
    return records


def _fake_getaddrinfo(
    mapping: dict[str, list[str]] | Callable[[str, int], list[str]],
) -> Callable[..., list[tuple[int, int, int, str, tuple[Any, ...]]]]:
    def _resolve(host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
        ips = mapping(host, port) if callable(mapping) else mapping.get(host.lower(), [])
        if not ips:
            raise socket.gaierror(socket.EAI_NONAME, f"Mock NXDOMAIN for {host}")
        return _dns_records(ips, port)

    return _resolve


# ---------------------------------------------------------------------------
# Deterministic adversarial corpus generators
# ---------------------------------------------------------------------------


def _noncanonical_ipv4_variants(ipv4_str: str) -> list[str]:
    """Generate octal, hex, decimal, short, and mixed-radix forms of an IPv4 address."""
    a, b, c, d = (int(part) for part in ipv4_str.split("."))
    full_int = (a << 24) | (b << 16) | (c << 8) | d
    hi16_lo16 = (c << 8) | d
    lo24 = (b << 16) | (c << 8) | d
    variants = [
        f"0{a:o}.0{b:o}.0{c:o}.0{d:o}",
        f"0{a:o}.{b}.{c}.{d}",
        f"00{a:o}.00{b:o}.00{c:o}.00{d:o}",
        f"0x{full_int:08x}",
        f"0x{a:02x}.{b}.{c}.{d}",
        f"0x{a:x}.0x{b:x}.0x{c:x}.0x{d:x}",
        str(full_int),
        f"{a}.{lo24}",
        f"{a}.{b}.{hi16_lo16}",
        f"0{a:o}.{lo24}",
        f"0x{a:x}.{lo24}",
    ]
    if full_int == 0:
        variants.append("0")
    return variants


def _teredo_ipv6(server_v4: str, client_v4: str) -> str:
    """Build RFC 4380 Teredo IPv6 address embedding server & inverted client IPv4."""
    srv = int(ipaddress.IPv4Address(server_v4))
    cli_inv = int(ipaddress.IPv4Address(client_v4)) ^ 0xFFFFFFFF
    val = (0x20010000 << 96) | (srv << 64) | (0x8000 << 48) | (0x0000 << 32) | cli_inv
    return str(ipaddress.IPv6Address(val))


def _sixtofour_ipv6(v4: str, suffix: int = 1) -> str:
    """Build RFC 3056 6to4 IPv6 address embedding an IPv4 address."""
    v4_int = int(ipaddress.IPv4Address(v4))
    val = (0x2002 << 112) | (v4_int << 80) | (suffix & 0xFFFF)
    return str(ipaddress.IPv6Address(val))


def _embedded_ipv6_variants(v4: str) -> list[str]:
    """Generate IPv4-mapped, NAT64, IPv4-compat, IPv4-translated, 6to4, and Teredo IPv6."""
    v4_int = int(ipaddress.IPv4Address(v4))
    hi = (v4_int >> 16) & 0xFFFF
    lo = v4_int & 0xFFFF
    return [
        f"::ffff:{v4}",
        f"::ffff:{hi:04x}:{lo:04x}",
        f"0:0:0:0:0:ffff:{hi:04x}:{lo:04x}",
        f"64:ff9b::{v4}",
        f"64:ff9b::{hi:04x}:{lo:04x}",
        f"64:ff9b:1::{v4}",
        f"::{v4}",
        f"::ffff:0:{v4}",
        _sixtofour_ipv6(v4),
        _teredo_ipv6(v4, "93.184.216.34"),
        _teredo_ipv6("93.184.216.34", v4),
    ]


def _generate_blocked_ip_corpus(rng: random.Random) -> list[str]:
    """Deterministic corpus of non-public IPv4 & IPv6 addresses (including fec0::/10)."""
    base_v4 = [
        "0.0.0.0",
        "0.1.2.3",
        "10.0.0.1",
        "10.255.255.254",
        "100.64.0.1",
        "100.100.100.200",
        "100.127.255.254",
        "127.0.0.1",
        "127.0.0.2",
        "127.255.255.254",
        "169.254.0.1",
        "169.254.169.254",
        "169.254.170.2",
        "172.16.0.1",
        "172.31.255.254",
        "192.0.0.1",
        "192.0.2.1",
        "192.168.0.1",
        "192.168.255.254",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
    ]
    # Add random private/loopback/CGNAT/link-local IPv4s from seeded RNG.
    for _ in range(25):
        bucket = rng.choice(["10", "172", "192", "127", "100", "169"])
        if bucket == "10":
            base_v4.append(f"10.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}")
        elif bucket == "172":
            base_v4.append(f"172.{rng.randint(16, 31)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}")
        elif bucket == "192":
            base_v4.append(f"192.168.{rng.randint(0, 255)}.{rng.randint(1, 254)}")
        elif bucket == "127":
            base_v4.append(f"127.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}")
        elif bucket == "100":
            base_v4.append(
                f"100.{rng.randint(64, 127)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            )
        else:
            base_v4.append(f"169.254.{rng.randint(0, 255)}.{rng.randint(1, 254)}")

    base_v6 = [
        "::1",
        "::",
        "0:0:0:0:0:0:0:1",
        "fc00::1",
        "fd00::1",
        "fd00:ec2::254",
        "fd00:0ec2:0000:0000:0000:0000:0000:0254",
        "fe80::1",
        "fe80::a9fe:a9fe",
        "fec0::1",
        "fec0::ffff",
        "ff02::1",
        "ff00::1",
        "2001:db8::1",
        "2001:2::1",
        "2001:10::1",
        "100::1",
    ]
    for _ in range(15):
        base_v6.append(f"fd{rng.randint(0, 255):02x}:{rng.randint(0, 65535):x}::1")
        base_v6.append(f"fe80::{rng.randint(1, 65535):x}:{rng.randint(1, 65535):x}")

    for v4 in ("127.0.0.1", "169.254.169.254", "169.254.170.2", "10.0.0.1", "100.100.100.200"):
        base_v6.extend(_embedded_ipv6_variants(v4))

    return base_v4 + base_v6


def _format_host_for_url(ip_or_host: str) -> str:
    return f"[{ip_or_host}]" if ":" in ip_or_host else ip_or_host


# ---------------------------------------------------------------------------
# Autouse fixtures: zero real network calls + clean settings isolation
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def no_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail immediately if any code path attempts a real DNS lookup or TCP connect."""

    def _forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError(f"Real network/DNS call forbidden in fuzz suite: {args!r} {kwargs!r}")

    monkeypatch.setattr(socket, "getaddrinfo", _forbidden)
    monkeypatch.setattr(socket, "gethostbyname", _forbidden)
    monkeypatch.setattr(socket, "gethostbyname_ex", _forbidden)
    monkeypatch.setattr(socket, "create_connection", _forbidden)


@pytest.fixture(autouse=True)
def isolated_ssrf_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate settings & allowlist globals across all tests."""
    monkeypatch.setattr(settings, "ALLOW_CUSTOM_MODEL_ENDPOINTS", True)
    monkeypatch.setattr(settings, "MODEL_ALLOWED_ENDPOINTS", "")
    monkeypatch.setattr(settings, "LLM_BASE_URL", None)
    monkeypatch.setattr(settings, "OPENAI_BASE_URL", None)
    monkeypatch.setattr(settings, "GIT_ALLOWED_HOSTS", "")
    monkeypatch.setattr(settings, "SSH_ALLOWED_HOSTS", "")
    monkeypatch.setattr(settings, "GITLAB_ORIGIN", "https://gitlab.example.com")
    monkeypatch.setattr(settings, "GITEA_ORIGIN", "https://gitea.example.com")
    monkeypatch.setattr(settings, "BITBUCKET_ORIGIN", "https://bitbucket.org")
    monkeypatch.setattr(settings, "GITBLIT_ORIGIN", "https://gitblit.example.com")
    monkeypatch.delenv("SHADOWLENS_TRUSTED_PR_API_BASES", raising=False)
    set_runtime_allowed_endpoints(())


# ===========================================================================
# 1. research_workbench.py (+ poc_replay_service.py)
# ===========================================================================


def test_research_workbench_blocks_non_public_ipv4_ipv6_zones_and_suffixes_fuzz() -> None:
    rng = _rng(101)
    blocked_ips = _generate_blocked_ip_corpus(rng)

    # All non-public IPv4 & IPv6 literals must be blocked when allow_private=False.
    for raw_ip in blocked_ips:
        scheme = rng.choice(["http", "https"])
        url = f"{scheme}://{_format_host_for_url(raw_ip)}/probe"
        with pytest.raises(_ReplaySSRFBlockedError):
            _validate_and_resolve_replay_url_sync(url, allow_private=False, resolve_dns=False)

    # All IPv6 %zone identifiers (both %25 and raw %, even on global IPv6!) must be blocked.
    zone_urls = [
        "http://[::1%25eth0]/",
        "https://[fe80::1%25lo0]/",
        "http://[fe80::1%eth0]/",
        "http://[::ffff:127.0.0.1%25eth0]/",
        "http://[fd00:ec2::254%25en0]/latest/meta-data/",
        "https://[2001:4860:4860::8888%25eth0]/",
        "https://[2001:4860:4860::8888%eth0]/",
    ]
    for url in zone_urls:
        with pytest.raises(_ReplaySSRFBlockedError):
            _validate_and_resolve_replay_url_sync(url, allow_private=False, resolve_dns=False)
        with pytest.raises(_ReplaySSRFBlockedError):
            _validate_and_resolve_replay_url_sync(url, allow_private=True, resolve_dns=False)

    # Local/internal hostnames and suffixes must be blocked when allow_private=False.
    local_hosts = [
        "localhost",
        "LOCALHOST",
        "localhost.",
        "localhost.localdomain",
        "sub.localhost",
        "svc.local",
        "db.internal",
        "router.lan",
        "nas.home.arpa",
    ]
    for host in local_hosts:
        with pytest.raises(_ReplaySSRFBlockedError):
            _validate_and_resolve_replay_url_sync(
                f"http://{host}/api", allow_private=False, resolve_dns=False
            )

    # Positive controls: public IPv4 & global IPv6 literals are allowed.
    for pub_ip in ("93.184.216.34", "8.8.8.8", "2001:4860:4860::8888", "2606:4700:4700::1111"):
        resolved = _validate_and_resolve_replay_url_sync(
            f"https://{_format_host_for_url(pub_ip)}/ok", allow_private=False, resolve_dns=False
        )
        assert resolved == [str(ipaddress.ip_address(pub_ip))]


def test_research_workbench_cloud_metadata_blocked_even_with_allow_private_true(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    metadata_targets = [
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "fd00:0ec2:0000:0000:0000:0000:0000:0254",
        "metadata.google.internal",
        "METADATA.GOOGLE.INTERNAL.",
        "metadata.goog",
        "metadata",
        "instance-data",
        "0251.0376.0251.0376",
        "169.254.43518",
        "0xa9fea9fe",
        "2852039166",
        "169\u3002254\u3002169\u3002254",
        "169\uff0e254\uff0e169\uff0e254",
        "169\uff61254\uff61169\uff61254",
        "metadata\u3002google\u3002internal",
        "\uff11\uff16\uff19.\uff12\uff15\uff14.\uff11\uff16\uff19.\uff12\uff15\uff14",
        *_embedded_ipv6_variants("169.254.169.254"),
        *_embedded_ipv6_variants("169.254.170.2"),
        *_embedded_ipv6_variants("100.100.100.200"),
    ]
    for target in metadata_targets:
        url = f"http://{_format_host_for_url(target)}/latest/meta-data/"
        with pytest.raises(_ReplaySSRFBlockedError):
            _validate_and_resolve_replay_url_sync(url, allow_private=True, resolve_dns=False)

    # DNS resolving to metadata (including via punycode or mixed public+metadata) must fail closed.
    for meta_ip in (
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "::ffff:169.254.169.254",
        "64:ff9b::169.254.169.254",
        "64:ff9b:1::169.254.169.254",
        "::169.254.169.254",
        "::ffff:0:169.254.169.254",
        _sixtofour_ipv6("169.254.169.254"),
        _teredo_ipv6("93.184.216.34", "169.254.169.254"),
    ):
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _fake_getaddrinfo({"xn--meta-alias-4fa.example.com": ["93.184.216.34", meta_ip]}),
        )
        with pytest.raises(_ReplaySSRFBlockedError):
            _validate_and_resolve_replay_url_sync(
                "http://xn--meta-alias-4fa.example.com/computeMetadata/v1/",
                allow_private=True,
                resolve_dns=True,
            )

    # Positive control: private staging targets (non-metadata) ARE allowed when allow_private=True.
    for staging_ip in ("127.0.0.1", "10.0.0.5", "192.168.1.25", "172.16.4.2", "::1"):
        res = _validate_and_resolve_replay_url_sync(
            f"http://{_format_host_for_url(staging_ip)}:8080/health",
            allow_private=True,
            resolve_dns=False,
        )
        assert res == [str(ipaddress.ip_address(staging_ip))]


def test_research_workbench_blocks_userinfo_controls_schemes_ports_and_dns_fuzz(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rng = _rng(102)

    # Userinfo spoofing (@) & invalid schemes rejected.
    bad_syntax_urls = [
        "https://public.example.com@127.0.0.1/admin",
        "https://public.example.com:443@169.254.169.254/latest/meta-data/",
        "http://user:pass@public.example.com/api",
        "http://user@evil.example@public.example.com/api",
        "http://127.0.0.1\\@public.example.com/api",
        "https://example.com\\evil/path",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://public.example.com/file",
        "javascript:alert(1)",
        "dict://127.0.0.1:11211/stat",
        "http://public.example.com:0/api",
        "http://public.example.com:65536/api",
        "http://public.example.com:-1/api",
        "http://",
        "",
    ]
    # Control chars & whitespace embedded in URL.
    for code in [*range(0x00, 0x21), 0x7F]:
        ch = chr(code)
        bad_syntax_urls.append(f"https://public.example.com/a{ch}b")
        bad_syntax_urls.append(f"https://pub{ch}lic.example.com/a")

    for url in bad_syntax_urls:
        with pytest.raises((ValueError, _ReplaySSRFBlockedError)):
            _, cleaned, _ = validate_http_replay_request("GET", url)
            _validate_and_resolve_replay_url_sync(cleaned, allow_private=False, resolve_dns=False)

    # Backslash URLs must be rejected independently by BOTH validate_http_replay_request
    # and _validate_and_resolve_replay_url_sync.
    for bs_url in ("https://example.com\\evil/path", "http://127.0.0.1\\@public.example.com/api"):
        with pytest.raises(ValueError):
            validate_http_replay_request("GET", bs_url)
        with pytest.raises(ValueError):
            _validate_and_resolve_replay_url_sync(bs_url, allow_private=False, resolve_dns=False)

    # Non-canonical inet_aton IPv4 & Unicode-dot/IDNA tricks must be blocked BEFORE DNS
    # (even with resolve_dns=False and regardless of allow_private).
    for sneaky_host in (
        "0177.0.0.1",
        "0x7f000001",
        "2130706433",
        "127.1",
        "0x7f.0.0.1",
        "0251.0376.0251.0376",
        "169.254.43518",
        "0xa9fea9fe",
        "169\u3002254\u3002169\u3002254",
        "169\uff0e254\uff0e169\uff0e254",
        "169\uff61254\uff61169\uff61254",
        "localhost\u3002",
        "\uff11\uff12\uff17.\uff10.\uff10.\uff11",
    ):
        with pytest.raises(_ReplaySSRFBlockedError):
            _validate_and_resolve_replay_url_sync(
                f"http://{sneaky_host}/admin", allow_private=False, resolve_dns=False
            )
        with pytest.raises(_ReplaySSRFBlockedError):
            _validate_and_resolve_replay_url_sync(
                f"http://{sneaky_host}/admin", allow_private=True, resolve_dns=False
            )
    with pytest.raises(_ReplaySSRFBlockedError):
        _validate_and_resolve_replay_url_sync(
            "http://\u24db\u24de\u24d2\u24d0\u24db\u24d7\u24de\u24e2\u24e3/admin",
            allow_private=False,
            resolve_dns=False,
        )

    # DNS returning IPv6 with %zone, mixed public+private, or non-canonical IPv4 resolved to loopback/metadata.
    dns_poison_ips = [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fe80::1%en0",
        "2001:4860:4860::8888%en0",
        "::ffff:127.0.0.1",
        "64:ff9b::127.0.0.1",
        "fd00:ec2::254",
        _sixtofour_ipv6("10.0.0.1"),
        _teredo_ipv6("127.0.0.1", "93.184.216.34"),
    ]
    for idx in range(30):
        poison = rng.choice(dns_poison_ips)
        host = rng.choice(
            [
                f"fuzz-{idx}.example.com",
                f"xn--fuzz-{idx}-kva.example.com",
                "0x7f000001",
                "2130706433",
                "127.1",
            ]
        )
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _fake_getaddrinfo({host: ["93.184.216.34", poison]}),
        )
        with pytest.raises(_ReplaySSRFBlockedError):
            _validate_and_resolve_replay_url_sync(
                f"https://{host}/target", allow_private=False, resolve_dns=True
            )


async def test_research_workbench_pinned_transport_redirect_chains_and_dns_rebinding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rng = _rng(103)
    redirect_statuses = [301, 302, 303, 307, 308]
    evil_hops = [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://100.100.100.200/latest/meta-data/",
        "http://127.0.0.1/admin",
        "http://10.0.0.1/internal",
        "http://[::1]/admin",
        "http://[::ffff:127.0.0.1]/admin",
        "http://[::ffff:169.254.169.254]/meta",
        "http://[64:ff9b::169.254.169.254]/meta",
        "http://[64:ff9b:1::127.0.0.1]/admin",
        "http://[::127.0.0.1]/admin",
        "http://[::ffff:0:169.254.169.254]/meta",
        "http://[2002:a9fe:a9fe::1]/meta",
        f"http://[{_teredo_ipv6('93.184.216.34', '169.254.169.254')}]/meta",
        "http://[fd00:ec2::254]/meta",
        "http://[fe80::1]/meta",
        "http://[fec0::1]/internal",
        "http://[::1%25eth0]/admin",
        "http://[2001:4860:4860::8888%25eth0]/admin",
        "http://localhost/admin",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://user@public.example.com/secret",
        "file:///etc/passwd",
    ]

    # Multi-hop redirect chains (hop1 -> hop2 -> evil_hop) must abort before contacting evil_hop.
    for idx, evil_target in enumerate(evil_hops):
        status1 = redirect_statuses[idx % len(redirect_statuses)]
        status2 = redirect_statuses[(idx + 1) % len(redirect_statuses)]
        seen_urls: list[str] = []

        def _make_handler(
            target: str, s1: int, s2: int, seen: list[str]
        ) -> Callable[[httpx.Request], httpx.Response]:
            def _handler(req: httpx.Request) -> httpx.Response:
                seen.append(str(req.url))
                if req.url.path == "/hop1":
                    return httpx.Response(
                        s1, headers={"Location": "http://hop2.example.com/hop2"}, request=req
                    )
                if req.url.path == "/hop2":
                    return httpx.Response(s2, headers={"Location": target}, request=req)
                return httpx.Response(200, text="EXFILTRATED", request=req)

            return _handler

        mock_inner = httpx.MockTransport(_make_handler(evil_target, status1, status2, seen_urls))
        transport = _PinnedReplayTransport(allow_private=False, inner=mock_inner)
        async with httpx.AsyncClient(transport=transport, follow_redirects=True) as client:
            with pytest.raises((_ReplaySSRFBlockedError, ValueError, httpx.UnsupportedProtocol)):
                await client.get("http://hop1.example.com/hop1")
        await transport.aclose()
        assert len(seen_urls) == 2, f"Evil target {evil_target!r} must never be contacted"

    # Full DNS-pinning + DNS-rebinding test with inner=None (mocking AsyncHTTPTransport only).
    rebind_targets = [
        "127.0.0.1",
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "64:ff9b::169.254.169.254",
        "fd00:ec2::254",
        "fe80::1%en0",
    ]
    for rebind_ip in rebind_targets:
        lookup_count = 0
        captured_requests: list[httpx.Request] = []

        def _rebind_resolve(
            host: str,
            port: int,
            *args: Any,
            _ip: str = rebind_ip,
            **kwargs: Any,
        ) -> list[Any]:
            nonlocal lookup_count
            lookup_count += 1
            if lookup_count == 1:
                return _dns_records(["93.184.216.34"], port)
            return _dns_records([_ip], port)

        async def _fake_super(
            self: httpx.AsyncHTTPTransport,
            req: httpx.Request,
            _cap: list[httpx.Request] = captured_requests,
        ) -> httpx.Response:
            _cap.append(req)
            if req.url.path == "/start":
                return httpx.Response(
                    rng.choice(redirect_statuses),
                    headers={"Location": "https://rebind.example.com/step2"},
                    request=req,
                )
            return httpx.Response(200, text="SHOULD_NOT_REACH", request=req)

        monkeypatch.setattr(socket, "getaddrinfo", _rebind_resolve)
        with patch.object(httpx.AsyncHTTPTransport, "handle_async_request", _fake_super):
            transport = _PinnedReplayTransport(allow_private=False, inner=None)
            async with httpx.AsyncClient(transport=transport, follow_redirects=True) as client:
                with pytest.raises(_ReplaySSRFBlockedError):
                    await client.get("https://rebind.example.com/start")
            await transport.aclose()

        assert len(captured_requests) == 1
        first_req = captured_requests[0]
        assert first_req.url.host == "93.184.216.34"
        assert first_req.headers["host"] == "rebind.example.com"
        assert first_req.extensions.get("sni_hostname") == "rebind.example.com"

    # Even with allow_private=True, redirects to cloud metadata IPs/hosts MUST still be blocked.
    for meta_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.170.2/v2/credentials",
        "http://100.100.100.200/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[64:ff9b::169.254.169.254]/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
    ):
        seen_meta: list[str] = []

        def _meta_handler(
            req: httpx.Request, _t: str = meta_url, _s: list[str] = seen_meta
        ) -> httpx.Response:
            _s.append(str(req.url))
            if req.url.path == "/staging":
                return httpx.Response(302, headers={"Location": _t}, request=req)
            return httpx.Response(200, text="META_LEAKED", request=req)

        tr_priv = _PinnedReplayTransport(
            allow_private=True, inner=httpx.MockTransport(_meta_handler)
        )
        async with httpx.AsyncClient(transport=tr_priv, follow_redirects=True) as client:
            with pytest.raises(_ReplaySSRFBlockedError):
                await client.get("http://10.0.0.5/staging")
        await tr_priv.aclose()
        assert len(seen_meta) == 1


# ===========================================================================
# 2. app/utils/repo_utils.py
# ===========================================================================


def test_repo_utils_trusted_origin_blocks_spoofing_backslashes_controls_and_punycode_fuzz() -> None:
    rng = _rng(201)
    providers = [
        ("github", "https://github.com", "/owner/repo"),
        ("gitlab", "https://gitlab.example.com", "/group/sub/repo"),
        ("gitea", "https://gitea.example.com", "/owner/repo"),
        ("bitbucket", "https://bitbucket.org", "/owner/repo"),
        ("gitblit", "https://gitblit.example.com", "/r/team/repo.git"),
    ]

    for repo_type, expected_origin, valid_path in providers:
        # Positive controls: canonical, explicit default port :443, uppercase host.
        host_only = expected_origin.removeprefix("https://")
        assert trusted_repository_origin(f"{expected_origin}{valid_path}", repo_type) == (
            expected_origin
        )
        assert trusted_repository_origin(f"https://{host_only}:443{valid_path}", repo_type) == (
            expected_origin
        )
        assert trusted_repository_origin(f"https://{host_only.upper()}{valid_path}", repo_type) == (
            expected_origin
        )

        # Attack vectors: userinfo host-spoofing, scheme downgrade, port mismatch,
        # backslashes, control chars, IP literals, non-canonical IPv4, punycode/Unicode spoofs.
        bad_urls = [
            f"http://{host_only}{valid_path}",
            f"https://{host_only}:8443{valid_path}",
            f"https://{host_only}:0{valid_path}",
            f"https://{host_only}:65536{valid_path}",
            f"https://{host_only}@evil.example.com{valid_path}",
            f"https://{host_only}:443@127.0.0.1{valid_path}",
            f"https://{host_only}@169.254.169.254{valid_path}",
            f"https://{host_only}\\@evil.example.com{valid_path}",
            f"https://evil.example.com\\@{host_only}{valid_path}",
            f"https://{host_only}\\evil{valid_path}",
            f"https://{host_only}.{valid_path}",
            f"https://{host_only}\u3002{valid_path}",
            f"https://{host_only}.evil.com{valid_path}",
            f"https://evil.{host_only}{valid_path}",
            f"https://xn--{host_only.replace('.', '-')}-1a.com{valid_path}",
            f"https://127.0.0.1{valid_path}",
            f"https://0177.0.0.1{valid_path}",
            f"https://0x7f000001{valid_path}",
            f"https://2130706433{valid_path}",
            f"https://127.1{valid_path}",
            f"https://[::1]{valid_path}",
            f"https://[::ffff:127.0.0.1]{valid_path}",
            f"https://[64:ff9b::169.254.169.254]{valid_path}",
            f"https://[fe80::1%25eth0]{valid_path}",
            f"file://{host_only}{valid_path}",
            f"gopher://{host_only}{valid_path}",
        ]
        # Seeded control char injections inside host & path.
        for code in rng.sample([*range(0x00, 0x20), 0x7F], k=16):
            ch = chr(code)
            bad_urls.append(f"{expected_origin}/owner{ch}/repo")
            bad_urls.append(f"https://{host_only}{ch}.evil.com{valid_path}")

        for bad in bad_urls:
            with pytest.raises(ValueError):
                trusted_repository_origin(bad, repo_type)


def test_repo_utils_parse_repository_url_path_traversal_and_encoding_fuzz() -> None:
    rng = _rng(202)
    traversal_payloads = [
        "..",
        ".",
        "%2e%2e",
        "%2E%2E",
        "%252e%252e",
        "repo%2f..",
        "repo%2F..",
        "repo%5c..",
        "repo%252f..",
        "repo%00evil",
        "repo%0d%0aInjected",
        "repo%1f",
        "repo%7f",
        "repo?token=leak",
        "repo#fragment",
    ]

    for repo_type, base in (
        ("github", "https://github.com"),
        ("gitlab", "https://gitlab.example.com"),
        ("gitea", "https://gitea.example.com"),
        ("bitbucket", "https://bitbucket.org"),
    ):
        for bad_seg in traversal_payloads:
            with pytest.raises(ValueError):
                parse_repository_url(f"{base}/owner/{bad_seg}", repo_type)
            with pytest.raises(ValueError):
                parse_repository_url(f"{base}/{bad_seg}/repo", repo_type)
        # Trailing RFC 1808 path params (;param=1) are rejected across all providers.
        with pytest.raises(ValueError):
            parse_repository_url(f"{base}/owner/repo;param=1", repo_type)

    for repo_type, base in (
        ("github", "https://github.com"),
        ("gitlab", "https://gitlab.example.com"),
        ("gitea", "https://gitea.example.com"),
    ):
        with pytest.raises(ValueError):
            parse_repository_url(f"{base}/owner;param=1/repo", repo_type)

    # Bitbucket percent-encodes non-traversal workspace characters safely into project_path.
    bb_parsed = parse_repository_url("https://bitbucket.org/team;1/repo", "bitbucket")
    assert bb_parsed["project_path"] == "team%3B1/repo"
    assert bitbucket_api_base() == "https://api.bitbucket.org/2.0"
    for bad_tok in ("tok\r\nX-Injected", "tok\x00", "tok with space", "tok\u202e"):
        with pytest.raises(ValueError):
            bitbucket_auth_header(bad_tok)
    basic_hdr = bitbucket_auth_header("user:pass\r\nInjected")
    assert basic_hdr.startswith("Basic ") and "\r" not in basic_hdr and "\n" not in basic_hdr

    # Gitblit-specific /r/ and /summary/ bang-traversal & encoding attacks.
    gitblit_bad = [
        "https://gitblit.example.com/r/team/../secret.git",
        "https://gitblit.example.com/r/team/%2e%2e/secret.git",
        "https://gitblit.example.com/r/team/repo%252f..%252fsecret.git",
        "https://gitblit.example.com/r/team/repo%5csecret.git",
        "https://gitblit.example.com/r/team/repo%00.git",
        "https://gitblit.example.com/r/team/repo%0d%0a.git",
        "https://gitblit.example.com/summary/..!secret.git",
        "https://gitblit.example.com/summary/team!..!secret.git",
        "https://gitblit.example.com/summary/.!repo.git",
        "https://gitblit.example.com/other/team/repo.git",
        "https://gitblit.example.com/r/team/repo.git?a=1",
        "https://gitblit.example.com/r/team/repo.git#frag",
        "https://gitblit.example.com/r/team/repo;x=1.git",
    ]
    for url in gitblit_bad:
        with pytest.raises(ValueError):
            parse_repository_url(url, "gitblit")

    # Seeded valid repo slugs parse cleanly and never leak embedded userinfo into server_url.
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789._-"
    for _ in range(30):
        owner = "o" + "".join(rng.choices(alphabet, k=rng.randint(2, 8)))
        repo = "r" + "".join(rng.choices(alphabet, k=rng.randint(2, 8)))
        parsed = parse_repository_url(f"https://github.com/{owner}/{repo}.git", "github")
        assert parsed["owner"] == owner
        assert parsed["repo"] == repo
        assert parsed["server_url"] == "https://github.com"
        assert parsed["base_url"] == "https://api.github.com"


# ===========================================================================
# 3. app/utils/git_transport.py (+ app/utils/network.py)
# ===========================================================================


def test_git_transport_blocks_all_noncanonical_ipv4_octal_hex_decimal_short_fuzz() -> None:
    """Every octal/hex/decimal/short IPv4 variant is rejected BEFORE DNS is ever touched."""
    rng = _rng(301)
    seed_ips = [
        "127.0.0.1",
        "169.254.169.254",
        "169.254.170.2",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "100.100.100.200",
        "0.0.0.0",
        "8.8.8.8",
    ]
    # Note: autouse `no_real_network` guarantees socket.getaddrinfo is NEVER called.
    for ip_str in seed_ips:
        for variant in _noncanonical_ipv4_variants(ip_str):
            with pytest.raises(ValueError):
                resolve_git_host(variant, 443)
            schemes = [
                f"https://{variant}/owner/repo.git",
                f"http://{variant}/owner/repo.git",
                f"git://{variant}/owner/repo.git",
                f"ssh://git@{variant}/owner/repo.git",
                f"git@{variant}:owner/repo.git",
            ]
            for url in rng.sample(schemes, k=len(schemes)):
                assert validate_git_url(url) is False, f"Expected reject for {url!r}"


def test_git_transport_blocks_ipv6_special_ranges_zones_and_dns_answers_fuzz(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rng = _rng(302)
    blocked_ips = [*_generate_blocked_ip_corpus(rng), "fec0::1", "fec0::ffff"]

    # Direct literal rejection (DNS stays blocked by no_real_network).
    for ip_str in blocked_ips:
        with pytest.raises(ValueError):
            public_ip(ip_str, "blocked")
        with pytest.raises(ValueError):
            resolve_git_host(ip_str, 443)
        host_fmt = _format_host_for_url(ip_str)
        assert validate_git_url(f"https://{host_fmt}/owner/repo.git") is False
        assert validate_git_url(f"git@{host_fmt}:owner/repo.git") is False

    # public_ip & resolve_git_host must reject IPv6 %zone/scope_id even on global IPv6.
    for zoned_ip in (
        "2001:4860:4860::8888%eth0",
        "2001:4860:4860::8888%25eth0",
        "::1%lo0",
        "fe80::1%en0",
    ):
        with pytest.raises(ValueError):
            public_ip(zoned_ip, "blocked")
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_getaddrinfo({"zoned.example.com": ["2001:4860:4860::8888%en0"]}),
    )
    with pytest.raises(ValueError):
        resolve_git_host("zoned.example.com", 443)

    # IPv6 %zone literals in URLs (including global IPv6 with %zone) rejected by parse_git_target.
    for zone_url in [
        "https://[::1%25eth0]/owner/repo.git",
        "https://[fe80::1%25lo0]/owner/repo.git",
        "https://[fe80::1%eth0]/owner/repo.git",
        "https://[2001:4860:4860::8888%25eth0]/owner/repo.git",
        "https://[2001:4860:4860::8888%eth0]/owner/repo.git",
        "git@[fe80::1%eth0]:owner/repo.git",
        "ssh://git@[::1%25lo0]/owner/repo.git",
    ]:
        assert validate_git_url(zone_url) is False
        with pytest.raises(ValueError):
            parse_git_target(zone_url)

    # Local names & single-label hostnames blocked before DNS.
    for local_host in (
        "localhost",
        "localhost.",
        "sub.localhost",
        "git.local",
        "git.internal",
        "git.lan",
        "git.home.arpa",
        "metadata",
        "instance-data",
    ):
        assert validate_git_url(f"https://{local_host}/owner/repo.git") is False

    # DNS returning any blocked IP (even mixed with a public IP, including punycode domains).
    for idx, poison in enumerate(rng.sample(blocked_ips, k=40)):
        domain = f"xn--repo-{idx}-kva.example.com"
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _fake_getaddrinfo({domain: ["93.184.216.34", poison]}),
        )
        assert validate_git_url(f"https://{domain}/owner/repo.git") is False
        with pytest.raises(ValueError):
            resolve_git_host(domain, 443)

    # Positive controls: public IPv4/IPv6 & explicit operator CIDR allowlist.
    assert resolve_git_host("93.184.216.34", 443) == ["93.184.216.34"]
    assert resolve_git_host("2001:4860:4860::8888", 443) == ["2001:4860:4860::8888"]
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_getaddrinfo({"xn--e1afmkfd.xn--p1ai": ["93.184.216.34"]}),
    )
    assert validate_git_url("https://xn--e1afmkfd.xn--p1ai/owner/repo.git") is True

    monkeypatch.setattr(settings, "GIT_ALLOWED_HOSTS", "10.20.0.0/16")
    assert resolve_git_host("10.20.1.5", 443) == ["10.20.1.5"]
    with pytest.raises(ValueError):
        resolve_git_host("10.21.1.5", 443)


def test_git_transport_blocks_userinfo_backslash_control_injection_and_traversal_fuzz(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rng = _rng(303)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_getaddrinfo(
            {
                "github.com": ["140.82.121.4"],
                "gitblit.example.com": ["93.184.216.34"],
                "evil.example.com": ["93.184.216.34"],
            }
        ),
    )

    bad_urls: list[tuple[str, str | None]] = [
        # Userinfo spoofing
        ("https://user:pass@github.com/owner/repo.git", None),
        ("https://github.com@evil.example.com/owner/repo.git", "github"),
        ("https://user@evil.example.com@github.com/owner/repo.git", "github"),
        ("https://user%40evil.example.com@github.com/owner/repo.git", "github"),
        ("https://user%2fpass@github.com/owner/repo.git", "github"),
        ("https://user\\pass@github.com/owner/repo.git", "github"),
        # Backslashes, shell metachars, SSH option injection
        ("https://github.com\\@evil.example.com/owner/repo.git", "github"),
        ("https://github.com/owner/repo\\evil.git", "github"),
        ("https://github.com/owner/repo%5cevil.git", "github"),
        ("-oProxyCommand=id", None),
        ("git@github.com:-oProxyCommand=id", None),
        ("git@github.com::owner/repo.git", None),
        ("ssh://-oProxyCommand=id@github.com/owner/repo.git", None),
        ("ssh://git@github.com/owner/repo%20name.git", None),
        ("ssh://git@github.com:0/owner/repo.git", None),
        ("ssh://git@github.com:65536/owner/repo.git", None),
        # Query / fragment / traversal
        ("https://github.com/owner/repo.git?a=1", "github"),
        ("https://github.com/owner/repo.git#frag", "github"),
        ("https://github.com/owner/../secret.git", "github"),
        ("https://github.com/owner/%2e%2e/secret.git", "github"),
        ("https://github.com/owner/./secret.git", "github"),
        # Unicode / non-ASCII host spoofing
        ("https://127\u30020\u30020\u30021/owner/repo.git", None),
        ("https://\u24db\u24de\u24d2\u24d0\u24db\u24d7\u24de\u24e2\u24e3/owner/repo.git", None),
        ("https://b\u00fccher.example.com/owner/repo.git", None),
        # Invalid schemes
        ("file:///etc/passwd", None),
        ("gopher://github.com/owner/repo.git", None),
    ]
    # Control chars & shell metachars (raw + percent-encoded).
    unsafe_chars = [
        *[chr(c) for c in range(0x00, 0x20)],
        "\x7f",
        "\\",
        "'",
        '"',
        ";",
        "|",
        "&",
        "$",
        "`",
    ]
    for ch in rng.sample(unsafe_chars, k=20):
        bad_urls.append((f"https://github.com/owner/repo{ch}x.git", "github"))
        bad_urls.append((f"https://github.com/owner/repo%{ord(ch):02x}x.git", "github"))

    for url, repo_type in bad_urls:
        assert validate_git_url(url, repo_type) is False, f"Should reject {url!r} ({repo_type})"

    # Positive controls: scoped provider credentials, SSH target, and gitblit Smart HTTP.
    assert (
        validate_git_url("https://x-token:ghp_abc123@github.com/owner/repo.git", "github") is True
    )
    target, ip = ssh_target("git@github.com:owner/repo.git")
    assert target.scheme == "ssh" and target.host == "github.com" and ip == "140.82.121.4"
    clone_url, env = gitblit_http_remote(
        "https://gitblit.example.com/summary/team!repo.git", "secret-token"
    )
    assert clone_url == "https://gitblit.example.com/r/team/repo.git"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_CONFIG_KEY_0"] == "http.https://gitblit.example.com/.extraHeader"


async def test_git_http_transport_pins_ip_preserves_sni_and_never_follows_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[httpx.Request] = []
    call_num = 0

    def _rebind_dns(host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
        nonlocal call_num
        call_num += 1
        if host == "rebind.example.com":
            return _dns_records(["93.184.216.34"] if call_num == 1 else ["169.254.169.254"], port)
        return _dns_records(["93.184.216.34"], port)

    async def _fake_super(self: httpx.AsyncHTTPTransport, req: httpx.Request) -> httpx.Response:
        captured.append(req)
        return httpx.Response(
            302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            request=req,
        )

    monkeypatch.setattr(socket, "getaddrinfo", _rebind_dns)
    with patch.object(httpx.AsyncHTTPTransport, "handle_async_request", _fake_super):
        async with git_http_client(timeout=5.0) as client:
            assert client.follow_redirects is False
            resp = await client.get("https://rebind.example.com/owner/repo.git/info/refs")
            assert resp.status_code == 302
            # Redirect was NOT followed; only 1 pinned request sent with SNI preserved.
            assert len(captured) == 1
            assert captured[0].url.host == "93.184.216.34"
            assert captured[0].extensions["sni_hostname"] == "rebind.example.com"
            assert captured[0].headers["host"] == "rebind.example.com"

            # Second request sees rebinding to cloud metadata IP -> blocked before super().
            with pytest.raises(ValueError):
                await client.get("https://rebind.example.com/owner/repo.git/info/refs")
            assert len(captured) == 1

            # Direct blocked targets (octal/hex/short/NAT64/mapped/site-local) never reach super().
            for blocked_url in (
                "https://127.0.0.1/owner/repo",
                "https://0x7f000001/owner/repo",
                "https://2130706433/owner/repo",
                "https://127.1/owner/repo",
                "https://[::ffff:169.254.169.254]/owner/repo",
                "https://[64:ff9b::169.254.169.254]/owner/repo",
                "https://[fec0::1]/owner/repo",
            ):
                with pytest.raises(ValueError):
                    await client.get(blocked_url)
            assert len(captured) == 1

    # Direct GitHTTPTransport IPv6 global literal pins cleanly.
    transport = GitHTTPTransport()
    captured_v6: list[httpx.Request] = []

    async def _fake_super_v6(self: httpx.AsyncHTTPTransport, req: httpx.Request) -> httpx.Response:
        captured_v6.append(req)
        return httpx.Response(200, request=req)

    with patch.object(httpx.AsyncHTTPTransport, "handle_async_request", _fake_super_v6):
        resp = await transport.handle_async_request(
            httpx.Request("GET", "https://[2001:4860:4860::8888]/owner/repo")
        )
        assert resp.status_code == 200
        assert captured_v6[0].url.host == "2001:4860:4860::8888"
    await transport.aclose()


# ===========================================================================
# 4. app/services/llm/model_discovery.py & base_adapter.py (+ types.py)
# ===========================================================================


def test_llm_trusted_endpoint_and_allowlist_ssrf_fuzz() -> None:
    rng = _rng(401)
    blocked_ips = [*_generate_blocked_ip_corpus(rng), "fec0::1"]

    for ip_str in blocked_ips:
        url = f"https://{_format_host_for_url(ip_str)}/v1"
        with pytest.raises(ValueError):
            trusted_model_endpoint(url)

    # Non-canonical inet_aton IPv4, IPv6 %zone, userinfo, backslashes, controls, query/frag,
    # official host spoof, Unicode-dot/IDNA/non-ASCII hosts, HTTP downgrade, port 0/overflow.
    rejected_endpoints = [
        "https://0177.0.0.1/v1",
        "https://127.1/v1",
        "https://0x7f.0.0.1/v1",
        "https://0251.0376.0251.0376/v1",
        "https://169.254.43518/v1",
        "https://0135.0270.0330.042/v1",
        "https://0x7f000001/v1",
        "https://2130706433/v1",
        "https://0xa9fea9fe/v1",
        "https://2852039166/v1",
        "https://0/v1",
        "https://[2001:4860:4860::8888%25eth0]/v1",
        "https://[2001:4860:4860::8888%eth0]/v1",
        "https://[::1%25eth0]/v1",
        "https://[fe80::1%eth0]/v1",
        "http://relay.example.com/v1",
        "https://user:pass@relay.example.com/v1",
        "https://relay.example.com@127.0.0.1/v1",
        "https://relay.example.com\\@127.0.0.1/v1",
        "https://relay.example.com/v1\\evil",
        "https://relay.example.com/v1?key=1",
        "https://relay.example.com/v1#frag",
        "https://relay.example.com:0/v1",
        "https://relay.example.com:65536/v1",
        "https://localhost/v1",
        "https://sub.localhost/v1",
        "https://svc.local/v1",
        "https://metadata.google.internal/v1",
        "https://svc.lan/v1",
        "https://nas.home.arpa/v1",
        "https://metadata/v1",
        "https://instance-data/v1",
        "https://api.openai.com/evil",
        "https://API.OPENAI.COM/v1",
        "https://api.anthropic.com./v1",
        "https://127\u30020\u30020\u30021/v1",
        "https://169\u3002254\u3002169\u3002254/v1",
        "https://169\uff0e254\uff0e169\uff0e254/v1",
        "https://169\uff61254\uff61169\uff61254/v1",
        "https://localhost\u3002/v1",
        "https://\uff11\uff12\uff17.\uff10.\uff10.\uff11/v1",
        "https://\u24db\u24de\u24d2\u24d0\u24db\u24d7\u24de\u24e2\u24e3/v1",
        "https://b\u00fccher.example.com/v1",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
    ]
    for seed_ip in ("127.0.0.1", "169.254.169.254", "10.0.0.1"):
        for variant in _noncanonical_ipv4_variants(seed_ip):
            rejected_endpoints.append(f"https://{variant}/v1")
    for code in [*range(0x00, 0x21), 0x7F]:
        rejected_endpoints.append(f"https://relay.example.com/v1{chr(code)}x")

    for url in rejected_endpoints:
        with pytest.raises(ValueError):
            trusted_model_endpoint(url)

    # normalize_allowlist_endpoint rejects wildcards, credentials, query, fragment, backslash, controls, :0.
    for bad_allow in (
        "*",
        "https://*.example.com/v1",
        "https://user:pass@relay.example.com/v1",
        "https://relay.example.com/v1?a=1",
        "https://relay.example.com/v1#frag",
        "https://relay.example.com/v1\\x",
        "https://relay.example.com:0/v1",
        "https://relay.example.com/v1\r\n",
        "https://relay.example.com/v1\t",
        "ftp://relay.example.com/v1",
    ):
        with pytest.raises(ValueError):
            normalize_allowlist_endpoint(bad_allow)

    # Positive controls: public HTTPS domain, punycode domain, public IPv4, global IPv6.
    assert trusted_model_endpoint("https://relay.example.com/v1/") == "https://relay.example.com/v1"
    assert (
        trusted_model_endpoint("https://xn--bcher-kva.example.com/v1")
        == "https://xn--bcher-kva.example.com/v1"
    )
    assert trusted_model_endpoint("https://93.184.216.34/v1") == "https://93.184.216.34/v1"
    assert (
        trusted_model_endpoint("https://[2001:4860:4860::8888]/v1")
        == "https://[2001:4860:4860::8888]/v1"
    )

    # Custom header smuggling / CRLF / hop-by-hop override rejection.
    for bad_headers in (
        {"Host": "169.254.169.254"},
        {"Content-Length": "0"},
        {"Transfer-Encoding": "chunked"},
        {"Connection": "keep-alive"},
        {"X-Test": "ok\r\nX-Injected: 1"},
        {"X-Test": "ok\nX-Injected: 1"},
        {"X Bad Header": "value"},
    ):
        with pytest.raises(ValueError):
            parse_custom_headers(bad_headers)


def test_llm_validate_outbound_endpoint_ip_blocks_rebound_dns(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for poison in (
        "127.0.0.1",
        "169.254.169.254",
        "100.100.100.200",
        "::ffff:127.0.0.1",
        "64:ff9b::169.254.169.254",
        "fd00:ec2::254",
        "fec0::1",
        "2001:4860:4860::8888%en0",
    ):
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _fake_getaddrinfo({"relay.example.com": ["93.184.216.34", poison]}),
        )
        with pytest.raises(ValueError):
            validate_outbound_endpoint_ip("https://relay.example.com/v1")

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_getaddrinfo({"relay.example.com": ["93.184.216.34"]}),
    )
    validate_outbound_endpoint_ip("https://relay.example.com/v1")


async def test_llm_base_adapter_pin_destination_and_redirect_rejection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rng = _rng(402)
    base_url = "https://relay.example.com/v1"

    async with model_http_client(base_url, 5.0) as client:
        assert client.follow_redirects is False
        pin_hook = client.event_hooks["request"][0]

        # Valid public DNS answer pins IPv4 & sets SNI while preserving Host header.
        monkeypatch.setattr(
            socket,
            "getaddrinfo",
            _fake_getaddrinfo({"relay.example.com": ["93.184.216.34"]}),
        )
        req = client.build_request("GET", f"{base_url}/models")
        await pin_hook(req)
        assert req.url.host == "93.184.216.34"
        assert req.headers["host"] == "relay.example.com"
        assert req.extensions["sni_hostname"] == "relay.example.com"

        # Cross-origin requests (host mismatch, scheme downgrade, port change) are rejected before DNS.
        for wrong_url in (
            "https://other.example.com/v1/models",
            "http://relay.example.com/v1/models",
            "https://relay.example.com:8443/v1/models",
            "https://169.254.169.254/latest/meta-data/",
        ):
            bad_req = client.build_request("GET", wrong_url)
            with pytest.raises(ValueError, match="不匹配"):
                await pin_hook(bad_req)

        # Mixed public + blocked DNS answer fails closed in resolve_public_endpoint.
        for poison in rng.sample([*_generate_blocked_ip_corpus(rng), "fec0::1"], k=25):
            monkeypatch.setattr(
                socket,
                "getaddrinfo",
                _fake_getaddrinfo({"relay.example.com": ["93.184.216.34", poison]}),
            )
            with pytest.raises(ValueError):
                resolve_public_endpoint("relay.example.com", 443)
            bad_req = client.build_request("GET", f"{base_url}/models")
            with pytest.raises(ValueError):
                await pin_hook(bad_req)

    # _reject_redirect blocks ALL 3xx redirect codes with Location header.
    for status in (301, 302, 303, 307, 308):
        for loc in (
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/secret",
            "https://evil.example.com/steal",
            "/relative/redirect",
        ):
            req = httpx.Request("GET", f"{base_url}/models")
            resp = httpx.Response(status, headers={"Location": loc}, request=req)
            with pytest.raises(httpx.HTTPStatusError, match="redirect"):
                await _reject_redirect(resp)


async def test_model_discovery_blocks_redirects_rebinding_bombs_and_secret_leaks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_key = "sk-fuzz-super-secret-token-987654321"
    custom_hdr_secret = "hdr-secret-value-abcdef123456"
    base_url = "https://relay.example.com"

    # 1. Redirect from provider endpoint is rejected without following.
    for status in (301, 302, 303, 307, 308):
        seen: list[str] = []

        def _redirect_handler(
            req: httpx.Request,
            _status: int = status,
            _seen: list[str] = seen,
        ) -> httpx.Response:
            _seen.append(str(req.url))
            return httpx.Response(
                _status,
                headers={"Location": f"http://169.254.169.254/meta?leak={secret_key}"},
                request=req,
            )

        def _make_client(
            b_url: str | None,
            timeout: Any,
            _h: Callable[[httpx.Request], httpx.Response] = _redirect_handler,
        ) -> httpx.AsyncClient:
            return httpx.AsyncClient(
                transport=httpx.MockTransport(_h),
                follow_redirects=False,
                event_hooks={"response": [_reject_redirect]},
            )

        monkeypatch.setattr(model_discovery, "model_http_client", _make_client)
        cfg = LLMConfig(
            provider=LLMProvider.OPENAI_COMPATIBLE,
            api_key=secret_key,
            model="gpt-4o",
            base_url=base_url,
            custom_headers={"X-Custom-Auth": custom_hdr_secret},
        )
        res = await model_discovery.fetch_provider_models(cfg)
        assert res.success is False
        assert "重定向" in res.message
        assert secret_key not in res.message
        assert custom_hdr_secret not in res.message
        assert len(seen) == 1

    # 2. DNS rebinding between probe #1 (/models -> 404) and probe #2 (/v1/models -> 169.254.169.254).
    dns_calls = 0

    def _rebind_dns(host: str, port: int, *args: Any, **kwargs: Any) -> list[Any]:
        nonlocal dns_calls
        dns_calls += 1
        return _dns_records(["93.184.216.34"] if dns_calls == 1 else ["169.254.169.254"], port)

    monkeypatch.setattr(socket, "getaddrinfo", _rebind_dns)
    probe_hits: list[str] = []

    def _rebind_handler(req: httpx.Request) -> httpx.Response:
        probe_hits.append(str(req.url))
        return httpx.Response(404, text=f"not found for {secret_key}", request=req)

    created_real_clients: list[httpx.AsyncClient] = []

    def _pinned_mock_client(b_url: str | None, timeout: Any) -> httpx.AsyncClient:
        real_client = model_http_client(b_url, timeout)
        created_real_clients.append(real_client)
        hooks = real_client.event_hooks
        return httpx.AsyncClient(
            transport=httpx.MockTransport(_rebind_handler),
            follow_redirects=False,
            event_hooks=hooks,
        )

    monkeypatch.setattr(model_discovery, "model_http_client", _pinned_mock_client)
    cfg = LLMConfig(
        provider=LLMProvider.OPENAI_COMPATIBLE,
        api_key=secret_key,
        model="gpt-4o",
        base_url=base_url,
        custom_headers={"X-Custom-Auth": custom_hdr_secret},
    )
    try:
        res = await model_discovery.fetch_provider_models(cfg)
    finally:
        for real_client in created_real_clients:
            await real_client.aclose()
    assert res.success is False
    assert secret_key not in res.message
    assert custom_hdr_secret not in res.message
    assert len(probe_hits) == 1
    assert probe_hits[0].startswith("https://93.184.216.34/")

    # 3. Gzip & raw-deflate decompression bombs exceeding MAX_RESPONSE_BYTES (2 MB) fail closed.
    big_payload = b"[" + b'"m",' * (700_000) + b'"z"]'  # > 2.8 MB uncompressed
    gz_bomb = gzip.compress(big_payload, compresslevel=9)
    co = zlib.compressobj(level=9, wbits=-zlib.MAX_WBITS)
    raw_deflate_bomb = co.compress(big_payload) + co.flush()
    assert len(gz_bomb) < 50_000 and len(raw_deflate_bomb) < 50_000

    for enc, body_bytes in (("gzip", gz_bomb), ("deflate", raw_deflate_bomb)):

        class _BombStream(httpx.AsyncByteStream):
            def __init__(self, data: bytes) -> None:
                self._data = data

            async def __aiter__(self) -> Any:
                for i in range(0, len(self._data), 1024):
                    yield self._data[i : i + 1024]

        def _bomb_handler(
            req: httpx.Request,
            _enc: str = enc,
            _data: bytes = body_bytes,
        ) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Encoding": _enc},
                stream=_BombStream(_data),
                request=req,
            )

        monkeypatch.setattr(
            model_discovery,
            "model_http_client",
            lambda b_url, timeout, _h=_bomb_handler: httpx.AsyncClient(
                transport=httpx.MockTransport(_h), follow_redirects=False
            ),
        )
        cfg_bomb = LLMConfig(
            provider=LLMProvider.OPENAI_COMPATIBLE,
            api_key=secret_key,
            model="gpt-4o",
            base_url=f"{base_url}/v1",
        )
        res_bomb = await model_discovery.fetch_provider_models(cfg_bomb)
        assert res_bomb.success is False
        assert "2 MB" in res_bomb.message


# ===========================================================================
# 5. app/services/outbound_notify.py
# ===========================================================================


def test_outbound_notify_blocks_ssrf_ips_schemes_userinfo_backslash_and_controls_fuzz() -> None:
    rng = _rng(501)
    blocked_ips = _generate_blocked_ip_corpus(rng)

    # All non-public IPv4 & IPv6 literals must be rejected even with resolve_dns=False.
    for raw_ip in blocked_ips:
        url = f"https://{_format_host_for_url(raw_ip)}/webhook"
        with pytest.raises(ValueError):
            validate_outbound_webhook_url(url, resolve_dns=False)

    # IPv6 literals carrying %zone identifiers (including global IPv6!) must be rejected.
    for zone_ip in (
        "::1%25eth0",
        "fe80::1%25lo0",
        "fe80::1%eth0",
        "::ffff:127.0.0.1%25eth0",
        "fd00:ec2::254%25en0",
        "64:ff9b::169.254.169.254%25en0",
        "2001:4860:4860::8888%25eth0",
        "2001:4860:4860::8888%eth0",
    ):
        with pytest.raises(ValueError):
            validate_outbound_webhook_url(f"https://[{zone_ip}]/webhook", resolve_dns=False)
        with pytest.raises(ValueError):
            validate_outbound_webhook_url(f"https://[{zone_ip}]/webhook", resolve_dns=True)

    # Non-HTTPS, userinfo, backslashes, control/whitespace chars, local hosts, invalid ports,
    # non-canonical inet_aton IPv4, and Unicode-dot/IDNA tricks rejected even with resolve_dns=False.
    bad_urls = [
        "http://hooks.example.com/webhook",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://hooks.example.com/webhook",
        "javascript:alert(1)",
        "https://hooks.example.com@127.0.0.1/webhook",
        "https://user:pass@hooks.example.com/webhook",
        "https://hooks.example.com\\@127.0.0.1/webhook",
        "https://127.0.0.1\\@hooks.example.com/webhook",
        "https://hooks.example.com/a\\b",
        "https://localhost/webhook",
        "https://LOCALHOST./webhook",
        "https://localhost.localdomain/webhook",
        "https://sub.localhost/webhook",
        "https://svc.local/webhook",
        "https://metadata.google.internal/webhook",
        "https://example.com:0/hook",
        "https://hooks.example.com:65536/webhook",
        "https://hooks.example.com:-1/webhook",
        "https://ex ample.com/hook",
        "https://hooks.example.com/a b",
        "https://hooks.example.com/hook\n",
        "https://0177.0.0.1/hook",
        "https://0x7f000001/hook",
        "https://2130706433/hook",
        "https://127.1/hook",
        "https://0x7f.0.0.1/hook",
        "https://0251.0376.0251.0376/hook",
        "https://169.254.43518/hook",
        "https://169\u3002254\u3002169\u3002254/hook",
        "https://169\uff0e254\uff0e169\uff0e254/hook",
        "https://169\uff61254\uff61169\uff61254/hook",
        "https://localhost\u3002/hook",
        "https://localhost\uff0e/hook",
        "https://localhost\uff61/hook",
        "https://\uff11\uff12\uff17.\uff10.\uff10.\uff11/hook",
        "https://\u24db\u24de\u24d2\u24d0\u24db\u24d7\u24de\u24e2\u24e3/hook",
        "",
        "   ",
    ]
    for code in [*range(0x00, 0x21), 0x7F]:
        bad_urls.append(f"https://hooks.example.com/hook{chr(code)}x")

    for url in bad_urls:
        with pytest.raises(ValueError):
            validate_outbound_webhook_url(url, resolve_dns=False)

    # DNS resolution returning any blocked IP (including mixed public+private, punycode,
    # and POSIX-resolved octal/hex/decimal/short IPv4).
    for idx, poison in enumerate(rng.sample(blocked_ips, k=40)):
        host = rng.choice(
            [
                f"hook-{idx}.example.com",
                f"xn--hook-{idx}-kva.example.com",
                "0177.0.0.1",
                "0x7f000001",
                "2130706433",
                "127.1",
                "169.254.43518",
            ]
        )
        with pytest.raises(ValueError):
            validate_outbound_webhook_url(
                f"https://{host}/webhook",
                resolver=lambda h, p, _poison=poison: ["93.184.216.34", _poison],
                resolve_dns=True,
            )

    # Empty DNS result & resolver OSError fail closed.
    with pytest.raises(ValueError):
        validate_outbound_webhook_url(
            "https://empty.example.com/webhook", resolver=lambda h, p: [], resolve_dns=True
        )

    def _nxdomain(h: str, p: int) -> list[str]:
        raise OSError("NXDOMAIN")

    with pytest.raises(ValueError):
        validate_outbound_webhook_url(
            "https://nx.example.com/webhook", resolver=_nxdomain, resolve_dns=True
        )

    # Positive controls: public HTTPS domain, punycode domain, public IPv4/IPv6.
    assert (
        validate_outbound_webhook_url(
            "https://hooks.example.com/v1",
            resolver=lambda h, p: ["93.184.216.34"],
            resolve_dns=True,
        )
        == "https://hooks.example.com/v1"
    )
    assert (
        validate_outbound_webhook_url(
            "https://xn--bcher-kva.example.com/v1",
            resolver=lambda h, p: ["2001:4860:4860::8888"],
            resolve_dns=True,
        )
        == "https://xn--bcher-kva.example.com/v1"
    )


async def test_outbound_notify_pinned_transport_rebinding_redirects_and_redaction() -> None:
    from httpcore._backends.anyio import AnyIOBackend

    connected: list[tuple[str, int]] = []

    async def _fake_connect_tcp(
        self: AnyIOBackend,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> Any:
        connected.append((host, port))
        raise RuntimeError(f"STOP_BEFORE_REAL_SOCKET:{host}:{port}")

    # 1. Pinned transport resolves once, connects to pinned IP, and blocks rebinding to private/metadata IPs.
    with patch.object(AnyIOBackend, "connect_tcp", _fake_connect_tcp):
        tr_ok = build_pinned_public_transport(resolver=lambda h, p: ["93.184.216.34"])
        with pytest.raises(RuntimeError, match="STOP_BEFORE_REAL_SOCKET:93.184.216.34:443"):
            await tr_ok._pool._network_backend.connect_tcp("hooks.example.com", 443)  # type: ignore[attr-defined]
        assert connected == [("93.184.216.34", 443)]
        await tr_ok.aclose()

        connected.clear()
        for rebind_ip in (
            "127.0.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "::ffff:127.0.0.1",
            "64:ff9b::169.254.169.254",
            "fd00:ec2::254",
            "fe80::1",
            "fec0::1",
            "2001:4860:4860::8888%en0",
            _sixtofour_ipv6("169.254.169.254"),
            _teredo_ipv6("93.184.216.34", "169.254.169.254"),
        ):
            tr_bad = build_pinned_public_transport(resolver=lambda h, p, _ip=rebind_ip: [_ip])
            with pytest.raises(ValueError, match="disallowed IP"):
                await tr_bad._pool._network_backend.connect_tcp("rebind.example.com", 443)  # type: ignore[attr-defined]
            await tr_bad.aclose()

        # Direct literal fec0::1, %zone, non-canonical IPv4, Unicode dot, and port 0 blocked at transport layer.
        tr_lit = build_pinned_public_transport(resolver=lambda h, p: ["93.184.216.34"])
        for bad_host, bad_port in (
            ("fec0::1", 443),
            ("2001:4860:4860::8888%eth0", 443),
            ("0177.0.0.1", 443),
            ("169\u3002254\u3002169\u3002254", 443),
            ("hooks.example.com", 0),
        ):
            with pytest.raises(ValueError):
                await tr_lit._pool._network_backend.connect_tcp(bad_host, bad_port)  # type: ignore[attr-defined]
        await tr_lit.aclose()
        assert connected == []

    # 2. Redirects are NEVER followed in send_alert_channel, and URL/signing secrets are redacted.
    hook_token = "secret-feishu-hook-9988776655"
    query_token = "secret-query-token-5544332211"
    raw_url = (
        f"https://open.feishu.cn/open-apis/bot/v2/hook/{hook_token}?access_token={query_token}"
    )
    masked = mask_webhook_url(raw_url)
    assert hook_token not in masked
    assert query_token not in masked

    hits: list[str] = []

    def _redirect_handler(req: httpx.Request) -> httpx.Response:
        hits.append(str(req.url))
        return httpx.Response(
            302,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            text=f"redirecting {hook_token} {query_token}",
            request=req,
        )

    channel = {
        "id": "ch-fuzz-1",
        "project_id": "proj-1",
        "provider": "feishu",
        "url": raw_url,
        "encrypted_secret": None,
    }
    res = await send_alert_channel(
        channel,
        {"task_name": "audit-1", "status": "completed", "findings_count": 1, "critical_count": 1},
        transport=httpx.MockTransport(_redirect_handler),
        resolver=lambda h, p: ["93.184.216.34"],
    )
    assert res["sent"] is False
    assert res["status_code"] == 302
    assert len(hits) == 1
    assert hook_token not in (res["error"] or "")
    assert query_token not in (res["error"] or "")
    assert hook_token not in res["url_masked"]
    assert query_token not in res["url_masked"]


# ===========================================================================
# 6. app/services/pr_review_service.py
# ===========================================================================


async def test_pr_review_trusted_api_base_and_publish_ssrf_fuzz(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rng = _rng(601)
    plan: dict[str, Any] = {
        "summary_markdown": "## Summary",
        "inline_comments": [],
        "commit_status": "success",
    }

    # Positive controls: default origins + explicitly allowlisted custom origin.
    assert is_trusted_pr_api_base("https://api.github.com", "github") is True
    assert is_trusted_pr_api_base("https://api.github.com:443/", "github") is True
    assert is_trusted_pr_api_base("https://gitlab.com/api/v4", "gitlab") is True
    monkeypatch.setenv("SHADOWLENS_TRUSTED_PR_API_BASES", "https://git.corp.example.com/api/v4")
    assert is_trusted_pr_api_base("https://git.corp.example.com/api/v4", "gitlab") is True
    assert is_trusted_pr_api_base("https://git.corp.example.com/api/v4/", "gitlab") is True

    # Adversarial api_base vectors must all return False from is_trusted_pr_api_base
    # and raise ValueError in publish_pr_review(dry_run=False).
    untrusted_bases = [
        "http://api.github.com",
        "https://api.github.com:0",
        "https://api.github.com:8443",
        "https://api.github.com:65536",
        "https://api.github.com:-1",
        "https://[::1/v1",
        "https://example.com\uff0f@127.0.0.1/v1",
        "https://api.github.com@evil.example.com",
        "https://user:pass@api.github.com",
        "https://api.github.com\\@evil.example.com",
        "https://evil.example.com\\@api.github.com",
        "https://api.github.com/extra",
        "https://api.github.com/../v2",
        "https://api.github.com//v2",
        "https://api.github.com?a=1",
        "https://api.github.com#frag",
        "https://api.github.com.evil.com",
        "https://api.github.com\u3002evil.com",
        "https://xn--api-github-4fa.example.com",
        "https://127.0.0.1",
        "https://169.254.169.254",
        "https://0177.0.0.1",
        "https://0x7f000001",
        "https://2130706433",
        "https://127.1",
        "https://[::1]",
        "https://[::ffff:127.0.0.1]",
        "https://[64:ff9b::169.254.169.254]",
        "https://[fd00:ec2::254]",
        "https://[fe80::1%25eth0]",
        "https://git.corp.example.com/api/v4/../../admin",
        "https://git.corp.example.com/api/v3",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
    ]
    for code in rng.sample([*range(0x00, 0x20), 0x7F], k=12):
        untrusted_bases.append(f"https://api.github.com/a{chr(code)}b")

    for bad_base in untrusted_bases:
        assert is_trusted_pr_api_base(bad_base, "github") is False, f"Accepted {bad_base!r}"
        with pytest.raises(ValueError):
            await publish_pr_review(
                plan,
                provider="github",
                repo="org/repo",
                pr_number=1,
                token="ghp_testtoken_1234567890",
                api_base=bad_base,
                dry_run=False,
                resolver=lambda h, p: ["93.184.216.34"],
            )

    # Allowlisted custom host resolving to private/metadata/NAT64/mapped/ULA IP fails before HTTP.
    transport_called = False

    def _never_called(req: httpx.Request) -> httpx.Response:
        nonlocal transport_called
        transport_called = True
        return httpx.Response(200, request=req)

    for poison in (
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "100.100.100.200",
        "::ffff:127.0.0.1",
        "64:ff9b::169.254.169.254",
        "fd00:ec2::254",
        _sixtofour_ipv6("169.254.169.254"),
    ):
        with pytest.raises(ValueError):
            await publish_pr_review(
                plan,
                provider="gitlab",
                repo="group/proj",
                pr_number=42,
                token="glpat_secret_1234567890",
                api_base="https://git.corp.example.com/api/v4",
                dry_run=False,
                transport=httpx.MockTransport(_never_called),
                resolver=lambda h, p, _ip=poison: [_ip],
            )
    assert transport_called is False

    # Repo path traversal / injection rejected before any request.
    for bad_repo in (
        "org/../evil",
        "org/repo%2f..",
        "org/repo?x=1",
        "org/repo#frag",
        "org\\evil",
        "only-one-part",
        "a/b/c",  # github requires exactly 2 segments
    ):
        with pytest.raises(ValueError):
            await publish_pr_review(
                plan,
                provider="github",
                repo=bad_repo,
                pr_number=1,
                dry_run=True,
            )

    # Redirects are never followed (only 1 request) and token is redacted on errors.
    secret_tok = "ghp_super_secret_pr_token_999999"
    sent_urls: list[str] = []

    def _err_handler(req: httpx.Request) -> httpx.Response:
        sent_urls.append(str(req.url))
        return httpx.Response(403, text=f"bad token {secret_tok} at {req.url}", request=req)

    with pytest.raises(RuntimeError) as exc_info:
        await publish_pr_review(
            plan,
            provider="github",
            repo="org/repo",
            pr_number=7,
            token=secret_tok,
            dry_run=False,
            transport=httpx.MockTransport(_err_handler),
            resolver=lambda h, p: ["93.184.216.34"],
        )
    assert secret_tok not in str(exc_info.value)
    assert len(sent_urls) == 1

    for dry_bad_base in (
        "https://api.github.com:0",
        "https://0177.0.0.1",
        "https://169\u3002254\u3002169\u3002254",
        "https://[fec0::1]",
        "https://[2001:4860:4860::8888%25eth0]",
    ):
        with pytest.raises(ValueError):
            await publish_pr_review(
                plan,
                provider="github",
                repo="org/repo",
                pr_number=1,
                api_base=dry_bad_base,
                dry_run=True,
            )

    plan_with_sha = {**plan, "commit_sha": "a" * 40}
    for redir_status in (301, 302, 307, 308):
        redirect_hits: list[str] = []

        def _redir_handler(
            req: httpx.Request,
            _status: int = redir_status,
            _hits: list[str] = redirect_hits,
        ) -> httpx.Response:
            _hits.append(str(req.url))
            return httpx.Response(
                _status,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
                request=req,
            )

        redir_res = await publish_pr_review(
            plan_with_sha,
            provider="github",
            repo="org/repo",
            pr_number=7,
            token=secret_tok,
            dry_run=False,
            post_commit_status=True,
            transport=httpx.MockTransport(_redir_handler),
            resolver=lambda h, p: ["93.184.216.34"],
        )
        assert len(redirect_hits) == 1
        assert redir_res["posted"] is False
        assert redir_res["responses"][0]["status_code"] == redir_status


# ===========================================================================
# 7. Cross-module seeded fuzz stress corpus
# ===========================================================================


def test_seeded_fuzz_stress_corpus_across_all_six_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Blast 600+ seeded adversarial URLs across all six validators.

    Verifies strict fail-closed rejection and zero unexpected crashes
    (AttributeError, TypeError, KeyError, IndexError, RecursionError).
    """
    rng = _rng(701)
    blocked_ips = _generate_blocked_ip_corpus(rng)
    schemes = ["http", "https", "ftp", "file", "gopher", "javascript", "ssh"]
    control_chars = [chr(c) for c in range(0x00, 0x20)] + ["\x7f"]

    # Deterministic DNS that always resolves adversarial hostnames to a blocked IP.
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        _fake_getaddrinfo(lambda host, port: [rng.choice(["127.0.0.1", "169.254.169.254", "::1"])]),
    )

    fuzz_urls: list[str] = []
    for i in range(600):
        kind = i % 10
        if kind == 0:
            # Blocked IPv4/IPv6 literal (direct, mapped, NAT64, 6to4, Teredo, ULA, link-local)
            ip_s = rng.choice(blocked_ips)
            fuzz_urls.append(f"https://{_format_host_for_url(ip_s)}/fuzz/{i}")
        elif kind == 1:
            # Non-canonical IPv4 (octal/hex/decimal/short)
            v4 = rng.choice(["127.0.0.1", "169.254.169.254", "10.0.0.1", "192.168.1.1", "0.0.0.0"])
            variant = rng.choice(_noncanonical_ipv4_variants(v4))
            fuzz_urls.append(f"https://{variant}/fuzz/{i}")
        elif kind == 2:
            # IPv6 %zone on blocked IPv6
            z_ip = rng.choice(["::1", "fe80::1", "::ffff:127.0.0.1", "fd00:ec2::254"])
            zone = rng.choice(["%25eth0", "%25lo0", "%eth0", "%25en0"])
            fuzz_urls.append(f"https://[{z_ip}{zone}]/fuzz/{i}")
        elif kind == 3:
            # @ userinfo spoofing
            decoy = rng.choice(["github.com", "api.github.com", "hooks.slack.com", "example.com"])
            target = rng.choice(["127.0.0.1", "169.254.169.254", "[::1]", "evil.example.com"])
            fuzz_urls.append(f"https://{decoy}:443@{target}/owner/repo")
        elif kind == 4:
            # Backslash confusion
            decoy = rng.choice(["github.com", "example.com", "127.0.0.1"])
            fuzz_urls.append(f"https://{decoy}\\@127.0.0.1/fuzz/{i}")
        elif kind == 5:
            # Embedded control chars
            ch = rng.choice(control_chars)
            fuzz_urls.append(f"https://public.example.com/fuzz{ch}{i}")
        elif kind == 6:
            # Local/metadata hostname
            host = rng.choice(
                [
                    "localhost",
                    "localhost.",
                    f"sub-{i}.localhost",
                    f"svc-{i}.local",
                    f"db-{i}.internal",
                    "metadata.google.internal",
                ]
            )
            fuzz_urls.append(f"https://{host}/fuzz/{i}")
        elif kind == 7:
            # Bad scheme
            sch = rng.choice([s for s in schemes if s != "https"])
            fuzz_urls.append(f"{sch}://127.0.0.1/fuzz/{i}")
        elif kind == 8:
            # Punycode hostname resolving to blocked IP
            fuzz_urls.append(f"https://xn--fuzz{i}-kva.example.com/fuzz/{i}")
        else:
            # Query/fragment/traversal injection on untrusted or metadata target
            ip_s = rng.choice(["127.0.0.1", "169.254.169.254", "[::ffff:127.0.0.1]"])
            fuzz_urls.append(f"https://{ip_s}/a/../b?k=v#frag")

    assert len(fuzz_urls) == 600
    for url in fuzz_urls:
        # 1) research_workbench (with DNS resolution enabled)
        with pytest.raises((ValueError, _ReplaySSRFBlockedError)):
            _, cleaned, _ = validate_http_replay_request("GET", url)
            _validate_and_resolve_replay_url_sync(cleaned, allow_private=False, resolve_dns=True)

        # 2) repo_utils (github origin)
        with pytest.raises(ValueError):
            parse_repository_url(url, "github")

        # 3) git_transport (with DNS resolution enabled)
        assert validate_git_url(url, "github") is False

        # 4) outbound_notify (with DNS resolver returning blocked IP)
        with pytest.raises(ValueError):
            validate_outbound_webhook_url(
                url,
                resolver=lambda h, p: ["127.0.0.1"],
                resolve_dns=True,
            )

        # 5) llm trusted_model_endpoint + resolve_public_endpoint
        with pytest.raises(ValueError):
            trusted = trusted_model_endpoint(url)
            if trusted:
                host = urlsplit(trusted).hostname or ""
                resolve_public_endpoint(host, 443)

        # 6) pr_review_service trusted API base check
        assert is_trusted_pr_api_base(url, "github") is False
