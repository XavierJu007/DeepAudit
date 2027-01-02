#!/usr/bin/env python3
"""Policy-enforcing Docker Socket Proxy for ShadowLens hardened deployments.

Zero-dependency Python 3.12 stdlib reverse proxy placed between ``backend`` and
``/var/run/docker.sock`` on an ``internal: true`` Docker network.

Unlike path-only HAProxy socket proxies (where ``PRIVILEGED=0`` is a no-op and
JSON request bodies are never inspected), this proxy enforces:
1. Strict HTTP path canonicalization + method/route allowlist (denies swarm,
   nodes, secrets, configs, services, tasks, auth, build, commit, plugins,
   system, image pulls, container update/export).
2. Strict HTTP ``Upgrade: tcp`` hijack gating: permitted ONLY on
   ``POST /exec/{id}/start`` and ``POST /containers/{id}/attach``; enters
   bidirectional relay ONLY after upstream confirms ``HTTP/1.1 101``.
3. Strict managed-resource scoping (``deepaudit.managed=true`` or
   ``shadowlens.managed=true``): required on container/volume/network creation,
   verified via upstream inspect before forwarding any targeted container,
   exec, volume, or network call, and enforced by filtering list responses
   (``/containers/json``, ``/volumes``, ``/networks``) so compose infrastructure
   (``docker-socket-proxy``, ``db``, ``redis``, ``backend``, ``frontend``, etc.)
   is never exposed or reachable.
4. Case-insensitive, duplicate-key-rejecting JSON body validation on:
   - ``POST /containers/create``: blocks ``Privileged=true``, host bind mounts
     and unmanaged named volumes (restricts volumes to ``deepaudit-`` /
     ``shadowlens-`` prefixes), host/container namespace sharing, non-managed
     ``NetworkMode`` (allowing ``none``, managed internal networks, and
     ``bridge`` strictly for ephemeral managed build roles), ``CapAdd``,
     ``Devices``, ``DeviceCgroupRules``, ``DeviceRequests``, ``VolumesFrom``,
     ``Sysctls``, ``Runtime``, ``MaskedPaths``/``ReadonlyPaths`` overrides,
     and any ``SecurityOpt`` outside ``no-new-privileges:true`` /
     ``no-new-privileges=true``.
   - ``POST /containers/{id}/exec``: blocks ``Privileged=true``.
   - ``POST /volumes/create``: requires managed name/label, local driver, no ``DriverOpts``.
   - ``POST /networks/create``: requires managed name/label, ``Internal: true`` on ``bridge``.
   - ``POST /networks/{id}/(connect|disconnect)``: requires both network and container managed.
5. Bounded concurrency + socket timeouts.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import selectors
import signal
import socket
import threading
import urllib.parse
from typing import Any, NamedTuple

MAX_HEADER_BYTES = 64 * 1024
MAX_POLICY_BODY_BYTES = 2 * 1024 * 1024
MAX_INSPECT_BODY_BYTES = 8 * 1024 * 1024
MAX_LIST_BODY_BYTES = 16 * 1024 * 1024
CLIENT_READ_TIMEOUT_S = 30.0
UPSTREAM_CONNECT_TIMEOUT_S = 10.0
UPSTREAM_INSPECT_TIMEOUT_S = 10.0
UPSTREAM_RELAY_TIMEOUT_S = 600.0
DEFAULT_MAX_CONCURRENT_CONNS = 64

_VERSION_PREFIX_RE = re.compile(r"^(/v[0-9]+\.[0-9]+)(?=/|\Z)")
_VOLUME_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
_NAMED_BIND_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9_.-]{0,127}):(/[^:\x00\r\n]+)(?::([A-Za-z0-9,_-]+))?\Z"
)
_ID_SEG = r"[A-Za-z0-9][A-Za-z0-9_.-]*"
_ID_RE = re.compile(rf"^{_ID_SEG}\Z")
_IMAGE_SEG = r"[A-Za-z0-9._:@/-]+"
_HEADER_NAME_RE = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
_HEADER_VALUE_RE = re.compile(rb"^[\t\x20-\x7e\x80-\xff]*\Z")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z")
_ASCII_HEX_RE = re.compile(rb"^[0-9A-Fa-f]+\Z")

_MANAGED_PREFIXES: tuple[str, ...] = ("deepaudit-", "shadowlens-")
_MANAGED_LABEL_KEYS: tuple[str, ...] = ("deepaudit.managed", "shadowlens.managed")
_EPHEMERAL_LABEL_KEYS: tuple[str, ...] = ("deepaudit.ephemeral", "shadowlens.ephemeral")
_PREWARM_BASE_LABEL_KEY = "shadowlens.prewarm_base"
_PREWARM_BASE_PREFIX = "shadowlens-base-"
_ALLOWED_BRIDGE_BUILD_ROLES: frozenset[str] = frozenset(
    {"maven-build", "py-deps-build", "go-build", "node-deps-build"}
)
_ALLOWED_SECURITY_OPTS: frozenset[str] = frozenset(
    {"no-new-privileges:true", "no-new-privileges=true"}
)
_BUILTIN_NETWORK_NAMES: frozenset[str] = frozenset({"bridge", "host", "none", "default"})
_FORBIDDEN_INFRA_EXACT: frozenset[str] = frozenset(
    {
        "docker-socket-proxy",
        "db",
        "redis",
        "backend",
        "frontend",
        "postgres_data",
        "redis_data",
        "backend_uploads",
        "docker-proxy-internal",
        "deepaudit-network",
    }
)
_FORBIDDEN_INFRA_TOKENS: tuple[str, ...] = (
    "docker-socket-proxy",
    "postgres_data",
    "redis_data",
    "backend_uploads",
    "docker-proxy-internal",
    "deepaudit-network",
)


class _RouteSpec(NamedTuple):
    methods: frozenset[str]
    pattern: re.Pattern[str]
    policy_kind: str | None = None
    resource_kind: str | None = None
    hijack_allowed: bool = False
    filter_kind: str | None = None


class _RouteMatch(NamedTuple):
    norm_path: str
    api_prefix: str
    policy_kind: str | None
    resource_kind: str | None
    resource_id: str | None
    hijack_allowed: bool
    filter_kind: str | None


class _RequestFraming(NamedTuple):
    content_length: int | None
    is_chunked: bool
    is_upgrade: bool
    upgrade_tokens: tuple[str, ...]


_ALLOWED_ROUTES: tuple[_RouteSpec, ...] = (
    _RouteSpec(frozenset({"GET", "HEAD"}), re.compile(r"^/_ping\Z")),
    _RouteSpec(frozenset({"GET"}), re.compile(r"^/version\Z")),
    _RouteSpec(frozenset({"GET"}), re.compile(r"^/info\Z")),
    _RouteSpec(frozenset({"GET"}), re.compile(r"^/images/json\Z")),
    _RouteSpec(frozenset({"GET"}), re.compile(rf"^/images/{_IMAGE_SEG}/json\Z")),
    _RouteSpec(frozenset({"GET"}), re.compile(r"^/containers/json\Z"), filter_kind="containers"),
    _RouteSpec(
        frozenset({"POST"}), re.compile(r"^/containers/create\Z"), policy_kind="container_create"
    ),
    _RouteSpec(
        frozenset({"GET"}),
        re.compile(rf"^/containers/(?P<rid>{_ID_SEG})/json\Z"),
        resource_kind="container",
    ),
    _RouteSpec(
        frozenset({"POST"}),
        re.compile(rf"^/containers/(?P<rid>{_ID_SEG})/(?:start|stop|kill|wait)\Z"),
        resource_kind="container",
    ),
    _RouteSpec(
        frozenset({"POST"}),
        re.compile(rf"^/containers/(?P<rid>{_ID_SEG})/attach\Z"),
        resource_kind="container",
        hijack_allowed=True,
    ),
    _RouteSpec(
        frozenset({"DELETE"}),
        re.compile(rf"^/containers/(?P<rid>{_ID_SEG})\Z"),
        resource_kind="container",
    ),
    _RouteSpec(
        frozenset({"GET"}),
        re.compile(rf"^/containers/(?P<rid>{_ID_SEG})/logs\Z"),
        resource_kind="container",
    ),
    _RouteSpec(
        frozenset({"GET", "HEAD", "PUT"}),
        re.compile(rf"^/containers/(?P<rid>{_ID_SEG})/archive\Z"),
        resource_kind="container",
    ),
    _RouteSpec(
        frozenset({"POST"}),
        re.compile(rf"^/containers/(?P<rid>{_ID_SEG})/exec\Z"),
        policy_kind="exec_create",
        resource_kind="container",
    ),
    _RouteSpec(
        frozenset({"POST"}),
        re.compile(rf"^/exec/(?P<rid>{_ID_SEG})/start\Z"),
        resource_kind="exec",
        hijack_allowed=True,
    ),
    _RouteSpec(
        frozenset({"GET"}),
        re.compile(rf"^/exec/(?P<rid>{_ID_SEG})/json\Z"),
        resource_kind="exec",
    ),
    _RouteSpec(frozenset({"GET"}), re.compile(r"^/volumes\Z"), filter_kind="volumes"),
    _RouteSpec(frozenset({"POST"}), re.compile(r"^/volumes/create\Z"), policy_kind="volume_create"),
    _RouteSpec(
        frozenset({"GET", "DELETE"}),
        re.compile(rf"^/volumes/(?P<rid>{_ID_SEG})\Z"),
        resource_kind="volume",
    ),
    _RouteSpec(frozenset({"GET"}), re.compile(r"^/networks\Z"), filter_kind="networks"),
    _RouteSpec(
        frozenset({"POST"}), re.compile(r"^/networks/create\Z"), policy_kind="network_create"
    ),
    _RouteSpec(
        frozenset({"GET", "DELETE"}),
        re.compile(rf"^/networks/(?P<rid>{_ID_SEG})\Z"),
        resource_kind="network",
    ),
    _RouteSpec(
        frozenset({"POST"}),
        re.compile(rf"^/networks/(?P<rid>{_ID_SEG})/connect\Z"),
        policy_kind="network_connect",
        resource_kind="network",
    ),
    _RouteSpec(
        frozenset({"POST"}),
        re.compile(rf"^/networks/(?P<rid>{_ID_SEG})/disconnect\Z"),
        policy_kind="network_disconnect",
        resource_kind="network",
    ),
)


class PolicyDenied(Exception):
    """Raised when an HTTP request violates the Docker socket security policy."""

    def __init__(self, message: str, status: int = 403) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    seen_lower: set[str] = set()
    for key, val in pairs:
        low = key.lower()
        if low in seen_lower:
            raise PolicyDenied(f"duplicate JSON key (case-insensitive): {key!r}", status=400)
        seen_lower.add(low)
        out[key] = val
    return out


def parse_strict_json(raw: bytes) -> dict[str, Any]:
    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except PolicyDenied:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise PolicyDenied(f"invalid JSON payload: {exc}", status=400) from None
    if not isinstance(parsed, dict):
        raise PolicyDenied("JSON request body must be an object", status=400)
    return parsed


def _ci_map(obj: dict[str, Any]) -> dict[str, Any]:
    return {k.lower(): v for k, v in obj.items()}


def _is_truthy_flag(value: Any) -> bool:
    return not (value is None or value is False or value == 0 or value == "")


def _is_forbidden_infra_name(name: str) -> bool:
    raw = name.strip().lstrip("/").lower()
    if not raw:
        return False
    if raw in _FORBIDDEN_INFRA_EXACT:
        return True
    for token in _FORBIDDEN_INFRA_TOKENS:
        if (
            raw == token
            or raw.endswith((f"-{token}", f"_{token}"))
            or raw.startswith((f"{token}-", f"{token}_"))
            or f"-{token}-" in raw
            or f"_{token}_" in raw
        ):
            return True
    return False


def _has_forbidden_compose_labels(labels: Any) -> bool:
    if not isinstance(labels, dict):
        return False
    return any(isinstance(k, str) and k.lower().startswith("com.docker.compose.") for k in labels)


def _has_managed_label(labels: Any) -> bool:
    if not isinstance(labels, dict):
        return False
    return any(labels.get(key) == "true" for key in _MANAGED_LABEL_KEYS)


def _has_ephemeral_label(labels: Any) -> bool:
    if not isinstance(labels, dict):
        return False
    return any(labels.get(key) == "true" for key in _EPHEMERAL_LABEL_KEYS)


def _is_managed_volume_name(name: str) -> bool:
    if not _VOLUME_NAME_RE.match(name):
        return False
    if "docker.sock" in name.lower():
        return False
    if _is_forbidden_infra_name(name):
        return False
    return name.startswith(_MANAGED_PREFIXES)


def _is_managed_network_name(name: str) -> bool:
    if not _VOLUME_NAME_RE.match(name):
        return False
    if name.lower() in _BUILTIN_NETWORK_NAMES:
        return False
    if _is_forbidden_infra_name(name):
        return False
    return name.startswith(_MANAGED_PREFIXES)


def _is_managed_container_record(info: dict[str, Any]) -> bool:
    names: list[str] = []
    raw_name = info.get("Name")
    if isinstance(raw_name, str) and raw_name:
        names.append(raw_name)
    raw_names = info.get("Names")
    if isinstance(raw_names, list):
        names.extend(n for n in raw_names if isinstance(n, str) and n)
    if any(_is_forbidden_infra_name(n) for n in names):
        return False
    cfg = info.get("Config")
    labels = cfg.get("Labels") if isinstance(cfg, dict) else info.get("Labels")
    if _has_forbidden_compose_labels(labels):
        return False
    return _has_managed_label(labels)


def _is_managed_volume_record(info: dict[str, Any], *, allow_prewarm_ro: bool = False) -> bool:
    vol_name = str(info.get("Name") or "")
    if not _is_managed_volume_name(vol_name):
        return False
    labels = info.get("Labels")
    if _has_forbidden_compose_labels(labels):
        return False
    if _has_managed_label(labels):
        return True
    return bool(
        allow_prewarm_ro
        and vol_name.startswith(_PREWARM_BASE_PREFIX)
        and isinstance(labels, dict)
        and labels.get(_PREWARM_BASE_LABEL_KEY) == "true"
    )


def _is_managed_network_record(info: dict[str, Any]) -> bool:
    net_name = str(info.get("Name") or "")
    if not _is_managed_network_name(net_name):
        return False
    if info.get("Internal") is not True:
        return False
    labels = info.get("Labels")
    if _has_forbidden_compose_labels(labels):
        return False
    return _has_managed_label(labels)


def _validate_named_bind(entry: Any) -> None:
    if not isinstance(entry, str):
        raise PolicyDenied("HostConfig.Binds entries must be strings")
    if "docker.sock" in entry.lower():
        raise PolicyDenied("docker.sock mount is forbidden")
    match = _NAMED_BIND_RE.match(entry)
    if not match:
        raise PolicyDenied(f"host bind mount is forbidden: {entry!r}")
    src = match.group(1)
    if not _is_managed_volume_name(src):
        raise PolicyDenied(f"unmanaged named volume in Binds is forbidden: {src!r}")


def _validate_mounts(mounts: Any) -> None:
    if mounts is None:
        return
    if not isinstance(mounts, list):
        raise PolicyDenied("HostConfig.Mounts must be a list")
    for item in mounts:
        if not isinstance(item, dict):
            raise PolicyDenied("HostConfig.Mounts entries must be objects")
        ci = _ci_map(item)
        mtype = str(ci.get("type") or "").strip().lower()
        if mtype not in ("volume", "tmpfs"):
            raise PolicyDenied(f"HostConfig.Mounts type {mtype!r} is forbidden")
        if mtype == "volume":
            src = ci.get("source")
            if not isinstance(src, str) or not src:
                raise PolicyDenied("HostConfig.Mounts volume Source must name a managed volume")
            if "docker.sock" in src.lower():
                raise PolicyDenied("docker.sock mount is forbidden")
            if not _is_managed_volume_name(src):
                raise PolicyDenied(f"unmanaged volume source in Mounts is forbidden: {src!r}")
            vol_opts = ci.get("volumeoptions")
            if isinstance(vol_opts, dict):
                vci = _ci_map(vol_opts)
                if vci.get("driverconfig"):
                    raise PolicyDenied("VolumeOptions.DriverConfig is forbidden")


def _extract_create_networks(payload: dict[str, Any]) -> list[str]:
    """Return custom network names referenced by a validated container-create payload."""
    ci = _ci_map(payload)
    nets: list[str] = []
    host_cfg = ci.get("hostconfig")
    if isinstance(host_cfg, dict):
        net_mode = str(_ci_map(host_cfg).get("networkmode") or "").strip()
        if net_mode and net_mode.lower() not in ("none", "bridge"):
            nets.append(net_mode)
    net_cfg = ci.get("networkingconfig")
    if isinstance(net_cfg, dict):
        endpoints = _ci_map(net_cfg).get("endpointsconfig")
        if isinstance(endpoints, dict):
            for ep_name in endpoints:
                if isinstance(ep_name, str) and ep_name not in nets:
                    nets.append(ep_name)
    return nets


def validate_container_create(payload: dict[str, Any]) -> None:
    ci = _ci_map(payload)

    labels = ci.get("labels")
    if not isinstance(labels, dict) or not _has_managed_label(labels):
        raise PolicyDenied(
            "Container creation requires managed label "
            "(deepaudit.managed=true or shadowlens.managed=true)"
        )
    if _has_forbidden_compose_labels(labels):
        raise PolicyDenied("Docker Compose infrastructure labels are forbidden")

    host_cfg_raw = ci.get("hostconfig")
    if host_cfg_raw is None:
        hc: dict[str, Any] = {}
    elif isinstance(host_cfg_raw, dict):
        hc = _ci_map(host_cfg_raw)
    else:
        raise PolicyDenied("HostConfig must be a JSON object", status=400)

    if _is_truthy_flag(hc.get("privileged")):
        raise PolicyDenied("HostConfig.Privileged=true is forbidden")

    binds = hc.get("binds")
    if binds is not None:
        if not isinstance(binds, list):
            raise PolicyDenied("HostConfig.Binds must be a list")
        for entry in binds:
            _validate_named_bind(entry)

    _validate_mounts(hc.get("mounts"))

    for ns_key in ("pidmode", "ipcmode", "utsmode", "usernsmode", "cgroupnsmode"):
        val = hc.get(ns_key)
        if val is not None:
            norm = str(val).strip().lower()
            if norm not in ("", "private"):
                raise PolicyDenied(f"HostConfig.{ns_key}={val!r} is forbidden")

    net_mode_raw = hc.get("networkmode")
    if not isinstance(net_mode_raw, str) or not net_mode_raw.strip():
        raise PolicyDenied(
            "HostConfig.NetworkMode must explicitly specify 'none' or a managed network"
        )
    raw_net = net_mode_raw.strip()
    norm_net = raw_net.lower()
    if norm_net in ("default", "host") or norm_net.startswith(("container:", "ns:")):
        raise PolicyDenied(f"HostConfig.NetworkMode={net_mode_raw!r} is forbidden")
    if _is_forbidden_infra_name(raw_net):
        raise PolicyDenied(f"HostConfig.NetworkMode={net_mode_raw!r} is forbidden")
    if norm_net == "none" and net_mode_raw == raw_net:
        pass
    elif norm_net == "bridge" and net_mode_raw == raw_net:
        role = labels.get("shadowlens.role")
        if not (
            isinstance(role, str)
            and role in _ALLOWED_BRIDGE_BUILD_ROLES
            and _has_ephemeral_label(labels)
        ):
            raise PolicyDenied(
                "HostConfig.NetworkMode='bridge' is only permitted for ephemeral managed build containers"
            )
    elif not _is_managed_network_name(net_mode_raw):
        raise PolicyDenied(f"HostConfig.NetworkMode={net_mode_raw!r} is not a managed network")

    net_cfg_raw = ci.get("networkingconfig")
    if net_cfg_raw is not None:
        if not isinstance(net_cfg_raw, dict):
            raise PolicyDenied("NetworkingConfig must be a JSON object", status=400)
        endpoints = _ci_map(net_cfg_raw).get("endpointsconfig")
        if endpoints is not None:
            if not isinstance(endpoints, dict):
                raise PolicyDenied(
                    "NetworkingConfig.EndpointsConfig must be a JSON object", status=400
                )
            for ep_net in endpoints:
                if not isinstance(ep_net, str) or not _is_managed_network_name(ep_net):
                    raise PolicyDenied(f"NetworkingConfig endpoint network {ep_net!r} is forbidden")

    for list_key in (
        "capadd",
        "devices",
        "devicecgrouprules",
        "devicerequests",
        "volumesfrom",
    ):
        val = hc.get(list_key)
        if val:
            raise PolicyDenied(f"HostConfig.{list_key} is forbidden")

    if hc.get("sysctls"):
        raise PolicyDenied("HostConfig.Sysctls is forbidden")

    if hc.get("runtime"):
        raise PolicyDenied("HostConfig.Runtime override is forbidden")

    for path_key in ("maskedpaths", "readonlypaths"):
        if path_key in hc and hc[path_key] is not None:
            raise PolicyDenied(f"HostConfig.{path_key} override is forbidden")

    sec_opts = hc.get("securityopt")
    if sec_opts is not None:
        if not isinstance(sec_opts, list):
            raise PolicyDenied("HostConfig.SecurityOpt must be a list")
        for opt in sec_opts:
            if not isinstance(opt, str):
                raise PolicyDenied("HostConfig.SecurityOpt entries must be strings")
            if opt.strip().lower() not in _ALLOWED_SECURITY_OPTS:
                raise PolicyDenied(f"HostConfig.SecurityOpt entry {opt!r} is forbidden")


def validate_exec_create(payload: dict[str, Any]) -> None:
    ci = _ci_map(payload)
    if _is_truthy_flag(ci.get("privileged")):
        raise PolicyDenied("Exec Privileged=true is forbidden")


def validate_volume_create(payload: dict[str, Any]) -> None:
    ci = _ci_map(payload)
    name = ci.get("name")
    if not isinstance(name, str) or not _is_managed_volume_name(name):
        raise PolicyDenied(f"Volume creation requires managed name prefix: {name!r}")
    labels = ci.get("labels")
    if not isinstance(labels, dict) or not _has_managed_label(labels):
        raise PolicyDenied(
            "Volume creation requires managed label (deepaudit.managed=true or shadowlens.managed=true)"
        )
    if _has_forbidden_compose_labels(labels):
        raise PolicyDenied("Docker Compose infrastructure labels are forbidden")
    driver = str(ci.get("driver") or "").strip().lower()
    if driver not in ("", "local"):
        raise PolicyDenied(f"Volume driver {driver!r} is forbidden")
    if ci.get("driveropts"):
        raise PolicyDenied("Volume DriverOpts are forbidden")


def validate_network_create(payload: dict[str, Any]) -> None:
    ci = _ci_map(payload)
    name = ci.get("name")
    if not isinstance(name, str) or not _is_managed_network_name(name):
        raise PolicyDenied(f"Network creation requires managed name prefix: {name!r}")
    labels = ci.get("labels")
    if not isinstance(labels, dict) or not _has_managed_label(labels):
        raise PolicyDenied(
            "Network creation requires managed label (deepaudit.managed=true or shadowlens.managed=true)"
        )
    if _has_forbidden_compose_labels(labels):
        raise PolicyDenied("Docker Compose infrastructure labels are forbidden")
    if ci.get("internal") is not True:
        raise PolicyDenied("Network creation requires Internal=true")
    driver = str(ci.get("driver") or "").strip().lower()
    if driver not in ("", "bridge"):
        raise PolicyDenied(f"Network driver {driver!r} is forbidden")
    if ci.get("options"):
        raise PolicyDenied("Network Options override is forbidden")


def validate_network_membership(payload: dict[str, Any]) -> None:
    ci = _ci_map(payload)
    container = ci.get("container")
    if not isinstance(container, str) or not _ID_RE.match(container):
        raise PolicyDenied("Network connect/disconnect requires a valid Container ID", status=400)
    if _is_forbidden_infra_name(container):
        raise PolicyDenied(
            f"Network membership change for infrastructure container {container!r} is forbidden"
        )


_POLICY_VALIDATORS = {
    "container_create": validate_container_create,
    "exec_create": validate_exec_create,
    "volume_create": validate_volume_create,
    "network_create": validate_network_create,
    "network_connect": validate_network_membership,
    "network_disconnect": validate_network_membership,
}


def _match_route(method: str, raw_target: str) -> _RouteMatch:
    if not raw_target.startswith("/") or raw_target.startswith("//"):
        raise PolicyDenied("request target must start with a single '/'", status=400)
    if "#" in raw_target:
        raise PolicyDenied("fragment '#' not allowed in request target", status=400)
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_target):
        raise PolicyDenied("control characters in request target", status=400)

    parsed = urllib.parse.urlsplit(raw_target)
    raw_path = parsed.path
    lower_path = raw_path.lower()
    if (
        ".." in raw_path
        or "//" in raw_path
        or "\\" in raw_path
        or "%2e" in lower_path
        or "%2f" in lower_path
        or "%5c" in lower_path
    ):
        raise PolicyDenied(f"path traversal or encoded separator rejected: {raw_path!r}")

    ver_match = _VERSION_PREFIX_RE.match(raw_path)
    api_prefix = ver_match.group(1) if ver_match else ""
    norm_path = raw_path[len(api_prefix) :] or "/"
    upper_method = method.upper()
    for spec in _ALLOWED_ROUTES:
        if upper_method in spec.methods:
            m = spec.pattern.match(norm_path)
            if m is not None:
                rid = m.groupdict().get("rid")
                return _RouteMatch(
                    norm_path=norm_path,
                    api_prefix=api_prefix,
                    policy_kind=spec.policy_kind,
                    resource_kind=spec.resource_kind,
                    resource_id=rid,
                    hijack_allowed=spec.hijack_allowed,
                    filter_kind=spec.filter_kind,
                )
    raise PolicyDenied(f"Docker API route denied: {upper_method} {norm_path}")


def authorize_route(method: str, raw_target: str) -> str | None:
    """Validate method + canonicalized path; return policy kind or raise PolicyDenied."""
    return _match_route(method, raw_target).policy_kind


def _send_json_error(conn: socket.socket, status: int, message: str) -> None:
    reason = {
        400: "Bad Request",
        403: "Forbidden",
        404: "Not Found",
        413: "Payload Too Large",
        502: "Bad Gateway",
    }.get(status, "Error")
    body = json.dumps({"message": message}, ensure_ascii=True).encode("utf-8")
    resp = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + body
    try:
        conn.sendall(resp)
    except OSError:
        pass


def _read_until_header_end(conn: socket.socket) -> tuple[bytes, bytes]:
    buf = bytearray()
    while True:
        idx = buf.find(b"\r\n\r\n")
        if idx != -1:
            return bytes(buf[:idx]), bytes(buf[idx + 4 :])
        if len(buf) >= MAX_HEADER_BYTES:
            raise PolicyDenied("HTTP headers exceed maximum size", status=400)
        chunk = conn.recv(min(4096, MAX_HEADER_BYTES - len(buf)))
        if not chunk:
            raise EOFError("connection closed before completing headers")
        buf.extend(chunk)


def _parse_headers(raw_head: bytes) -> tuple[str, str, str, list[tuple[str, str]]]:
    lines = raw_head.split(b"\r\n")
    if not lines:
        raise PolicyDenied("empty HTTP request", status=400)
    if b"\r" in lines[0] or b"\n" in lines[0] or b"\x00" in lines[0]:
        raise PolicyDenied("malformed HTTP request line", status=400)
    parts = lines[0].decode("latin1").split(" ")
    if len(parts) != 3 or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
        raise PolicyDenied("malformed HTTP request line", status=400)
    method, target, version = parts
    headers: list[tuple[str, str]] = []
    for raw_line in lines[1:]:
        if b":" not in raw_line:
            raise PolicyDenied("malformed HTTP header line", status=400)
        raw_name, raw_val = raw_line.split(b":", 1)
        if not _HEADER_NAME_RE.match(raw_name):
            raise PolicyDenied("invalid HTTP header name", status=400)
        if not _HEADER_VALUE_RE.match(raw_val):
            raise PolicyDenied("invalid HTTP header value", status=400)
        headers.append((raw_name.decode("ascii"), raw_val.decode("latin1").strip(" \t")))
    return method, target, version, headers


def _parse_response_head(raw_head: bytes) -> tuple[str, int, str, list[tuple[str, str]]]:
    lines = raw_head.split(b"\r\n")
    if not lines:
        raise OSError("empty upstream HTTP response")
    status_line = lines[0].decode("latin1")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/1."):
        raise OSError(f"malformed upstream status line: {status_line!r}")
    try:
        status_code = int(parts[1])
    except ValueError:
        raise OSError(f"invalid upstream status code: {status_line!r}") from None
    reason = parts[2] if len(parts) == 3 else ""
    headers: list[tuple[str, str]] = []
    for raw_line in lines[1:]:
        if b":" not in raw_line:
            continue
        name, val = raw_line.split(b":", 1)
        headers.append((name.decode("latin1").strip(), val.decode("latin1").strip()))
    return parts[0], status_code, reason, headers


def _extract_body_framing(headers: list[tuple[str, str]]) -> _RequestFraming:
    content_lengths: list[int] = []
    te_count = 0
    is_chunked = False
    has_upgrade_header = False
    has_connection_upgrade = False
    upgrade_tokens: list[str] = []
    for name, val in headers:
        low = name.lower()
        if low == "content-length":
            if not _ASCII_DIGITS_RE.match(val):
                raise PolicyDenied("invalid Content-Length", status=400)
            try:
                cl = int(val)
            except ValueError:
                raise PolicyDenied("invalid Content-Length", status=400) from None
            content_lengths.append(cl)
        elif low == "transfer-encoding":
            te_count += 1
            if val.strip(" \t").lower() == "chunked":
                is_chunked = True
            else:
                raise PolicyDenied("unsupported Transfer-Encoding", status=400)
        elif low == "upgrade":
            has_upgrade_header = True
            for tok in val.split(","):
                cleaned = tok.strip(" \t").lower()
                if cleaned:
                    upgrade_tokens.append(cleaned)
        elif low == "connection":
            tokens = [tok.strip(" \t").lower() for tok in val.split(",") if tok.strip(" \t")]
            if "upgrade" in tokens:
                has_connection_upgrade = True
    if len(content_lengths) > 1 or te_count > 1 or (content_lengths and is_chunked):
        raise PolicyDenied("ambiguous HTTP body framing", status=400)
    return _RequestFraming(
        content_length=content_lengths[0] if content_lengths else None,
        is_chunked=is_chunked,
        is_upgrade=has_upgrade_header or has_connection_upgrade,
        upgrade_tokens=tuple(upgrade_tokens),
    )


def _read_exact_body_with_remainder(
    conn: socket.socket, initial: bytes, length: int, limit: int
) -> tuple[bytes, bytes]:
    if length > limit:
        raise PolicyDenied("HTTP request body exceeds policy limit", status=413)
    if len(initial) >= length:
        return initial[:length], initial[length:]
    buf = bytearray(initial)
    while len(buf) < length:
        chunk = conn.recv(min(16384, length - len(buf)))
        if not chunk:
            raise PolicyDenied("truncated HTTP request body", status=400)
        buf.extend(chunk)
    return bytes(buf), b""


def _read_exact_body(conn: socket.socket, initial: bytes, length: int, limit: int) -> bytes:
    body, _ = _read_exact_body_with_remainder(conn, initial, length, limit)
    return body


def _parse_chunk_size(raw_line: bytes) -> int:
    if b"\r" in raw_line or b"\n" in raw_line or b"\x00" in raw_line:
        raise PolicyDenied("malformed chunk header", status=400)
    if b";" in raw_line:
        size_token = raw_line.split(b";", 1)[0].rstrip(b" \t")
    else:
        size_token = raw_line
    if not _ASCII_HEX_RE.match(size_token):
        raise PolicyDenied("invalid chunk size", status=400)
    return int(size_token, 16)


def _read_chunked_body_with_remainder(
    conn: socket.socket, initial: bytes, limit: int
) -> tuple[bytes, bytes]:
    raw = bytearray(initial)
    out = bytearray()

    def _fill(min_bytes: int = 1) -> None:
        while len(raw) < min_bytes:
            chunk = conn.recv(16384)
            if not chunk:
                raise PolicyDenied("truncated chunked body", status=400)
            raw.extend(chunk)

    while True:
        while b"\r\n" not in raw:
            if len(raw) > MAX_HEADER_BYTES:
                raise PolicyDenied("chunk header too large", status=400)
            chunk = conn.recv(4096)
            if not chunk:
                raise PolicyDenied("truncated chunk header", status=400)
            raw.extend(chunk)
        line_end = raw.find(b"\r\n")
        if line_end > MAX_HEADER_BYTES:
            raise PolicyDenied("chunk header too large", status=400)
        raw_line = bytes(raw[:line_end])
        del raw[: line_end + 2]
        chunk_size = _parse_chunk_size(raw_line)
        if len(out) + chunk_size > limit:
            raise PolicyDenied("chunked body exceeds policy limit", status=413)
        if chunk_size == 0:
            trailer_bytes = 0
            while True:
                while b"\r\n" not in raw:
                    if trailer_bytes + len(raw) > MAX_HEADER_BYTES:
                        raise PolicyDenied("chunk trailers exceed maximum size", status=400)
                    chunk = conn.recv(4096)
                    if not chunk:
                        return bytes(out), b""
                    raw.extend(chunk)
                t_end = raw.find(b"\r\n")
                trailer_bytes += t_end + 2
                if trailer_bytes > MAX_HEADER_BYTES:
                    raise PolicyDenied("chunk trailers exceed maximum size", status=400)
                t_line = bytes(raw[:t_end])
                del raw[: t_end + 2]
                if not t_line:
                    return bytes(out), bytes(raw)
        _fill(chunk_size + 2)
        if raw[chunk_size : chunk_size + 2] != b"\r\n":
            raise PolicyDenied("malformed chunk terminator", status=400)
        out.extend(raw[:chunk_size])
        del raw[: chunk_size + 2]


def _read_chunked_body(conn: socket.socket, initial: bytes, limit: int) -> bytes:
    body, _ = _read_chunked_body_with_remainder(conn, initial, limit)
    return body


def _read_upstream_body(
    upstream: socket.socket,
    resp_headers: list[tuple[str, str]],
    initial: bytes,
    status_code: int,
    limit: int,
) -> bytes:
    if status_code in (204, 304) or (100 <= status_code < 200):
        return b""
    content_length: int | None = None
    is_chunked = False
    for name, val in resp_headers:
        low = name.lower()
        if low == "transfer-encoding" and "chunked" in val.lower():
            is_chunked = True
        elif low == "content-length":
            try:
                content_length = int(val)
            except ValueError:
                raise OSError("invalid upstream Content-Length") from None
    if is_chunked:
        return _read_chunked_body(upstream, initial, limit)
    if content_length is not None:
        return _read_exact_body(upstream, initial, content_length, limit)
    buf = bytearray(initial)
    if len(buf) > limit:
        raise OSError("upstream response exceeds size limit")
    while True:
        chunk = upstream.recv(16384)
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) > limit:
            raise OSError("upstream response exceeds size limit")
    return bytes(buf)


def _relay_bidirectional(
    client: socket.socket, upstream: socket.socket, initial_client_bytes: bytes
) -> None:
    if initial_client_bytes:
        upstream.sendall(initial_client_bytes)
    client.setblocking(False)
    upstream.setblocking(False)
    sel = selectors.DefaultSelector()
    sel.register(client, selectors.EVENT_READ, data="c2u")
    sel.register(upstream, selectors.EVENT_READ, data="u2c")
    try:
        while sel.get_map():
            events = sel.select(timeout=UPSTREAM_RELAY_TIMEOUT_S)
            if not events:
                break
            for key, _ in events:
                src: socket.socket = key.fileobj  # type: ignore[assignment]
                dst = upstream if key.data == "c2u" else client
                try:
                    data = src.recv(32768)
                except BlockingIOError:
                    continue
                except OSError:
                    data = b""
                if not data:
                    sel.unregister(src)
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    continue
                dst.setblocking(True)
                try:
                    dst.settimeout(30.0)
                    dst.sendall(data)
                finally:
                    dst.setblocking(False)
    except OSError:
        pass
    finally:
        sel.close()


class DockerSocketPolicyProxy:
    """Bounded TCP -> Unix Docker socket proxy enforcing JSON body & resource policies."""

    def __init__(
        self,
        *,
        bind_host: str = "0.0.0.0",
        bind_port: int = 2375,
        docker_socket: str = "/var/run/docker.sock",
        max_concurrent_conns: int = DEFAULT_MAX_CONCURRENT_CONNS,
    ) -> None:
        self.bind_host = bind_host
        self.bind_port = int(bind_port)
        self.docker_socket = docker_socket
        self._max_conns = max(1, int(max_concurrent_conns))
        self._sem = threading.BoundedSemaphore(self._max_conns)
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=self._max_conns, thread_name_prefix="docker-proxy"
        )
        self._stop = threading.Event()
        self._server_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self.bound_port = 0

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_host, self.bind_port))
        sock.listen(64)
        sock.settimeout(0.5)
        self._server_sock = sock
        self.bound_port = int(sock.getsockname()[1])
        self._accept_thread = threading.Thread(
            target=self._accept_loop, name="docker-proxy-accept", daemon=True
        )
        self._accept_thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None
        self._executor.shutdown(wait=False, cancel_futures=True)

    def wait_forever(self) -> None:
        while not self._stop.is_set():
            self._stop.wait(timeout=0.5)

    def _accept_loop(self) -> None:
        assert self._server_sock is not None
        while not self._stop.is_set():
            try:
                conn, _addr = self._server_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            if not self._sem.acquire(blocking=False):
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            try:
                self._executor.submit(self._handle_client, conn)
            except RuntimeError:
                self._sem.release()
                try:
                    conn.close()
                except OSError:
                    pass

    def _connect_upstream(self) -> socket.socket:
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        upstream.settimeout(UPSTREAM_CONNECT_TIMEOUT_S)
        upstream.connect(self.docker_socket)
        return upstream

    def _upstream_get_json(self, path: str) -> tuple[int, Any]:
        upstream = self._connect_upstream()
        try:
            upstream.settimeout(UPSTREAM_INSPECT_TIMEOUT_S)
            req = (f"GET {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n").encode(
                "latin1"
            )
            upstream.sendall(req)
            raw_head, remainder = _read_until_header_end(upstream)
            _ver, status_code, _reason, resp_headers = _parse_response_head(raw_head)
            body = _read_upstream_body(
                upstream, resp_headers, remainder, status_code, MAX_INSPECT_BODY_BYTES
            )
            if not body.strip():
                return status_code, None
            try:
                return status_code, json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return status_code, None
        finally:
            try:
                upstream.close()
            except OSError:
                pass

    def _verify_managed_container(
        self, container_id: str, api_prefix: str, *, not_found_status: int = 404
    ) -> None:
        if _is_forbidden_infra_name(container_id):
            raise PolicyDenied(f"access to infrastructure container {container_id!r} is forbidden")
        status, info = self._upstream_get_json(f"{api_prefix}/containers/{container_id}/json")
        if status == 404:
            raise PolicyDenied(f"container not found: {container_id!r}", status=not_found_status)
        if status != 200 or not isinstance(info, dict):
            raise PolicyDenied(f"unable to verify container ownership for {container_id!r}")
        if not _is_managed_container_record(info):
            raise PolicyDenied(f"access to unmanaged container {container_id!r} is forbidden")

    def _verify_managed_exec(self, exec_id: str, api_prefix: str) -> None:
        status, info = self._upstream_get_json(f"{api_prefix}/exec/{exec_id}/json")
        if status == 404:
            raise PolicyDenied(f"exec instance not found: {exec_id!r}", status=404)
        if status != 200 or not isinstance(info, dict):
            raise PolicyDenied(f"unable to verify exec ownership for {exec_id!r}")
        container_id = _ci_map(info).get("containerid")
        if not isinstance(container_id, str) or not _ID_RE.match(container_id):
            raise PolicyDenied(f"exec instance {exec_id!r} has invalid ContainerID")
        self._verify_managed_container(container_id, api_prefix, not_found_status=403)

    def _verify_managed_volume(self, volume_id: str, api_prefix: str, *, method: str) -> None:
        if not _is_managed_volume_name(volume_id):
            raise PolicyDenied(f"access to unmanaged volume {volume_id!r} is forbidden")
        status, info = self._upstream_get_json(f"{api_prefix}/volumes/{volume_id}")
        if status == 404:
            raise PolicyDenied(f"volume not found: {volume_id!r}", status=404)
        if status != 200 or not isinstance(info, dict):
            raise PolicyDenied(f"unable to verify volume ownership for {volume_id!r}")
        if not _is_managed_volume_record(info, allow_prewarm_ro=(method == "GET")):
            raise PolicyDenied(f"access to unmanaged volume {volume_id!r} is forbidden")

    def _verify_managed_network(
        self, network_id: str, api_prefix: str, *, not_found_status: int = 404
    ) -> None:
        if network_id.lower() in _BUILTIN_NETWORK_NAMES or _is_forbidden_infra_name(network_id):
            raise PolicyDenied(f"access to infrastructure network {network_id!r} is forbidden")
        status, info = self._upstream_get_json(f"{api_prefix}/networks/{network_id}")
        if status == 404:
            raise PolicyDenied(f"network not found: {network_id!r}", status=not_found_status)
        if status != 200 or not isinstance(info, dict):
            raise PolicyDenied(f"unable to verify network ownership for {network_id!r}")
        if not _is_managed_network_record(info):
            raise PolicyDenied(f"access to unmanaged network {network_id!r} is forbidden")

    def _verify_target_resource(self, route: _RouteMatch, method: str) -> None:
        if route.resource_kind is None or route.resource_id is None:
            return
        if route.resource_kind == "container":
            self._verify_managed_container(route.resource_id, route.api_prefix)
        elif route.resource_kind == "exec":
            self._verify_managed_exec(route.resource_id, route.api_prefix)
        elif route.resource_kind == "volume":
            self._verify_managed_volume(route.resource_id, route.api_prefix, method=method)
        elif route.resource_kind == "network":
            self._verify_managed_network(route.resource_id, route.api_prefix)

    def _handle_client(self, conn: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            conn.settimeout(CLIENT_READ_TIMEOUT_S)
            raw_head, remainder = _read_until_header_end(conn)
            method, target, version, headers = _parse_headers(raw_head)
            framing = _extract_body_framing(headers)
            route = _match_route(method, target)
            upper_method = method.upper()

            if framing.is_upgrade:
                if not route.hijack_allowed:
                    raise PolicyDenied(
                        "HTTP Upgrade is only permitted on /exec/{id}/start and /containers/{id}/attach",
                        status=403,
                    )
                if framing.upgrade_tokens != ("tcp",):
                    raise PolicyDenied(
                        "Only 'Upgrade: tcp' is permitted on hijack endpoints", status=400
                    )

            forward_headers = [
                (k, v)
                for k, v in headers
                if k.lower()
                not in ("connection", "proxy-connection", "keep-alive", "upgrade", "expect")
            ]
            if framing.is_upgrade:
                forward_headers.append(("Connection", "Upgrade"))
                forward_headers.append(("Upgrade", "tcp"))
            else:
                forward_headers.append(("Connection", "close"))

            if route.policy_kind is not None:
                if framing.is_chunked:
                    body = _read_chunked_body(conn, remainder, MAX_POLICY_BODY_BYTES)
                elif framing.content_length is not None:
                    body = _read_exact_body(
                        conn, remainder, framing.content_length, MAX_POLICY_BODY_BYTES
                    )
                else:
                    body = b""
                payload = parse_strict_json(body)
                _POLICY_VALIDATORS[route.policy_kind](payload)

                if route.policy_kind == "container_create":
                    q_params = urllib.parse.parse_qs(urllib.parse.urlsplit(target).query)
                    for cname in q_params.get("name", ()):
                        if _is_forbidden_infra_name(cname):
                            raise PolicyDenied(f"container name {cname!r} is forbidden")
                    for net_ref in _extract_create_networks(payload):
                        self._verify_managed_network(
                            net_ref, route.api_prefix, not_found_status=403
                        )
                else:
                    self._verify_target_resource(route, upper_method)
                    if route.policy_kind in ("network_connect", "network_disconnect"):
                        container_ref = str(_ci_map(payload)["container"])
                        self._verify_managed_container(
                            container_ref, route.api_prefix, not_found_status=403
                        )

                canonical_body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
                forward_headers = [
                    (k, v)
                    for k, v in forward_headers
                    if k.lower() not in ("content-length", "transfer-encoding")
                ]
                forward_headers.append(("Content-Length", str(len(canonical_body))))
                upstream = self._connect_upstream()
                req_blob = (
                    f"{method} {target} {version}\r\n"
                    + "".join(f"{k}: {v}\r\n" for k, v in forward_headers)
                    + "\r\n"
                ).encode("latin1") + canonical_body
                upstream.sendall(req_blob)
                self._relay_response_only(conn, upstream)
                return

            self._verify_target_resource(route, upper_method)

            if framing.is_upgrade:
                if framing.is_chunked:
                    req_body, client_leftover = _read_chunked_body_with_remainder(
                        conn, remainder, MAX_POLICY_BODY_BYTES
                    )
                elif framing.content_length is not None:
                    req_body, client_leftover = _read_exact_body_with_remainder(
                        conn, remainder, framing.content_length, MAX_POLICY_BODY_BYTES
                    )
                else:
                    req_body, client_leftover = b"", remainder

                hijack_headers = [
                    (k, v)
                    for k, v in forward_headers
                    if k.lower() not in ("content-length", "transfer-encoding")
                ]
                if req_body or framing.content_length is not None or framing.is_chunked:
                    hijack_headers.append(("Content-Length", str(len(req_body))))

                upstream = self._connect_upstream()
                req_blob = (
                    f"{method} {target} {version}\r\n"
                    + "".join(f"{k}: {v}\r\n" for k, v in hijack_headers)
                    + "\r\n"
                ).encode("latin1") + req_body
                upstream.sendall(req_blob)
                self._handle_hijack_response(conn, upstream, upper_method, client_leftover)
                return

            upstream = self._connect_upstream()
            head_blob = (
                f"{method} {target} {version}\r\n"
                + "".join(f"{k}: {v}\r\n" for k, v in forward_headers)
                + "\r\n"
            ).encode("latin1")
            upstream.sendall(head_blob)

            if framing.is_chunked:
                self._forward_chunked_stream(conn, upstream, remainder)
            elif framing.content_length is not None and framing.content_length > 0:
                sent = 0
                if remainder:
                    to_send = remainder[: framing.content_length]
                    upstream.sendall(to_send)
                    sent += len(to_send)
                while sent < framing.content_length:
                    chunk = conn.recv(min(65536, framing.content_length - sent))
                    if not chunk:
                        raise PolicyDenied("truncated request stream", status=400)
                    upstream.sendall(chunk)
                    sent += len(chunk)

            if route.filter_kind is not None:
                self._relay_filtered_list_response(conn, upstream, route.filter_kind)
            else:
                self._relay_response_only(conn, upstream)
        except EOFError:
            pass
        except PolicyDenied as exc:
            _send_json_error(conn, exc.status, exc.message)
        except OSError as exc:
            _send_json_error(conn, 502, f"upstream docker socket error: {exc}")
        finally:
            if upstream is not None:
                try:
                    upstream.close()
                except OSError:
                    pass
            try:
                conn.close()
            except OSError:
                pass
            self._sem.release()

    def _handle_hijack_response(
        self,
        conn: socket.socket,
        upstream: socket.socket,
        method: str,
        client_leftover: bytes,
    ) -> None:
        upstream.settimeout(UPSTREAM_INSPECT_TIMEOUT_S)
        raw_head, resp_remainder = _read_until_header_end(upstream)
        ver, status_code, reason, resp_headers = _parse_response_head(raw_head)

        if status_code == 101:
            conn.settimeout(CLIENT_READ_TIMEOUT_S)
            conn.sendall(raw_head + b"\r\n\r\n")
            if resp_remainder:
                conn.sendall(resp_remainder)
            _relay_bidirectional(conn, upstream, client_leftover)
            return

        # Non-101 response: never send client_leftover to upstream; relay only this
        # single framed response with Connection: close and let finally close both sockets.
        out_headers = [
            (k, v)
            for k, v in resp_headers
            if k.lower() not in ("connection", "keep-alive", "proxy-connection", "upgrade")
        ]
        out_headers.append(("Connection", "close"))
        status_line = f"{ver} {status_code}" + (f" {reason}" if reason else "")
        head_blob = (
            f"{status_line}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in out_headers) + "\r\n"
        ).encode("latin1")
        conn.settimeout(CLIENT_READ_TIMEOUT_S)
        conn.sendall(head_blob)
        self._relay_single_response_body(
            conn, upstream, resp_headers, resp_remainder, status_code, method
        )

    def _relay_single_response_body(
        self,
        client: socket.socket,
        upstream: socket.socket,
        resp_headers: list[tuple[str, str]],
        initial: bytes,
        status_code: int,
        method: str,
    ) -> None:
        if method == "HEAD" or status_code in (204, 304) or (100 <= status_code < 200):
            return
        content_length: int | None = None
        is_chunked = False
        for name, val in resp_headers:
            low = name.lower()
            if low == "transfer-encoding" and "chunked" in val.lower():
                is_chunked = True
            elif low == "content-length":
                try:
                    content_length = int(val)
                except ValueError:
                    return
        upstream.settimeout(UPSTREAM_RELAY_TIMEOUT_S)
        client.settimeout(CLIENT_READ_TIMEOUT_S)
        try:
            if is_chunked:
                self._forward_chunked_stream(upstream, client, initial)
                return
            if content_length is not None:
                sent = 0
                if initial:
                    to_send = initial[:content_length]
                    client.sendall(to_send)
                    sent += len(to_send)
                while sent < content_length:
                    chunk = upstream.recv(min(65536, content_length - sent))
                    if not chunk:
                        break
                    client.sendall(chunk)
                    sent += len(chunk)
                return
            if initial:
                client.sendall(initial)
            self._relay_response_only(client, upstream)
        except (PolicyDenied, OSError):
            return

    def _relay_filtered_list_response(
        self, client: socket.socket, upstream: socket.socket, filter_kind: str
    ) -> None:
        upstream.settimeout(UPSTREAM_INSPECT_TIMEOUT_S)
        raw_head, remainder = _read_until_header_end(upstream)
        ver, status_code, reason, resp_headers = _parse_response_head(raw_head)
        if status_code != 200:
            out_headers = [
                (k, v)
                for k, v in resp_headers
                if k.lower() not in ("connection", "keep-alive", "proxy-connection")
            ]
            out_headers.append(("Connection", "close"))
            status_line = f"{ver} {status_code}" + (f" {reason}" if reason else "")
            client.sendall(
                (
                    f"{status_line}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in out_headers) + "\r\n"
                ).encode("latin1")
            )
            self._relay_single_response_body(
                client, upstream, resp_headers, remainder, status_code, "GET"
            )
            return

        body = _read_upstream_body(
            upstream, resp_headers, remainder, status_code, MAX_LIST_BODY_BYTES
        )
        try:
            parsed = json.loads(body.decode("utf-8")) if body.strip() else []
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise PolicyDenied("invalid JSON from upstream list endpoint", status=502) from None

        filtered: Any
        if filter_kind == "containers":
            if not isinstance(parsed, list):
                raise PolicyDenied("unexpected /containers/json payload", status=502)
            filtered = [
                item
                for item in parsed
                if isinstance(item, dict) and _is_managed_container_record(item)
            ]
        elif filter_kind == "volumes":
            if not isinstance(parsed, dict):
                raise PolicyDenied("unexpected /volumes payload", status=502)
            raw_vols = parsed.get("Volumes")
            kept_vols = [
                item
                for item in (raw_vols if isinstance(raw_vols, list) else [])
                if isinstance(item, dict) and _is_managed_volume_record(item)
            ]
            filtered = {**parsed, "Volumes": kept_vols}
        elif filter_kind == "networks":
            if not isinstance(parsed, list):
                raise PolicyDenied("unexpected /networks payload", status=502)
            filtered = [
                item
                for item in parsed
                if isinstance(item, dict) and _is_managed_network_record(item)
            ]
        else:
            filtered = parsed

        out_body = json.dumps(filtered, ensure_ascii=True).encode("utf-8")
        out_headers = [
            (k, v)
            for k, v in resp_headers
            if k.lower()
            not in (
                "content-length",
                "transfer-encoding",
                "connection",
                "keep-alive",
                "proxy-connection",
            )
        ]
        out_headers.append(("Content-Length", str(len(out_body))))
        out_headers.append(("Connection", "close"))
        status_line = f"{ver} {status_code}" + (f" {reason}" if reason else "")
        client.settimeout(CLIENT_READ_TIMEOUT_S)
        client.sendall(
            (
                f"{status_line}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in out_headers) + "\r\n"
            ).encode("latin1")
            + out_body
        )

    def _forward_chunked_stream(
        self, src: socket.socket, dst: socket.socket, initial: bytes
    ) -> None:
        raw = bytearray(initial)
        while True:
            while b"\r\n" not in raw:
                if len(raw) > MAX_HEADER_BYTES:
                    raise PolicyDenied("chunk header too large", status=400)
                chunk = src.recv(16384)
                if not chunk:
                    raise PolicyDenied("truncated chunked stream", status=400)
                raw.extend(chunk)
            line_end = raw.find(b"\r\n")
            if line_end > MAX_HEADER_BYTES:
                raise PolicyDenied("chunk header too large", status=400)
            raw_line = bytes(raw[:line_end])
            header_line = raw_line + b"\r\n"
            del raw[: line_end + 2]
            chunk_size = _parse_chunk_size(raw_line)
            if chunk_size == 0:
                dst.sendall(header_line)
                trailer_bytes = 0
                while True:
                    while b"\r\n" not in raw:
                        if trailer_bytes + len(raw) > MAX_HEADER_BYTES:
                            raise PolicyDenied("chunk trailers exceed maximum size", status=400)
                        more = src.recv(4096)
                        if not more:
                            dst.sendall(b"\r\n")
                            return
                        raw.extend(more)
                    t_end = raw.find(b"\r\n")
                    trailer_bytes += t_end + 2
                    if trailer_bytes > MAX_HEADER_BYTES:
                        raise PolicyDenied("chunk trailers exceed maximum size", status=400)
                    t_line = bytes(raw[: t_end + 2])
                    del raw[: t_end + 2]
                    dst.sendall(t_line)
                    if t_end == 0:
                        return
            needed = chunk_size + 2
            while len(raw) < needed:
                more = src.recv(min(65536, needed - len(raw)))
                if not more:
                    raise PolicyDenied("truncated chunk payload", status=400)
                raw.extend(more)
            if raw[chunk_size : chunk_size + 2] != b"\r\n":
                raise PolicyDenied("malformed chunk terminator", status=400)
            dst.sendall(header_line)
            dst.sendall(bytes(raw[:needed]))
            del raw[:needed]

    def _relay_response_only(self, client: socket.socket, upstream: socket.socket) -> None:
        upstream.settimeout(UPSTREAM_RELAY_TIMEOUT_S)
        client.settimeout(CLIENT_READ_TIMEOUT_S)
        while True:
            chunk = upstream.recv(65536)
            if not chunk:
                break
            client.sendall(chunk)


def main() -> int:
    proxy = DockerSocketPolicyProxy(
        bind_host=os.environ.get("PROXY_BIND_HOST", "0.0.0.0"),
        bind_port=int(os.environ.get("PROXY_BIND_PORT", "2375")),
        docker_socket=os.environ.get("DOCKER_SOCKET_PATH", "/var/run/docker.sock"),
        max_concurrent_conns=int(
            os.environ.get("PROXY_MAX_CONCURRENT_CONNS", str(DEFAULT_MAX_CONCURRENT_CONNS))
        ),
    )

    def _on_signal(_signum: int, _frame: Any) -> None:
        proxy._stop.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)
    proxy.start()
    try:
        proxy.wait_forever()
    finally:
        proxy.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
