"""Controlled multi-container microservice topology sandbox & race/chain provers.

Launches ephemeral, hardened multi-service topologies (gateway, auth, backend,
worker, postgres, redis, and reused multi-protocol OAST listener) strictly
inside ONE ``internal=True`` Docker bridge network with zero host port
publishing, zero host bind mounts, strict image allowlisting, and guaranteed
``try/finally`` cleanup.

Security invariants:
- NEVER parses, loads, or executes untrusted repository ``docker-compose.yml`` files.
- Accepts ONLY allowlisted images (``deepaudit/sandbox-*``, ``redis:7-alpine``,
  ``postgres:17-alpine``, ``postgres:16-alpine``).
- Enforces ``cap_drop=["ALL"]``, ``security_opt=["no-new-privileges:true"]``,
  ``privileged=False``, ``devices=[]``, ``ipc_mode="private"``, ``read_only=True``,
  bounded ``tmpfs``/``mem_limit``/``memswap_limit``/``pids_limit``, and non-root
  execution on every container (including Redis ``999:999`` and Postgres ``70:70``).
- Attaches every node exclusively to the ephemeral ``internal=True`` network and
  explicitly guarantees DNS aliases matching ``node.name`` (avoiding the docker-py
  ``network`` + ``networking_config`` alias-drop quirk).
- Streams node ``script_files`` strictly via exec stdin into ``/tmp`` using
  ``dir_fd`` + ``O_NOFOLLOW`` (zero host bind mounts).
"""

from __future__ import annotations

import base64
import json
import logging
import re
import secrets
import socket
import time
import urllib.parse
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from typing import Any, Literal

from docker.errors import DockerException, NotFound  # type: ignore[import-untyped]
from docker.types import Mount  # type: ignore[import-untyped]

from app.utils.redaction import redact_secrets

from ..oast_canary_server import (
    DEFAULT_HTTP_PORT,
    NOT_VERIFIED,
    TIER_A_LIVE_VERIFIED,
    OastSession,
)
from .client import create_docker_client
from .models import SandboxProfile

logger = logging.getLogger(__name__)

DEFAULT_TOPOLOGY_IMAGE = SandboxProfile.BASE.image

_ALLOWED_TOPOLOGY_IMAGES = frozenset(
    {
        "redis:7-alpine",
        "postgres:17-alpine",
        "postgres:16-alpine",
    }
)
_ALLOWED_SANDBOX_IMAGE_RE = re.compile(
    r"^deepaudit/sandbox(?:-[a-z0-9-]+)?(?::[a-zA-Z0-9][a-zA-Z0-9._-]{0,127})?$"
)
_ALLOWED_NODE_ROLES = frozenset(
    {"gateway", "auth", "backend", "worker", "db_postgres", "redis", "oast"}
)
_INFRA_ROLE_ORDER = {
    "db_postgres": 0,
    "redis": 0,
    "oast": 0,
    "auth": 1,
    "backend": 1,
    "worker": 2,
    "gateway": 3,
}
_NODE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_MEM_LIMIT_RE = re.compile(r"^[1-9][0-9]*[kmgKMG]?$")
_ALLOWED_HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})

_MAX_SCRIPT_FILES = 64
_MAX_SCRIPT_TOTAL_BYTES = 4 * 1024 * 1024
_MAX_EXEC_OUTPUT_BYTES = 128 * 1024
_MAX_BODY_PREVIEW_CHARS = 1024
_MAX_ERROR_LEN = 512
_MAX_CONCURRENCY = 64
_SERVICE_LOG_PATH = "/tmp/.sl_service.log"

_EXTRACT_SCRIPT_FILES_CODE = (
    "import base64, json, os, pathlib, sys\n"
    "payload = json.loads(sys.stdin.buffer.read().decode('utf-8'))\n"
    "if not isinstance(payload, dict):\n"
    "    raise SystemExit('invalid script payload')\n"
    "root_fd = os.open('/tmp', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)\n"
    "try:\n"
    "    for rel, b64_data in payload.items():\n"
    "        p = pathlib.PurePosixPath(rel)\n"
    "        if (not p.parts or p.is_absolute() or '..' in p.parts\n"
    "                or '\\\\' in rel or '\\x00' in rel):\n"
    "            raise ValueError(f'unsafe relative path: {rel!r}')\n"
    "        parent = os.dup(root_fd)\n"
    "        try:\n"
    "            for part in p.parts[:-1]:\n"
    "                try:\n"
    "                    os.mkdir(part, 0o700, dir_fd=parent)\n"
    "                except FileExistsError:\n"
    "                    pass\n"
    "                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)\n"
    "                os.close(parent)\n"
    "                parent = child\n"
    "            fd = os.open(p.parts[-1], os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600, dir_fd=parent)\n"
    "            with os.fdopen(fd, 'wb') as fh:\n"
    "                fh.write(base64.b64decode(b64_data))\n"
    "        finally:\n"
    "            os.close(parent)\n"
    "finally:\n"
    "    os.close(root_fd)\n"
)

_HTTP_HEALTH_CHECK_CODE = (
    "import os, urllib.request\n"
    "resp = urllib.request.urlopen(os.environ['SL_HEALTH_URL'], timeout=2)\n"
    "assert 200 <= resp.status < 400, f'status={resp.status}'\n"
    "print('OK')\n"
)

_SINGLE_HTTP_PROBE_CODE = """\
import http.client, json, os, urllib.parse

cfg = json.loads(os.environ["SL_PROBE_CFG"])
host = cfg["host"]
port = int(cfg["port"])
path = cfg["path"]
method = cfg["method"]
headers = dict(cfg.get("headers") or {})
body = cfg.get("body")
timeout_s = float(cfg.get("timeout_s", 10.0))
max_read = int(cfg.get("max_read", 65536))
body_bytes = body.encode("utf-8") if isinstance(body, str) else None

conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
try:
    conn.request(method, path, body=body_bytes, headers=headers)
    resp = conn.getresponse()
    raw = resp.read(max_read)
    text = raw.decode("utf-8", errors="replace")
    print(json.dumps({
        "status": int(resp.status),
        "body": text,
        "truncated": len(raw) >= max_read,
    }))
finally:
    conn.close()
"""

_CONCURRENT_RACE_PROBE_CODE = """\
import http.client, json, os, threading

cfg = json.loads(os.environ["SL_PROBE_CFG"])
host = cfg["host"]
port = int(cfg["port"])
path = cfg["path"]
method = cfg["method"]
headers = dict(cfg.get("headers") or {})
body = cfg.get("body")
concurrency = int(cfg["concurrency"])
timeout_s = float(cfg.get("timeout_s", 15.0))
state_check_path = cfg.get("state_check_path")
max_read = 4096
body_bytes = body.encode("utf-8") if isinstance(body, str) else None


def fetch_state():
    if not state_check_path:
        return None
    conn = http.client.HTTPConnection(host, port, timeout=min(timeout_s, 5.0))
    try:
        conn.request("GET", state_check_path, headers={"Connection": "close"})
        resp = conn.getresponse()
        raw = resp.read(max_read)
        return {
            "status": int(resp.status),
            "body_preview": raw.decode("utf-8", errors="replace")[:1024],
        }
    except Exception as exc:
        return {"status": 0, "error": f"{type(exc).__name__}: {exc}"[:256]}
    finally:
        conn.close()


state_before = fetch_state()
barrier = threading.Barrier(concurrency)
results = [None] * concurrency
barrier_timeout = min(max(timeout_s, 1.0), 10.0)


def worker(idx):
    conn = None
    try:
        conn = http.client.HTTPConnection(host, port, timeout=timeout_s)
        conn.connect()
    except Exception as exc:
        try:
            barrier.abort()
        except Exception:
            pass
        results[idx] = {"status": 0, "error": f"{type(exc).__name__}: {exc}"[:256]}
        if conn is not None:
            conn.close()
        return

    try:
        barrier.wait(timeout=barrier_timeout)
        req_headers = dict(headers)
        req_headers.setdefault("Connection", "close")
        conn.request(method, path, body=body_bytes, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read(max_read)
        results[idx] = {
            "status": int(resp.status),
            "body_preview": raw.decode("utf-8", errors="replace")[:256],
        }
    except Exception as exc:
        results[idx] = {"status": 0, "error": f"{type(exc).__name__}: {exc}"[:256]}
    finally:
        conn.close()


threads = [threading.Thread(target=worker, args=(i,), daemon=True) for i in range(concurrency)]
for t in threads:
    t.start()
for t in threads:
    t.join(timeout=timeout_s + 5.0)

state_after = fetch_state()
print(json.dumps({
    "results": results,
    "state_before": state_before,
    "state_after": state_after,
}))
"""

_SECOND_ORDER_CHAIN_PROBE_CODE = """\
import http.client, json, os

cfg = json.loads(os.environ["SL_PROBE_CFG"])
timeout_s = float(cfg.get("timeout_s", 10.0))
max_read = 16384


def do_post(host, port, path, body, headers):
    body_bytes = body.encode("utf-8") if isinstance(body, str) else b""
    req_headers = dict(headers or {})
    req_headers.setdefault("Connection", "close")
    conn = http.client.HTTPConnection(host, int(port), timeout=timeout_s)
    try:
        conn.request("POST", path, body=body_bytes, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read(max_read)
        return {
            "status": int(resp.status),
            "body": raw.decode("utf-8", errors="replace"),
            "error": None,
        }
    except Exception as exc:
        return {"status": 0, "body": "", "error": f"{type(exc).__name__}: {exc}"[:256]}
    finally:
        conn.close()


ingest = do_post(
    cfg["ingest_host"],
    cfg["ingest_port"],
    cfg["ingest_path"],
    cfg.get("ingest_body", ""),
    cfg.get("ingest_headers") or {},
)
trigger = do_post(
    cfg["trigger_host"],
    cfg["trigger_port"],
    cfg["trigger_path"],
    "",
    cfg.get("trigger_headers") or {},
)
print(json.dumps({"ingest": ingest, "trigger": trigger}))
"""


def is_allowed_topology_image(image: str) -> bool:
    """Return True iff ``image`` matches the strict topology sandbox allowlist."""
    candidate = str(image or "").strip()
    if not candidate or "@" in candidate or any(ch.isspace() for ch in candidate):
        return False
    return candidate in _ALLOWED_TOPOLOGY_IMAGES or bool(
        _ALLOWED_SANDBOX_IMAGE_RE.match(candidate)
    )


def validate_topology_image(image: str) -> str:
    """Validate and return an allowlisted topology image reference."""
    candidate = str(image or "").strip()
    if not is_allowed_topology_image(candidate):
        raise ValueError(
            f"Image {image!r} is not allowed in ManagedMicroserviceTopology; "
            f"expected deepaudit/sandbox-* or one of {sorted(_ALLOWED_TOPOLOGY_IMAGES)}"
        )
    return candidate


def _sanitize_error(exc_or_msg: Any) -> str:
    return redact_secrets(str(exc_or_msg))[:_MAX_ERROR_LEN]


def _validate_http_path(path: str, *, field_name: str) -> str:
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or any(ch in path for ch in ("\r", "\n", "\x00", " ", "\t"))
    ):
        raise ValueError(f"{field_name} must be a relative HTTP path starting with '/'")
    return path


def _validate_headers(headers: Mapping[str, str] | None) -> dict[str, str]:
    if not headers:
        return {}
    cleaned: dict[str, str] = {}
    for raw_k, raw_v in headers.items():
        k = str(raw_k)
        v = str(raw_v)
        if not k or any(ch in k for ch in ("\r", "\n", "\x00", ":")):
            raise ValueError(f"Invalid HTTP header name: {k!r}")
        if any(ch in v for ch in ("\r", "\n", "\x00")):
            raise ValueError(f"Invalid HTTP header value for {k!r}")
        cleaned[k] = v
    return cleaned


def _serialize_body(
    body: Mapping[str, Any] | str | bytes | None,
    headers: dict[str, str],
) -> str | None:
    if body is None:
        return None
    if isinstance(body, Mapping):
        if not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/json"
        return json.dumps(dict(body))
    if isinstance(body, (bytes, bytearray)):
        return bytes(body).decode("utf-8")
    return str(body)


def _append_query_param(request_path: str, param: str, value: str) -> str:
    parsed = urllib.parse.urlsplit(request_path)
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    pairs.append((param, value))
    return urllib.parse.urlunsplit(("", "", parsed.path or "/", urllib.parse.urlencode(pairs), ""))


def _validate_script_files(script_files: Mapping[str, str | bytes]) -> dict[str, bytes]:
    if len(script_files) > _MAX_SCRIPT_FILES:
        raise ValueError(f"Too many script_files ({len(script_files)} > {_MAX_SCRIPT_FILES})")
    total = 0
    normalized: dict[str, bytes] = {}
    for raw_path, raw_content in script_files.items():
        rel = str(raw_path)
        if (
            not rel
            or rel.startswith("/")
            or "\\" in rel
            or "\x00" in rel
            or ".." in rel.split("/")
        ):
            raise ValueError(f"Unsafe relative script path: {raw_path!r}")
        data = raw_content.encode("utf-8") if isinstance(raw_content, str) else bytes(raw_content)
        total += len(data)
        if total > _MAX_SCRIPT_TOTAL_BYTES:
            raise ValueError(
                f"script_files exceed total size cap ({_MAX_SCRIPT_TOTAL_BYTES} bytes)"
            )
        normalized[rel] = data
    return normalized


def _demux_pair(output: Any) -> tuple[str, str]:
    if isinstance(output, tuple):
        out_raw, err_raw = output[0] or b"", output[1] or b""
    else:
        out_raw, err_raw = output or b"", b""
    out_s = (
        out_raw[:_MAX_EXEC_OUTPUT_BYTES].decode("utf-8", errors="replace")
        if isinstance(out_raw, (bytes, bytearray))
        else str(out_raw)[:_MAX_EXEC_OUTPUT_BYTES]
    )
    err_s = (
        err_raw[:_MAX_EXEC_OUTPUT_BYTES].decode("utf-8", errors="replace")
        if isinstance(err_raw, (bytes, bytearray))
        else str(err_raw)[:_MAX_EXEC_OUTPUT_BYTES]
    )
    return out_s, err_s


def _stream_script_files_into_container(container: Any, files: Mapping[str, bytes]) -> None:
    """Stream validated ``files`` into container ``/tmp`` via exec stdin (no bind mount)."""
    payload = json.dumps(
        {rel: base64.b64encode(data).decode("ascii") for rel, data in files.items()}
    ).encode("utf-8")
    api = container.client.api
    exec_obj = api.exec_create(
        container.id,
        ["python3", "-I", "-c", _EXTRACT_SCRIPT_FILES_CODE],
        stdin=True,
        user="sandbox",
    )
    exec_id = exec_obj["Id"]
    sock = api.exec_start(exec_id, socket=True)
    try:
        transport = getattr(sock, "_sock", sock)
        transport.sendall(payload)
        if hasattr(transport, "shutdown"):
            with suppress(OSError):
                transport.shutdown(socket.SHUT_WR)
    finally:
        with suppress(Exception):
            sock.close()

    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        info = api.exec_inspect(exec_id)
        if not info.get("Running", False):
            rc = int(info.get("ExitCode", 1) or 0)
            if rc != 0:
                raise RuntimeError(f"Failed to stream script_files into container (exit_code={rc})")
            return
        time.sleep(0.05)
    raise RuntimeError("Timed out streaming script_files into container")


@dataclass(frozen=True)
class ServiceNodeSpec:
    """Declarative specification for one isolated microservice topology node."""

    name: str
    role: Literal["gateway", "auth", "backend", "worker", "db_postgres", "redis", "oast"]
    image: str = DEFAULT_TOPOLOGY_IMAGE
    port: int = 8080
    env: dict[str, str] = field(default_factory=dict)
    script_files: dict[str, str | bytes] = field(default_factory=dict)
    command: list[str] | None = None
    health_path: str | None = None
    mem_limit: str = "256m"
    pids_limit: int = 128

    def __post_init__(self) -> None:
        if not _NODE_NAME_RE.match(self.name):
            raise ValueError(f"Invalid service node name {self.name!r}")
        if self.role not in _ALLOWED_NODE_ROLES:
            raise ValueError(
                f"Invalid service node role {self.role!r}; expected one of "
                f"{sorted(_ALLOWED_NODE_ROLES)}"
            )
        validate_topology_image(self.image)
        if self.role == "redis" and not self.image.startswith("redis:"):
            raise ValueError(f"redis role requires a redis image, got {self.image!r}")
        if self.role == "db_postgres" and not self.image.startswith("postgres:"):
            raise ValueError(f"db_postgres role requires a postgres image, got {self.image!r}")
        if not (0 <= int(self.port) <= 65535):
            raise ValueError(f"Invalid port {self.port!r} for node {self.name!r}")
        if not (1 <= int(self.pids_limit) <= 2048):
            raise ValueError(f"Invalid pids_limit {self.pids_limit!r} for node {self.name!r}")
        if not _MEM_LIMIT_RE.match(self.mem_limit):
            raise ValueError(f"Invalid mem_limit {self.mem_limit!r} for node {self.name!r}")
        if self.health_path is not None:
            _validate_http_path(self.health_path, field_name="health_path")
        for key, value in self.env.items():
            if not key or any(ch in key for ch in ("=", "\x00", "\r", "\n")):
                raise ValueError(f"Invalid env key {key!r} for node {self.name!r}")
            if "\x00" in str(value):
                raise ValueError(f"Invalid NUL byte in env value for {key!r}")
        _validate_script_files(self.script_files)


@dataclass(frozen=True)
class TopologyProofResult:
    """Structured live proof result from a multi-container topology check."""

    verified: bool
    tier: str
    scenario: str
    services_started: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    observations: list[str] = field(default_factory=list)
    network_isolated: bool = True
    elapsed_ms: float = 0.0
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "tier": self.tier,
            "scenario": self.scenario,
            "services_started": list(self.services_started),
            "evidence": dict(self.evidence),
            "observations": list(self.observations),
            "network_isolated": self.network_isolated,
            "elapsed_ms": self.elapsed_ms,
            "error": self.error,
        }


class ManagedMicroserviceTopology:
    """Manages an ephemeral ``internal=True`` multi-container microservice topology."""

    def __init__(
        self,
        nodes: Sequence[ServiceNodeSpec],
        *,
        probe_image: str = DEFAULT_TOPOLOGY_IMAGE,
        startup_timeout_s: float = 20.0,
        docker_client_factory: Callable[[], Any] | None = None,
    ) -> None:
        if not nodes:
            raise ValueError("ManagedMicroserviceTopology requires at least one ServiceNodeSpec")
        self.probe_image = validate_topology_image(probe_image)
        self.startup_timeout_s = float(startup_timeout_s)
        self._docker_client_factory = docker_client_factory

        by_name: dict[str, ServiceNodeSpec] = {}
        for node in nodes:
            if node.name in by_name:
                raise ValueError(f"Duplicate service node name {node.name!r}")
            by_name[node.name] = node
        self._nodes = by_name

        self._topology_id = secrets.token_hex(6)
        self._client: Any = None
        self._network: Any = None
        self._network_name: str | None = None
        self._network_isolated = False
        self._containers: list[Any] = []
        self._ephemeral_volumes: list[Any] = []
        self._oast_sessions: dict[str, OastSession] = {}
        self._services_started: list[str] = []
        self._started = False

    @property
    def network_name(self) -> str | None:
        return self._network_name

    @property
    def network_isolated(self) -> bool:
        return self._network_isolated

    @property
    def is_running(self) -> bool:
        return self._started and self._network is not None

    @property
    def services_started(self) -> list[str]:
        return list(self._services_started)

    def get_node(self, name: str) -> ServiceNodeSpec:
        if name not in self._nodes:
            raise KeyError(f"Unknown service node {name!r}; known: {sorted(self._nodes)}")
        return self._nodes[name]

    def get_oast_session(self, name: str) -> OastSession:
        if name not in self._oast_sessions:
            raise KeyError(f"No running OAST session for node {name!r}")
        return self._oast_sessions[name]

    def _new_docker_client(self) -> Any:
        if self._docker_client_factory is not None:
            return self._docker_client_factory()
        return create_docker_client(timeout=30)

    def _ensure_client(self) -> Any:
        if self._client is None:
            self._client = self._new_docker_client()
        return self._client

    def _labels(self, role: str, *, node_name: str | None = None) -> dict[str, str]:
        labels = {
            "shadowlens.managed": "true",
            "shadowlens.role": role,
            "shadowlens.topology_id": self._topology_id,
        }
        if node_name:
            labels["shadowlens.node"] = node_name
        return labels

    def _ensure_alias_on_internal_network(self, container: Any, alias: str) -> str:
        """Attach ``container`` solely to ``self._network`` with DNS alias ``alias``."""
        net_name = self._network_name
        if self._network is None or not net_name:
            raise RuntimeError("Topology internal network has not been created")
        container.reload()
        attrs = getattr(container, "attrs", None) or {}
        existing_nets = (attrs.get("NetworkSettings") or {}).get("Networks") or {}
        for existing_name in list(existing_nets.keys()):
            if existing_name != net_name:
                self._client.networks.get(existing_name).disconnect(container, force=True)

        current_entry = existing_nets.get(net_name) or {}
        current_aliases = list(current_entry.get("Aliases") or [])
        if alias not in current_aliases:
            if net_name in existing_nets:
                self._network.disconnect(container, force=True)
            self._network.connect(container, aliases=[alias])
            container.reload()
            attrs = getattr(container, "attrs", None) or {}

        post_nets = (attrs.get("NetworkSettings") or {}).get("Networks")
        if isinstance(post_nets, dict) and post_nets:
            if set(post_nets.keys()) != {net_name}:
                raise RuntimeError(
                    f"Container for {alias!r} attached to unexpected networks "
                    f"{sorted(post_nets.keys())!r}"
                )
            return str((post_nets.get(net_name) or {}).get("IPAddress") or "").strip()
        return ""

    def _create_hardened_container(
        self,
        *,
        image: str,
        command: list[str],
        alias: str,
        role: str,
        user: str,
        tmpfs: dict[str, str],
        mem_limit: str,
        pids_limit: int,
        environment: Mapping[str, str] | None = None,
        mounts: list[Mount] | None = None,
        is_probe: bool = False,
    ) -> Any:
        assert self._client is not None and self._network_name is not None
        kwargs: dict[str, Any] = {
            "image": image,
            "name": f"shadowlens-topo-{self._topology_id}-{alias}",
            "command": command,
            "hostname": alias,
            "network": self._network_name,
            "detach": True,
            "auto_remove": False,
            "labels": self._labels(role, node_name=alias),
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "privileged": False,
            "devices": [],
            "ipc_mode": "private",
            "read_only": True,
            "tmpfs": tmpfs,
            "mem_limit": mem_limit,
            "memswap_limit": mem_limit,
            "pids_limit": int(pids_limit),
            "user": user,
            "environment": dict(environment or {}),
        }
        if mounts:
            kwargs["mounts"] = mounts
        container = self._client.containers.create(**kwargs)
        if not is_probe:
            self._containers.append(container)
        try:
            self._ensure_alias_on_internal_network(container, alias)
        except BaseException:
            if not is_probe and container in self._containers:
                self._containers.remove(container)
            with suppress(NotFound, DockerException, OSError, TimeoutError, RuntimeError):
                container.remove(force=True, v=True)
            raise
        return container

    def _start_oast_node(self, node: ServiceNodeSpec) -> None:
        assert self._network_name is not None
        session = OastSession(
            http_port=node.port or DEFAULT_HTTP_PORT,
            image=node.image,
            network_name=self._network_name,
            startup_timeout_s=self.startup_timeout_s,
            container_alias=node.name,
            docker_client_factory=self._new_docker_client,
        )
        self._oast_sessions[node.name] = session
        session.start()
        # OastSession passes network + networking_config together, which drops DNS aliases
        # under docker-py; explicitly re-verify/attach the alias on our internal network.
        if session._container is not None:
            new_ip = self._ensure_alias_on_internal_network(session._container, node.name)
            if new_ip:
                session._server_ip = new_ip

    def _start_redis_node(self, node: ServiceNodeSpec) -> None:
        command = list(node.command) if node.command else [
            "redis-server",
            "--save",
            "",
            "--appendonly",
            "no",
        ]
        container = self._create_hardened_container(
            image=node.image,
            command=command,
            alias=node.name,
            role="topology-redis",
            user="999:999",
            tmpfs={
                "/tmp": "rw,nosuid,nodev,mode=1777,size=64m",
                "/data": "rw,nosuid,nodev,mode=1777,size=64m",
            },
            mem_limit=node.mem_limit,
            pids_limit=node.pids_limit,
            environment=node.env,
        )
        container.start()
        deadline = time.monotonic() + self.startup_timeout_s
        while time.monotonic() < deadline:
            res = container.exec_run(["redis-cli", "ping"], demux=True)
            out_s, _ = _demux_pair(res.output)
            if res.exit_code == 0 and "PONG" in out_s:
                return
            time.sleep(0.15)
        raise RuntimeError(f"Redis node {node.name!r} failed readiness check")

    def _start_postgres_node(self, node: ServiceNodeSpec) -> None:
        assert self._client is not None
        vol_name = f"shadowlens-topo-pg-{self._topology_id}-{node.name}"
        vol = self._client.volumes.create(
            name=vol_name,
            labels=self._labels("topology-pg-data", node_name=node.name),
        )
        self._ephemeral_volumes.append(vol)
        env = dict(node.env)
        env.setdefault("POSTGRES_PASSWORD", secrets.token_hex(16))
        env.setdefault("POSTGRES_DB", "app")
        env.setdefault("POSTGRES_USER", "postgres")
        pg_user = env["POSTGRES_USER"]
        pg_db = env["POSTGRES_DB"]
        command = list(node.command) if node.command else ["postgres"]
        container = self._create_hardened_container(
            image=node.image,
            command=command,
            alias=node.name,
            role="topology-postgres",
            user="70:70",
            tmpfs={
                "/tmp": "rw,nosuid,nodev,mode=1777,size=128m",
                "/var/run/postgresql": "rw,nosuid,nodev,mode=1777,size=32m",
            },
            mem_limit=node.mem_limit,
            pids_limit=node.pids_limit,
            environment=env,
            mounts=[Mount(target="/var/lib/postgresql/data", source=vol.name, type="volume")],
        )
        container.start()
        deadline = time.monotonic() + self.startup_timeout_s
        while time.monotonic() < deadline:
            res = container.exec_run(
                ["pg_isready", "-h", "127.0.0.1", "-U", pg_user, "-d", pg_db],
                demux=True,
            )
            if res.exit_code == 0:
                return
            time.sleep(0.3)
        raise RuntimeError(f"PostgreSQL node {node.name!r} failed readiness check")

    def _start_app_node(self, node: ServiceNodeSpec) -> None:
        env = {
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            **node.env,
        }
        has_scripts = bool(node.script_files)
        initial_cmd = (
            ["sleep", "infinity"]
            if has_scripts
            else (list(node.command) if node.command else ["sleep", "infinity"])
        )
        container = self._create_hardened_container(
            image=node.image,
            command=initial_cmd,
            alias=node.name,
            role=f"topology-{node.role}",
            user="sandbox",
            tmpfs={"/tmp": "rw,nosuid,nodev,size=64m"},
            mem_limit=node.mem_limit,
            pids_limit=node.pids_limit,
            environment=env,
        )
        container.start()
        if has_scripts:
            normalized_files = _validate_script_files(node.script_files)
            _stream_script_files_into_container(container, normalized_files)
            if node.command:
                container.exec_run(
                    ["sh", "-c", f'exec "$@" >{_SERVICE_LOG_PATH} 2>&1', "--", *node.command],
                    detach=True,
                    user="sandbox",
                    environment=env,
                )

        if node.health_path and node.port > 0:
            health_url = f"http://127.0.0.1:{node.port}{node.health_path}"
            deadline = time.monotonic() + self.startup_timeout_s
            while time.monotonic() < deadline:
                res = container.exec_run(
                    ["python3", "-I", "-c", _HTTP_HEALTH_CHECK_CODE],
                    user="sandbox",
                    environment={"SL_HEALTH_URL": health_url},
                    demux=True,
                )
                out_s, _ = _demux_pair(res.output)
                if res.exit_code == 0 and "OK" in out_s:
                    return
                time.sleep(0.15)
            log_tail = ""
            with suppress(Exception):
                log_res = container.exec_run(
                    ["cat", _SERVICE_LOG_PATH], user="sandbox", demux=True
                )
                log_out, _ = _demux_pair(log_res.output)
                log_tail = _sanitize_error(log_out[-400:])
            detail = f": {log_tail}" if log_tail else ""
            raise RuntimeError(
                f"Service node {node.name!r} failed readiness check on {node.health_path}{detail}"
            )

    def start(self) -> ManagedMicroserviceTopology:
        """Start the isolated ``internal=True`` network and every configured node."""
        if self._started:
            return self
        try:
            client = self._ensure_client()
            net_name = f"shadowlens-topo-{self._topology_id}"
            net = client.networks.create(
                name=net_name,
                driver="bridge",
                internal=True,
                check_duplicate=True,
                labels=self._labels("topology-network"),
            )
            self._network = net
            self._network_name = net_name
            net.reload()
            attrs = getattr(net, "attrs", None) or {}
            if attrs.get("Internal") is not True:
                raise RuntimeError(
                    f"Topology network {net_name!r} is not marked internal=True"
                )
            self._network_isolated = True

            ordered_nodes = sorted(
                self._nodes.values(),
                key=lambda n: (_INFRA_ROLE_ORDER.get(n.role, 2), n.name),
            )
            for node in ordered_nodes:
                if node.role == "oast":
                    self._start_oast_node(node)
                elif node.role == "redis":
                    self._start_redis_node(node)
                elif node.role == "db_postgres":
                    self._start_postgres_node(node)
                else:
                    self._start_app_node(node)
                self._services_started.append(node.name)

            self._started = True
            return self
        except Exception:
            self.stop()
            raise

    def stop(self) -> None:
        """Idempotently remove all managed containers, volumes, and the internal network."""
        self._started = False
        oast_sessions = list(self._oast_sessions.values())
        self._oast_sessions.clear()
        for session in oast_sessions:
            try:
                session.stop()
            except Exception:
                logger.debug("Ignoring error stopping topology OAST session", exc_info=True)

        containers = list(reversed(self._containers))
        self._containers.clear()
        for container in containers:
            try:
                container.remove(force=True, v=True)
            except (NotFound, DockerException, OSError, TimeoutError, RuntimeError):
                logger.debug("Ignoring error removing topology container", exc_info=True)

        volumes = list(self._ephemeral_volumes)
        self._ephemeral_volumes.clear()
        for vol in volumes:
            try:
                vol.remove(force=True)
            except (NotFound, DockerException, OSError, TimeoutError, RuntimeError):
                logger.debug("Ignoring error removing topology volume", exc_info=True)

        network = self._network
        self._network = None
        self._network_name = None
        self._network_isolated = False
        if network is not None:
            try:
                network.remove()
            except (NotFound, DockerException, OSError, TimeoutError, RuntimeError):
                logger.debug("Ignoring error removing topology network", exc_info=True)

        client = self._client
        self._client = None
        if client is not None:
            with suppress(Exception):
                client.close()

    def __enter__(self) -> ManagedMicroserviceTopology:
        return self.start()

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.stop()

    def exec_probe(
        self,
        python_script: str,
        *,
        timeout_s: float = 15.0,
        env: Mapping[str, str] | None = None,
    ) -> tuple[int, str, str]:
        """Run an isolated probe script inside a hardened container on the topology network."""
        if not self.is_running or not self._network_isolated:
            raise RuntimeError("ManagedMicroserviceTopology must be started before exec_probe")
        probe_alias = f"probe-{secrets.token_hex(4)}"
        container = None
        try:
            container = self._create_hardened_container(
                image=self.probe_image,
                command=["python3", "-I", "-c", python_script],
                alias=probe_alias,
                role="topology-probe",
                user="sandbox",
                tmpfs={"/tmp": "rw,nosuid,nodev,size=32m"},
                mem_limit="128m",
                pids_limit=96,
                environment=env,
                is_probe=True,
            )
            container.start()
            wait_res = container.wait(timeout=max(1, int(timeout_s)))
            exit_code = int((wait_res or {}).get("StatusCode", 1) or 0)
            out_s, err_s = _demux_pair(
                (
                    container.logs(stdout=True, stderr=False),
                    container.logs(stdout=False, stderr=True),
                )
            )
            return exit_code, out_s, err_s
        except Exception as exc:
            return 124, "", _sanitize_error(exc)
        finally:
            if container is not None:
                try:
                    container.remove(force=True, v=True)
                except (NotFound, DockerException, OSError, TimeoutError, RuntimeError):
                    logger.debug("Ignoring error removing topology probe container", exc_info=True)


def verify_cross_service_ssrf(
    topology: ManagedMicroserviceTopology,
    *,
    gateway_service: str,
    request_path: str,
    target_param: str,
    internal_url: str,
    canary_marker: str,
    headers: Mapping[str, str] | None = None,
    timeout_s: float = 10.0,
) -> TopologyProofResult:
    """Verify cross-service SSRF where ``gateway_service`` echoes ``canary_marker``."""
    started = time.monotonic()
    gateway = topology.get_node(gateway_service)
    _validate_http_path(request_path, field_name="request_path")
    if not target_param or not canary_marker:
        raise ValueError("target_param and canary_marker must be non-empty")
    parsed_target = urllib.parse.urlsplit(internal_url)
    if parsed_target.scheme not in {"http", "https"} or not parsed_target.hostname:
        raise ValueError(f"internal_url must be an http(s) URL, got {internal_url!r}")
    if any(ch in internal_url for ch in ("\r", "\n", "\x00")):
        raise ValueError("internal_url must not contain control characters")

    full_path = _append_query_param(request_path, target_param, internal_url)
    cleaned_headers = _validate_headers(headers)
    cfg = {
        "host": gateway.name,
        "port": gateway.port,
        "path": full_path,
        "method": "GET",
        "headers": cleaned_headers,
        "timeout_s": float(timeout_s),
    }
    rc, out_s, err_s = topology.exec_probe(
        _SINGLE_HTTP_PROBE_CODE,
        timeout_s=float(timeout_s) + 5.0,
        env={"SL_PROBE_CFG": json.dumps(cfg)},
    )
    elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
    if rc != 0:
        return TopologyProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            scenario="cross_service_ssrf",
            services_started=topology.services_started,
            evidence={"gateway_service": gateway.name, "internal_url": internal_url},
            observations=[f"Probe failed with exit_code={rc}"],
            network_isolated=topology.network_isolated,
            elapsed_ms=elapsed_ms,
            error=_sanitize_error(err_s or out_s or f"probe exited {rc}"),
        )

    try:
        resp = json.loads(out_s.strip())
    except json.JSONDecodeError as exc:
        return TopologyProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            scenario="cross_service_ssrf",
            services_started=topology.services_started,
            network_isolated=topology.network_isolated,
            elapsed_ms=elapsed_ms,
            error=_sanitize_error(f"Invalid probe JSON: {exc}"),
        )

    body = str(resp.get("body") or "")
    status = int(resp.get("status") or 0)
    verified = canary_marker in body
    observations = [
        f"GET http://{gateway.name}:{gateway.port}{request_path} -> HTTP {status}",
        (
            f"Canary marker echoed from {internal_url}"
            if verified
            else f"Canary marker absent for {internal_url}"
        ),
    ]
    return TopologyProofResult(
        verified=verified,
        tier=TIER_A_LIVE_VERIFIED if verified else NOT_VERIFIED,
        scenario="cross_service_ssrf",
        services_started=topology.services_started,
        evidence={
            "gateway_service": gateway.name,
            "request_path": request_path,
            "target_param": target_param,
            "internal_url": internal_url,
            "status_code": status,
            "canary_matched": verified,
            "response_preview": redact_secrets(body[:_MAX_BODY_PREVIEW_CHARS]),
        },
        observations=observations,
        network_isolated=topology.network_isolated,
        elapsed_ms=elapsed_ms,
    )


def verify_concurrent_toctou_race(
    topology: ManagedMicroserviceTopology,
    *,
    target_service: str,
    path: str,
    method: str = "POST",
    headers: Mapping[str, str] | None = None,
    body: Mapping[str, Any] | str | bytes | None = None,
    concurrency: int = 12,
    success_statuses: Sequence[int] = (200, 201),
    expected_max_successes: int = 1,
    state_check_path: str | None = None,
    timeout_s: float = 15.0,
) -> TopologyProofResult:
    """Fire ``concurrency`` barrier-synchronized requests to prove a TOCTOU race."""
    started = time.monotonic()
    target = topology.get_node(target_service)
    _validate_http_path(path, field_name="path")
    norm_method = method.strip().upper()
    if norm_method not in _ALLOWED_HTTP_METHODS:
        raise ValueError(f"Unsupported HTTP method {method!r}")
    if not (1 <= int(concurrency) <= _MAX_CONCURRENCY):
        raise ValueError(f"concurrency must be between 1 and {_MAX_CONCURRENCY}")
    if state_check_path is not None:
        _validate_http_path(state_check_path, field_name="state_check_path")
    if int(expected_max_successes) < 0:
        raise ValueError("expected_max_successes must be >= 0")

    cleaned_headers = _validate_headers(headers)
    serialized_body = _serialize_body(body, cleaned_headers)
    cfg = {
        "host": target.name,
        "port": target.port,
        "path": path,
        "method": norm_method,
        "headers": cleaned_headers,
        "body": serialized_body,
        "concurrency": int(concurrency),
        "state_check_path": state_check_path,
        "timeout_s": float(timeout_s),
    }
    rc, out_s, err_s = topology.exec_probe(
        _CONCURRENT_RACE_PROBE_CODE,
        timeout_s=float(timeout_s) + 10.0,
        env={"SL_PROBE_CFG": json.dumps(cfg)},
    )
    elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
    if rc != 0:
        return TopologyProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            scenario="concurrent_toctou_race",
            services_started=topology.services_started,
            evidence={"target_service": target.name, "concurrency": int(concurrency)},
            observations=[f"Race probe failed with exit_code={rc}"],
            network_isolated=topology.network_isolated,
            elapsed_ms=elapsed_ms,
            error=_sanitize_error(err_s or out_s or f"probe exited {rc}"),
        )

    try:
        payload = json.loads(out_s.strip())
    except json.JSONDecodeError as exc:
        return TopologyProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            scenario="concurrent_toctou_race",
            services_started=topology.services_started,
            network_isolated=topology.network_isolated,
            elapsed_ms=elapsed_ms,
            error=_sanitize_error(f"Invalid race probe JSON: {exc}"),
        )

    results = payload.get("results") or []
    allowed_ok = {int(s) for s in success_statuses}
    status_counter = Counter(str(int((r or {}).get("status") or 0)) for r in results)
    success_count = sum(1 for r in results if int((r or {}).get("status") or 0) in allowed_ok)
    verified = success_count > int(expected_max_successes)

    state_before = payload.get("state_before")
    state_after = payload.get("state_after")
    observations = [
        f"Barrier burst of {concurrency} {norm_method} requests to "
        f"http://{target.name}:{target.port}{path}",
        f"Success count={success_count} (expected_max={expected_max_successes}), "
        f"statuses={dict(sorted(status_counter.items()))}",
    ]
    if state_before is not None or state_after is not None:
        observations.append(f"State delta: before={state_before!r} after={state_after!r}")

    return TopologyProofResult(
        verified=verified,
        tier=TIER_A_LIVE_VERIFIED if verified else NOT_VERIFIED,
        scenario="concurrent_toctou_race",
        services_started=topology.services_started,
        evidence={
            "target_service": target.name,
            "path": path,
            "method": norm_method,
            "concurrency": int(concurrency),
            "success_statuses": sorted(allowed_ok),
            "success_count": success_count,
            "expected_max_successes": int(expected_max_successes),
            "status_counts": dict(sorted(status_counter.items())),
            "state_before": state_before,
            "state_after": state_after,
        },
        observations=observations,
        network_isolated=topology.network_isolated,
        elapsed_ms=elapsed_ms,
    )


def verify_second_order_db_worker_chain(
    topology: ManagedMicroserviceTopology,
    *,
    ingest_service: str,
    ingest_path: str,
    ingest_body: Mapping[str, Any] | str | bytes,
    trigger_service: str,
    trigger_path: str,
    oast_service: str | None = None,
    oast_token: str | None = None,
    expected_marker: str | None = None,
    headers: Mapping[str, str] | None = None,
    timeout_s: float = 15.0,
) -> TopologyProofResult:
    """Verify ingest -> DB/Redis -> worker -> OAST callback or sink marker chain."""
    started = time.monotonic()
    ingest_node = topology.get_node(ingest_service)
    trigger_node = topology.get_node(trigger_service)
    _validate_http_path(ingest_path, field_name="ingest_path")
    _validate_http_path(trigger_path, field_name="trigger_path")
    if oast_service is not None and not oast_token:
        raise ValueError("oast_token is required when oast_service is specified")
    if oast_service is None and not expected_marker:
        raise ValueError("Must specify oast_service+oast_token and/or expected_marker")
    oast_session = topology.get_oast_session(oast_service) if oast_service is not None else None

    ingest_headers = _validate_headers(headers)
    trigger_headers = _validate_headers(headers)
    serialized_ingest = _serialize_body(ingest_body, ingest_headers) or ""
    cfg = {
        "ingest_host": ingest_node.name,
        "ingest_port": ingest_node.port,
        "ingest_path": ingest_path,
        "ingest_body": serialized_ingest,
        "ingest_headers": ingest_headers,
        "trigger_host": trigger_node.name,
        "trigger_port": trigger_node.port,
        "trigger_path": trigger_path,
        "trigger_headers": trigger_headers,
        "timeout_s": min(float(timeout_s), 10.0),
    }
    rc, out_s, err_s = topology.exec_probe(
        _SECOND_ORDER_CHAIN_PROBE_CODE,
        timeout_s=float(timeout_s) + 5.0,
        env={"SL_PROBE_CFG": json.dumps(cfg)},
    )
    if rc != 0:
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        return TopologyProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            scenario="second_order_db_worker",
            services_started=topology.services_started,
            observations=[f"Chain probe failed with exit_code={rc}"],
            network_isolated=topology.network_isolated,
            elapsed_ms=elapsed_ms,
            error=_sanitize_error(err_s or out_s or f"probe exited {rc}"),
        )

    try:
        payload = json.loads(out_s.strip())
    except json.JSONDecodeError as exc:
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        return TopologyProofResult(
            verified=False,
            tier=NOT_VERIFIED,
            scenario="second_order_db_worker",
            services_started=topology.services_started,
            network_isolated=topology.network_isolated,
            elapsed_ms=elapsed_ms,
            error=_sanitize_error(f"Invalid chain probe JSON: {exc}"),
        )

    ingest_res = payload.get("ingest") or {}
    trigger_res = payload.get("trigger") or {}
    ingest_status = int(ingest_res.get("status") or 0)
    trigger_status = int(trigger_res.get("status") or 0)
    trigger_body = str(trigger_res.get("body") or "")
    marker_matched = bool(expected_marker and expected_marker in trigger_body)

    oast_events: list[dict[str, Any]] = []
    protocols_observed: list[str] = []
    if oast_session is not None and oast_token:
        remaining = max(0.5, float(timeout_s) - (time.monotonic() - started))
        oast_events = oast_session.poll_events(oast_token, timeout_s=remaining, min_events=1)
        protocols_observed = sorted(
            {str(ev.get("protocol")) for ev in oast_events if ev.get("protocol")}
        )

    oast_hit = bool(oast_events)
    verified = oast_hit or marker_matched
    observations = [
        f"Ingest POST http://{ingest_node.name}:{ingest_node.port}{ingest_path} "
        f"-> HTTP {ingest_status}",
        f"Trigger POST http://{trigger_node.name}:{trigger_node.port}{trigger_path} "
        f"-> HTTP {trigger_status}",
    ]
    if oast_session is not None:
        observations.append(
            f"OAST callback events for {oast_token}: {len(oast_events)} "
            f"(protocols={protocols_observed})"
        )
    if expected_marker:
        observations.append(f"Expected sink marker matched={marker_matched}")

    elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
    return TopologyProofResult(
        verified=verified,
        tier=TIER_A_LIVE_VERIFIED if verified else NOT_VERIFIED,
        scenario="second_order_db_worker",
        services_started=topology.services_started,
        evidence={
            "ingest_service": ingest_node.name,
            "ingest_status": ingest_status,
            "trigger_service": trigger_node.name,
            "trigger_status": trigger_status,
            "trigger_preview": redact_secrets(trigger_body[:_MAX_BODY_PREVIEW_CHARS]),
            "oast_service": oast_service,
            "oast_token": oast_token,
            "oast_hit_count": len(oast_events),
            "protocols_observed": protocols_observed,
            "oast_events": oast_events[:8],
            "marker_matched": marker_matched,
        },
        observations=observations,
        network_isolated=topology.network_isolated,
        elapsed_ms=elapsed_ms,
        error=None if verified else (ingest_res.get("error") or trigger_res.get("error")),
    )
