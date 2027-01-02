"""Isolated Docker multi-protocol OAST server & blind-vulnerability live verifier.

Starts ``docker/sandbox/oast_server.py`` inside an ephemeral, hardened container
attached strictly to an ``internal=True`` Docker network (``read_only=True``,
``cap_drop=["ALL"]``, ``no-new-privileges:true``, zero host port publishing).
All health and event polling runs through ``docker exec`` inside the container.
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import socket
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from docker.errors import DockerException, NotFound  # type: ignore[import-untyped]

from app.utils.redaction import redact_secrets

from .sandbox.client import create_docker_client
from .sandbox.models import SandboxProfile

logger = logging.getLogger(__name__)

TIER_A_LIVE_VERIFIED = "tier_a_live_verified"
NOT_VERIFIED = "not_verified"

DEFAULT_OAST_DOMAIN = "oast.shadowlens.internal"
DEFAULT_DNS_PORT = 5353
DEFAULT_HTTP_PORT = 8888
DEFAULT_LDAP_PORT = 1389
DEFAULT_RMI_PORT = 1099
DEFAULT_TCP_PORT = 2525
DEFAULT_OAST_IMAGE = SandboxProfile.BASE.image

OAST_TOKEN_RE = re.compile(r"^oast-[0-9a-f]{12,32}$")
SUPPORTED_BLIND_VULN_KINDS = frozenset(
    {
        "blind_ssrf",
        "blind_xxe",
        "blind_jndi",
        "blind_ldap",
        "blind_rmi",
        "blind_rce",
        "blind_smtp",
    }
)
OAST_SERVER_SCRIPT_PATH = (
    Path(__file__).resolve().parents[4] / "docker" / "sandbox" / "oast_server.py"
)

_MAX_ERROR_LEN = 512
_MAX_EXEC_OUTPUT_BYTES = 128 * 1024
_REMOTE_SCRIPT_PATH = "/tmp/oast_server.py"

_UPLOAD_SCRIPT_CODE = (
    "import os, sys; "
    f"data = sys.stdin.buffer.read(); "
    f"fd = os.open({_REMOTE_SCRIPT_PATH!r}, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); "
    "os.write(fd, data); os.close(fd)"
)

_HEALTH_CHECK_CODE = (
    "import json, os, urllib.request; "
    "body = urllib.request.urlopen(os.environ['OAST_HEALTH_URL'], timeout=2).read(); "
    "obj = json.loads(body.decode('utf-8')); "
    "assert obj.get('status') == 'ok'; "
    "print('OK')"
)

_POLL_EVENTS_CODE = (
    "import os, urllib.request; "
    "req = urllib.request.Request(os.environ['OAST_POLL_URL']); "
    "tok = os.environ.get('OAST_CTL_TOKEN', ''); "
    "tok and req.add_header('X-OAST-Control-Token', tok); "
    "print(urllib.request.urlopen(req, timeout=3).read().decode('utf-8'))"
)


@dataclass(frozen=True)
class OastProofArtifact:
    """Structured live proof result for blind vulnerability verification."""

    verified: bool
    tier: str
    vuln_kind: str
    token: str
    protocols_observed: list[str] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    hit_count: int = 0
    elapsed_ms: float = 0.0
    network_isolated: bool = True
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "tier": self.tier,
            "vuln_kind": self.vuln_kind,
            "token": self.token,
            "protocols_observed": list(self.protocols_observed),
            "events": [dict(ev) for ev in self.events],
            "hit_count": self.hit_count,
            "elapsed_ms": self.elapsed_ms,
            "network_isolated": self.network_isolated,
            "error": self.error,
        }


def _sanitize_error(exc_or_msg: Any) -> str:
    return redact_secrets(str(exc_or_msg))[:_MAX_ERROR_LEN]


def _validate_token(token: str) -> str:
    norm = str(token or "").strip().lower()
    if not OAST_TOKEN_RE.match(norm):
        raise ValueError(f"Invalid OAST token format: {token!r}")
    return norm


def _demux_stdout(output: Any) -> str:
    if isinstance(output, tuple):
        raw = output[0] or b""
    else:
        raw = output or b""
    if isinstance(raw, (bytes, bytearray)):
        return raw[:_MAX_EXEC_OUTPUT_BYTES].decode("utf-8", errors="replace")
    return str(raw)[:_MAX_EXEC_OUTPUT_BYTES]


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


def _stream_file_into_container(container: Any, script_bytes: bytes) -> None:
    """Write ``oast_server.py`` into container ``/tmp`` via exec stdin (no bind mount)."""
    api = container.client.api
    exec_obj = api.exec_create(
        container.id,
        ["python3", "-I", "-c", _UPLOAD_SCRIPT_CODE],
        stdin=True,
        user="sandbox",
    )
    exec_id = exec_obj["Id"]
    sock = api.exec_start(exec_id, socket=True)
    try:
        transport = getattr(sock, "_sock", sock)
        transport.sendall(script_bytes)
        if hasattr(transport, "shutdown"):
            with suppress(OSError):
                transport.shutdown(socket.SHUT_WR)
    finally:
        with suppress(Exception):
            sock.close()

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        info = api.exec_inspect(exec_id)
        if not info.get("Running", False):
            rc = int(info.get("ExitCode", 1) or 0)
            if rc != 0:
                raise RuntimeError(f"Failed to upload OAST server script (exit_code={rc})")
            return
        time.sleep(0.05)
    raise RuntimeError("Timed out uploading OAST server script into container")


class OastSession:
    """Manages an isolated ``internal=True`` Docker OAST listener container."""

    def __init__(
        self,
        *,
        domain: str = DEFAULT_OAST_DOMAIN,
        dns_port: int = DEFAULT_DNS_PORT,
        http_port: int = DEFAULT_HTTP_PORT,
        ldap_port: int = DEFAULT_LDAP_PORT,
        rmi_port: int = DEFAULT_RMI_PORT,
        tcp_port: int = DEFAULT_TCP_PORT,
        image: str = DEFAULT_OAST_IMAGE,
        network_name: str | None = None,
        events_token: str | None = None,
        startup_timeout_s: float = 12.0,
        container_alias: str = "oast",
        docker_client_factory: Callable[[], Any] | None = None,
    ) -> None:
        self.domain = domain.rstrip(".").lower()
        self.dns_port = int(dns_port)
        self.http_port = int(http_port)
        self.ldap_port = int(ldap_port)
        self.rmi_port = int(rmi_port)
        self.tcp_port = int(tcp_port)
        self.image = image
        self._requested_network_name = network_name
        self.events_token = secrets.token_hex(16) if events_token is None else events_token
        self.startup_timeout_s = float(startup_timeout_s)
        self.container_alias = container_alias
        self._docker_client_factory = docker_client_factory

        self._session_id = secrets.token_hex(6)
        self._client: Any = None
        self._network: Any = None
        self._owns_network = False
        self._container: Any = None
        self._network_name: str | None = None
        self._server_ip: str | None = None
        self._network_isolated = False
        self._started = False

    @property
    def network_name(self) -> str | None:
        return self._network_name

    @property
    def server_ip(self) -> str | None:
        return self._server_ip

    @property
    def network_isolated(self) -> bool:
        return self._network_isolated

    @property
    def is_running(self) -> bool:
        return self._started and self._container is not None

    def _ensure_client(self) -> Any:
        if self._client is None:
            if self._docker_client_factory is not None:
                self._client = self._docker_client_factory()
            else:
                self._client = create_docker_client(timeout=30)
        return self._client

    def _ensure_isolated_network(self, client: Any) -> str:
        if self._requested_network_name:
            net = client.networks.get(self._requested_network_name)
            net.reload()
            attrs = getattr(net, "attrs", {}) or {}
            if not attrs.get("Internal", False):
                raise RuntimeError(
                    f"Refusing to attach OAST server to non-internal network "
                    f"{self._requested_network_name!r}"
                )
            self._network = net
            self._owns_network = False
            self._network_name = self._requested_network_name
            self._network_isolated = True
            return self._network_name

        net_name = f"shadowlens-oast-{self._session_id}"
        net = client.networks.create(
            name=net_name,
            driver="bridge",
            internal=True,
            check_duplicate=True,
            labels={
                "shadowlens.managed": "true",
                "shadowlens.role": "oast-network",
            },
        )
        self._network = net
        self._owns_network = True
        self._network_name = net_name
        self._network_isolated = True
        return net_name

    def start(self) -> OastSession:
        """Start the hardened OAST server container on an ``internal=True`` network."""
        if self._started:
            return self
        script_bytes = OAST_SERVER_SCRIPT_PATH.read_bytes()
        try:
            client = self._ensure_client()
            net_name = self._ensure_isolated_network(client)

            # docker.models.containers._create_container_args requires top-level keys
            # of networking_config to match `network` (EndpointConfig map, not EndpointsConfig).
            networking_config = {
                net_name: client.api.create_endpoint_config(
                    aliases=[self.container_alias]
                )
            }
            container = client.containers.create(
                self.image,
                command=["sleep", "infinity"],
                hostname=self.container_alias,
                network=net_name,
                networking_config=networking_config,
                read_only=True,
                tmpfs={"/tmp": "rw,nosuid,nodev,size=32m"},
                cap_drop=["ALL"],
                security_opt=["no-new-privileges:true"],
                privileged=False,
                devices=[],
                ipc_mode="private",
                pids_limit=128,
                mem_limit="256m",
                memswap_limit="256m",
                user="sandbox",
                detach=True,
                auto_remove=False,
                labels={
                    "shadowlens.managed": "true",
                    "shadowlens.role": "oast",
                },
            )
            self._container = container
            container.start()
            container.reload()

            networks = (container.attrs.get("NetworkSettings") or {}).get("Networks") or {}
            server_ip = str((networks.get(net_name) or {}).get("IPAddress") or "").strip()
            if not server_ip:
                raise RuntimeError(f"OAST container obtained no IP on network {net_name!r}")
            self._server_ip = server_ip

            _stream_file_into_container(container, script_bytes)

            cmd = [
                "python3",
                "-I",
                _REMOTE_SCRIPT_PATH,
                "--bind",
                "0.0.0.0",
                "--domain",
                self.domain,
                "--advertise-ip",
                server_ip,
                "--dns-port",
                str(self.dns_port),
                "--http-port",
                str(self.http_port),
                "--ldap-port",
                str(self.ldap_port),
                "--rmi-port",
                str(self.rmi_port),
                "--tcp-port",
                str(self.tcp_port),
            ]
            env: dict[str, str] = {"PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1"}
            if self.events_token:
                env["OAST_EVENTS_TOKEN"] = self.events_token
            container.exec_run(cmd, detach=True, user="sandbox", environment=env)

            health_url = f"http://127.0.0.1:{self.http_port}/__oast/health"
            deadline = time.monotonic() + self.startup_timeout_s
            while time.monotonic() < deadline:
                res = container.exec_run(
                    ["python3", "-I", "-c", _HEALTH_CHECK_CODE],
                    user="sandbox",
                    environment={"OAST_HEALTH_URL": health_url},
                    demux=True,
                )
                if res.exit_code == 0 and "OK" in _demux_stdout(res.output):
                    self._started = True
                    return self
                time.sleep(0.15)
            raise RuntimeError("OAST server failed readiness check on /__oast/health")
        except Exception:
            self.stop()
            raise

    def stop(self) -> None:
        """Idempotently remove managed OAST container and owned internal network."""
        container = self._container
        self._container = None
        self._started = False
        if container is not None:
            try:
                container.remove(force=True, v=True)
            except (NotFound, DockerException, OSError, TimeoutError, RuntimeError):
                logger.debug("Ignoring error removing OAST container", exc_info=True)

        network = self._network
        owns_network = self._owns_network
        self._network = None
        self._owns_network = False
        self._network_name = None
        self._server_ip = None
        self._network_isolated = False
        if network is not None and owns_network:
            try:
                network.remove()
            except (NotFound, DockerException, OSError, TimeoutError, RuntimeError):
                logger.debug("Ignoring error removing OAST network", exc_info=True)

        client = self._client
        self._client = None
        if client is not None:
            with suppress(Exception):
                client.close()

    def __enter__(self) -> OastSession:
        return self.start()

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.stop()

    def mint_token(self) -> str:
        """Mint a cryptographic lowercase OAST token matching ``oast-[0-9a-f]{16}``."""
        return f"oast-{secrets.token_hex(8)}"

    def payload_urls(self, token: str) -> dict[str, Any]:
        """Return multi-protocol canary URLs/targets bound to ``token``."""
        if not self._server_ip:
            raise RuntimeError("OastSession has not been started")
        norm = _validate_token(token)
        ip = self._server_ip
        return {
            "token": norm,
            "server_ip": ip,
            "domain": self.domain,
            "dns_host": f"{norm}.{self.domain}",
            "dns_port": self.dns_port,
            "http_url": f"http://{ip}:{self.http_port}/{norm}",
            "xxe_dtd_url": f"http://{ip}:{self.http_port}/dtd/{norm}.dtd",
            "ldap_url": f"ldap://{ip}:{self.ldap_port}/{norm}",
            "rmi_url": f"rmi://{ip}:{self.rmi_port}/{norm}",
            "smtp_target": f"{ip}:{self.tcp_port}",
            "http_port": self.http_port,
            "ldap_port": self.ldap_port,
            "rmi_port": self.rmi_port,
            "tcp_port": self.tcp_port,
        }

    def poll_events(
        self,
        token: str,
        *,
        timeout_s: float = 3.0,
        poll_interval_s: float = 0.15,
        min_events: int = 1,
    ) -> list[dict[str, Any]]:
        """Poll recorded events matching ``token`` strictly inside the OAST container."""
        if not self.is_running:
            raise RuntimeError("OastSession has not been started")
        norm = _validate_token(token)
        needed = max(1, int(min_events))
        qs = urllib.parse.urlencode({"token": norm})
        poll_url = f"http://127.0.0.1:{self.http_port}/__oast/events?{qs}"
        env = {"OAST_POLL_URL": poll_url}
        if self.events_token:
            env["OAST_CTL_TOKEN"] = self.events_token

        deadline = time.monotonic() + max(0.0, float(timeout_s))
        matched: list[dict[str, Any]] = []
        while True:
            res = self._container.exec_run(
                ["python3", "-I", "-c", _POLL_EVENTS_CODE],
                user="sandbox",
                environment=env,
                demux=True,
            )
            if res.exit_code == 0:
                raw_json = _demux_stdout(res.output).strip()
                if raw_json:
                    try:
                        parsed = json.loads(raw_json)
                    except json.JSONDecodeError:
                        parsed = []
                    if isinstance(parsed, list):
                        matched = [
                            ev
                            for ev in parsed
                            if isinstance(ev, dict) and str(ev.get("token") or "").lower() == norm
                        ]
                        if len(matched) >= needed:
                            return matched
            if time.monotonic() >= deadline:
                return matched
            time.sleep(max(0.05, float(poll_interval_s)))


def send_probe_from_isolated_container(
    session: OastSession,
    script_or_cmd: str | Sequence[str],
    *,
    timeout_s: float = 10.0,
    env: Mapping[str, str] | None = None,
) -> tuple[int, str, str]:
    """Run a hardened probe command attached strictly to ``session``'s internal network."""
    if not session.is_running or not session.network_name or not session.network_isolated:
        raise RuntimeError("OastSession must be running on an isolated internal network")
    client = session._ensure_client()
    command = (
        ["python3", "-I", "-c", script_or_cmd]
        if isinstance(script_or_cmd, str)
        else list(script_or_cmd)
    )
    container = None
    try:
        container = client.containers.create(
            session.image,
            command=command,
            network=session.network_name,
            read_only=True,
            tmpfs={"/tmp": "rw,nosuid,nodev,size=32m"},
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            privileged=False,
            devices=[],
            ipc_mode="private",
            pids_limit=64,
            mem_limit="128m",
            memswap_limit="128m",
            user="sandbox",
            environment=dict(env or {}),
            detach=True,
            auto_remove=False,
            labels={
                "shadowlens.managed": "true",
                "shadowlens.role": "oast-probe",
            },
        )
        container.start()
        wait_res = container.wait(timeout=max(1, int(timeout_s)))
        exit_code = int((wait_res or {}).get("StatusCode", 1) or 0)
        stdout_s, stderr_s = _demux_pair(
            (
                container.logs(stdout=True, stderr=False),
                container.logs(stdout=False, stderr=True),
            )
        )
        return exit_code, stdout_s, stderr_s
    finally:
        if container is not None:
            try:
                container.remove(force=True, v=True)
            except (NotFound, DockerException, OSError, TimeoutError, RuntimeError):
                logger.debug("Ignoring error removing OAST probe container", exc_info=True)


def verify_blind_finding_with_oast(
    vuln_kind: str,
    trigger_fn: Callable[[dict[str, Any]], Any],
    *,
    session: OastSession | None = None,
    timeout_s: float = 5.0,
    min_events: int = 1,
    docker_client_factory: Callable[[], Any] | None = None,
) -> OastProofArtifact:
    """Verify a blind vulnerability using cryptographic OAST token callback matching."""
    norm_kind = str(vuln_kind or "").strip().lower()
    if norm_kind not in SUPPORTED_BLIND_VULN_KINDS:
        raise ValueError(
            f"Unsupported blind vuln_kind {vuln_kind!r}; expected one of "
            f"{sorted(SUPPORTED_BLIND_VULN_KINDS)}"
        )

    started = time.monotonic()
    owns_session = session is None
    active_session = (
        OastSession(docker_client_factory=docker_client_factory)
        if session is None
        else session
    )
    token = ""
    trigger_error: str | None = None
    events: list[dict[str, Any]] = []
    network_isolated = False

    try:
        if owns_session:
            active_session.start()
        network_isolated = active_session.network_isolated
        token = active_session.mint_token()
        urls = active_session.payload_urls(token)
        try:
            trigger_fn(urls)
        except Exception as exc:
            trigger_error = _sanitize_error(exc)

        events = active_session.poll_events(
            token,
            timeout_s=timeout_s,
            min_events=min_events,
        )
    except Exception as exc:
        err = _sanitize_error(exc)
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        return OastProofArtifact(
            verified=False,
            tier=NOT_VERIFIED,
            vuln_kind=norm_kind,
            token=token,
            protocols_observed=[],
            events=[],
            hit_count=0,
            elapsed_ms=elapsed_ms,
            network_isolated=network_isolated,
            error=err,
        )
    finally:
        if owns_session:
            active_session.stop()

    needed = max(1, int(min_events))
    verified = len(events) >= needed
    protocols = sorted({str(ev.get("protocol")) for ev in events if ev.get("protocol")})
    elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
    return OastProofArtifact(
        verified=verified,
        tier=TIER_A_LIVE_VERIFIED if verified else NOT_VERIFIED,
        vuln_kind=norm_kind,
        token=token,
        protocols_observed=protocols,
        events=events,
        hit_count=len(events),
        elapsed_ms=elapsed_ms,
        network_isolated=network_isolated,
        error=None if verified else trigger_error,
    )
