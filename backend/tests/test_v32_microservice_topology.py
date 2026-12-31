"""Unit and real-Docker multi-container tests for ShadowLens v32.0 microservice topology."""

from __future__ import annotations

import json
import secrets
from typing import Any
from unittest.mock import MagicMock

import pytest

from app.services.audit_engine.oast_canary_server import NOT_VERIFIED, TIER_A_LIVE_VERIFIED
from app.services.audit_engine.sandbox.client import create_docker_client
from app.services.audit_engine.sandbox.microservice_topology import (
    _ALLOWED_TOPOLOGY_IMAGES,
    DEFAULT_TOPOLOGY_IMAGE,
    ManagedMicroserviceTopology,
    ServiceNodeSpec,
    is_allowed_topology_image,
    validate_topology_image,
    verify_concurrent_toctou_race,
    verify_cross_service_ssrf,
    verify_second_order_db_worker_chain,
)


def _docker_available() -> bool:
    try:
        client = create_docker_client(timeout=5)
        try:
            client.ping()
            return True
        finally:
            client.close()
    except Exception:
        return False


_DOCKER_READY = _docker_available()


def _make_mock_docker_client(
    *,
    exec_exit_code: int = 0,
    exec_output: tuple[bytes, bytes] = (b"OK\n", b""),
    initial_aliases: list[str] | None = None,
) -> tuple[MagicMock, list[dict[str, Any]], list[MagicMock]]:
    client = MagicMock()
    network = MagicMock()
    network.name = "shadowlens-topo-mock"
    network.attrs = {"Internal": True}
    def _create_net(**kwargs: Any) -> MagicMock:
        network.name = kwargs["name"]
        return network

    client.networks.create.side_effect = _create_net
    client.networks.get.return_value = network

    created_kwargs: list[dict[str, Any]] = []
    created_containers: list[MagicMock] = []

    def _create_container(**kwargs: Any) -> MagicMock:
        created_kwargs.append(kwargs)
        c = MagicMock()
        c.id = f"cid-{len(created_containers)}"
        c.name = kwargs.get("name", c.id)
        attached_net = kwargs.get("network", network.name)
        net_entry = {
            "IPAddress": f"10.88.0.{10 + len(created_containers)}",
            "Aliases": list(initial_aliases or []),
        }
        c.attrs = {"NetworkSettings": {"Networks": {attached_net: net_entry}}}
        c.exec_run.return_value = MagicMock(exit_code=exec_exit_code, output=exec_output)
        c.wait.return_value = {"StatusCode": 0}
        c.logs.return_value = b"{}"
        created_containers.append(c)
        return c

    client.containers.create.side_effect = _create_container

    def _connect(container: MagicMock, *, aliases: list[str] | None = None) -> None:
        container.attrs["NetworkSettings"]["Networks"][network.name]["Aliases"] = list(
            aliases or []
        )

    network.connect.side_effect = _connect

    created_volumes: list[MagicMock] = []

    def _create_volume(**kwargs: Any) -> MagicMock:
        vol = MagicMock()
        vol.name = kwargs["name"]
        created_volumes.append(vol)
        return vol

    client.volumes.create.side_effect = _create_volume
    client._created_volumes = created_volumes
    return client, created_kwargs, created_containers


def _assert_zero_leftover_topo_resources(topo_id: str) -> None:
    client = create_docker_client(timeout=10)
    try:
        containers = client.containers.list(
            all=True, filters={"label": f"shadowlens.topology_id={topo_id}"}
        )
        networks = client.networks.list(
            filters={"label": f"shadowlens.topology_id={topo_id}"}
        )
        volumes = client.volumes.list(
            filters={"label": f"shadowlens.topology_id={topo_id}"}
        )
        assert containers == [], f"Leftover containers: {[c.name for c in containers]}"
        assert networks == [], f"Leftover networks: {[n.name for n in networks]}"
        assert volumes == [], f"Leftover volumes: {[v.name for v in volumes]}"
    finally:
        client.close()


# ---------------------------------------------------------------------------
# Unit tests: image allowlist, validation, hardening kwargs, cleanup
# ---------------------------------------------------------------------------


def test_image_allowlist_and_node_spec_validation() -> None:
    assert {"redis:7-alpine", "postgres:17-alpine", "postgres:16-alpine"} <= _ALLOWED_TOPOLOGY_IMAGES
    for allowed in (
        "deepaudit/sandbox-base:latest",
        "deepaudit/sandbox-jvm-go:latest",
        "deepaudit/sandbox-native:latest",
        "redis:7-alpine",
        "postgres:17-alpine",
        "postgres:16-alpine",
    ):
        assert is_allowed_topology_image(allowed)
        assert validate_topology_image(allowed) == allowed

    for forbidden in (
        "",
        "   ",
        "alpine:latest",
        "nginx:latest",
        "python:3.12-slim",
        "redis:6-alpine",
        "postgres:15-alpine",
        "evil/deepaudit/sandbox-base:latest",
        "deepaudit/sandbox-base:latest@sha256:deadbeef",
        "deepaudit/sandbox-base/extra:latest",
        "deepaudit/sandbox-base:latest extra",
    ):
        assert not is_allowed_topology_image(forbidden)
        with pytest.raises(ValueError):
            validate_topology_image(forbidden)
        with pytest.raises(ValueError):
            ServiceNodeSpec(name="svc", role="backend", image=forbidden)

    with pytest.raises(ValueError):
        ServiceNodeSpec(name="Bad_Name", role="backend")
    with pytest.raises(ValueError):
        ServiceNodeSpec(name="svc", role="invalid")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        ServiceNodeSpec(name="cache", role="redis", image=DEFAULT_TOPOLOGY_IMAGE)
    with pytest.raises(ValueError):
        ServiceNodeSpec(name="db", role="db_postgres", image="redis:7-alpine")
    with pytest.raises(ValueError):
        ServiceNodeSpec(name="svc", role="backend", port=70000)
    with pytest.raises(ValueError):
        ServiceNodeSpec(name="svc", role="backend", pids_limit=0)
    with pytest.raises(ValueError):
        ServiceNodeSpec(name="svc", role="backend", mem_limit="unlimited")
    with pytest.raises(ValueError):
        ServiceNodeSpec(name="svc", role="backend", health_path="http://evil/health")
    with pytest.raises(ValueError):
        ServiceNodeSpec(name="svc", role="backend", env={"BAD=KEY": "1"})
    for bad_path in ("../escape.py", "/abs/path.py", "dir\\file.py", "bad\x00.py"):
        with pytest.raises(ValueError):
            ServiceNodeSpec(name="svc", role="backend", script_files={bad_path: "print(1)"})

    with pytest.raises(ValueError):
        ManagedMicroserviceTopology([])
    with pytest.raises(ValueError):
        ManagedMicroserviceTopology(
            [
                ServiceNodeSpec(name="dup", role="backend"),
                ServiceNodeSpec(name="dup", role="gateway"),
            ]
        )
    with pytest.raises(ValueError):
        ManagedMicroserviceTopology(
            [ServiceNodeSpec(name="api", role="backend")],
            probe_image="alpine:latest",
        )


def test_hardening_kwargs_and_alias_wiring() -> None:
    client, created_kwargs, _ = _make_mock_docker_client(
        exec_exit_code=0,
        exec_output=(b"PONG\n", b""),
        initial_aliases=[],
    )
    nodes = [
        ServiceNodeSpec(name="cache", role="redis", image="redis:7-alpine", port=6379),
        ServiceNodeSpec(name="db", role="db_postgres", image="postgres:17-alpine", port=5432),
        ServiceNodeSpec(
            name="api",
            role="backend",
            image=DEFAULT_TOPOLOGY_IMAGE,
            port=8080,
            command=["python3", "-I", "-c", "pass"],
        ),
    ]
    topo = ManagedMicroserviceTopology(
        nodes,
        startup_timeout_s=2.0,
        docker_client_factory=lambda: client,
    )
    with topo:
        assert topo.network_isolated is True
        assert topo.services_started == ["cache", "db", "api"]
        net_kwargs = client.networks.create.call_args.kwargs
        assert net_kwargs["internal"] is True
        assert net_kwargs["driver"] == "bridge"
        assert net_kwargs["labels"]["shadowlens.managed"] == "true"

        assert len(created_kwargs) == 3
        by_host = {kw["hostname"]: kw for kw in created_kwargs}
        for alias in ("cache", "db", "api"):
            kw = by_host[alias]
            assert kw["cap_drop"] == ["ALL"]
            assert kw["security_opt"] == ["no-new-privileges:true"]
            assert kw["privileged"] is False
            assert kw["devices"] == []
            assert kw["ipc_mode"] == "private"
            assert kw["read_only"] is True
            assert kw["auto_remove"] is False
            assert "ports" not in kw
            assert "publish_all_ports" not in kw
            assert "volumes" not in kw
            assert "binds" not in kw
            assert kw["labels"]["shadowlens.managed"] == "true"

        assert by_host["cache"]["user"] == "999:999"
        assert by_host["db"]["user"] == "70:70"
        assert by_host["api"]["user"] == "sandbox"
        # Postgres uses ephemeral named volume, never a host bind mount.
        mounts = by_host["db"]["mounts"]
        assert len(mounts) == 1
        assert mounts[0]["Type"] == "volume"
        assert mounts[0]["Target"] == "/var/lib/postgresql/data"
        # DNS alias reconnect workaround ran for every container.
        network = client.networks.get.return_value
        connected_aliases = [
            call.kwargs["aliases"] for call in network.connect.call_args_list
        ]
        assert connected_aliases == [["cache"], ["db"], ["api"]]

    assert len(client._created_volumes) == 1
    client._created_volumes[0].remove.assert_called_once_with(force=True)
    network.remove.assert_called_once()
    client.close.assert_called_once()


def test_cleanup_on_health_check_failure() -> None:
    client, _, containers = _make_mock_docker_client(
        exec_exit_code=1,
        exec_output=(b"", b"connection refused"),
    )
    topo = ManagedMicroserviceTopology(
        [
            ServiceNodeSpec(
                name="broken",
                role="backend",
                port=8080,
                health_path="/health",
            )
        ],
        startup_timeout_s=0.2,
        docker_client_factory=lambda: client,
    )
    with pytest.raises(RuntimeError, match="failed readiness check"):
        topo.start()

    assert not topo.is_running
    assert len(containers) == 1
    containers[0].remove.assert_called_once_with(force=True, v=True)
    client.networks.get.return_value.remove.assert_called_once()
    client.close.assert_called_once()
    # Idempotent stop after failed start must not raise.
    topo.stop()


def test_exec_probe_and_prover_guards() -> None:
    topo = ManagedMicroserviceTopology(
        [ServiceNodeSpec(name="gw", role="gateway", port=8080)]
    )
    with pytest.raises(RuntimeError, match="must be started"):
        topo.exec_probe("print(1)")

    client, created_kwargs, containers = _make_mock_docker_client(exec_exit_code=0)
    topo2 = ManagedMicroserviceTopology(
        [ServiceNodeSpec(name="gw", role="gateway", port=8080)],
        docker_client_factory=lambda: client,
    )
    with topo2:
        containers[0].wait.side_effect = TimeoutError("probe timed out")
        # Override container list so next create() is the probe container.
        client.containers.create.side_effect = None
        probe_c = MagicMock()
        probe_c.attrs = {
            "NetworkSettings": {"Networks": {topo2.network_name: {"Aliases": []}}}
        }
        probe_c.wait.side_effect = TimeoutError("probe timed out")
        client.containers.create.return_value = probe_c

        rc, _out, err = topo2.exec_probe("print(1)", timeout_s=1.0)
        assert rc == 124
        assert "timed out" in err
        probe_c.remove.assert_called_once_with(force=True, v=True)

        with pytest.raises(ValueError):
            verify_cross_service_ssrf(
                topo2,
                gateway_service="gw",
                request_path="/fetch",
                target_param="url",
                internal_url="file:///etc/passwd",
                canary_marker="secret",
            )
        with pytest.raises(ValueError):
            verify_concurrent_toctou_race(
                topo2,
                target_service="gw",
                path="/redeem",
                method="TRACE",
            )
        with pytest.raises(ValueError):
            verify_concurrent_toctou_race(
                topo2,
                target_service="gw",
                path="/redeem",
                concurrency=0,
            )
        with pytest.raises(ValueError):
            verify_second_order_db_worker_chain(
                topo2,
                ingest_service="gw",
                ingest_path="/ingest",
                ingest_body={"a": 1},
                trigger_service="gw",
                trigger_path="/run",
            )
    assert len(created_kwargs) == 1


# ---------------------------------------------------------------------------
# Real-Docker internal=True multi-container live proofs
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not _DOCKER_READY, reason="Docker daemon unavailable")
def test_live_cross_service_ssrf_and_negative_control() -> None:
    canary = f"SL_SSRF_CANARY_{secrets.token_hex(8)}"
    admin_script = f"""\
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CANARY = {canary!r}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def do_GET(self):
        if self.path == "/health":
            body = b"ok"
            code = 200
        elif self.path == "/secret":
            body = ('{{"canary":"' + CANARY + '"}}').encode("utf-8")
            code = 200
        else:
            body = b"not found"
            code = 404
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"""
    gateway_script = """\
import urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOWED_HOSTS = {"public-echo"}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def _reply(self, code, body):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/health":
            self._reply(200, b"ok")
            return
        qs = urllib.parse.parse_qs(parsed.query)
        target = (qs.get("url") or [""])[0]
        if parsed.path == "/fetch-safe":
            host = urllib.parse.urlsplit(target).hostname or ""
            if host not in ALLOWED_HOSTS:
                self._reply(403, b"blocked by host allowlist")
                return
        if parsed.path in ("/fetch", "/fetch-safe"):
            try:
                with urllib.request.urlopen(target, timeout=3) as resp:
                    self._reply(200, resp.read(8192))
            except Exception as exc:
                self._reply(502, str(exc).encode("utf-8"))
            return
        self._reply(404, b"not found")

ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"""
    topo = ManagedMicroserviceTopology(
        [
            ServiceNodeSpec(
                name="internal-admin",
                role="backend",
                port=8080,
                script_files={"admin.py": admin_script},
                command=["python3", "-I", "/tmp/admin.py"],
                health_path="/health",
            ),
            ServiceNodeSpec(
                name="gateway",
                role="gateway",
                port=8080,
                script_files={"gateway.py": gateway_script},
                command=["python3", "-I", "/tmp/gateway.py"],
                health_path="/health",
            ),
        ],
        startup_timeout_s=15.0,
    )
    topo_id = topo._topology_id
    try:
        with topo:
            pos = verify_cross_service_ssrf(
                topo,
                gateway_service="gateway",
                request_path="/fetch",
                target_param="url",
                internal_url="http://internal-admin:8080/secret",
                canary_marker=canary,
            )
            assert pos.verified is True
            assert pos.tier == TIER_A_LIVE_VERIFIED
            assert pos.scenario == "cross_service_ssrf"
            assert pos.network_isolated is True
            assert pos.evidence["canary_matched"] is True
            assert pos.evidence["status_code"] == 200
            assert canary in pos.evidence["response_preview"]

            neg = verify_cross_service_ssrf(
                topo,
                gateway_service="gateway",
                request_path="/fetch-safe",
                target_param="url",
                internal_url="http://internal-admin:8080/secret",
                canary_marker=canary,
            )
            assert neg.verified is False
            assert neg.tier == NOT_VERIFIED
            assert neg.evidence["canary_matched"] is False
            assert neg.evidence["status_code"] == 403
    finally:
        _assert_zero_leftover_topo_resources(topo_id)


@pytest.mark.skipif(not _DOCKER_READY, reason="Docker daemon unavailable")
def test_live_concurrent_toctou_race_and_negative_control() -> None:
    wallet_script = """\
import json, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

vuln_state = {"redeemed": False, "count": 0}
safe_state = {"redeemed": False, "count": 0}
safe_lock = threading.Lock()

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def _reply(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path == "/health":
            self._reply(200, {"status": "ok"})
        elif self.path == "/vuln/state":
            self._reply(200, dict(vuln_state))
        elif self.path == "/safe/state":
            with safe_lock:
                self._reply(200, dict(safe_state))
        else:
            self._reply(404, {"error": "not found"})
    def do_POST(self):
        if self.path == "/vuln/redeem":
            if not vuln_state["redeemed"]:
                time.sleep(0.12)
                vuln_state["redeemed"] = True
                vuln_state["count"] += 1
                self._reply(200, {"ok": True, "count": vuln_state["count"]})
            else:
                self._reply(409, {"ok": False})
        elif self.path == "/safe/redeem":
            with safe_lock:
                if not safe_state["redeemed"]:
                    time.sleep(0.05)
                    safe_state["redeemed"] = True
                    safe_state["count"] += 1
                    self._reply(200, {"ok": True, "count": safe_state["count"]})
                else:
                    self._reply(409, {"ok": False})
        else:
            self._reply(404, {"error": "not found"})

ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"""
    topo = ManagedMicroserviceTopology(
        [
            ServiceNodeSpec(
                name="wallet",
                role="backend",
                port=8080,
                script_files={"wallet.py": wallet_script},
                command=["python3", "-I", "/tmp/wallet.py"],
                health_path="/health",
            )
        ],
        startup_timeout_s=15.0,
    )
    topo_id = topo._topology_id
    try:
        with topo:
            pos = verify_concurrent_toctou_race(
                topo,
                target_service="wallet",
                path="/vuln/redeem",
                method="POST",
                concurrency=12,
                expected_max_successes=1,
                state_check_path="/vuln/state",
            )
            assert pos.verified is True
            assert pos.tier == TIER_A_LIVE_VERIFIED
            assert pos.scenario == "concurrent_toctou_race"
            assert pos.network_isolated is True
            assert pos.evidence["success_count"] >= 2
            assert json.loads(pos.evidence["state_before"]["body_preview"])["count"] == 0
            assert json.loads(pos.evidence["state_after"]["body_preview"])["count"] >= 2

            neg = verify_concurrent_toctou_race(
                topo,
                target_service="wallet",
                path="/safe/redeem",
                method="POST",
                concurrency=12,
                expected_max_successes=1,
                state_check_path="/safe/state",
            )
            assert neg.verified is False
            assert neg.tier == NOT_VERIFIED
            assert neg.evidence["success_count"] == 1
            assert neg.evidence["status_counts"] == {"200": 1, "409": 11}
            assert json.loads(neg.evidence["state_after"]["body_preview"])["count"] == 1
    finally:
        _assert_zero_leftover_topo_resources(topo_id)


@pytest.mark.skipif(not _DOCKER_READY, reason="Docker daemon unavailable")
def test_live_second_order_redis_worker_oast_chain() -> None:
    resp_helper = """\
import socket

def redis_cmd(host, port, *parts):
    chunks = [f"*{len(parts)}\\r\\n".encode("ascii")]
    for p in parts:
        raw = p.encode("utf-8") if isinstance(p, str) else bytes(p)
        chunks.append(f"${len(raw)}\\r\\n".encode("ascii") + raw + b"\\r\\n")
    with socket.create_connection((host, int(port)), timeout=5) as sock:
        sock.sendall(b"".join(chunks))
        f = sock.makefile("rb")
        line = f.readline()
        if line.startswith(b"+") or line.startswith(b":"):
            return line[1:].strip().decode("utf-8", errors="replace")
        if line.startswith(b"$"):
            n = int(line[1:].strip())
            if n < 0:
                return None
            data = f.read(n)
            f.read(2)
            return data.decode("utf-8", errors="replace")
        raise RuntimeError(f"Redis error reply: {line!r}")
"""
    api_script = """\
import json, sys, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, "/tmp")
import resp_helper

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def _reply(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path == "/health":
            self._reply(200, {"status": "ok"})
        else:
            self._reply(404, {"error": "not found"})
    def do_POST(self):
        cl = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(cl) if cl > 0 else b""
        if self.path == "/ingest":
            payload = json.loads(raw.decode("utf-8"))
            callback_url = payload["callback_url"]
            qlen = resp_helper.redis_cmd("cache", 6379, "RPUSH", "jobs", callback_url)
            self._reply(202, {"queued": True, "len": qlen})
        elif self.path == "/dispatch":
            req = urllib.request.Request("http://worker:8081/run", data=b"", method="POST")
            with urllib.request.urlopen(req, timeout=5) as resp:
                self._reply(resp.status, json.loads(resp.read().decode("utf-8")))
        else:
            self._reply(404, {"error": "not found"})

ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
"""
    worker_script = """\
import json, sys, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
sys.path.insert(0, "/tmp")
import resp_helper

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return
    def _reply(self, code, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        if self.path == "/health":
            self._reply(200, {"status": "ok"})
        else:
            self._reply(404, {"error": "not found"})
    def do_POST(self):
        if self.path != "/run":
            self._reply(404, {"error": "not found"})
            return
        url = resp_helper.redis_cmd("cache", 6379, "LPOP", "jobs")
        if not url:
            self._reply(200, {"processed": False})
            return
        try:
            with urllib.request.urlopen(url, timeout=4) as resp:
                self._reply(200, {"processed": True, "status": resp.status})
        except Exception as exc:
            self._reply(502, {"processed": False, "error": str(exc)})

ThreadingHTTPServer(("0.0.0.0", 8081), Handler).serve_forever()
"""
    topo = ManagedMicroserviceTopology(
        [
            ServiceNodeSpec(name="cache", role="redis", image="redis:7-alpine", port=6379),
            ServiceNodeSpec(name="oast", role="oast", image=DEFAULT_TOPOLOGY_IMAGE, port=8888),
            ServiceNodeSpec(
                name="api",
                role="backend",
                port=8080,
                script_files={"resp_helper.py": resp_helper, "api.py": api_script},
                command=["python3", "-I", "/tmp/api.py"],
                env={"PYTHONPATH": "/tmp"},
                health_path="/health",
            ),
            ServiceNodeSpec(
                name="worker",
                role="worker",
                port=8081,
                script_files={"resp_helper.py": resp_helper, "worker.py": worker_script},
                command=["python3", "-I", "/tmp/worker.py"],
                env={"PYTHONPATH": "/tmp"},
                health_path="/health",
            ),
        ],
        startup_timeout_s=15.0,
    )
    topo_id = topo._topology_id
    try:
        with topo:
            oast_session = topo.get_oast_session("oast")
            token = oast_session.mint_token()
            unused_token = oast_session.mint_token()
            res = verify_second_order_db_worker_chain(
                topo,
                ingest_service="api",
                ingest_path="/ingest",
                ingest_body={"callback_url": f"http://oast:8888/rce/{token}"},
                trigger_service="api",
                trigger_path="/dispatch",
                oast_service="oast",
                oast_token=token,
                timeout_s=10.0,
            )
            assert res.verified is True
            assert res.tier == TIER_A_LIVE_VERIFIED
            assert res.scenario == "second_order_db_worker"
            assert res.network_isolated is True
            assert res.evidence["ingest_status"] == 202
            assert res.evidence["trigger_status"] == 200
            assert res.evidence["oast_hit_count"] >= 1
            assert "http" in res.evidence["protocols_observed"]

            # Negative control: querying an un-triggered token must stay not_verified.
            neg = verify_second_order_db_worker_chain(
                topo,
                ingest_service="api",
                ingest_path="/ingest",
                ingest_body={"callback_url": f"http://oast:8888/rce/{token}"},
                trigger_service="api",
                trigger_path="/dispatch",
                oast_service="oast",
                oast_token=unused_token,
                timeout_s=3.0,
            )
            assert neg.verified is False
            assert neg.tier == NOT_VERIFIED
            assert neg.evidence["oast_hit_count"] == 0
    finally:
        _assert_zero_leftover_topo_resources(topo_id)
