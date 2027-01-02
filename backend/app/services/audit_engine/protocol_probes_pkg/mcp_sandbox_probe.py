"""Isolated ephemeral Docker sandbox probe for MCP servers."""

from __future__ import annotations

import asyncio
import inspect
import json
import time
import uuid
from collections.abc import Callable, Sequence
from contextlib import closing, suppress
from pathlib import Path
from typing import Any

from docker.errors import DockerException, NotFound
from docker.types import Mount, Ulimit

from app.utils.redaction import redact_secrets

from ..protocol_modeling import detect_tool_description_poisoning
from ..sandbox._workspace import project_archive
from ..sandbox.client import create_docker_client
from ..sandbox.manager import _drain_buffered_stream, _iter_exec_frames
from .common import _make_finding, _redact_obj, _validate_entry_cmd

_MAX_MCP_READ_BYTES = 262_144
_MCP_EXCLUDE_PATTERNS = (
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
)
_MCP_TOOL_CAP_PATTERNS = {
    "shell": ("shell", "exec", "bash", "cmd", "command", "subprocess", "terminal", "run_script"),
    "filesystem": ("file", "fs_", "read_file", "write_file", "delete_file", "path", "dir", "mkdir"),
    "sql": ("sql", "query", "database", "db_", "postgres", "mysql", "sqlite"),
    "http": ("http", "fetch", "url", "curl", "request", "webhook", "browser"),
    "secrets": ("secret", "env", "token", "password", "credential", "keychain", "ssh"),
}


def _audit_live_tools(
    tools: list[Any],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    risky_tools: list[dict[str, Any]] = []
    poisoning_alerts: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for tool in tools[:60]:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name") or "")
        desc = str(tool.get("description") or "")
        raw_schema = tool.get("inputSchema")
        schema = raw_schema if isinstance(raw_schema, dict) else {}
        combined = f"{name} {desc}".lower()
        caps = [
            cap for cap, kws in _MCP_TOOL_CAP_PATTERNS.items() if any(kw in combined for kw in kws)
        ]
        raw_props = schema.get("properties")
        props = raw_props if isinstance(raw_props, dict) else {}
        weak_schema = not schema or (
            bool(props)
            and any(
                isinstance(p, dict)
                and p.get("type") == "string"
                and not any(k in p for k in ("enum", "pattern", "maxLength", "format"))
                for p in props.values()
            )
        )
        poisoning = detect_tool_description_poisoning(desc)
        if poisoning:
            alert = {"tool": name, "patterns": poisoning, "description": _redact_obj(desc)}
            poisoning_alerts.append(alert)
            sev = (
                "critical"
                if ("credential_exfil" in poisoning or "instruction_override" in poisoning)
                else "high"
            )
            findings.append(
                _make_finding(
                    "ai_mcp",
                    "MCP-LIVE-DESCRIPTION-POISONING",
                    sev,
                    f"Live MCP tool '{name}' description contains poisoning patterns",
                    alert,
                    "CWE-74",
                )
            )
        if caps or weak_schema:
            entry = {
                "tool": name,
                "capabilities": caps,
                "weak_input_schema": weak_schema,
            }
            risky_tools.append(entry)
            if caps:
                sev = "high" if any(c in {"shell", "secrets"} for c in caps) else "medium"
                findings.append(
                    _make_finding(
                        "ai_mcp",
                        "MCP-LIVE-RISKY-TOOL",
                        sev,
                        f"Live MCP tool '{name}' exposes sensitive capabilities ({', '.join(caps)})",
                        entry,
                        "CWE-250",
                    )
                )
    return risky_tools, poisoning_alerts, findings


def _mcp_rpc_messages() -> list[dict[str, Any]]:
    return [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "shadowlens-probe", "version": "1.0.0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    ]


def _parse_jsonrpc_lines(raw_text: str) -> dict[int, dict[str, Any]]:
    responses: dict[int, dict[str, Any]] = {}
    for line in raw_text.splitlines():
        s = line.strip()
        if not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
        except (ValueError, RecursionError):
            continue
        req_id = obj.get("id") if isinstance(obj, dict) else None
        if isinstance(req_id, int) and not isinstance(req_id, bool):
            responses[req_id] = obj
    return responses


def _run_mcp_docker_sync(
    project_root: Path,
    entry_cmd: list[str],
    *,
    transport_mode: str,
    docker_client: Any,
    image: str,
    timeout_s: float,
) -> tuple[dict[int, dict[str, Any]], str, str | None]:
    owns_client = docker_client is None
    client = docker_client or create_docker_client(timeout=max(10, int(timeout_s)))
    run_id = uuid.uuid4().hex[:10]
    labels = {
        "shadowlens.managed": "true",
        "shadowlens.ephemeral": "true",
        "shadowlens.role": "mcp-probe",
        "shadowlens.probe_id": run_id,
    }
    container = None
    volume_name: str | None = None
    network = None
    stderr_buf = bytearray()
    stdout_buf = bytearray()
    error: str | None = None

    try:
        volume_name = f"shadowlens-mcp-ws-{run_id}"
        client.volumes.create(name=volume_name, labels=labels)
        mount = Mount("/workspace", volume_name, no_copy=True, read_only=False)

        net_mode: str = "none"
        if transport_mode != "stdio":
            network = client.networks.create(
                name=f"shadowlens-mcp-net-{run_id}",
                driver="bridge",
                internal=True,
                labels={**labels, "shadowlens.role": "mcp-probe-net"},
            )
            net_mode = network.name

        container = client.containers.create(
            image,
            ["sleep", "infinity"],
            name=f"shadowlens-mcp-probe-{run_id}",
            detach=True,
            init=True,
            network_mode=net_mode,
            ipc_mode="private",
            privileged=False,
            devices=[],
            user="65534:65534",
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            mem_limit="256m",
            memswap_limit="256m",
            pids_limit=64,
            read_only=True,
            ulimits=[
                Ulimit(name="core", soft=0, hard=0),
                Ulimit(name="nofile", soft=256, hard=256),
            ],
            labels=labels,
            mounts=[mount],
            working_dir="/workspace",
            tmpfs={"/tmp": "rw,nosuid,nodev,mode=1777,size=64m"},
            environment={"HOME": "/tmp", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1"},
        )
        container.start()

        with project_archive(project_root, _MCP_EXCLUDE_PATTERNS) as archive:
            if not container.put_archive("/workspace", archive):
                raise RuntimeError("Docker failed to upload MCP project archive")

        if transport_mode == "stdio":
            api = container.client.api
            exec_id = api.exec_create(
                container.id,
                entry_cmd,
                user="65534:65534",
                stdin=True,
                tty=False,
                workdir="/workspace",
                environment={
                    "HOME": "/tmp",
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "PYTHONUNBUFFERED": "1",
                },
            )["Id"]
            payload = "".join(json.dumps(m) + "\n" for m in _mcp_rpc_messages()).encode("utf-8")
            deadline = time.monotonic() + timeout_s
            with closing(api.exec_start(exec_id, socket=True)) as stream:
                raw_sock = getattr(stream, "_sock", stream)
                if hasattr(raw_sock, "settimeout"):
                    raw_sock.settimeout(max(1.0, timeout_s))
                raw_sock.sendall(payload)
                prefetched = _drain_buffered_stream(stream)
                for channel, chunk in _iter_exec_frames(stream, prefetched):
                    if time.monotonic() > deadline:
                        error = "MCP stdio probe timed out"
                        break
                    if channel == 2:
                        if len(stderr_buf) < 8192:
                            stderr_buf.extend(chunk[: 8192 - len(stderr_buf)])
                    else:
                        if len(stdout_buf) < _MAX_MCP_READ_BYTES:
                            stdout_buf.extend(chunk[: _MAX_MCP_READ_BYTES - len(stdout_buf)])
                        parsed_now = _parse_jsonrpc_lines(
                            stdout_buf.decode("utf-8", errors="replace")
                        )
                        if 1 in parsed_now and 2 in parsed_now:
                            break
        else:
            # Isolated internal-network SSE / Streamable HTTP probe executed inside the same
            # sandbox container against loopback (zero host exposure, zero external egress).
            probe_py = (
                "import json, subprocess, time, urllib.request, sys\n"
                "cmd = json.loads(sys.argv[1]); msgs = json.loads(sys.argv[2]); mode = sys.argv[3]\n"
                "p = subprocess.Popen(cmd, cwd='/workspace', stdout=subprocess.PIPE, stderr=subprocess.PIPE)\n"
                "try:\n"
                "  url = 'http://127.0.0.1:8000/mcp' if mode == 'streamable-http' else 'http://127.0.0.1:8000/messages'\n"
                "  for _ in range(30):\n"
                "    try:\n"
                "      req = urllib.request.Request(url, data=json.dumps(msgs[0]).encode(), headers={'Content-Type':'application/json'})\n"
                "      with urllib.request.urlopen(req, timeout=1) as r:\n"
                "        print(r.read().decode('utf-8','replace'))\n"
                "        break\n"
                "    except Exception:\n"
                "      time.sleep(0.2)\n"
                "  for m in msgs[1:]:\n"
                "    try:\n"
                "      req = urllib.request.Request(url, data=json.dumps(m).encode(), headers={'Content-Type':'application/json'})\n"
                "      with urllib.request.urlopen(req, timeout=2) as r:\n"
                "        body = r.read().decode('utf-8','replace')\n"
                "        if body.strip(): print(body)\n"
                "    except Exception:\n"
                "      pass\n"
                "finally:\n"
                "  p.terminate()\n"
            )
            exec_res = container.exec_run(
                [
                    "python3",
                    "-c",
                    probe_py,
                    json.dumps(entry_cmd),
                    json.dumps(_mcp_rpc_messages()),
                    transport_mode,
                ],
                user="65534:65534",
                workdir="/workspace",
                demux=True,
            )
            out_b, err_b = (
                exec_res.output if isinstance(exec_res.output, tuple) else (exec_res.output, b"")
            )
            if out_b:
                stdout_buf.extend(out_b[:_MAX_MCP_READ_BYTES])
            if err_b:
                stderr_buf.extend(err_b[:8192])
    except (DockerException, OSError, RuntimeError, ValueError) as exc:
        error = redact_secrets(f"{type(exc).__name__}: {exc}")[:240]
    finally:
        if container is not None:
            with suppress(NotFound, Exception):
                container.remove(force=True, v=True)
        if volume_name is not None:
            with suppress(NotFound, Exception):
                client.volumes.get(volume_name).remove(force=True)
        if network is not None:
            with suppress(NotFound, Exception):
                network.remove()
        if owns_client:
            with suppress(Exception):
                client.close()

    parsed = _parse_jsonrpc_lines(stdout_buf.decode("utf-8", errors="replace"))
    stderr_preview = redact_secrets(stderr_buf.decode("utf-8", errors="replace"))[:400]
    return parsed, stderr_preview, error


async def probe_mcp_sandbox_live(
    project_root: Path | str,
    entry_cmd: Sequence[str],
    *,
    transport_mode: str = "stdio",
    docker_client: Any = None,
    image: str = "python:3.12-slim",
    timeout_s: float = 20.0,
    allow_docker: bool = True,
    runner: Callable[[Path, list[str], list[dict[str, Any]]], Any] | None = None,
) -> dict[str, Any]:
    """Run an MCP server inside an isolated ephemeral Docker container and audit tools/list."""
    cmd = _validate_entry_cmd(entry_cmd)
    if transport_mode not in {"stdio", "sse", "streamable-http"}:
        raise ValueError(f"Unsupported MCP transport_mode: {transport_mode}")
    verdict: dict[str, Any] = {
        "transport_mode": transport_mode,
        "image": image,
        "initialized": False,
        "server_info": {},
        "tools": [],
        "risky_tools": [],
        "poisoning_alerts": [],
        "findings": [],
        "stderr_preview": "",
        "error": None,
    }
    try:
        root = Path(project_root).resolve()
        if not root.is_dir():
            verdict["error"] = "project_root is not an existing directory"
            return verdict
    except (OSError, UnicodeError, ValueError):
        verdict["error"] = "project_root is not an existing directory"
        return verdict

    responses: dict[int, dict[str, Any]] = {}
    if runner is not None:
        raw_res = runner(root, cmd, _mcp_rpc_messages())
        if inspect.isawaitable(raw_res):
            raw_res = await asyncio.wait_for(raw_res, timeout=timeout_s)
        if isinstance(raw_res, str):
            responses = _parse_jsonrpc_lines(raw_res)
        elif isinstance(raw_res, list):
            for item in raw_res:
                if isinstance(item, dict):
                    req_id = item.get("id")
                    if isinstance(req_id, int) and not isinstance(req_id, bool):
                        responses[req_id] = item
        elif isinstance(raw_res, dict):
            for k, v in raw_res.items():
                if not isinstance(v, dict) or isinstance(k, bool):
                    continue
                try:
                    responses[int(k)] = v
                except (TypeError, ValueError):
                    continue
    elif not allow_docker:
        verdict["error"] = "Docker execution disabled (allow_docker=False)"
        return verdict
    else:
        responses, stderr_preview, err = await asyncio.to_thread(
            _run_mcp_docker_sync,
            root,
            cmd,
            transport_mode=transport_mode,
            docker_client=docker_client,
            image=image,
            timeout_s=timeout_s,
        )
        verdict["stderr_preview"] = stderr_preview
        verdict["error"] = err

    init_resp = responses.get(1, {})
    if isinstance(init_resp.get("result"), dict):
        verdict["initialized"] = True
        verdict["server_info"] = _redact_obj(init_resp["result"].get("serverInfo") or {})

    tools_resp = responses.get(2, {})
    raw_tools = (
        tools_resp.get("result", {}).get("tools")
        if isinstance(tools_resp.get("result"), dict)
        else None
    )
    if isinstance(raw_tools, list):
        verdict["tools"] = [_redact_obj(t) for t in raw_tools[:60] if isinstance(t, dict)]
        risky, poisoning, findings = _audit_live_tools(raw_tools)
        verdict["risky_tools"] = risky
        verdict["poisoning_alerts"] = poisoning
        verdict["findings"] = findings
    return verdict


__all__ = [
    "_MAX_MCP_READ_BYTES",
    "_MCP_EXCLUDE_PATTERNS",
    "_MCP_TOOL_CAP_PATTERNS",
    "_audit_live_tools",
    "_mcp_rpc_messages",
    "_parse_jsonrpc_lines",
    "_run_mcp_docker_sync",
    "probe_mcp_sandbox_live",
]
