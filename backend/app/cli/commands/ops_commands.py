"""Doctor, governance, benchmark, and MCP stdio server CLI command handlers."""

from __future__ import annotations

import argparse
import asyncio
import json
from collections.abc import Callable
from typing import Any

import httpx

from app.mcp.protocol import sanitize_mcp_payload
from app.mcp.stdio_server import run_stdio_server
from app.services.audit_engine.sandbox import cleanup_managed_sandboxes

from . import _cli_attr
from .http_io import (
    _api_v1_prefix,
    _as_dict,
    _as_list,
    _make_client,
    _mcp_endpoint_url,
    _request_json,
    _resolve_base_url,
    _resolve_token,
)


def _run_doctor(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    if getattr(args, "cleanup_sandboxes", False):
        if args.local:
            cleanup_fn = _cli_attr("cleanup_managed_sandboxes", cleanup_managed_sandboxes)
            cleanup = asyncio.run(cleanup_fn())
        else:
            base_url = _resolve_base_url(args.base_url)
            token = _resolve_token(args.token)
            api = _api_v1_prefix(base_url)
            with _make_client(transport=transport) as client:
                cleanup = _request_json(client, "POST", f"{api}/system/sandboxes/cleanup", token)
        sanitized_cleanup = sanitize_mcp_payload(cleanup)
        if args.json:
            print(json.dumps(sanitized_cleanup, ensure_ascii=False, indent=2))
        else:
            mode_label = "local" if args.local else "remote"
            data = _as_dict(sanitized_cleanup)
            print(
                f"ShadowLens Doctor ({mode_label}) sandbox cleanup: "
                f"containers_removed={data.get('containers_removed', 0)}, "
                f"volumes_removed={data.get('volumes_removed', 0)}, "
                f"temp_dirs_removed={data.get('temp_dirs_removed', 0)}"
            )
            errors = data.get("errors")
            if isinstance(errors, list):
                for err in errors[:10]:
                    print(f"- error: {err}")
        return 0

    if args.local:
        default_override: Callable[[], dict[str, Any]] | None = None
        override = _cli_attr("collect_runtime_health", default_override)
        if override is not None:
            health: Any = override()
        else:
            from app.services.runtime_doctor import collect_runtime_health as default_collector

            health = default_collector()
    else:
        base_url = _resolve_base_url(args.base_url)
        token = _resolve_token(args.token)
        api = _api_v1_prefix(base_url)
        with _make_client(transport=transport) as client:
            health = _request_json(client, "GET", f"{api}/system/runtime-health", token)

    sanitized = sanitize_mcp_payload(health)
    if args.json:
        print(json.dumps(sanitized, ensure_ascii=False, indent=2))
    else:
        sanitized_dict = _as_dict(sanitized)
        overall = sanitized_dict.get("overall_status", "UNKNOWN")
        docker_info = _as_dict(sanitized_dict.get("docker"))
        docker_status = docker_info.get("status", "UNKNOWN")
        mode_label = "local" if args.local else "remote"
        print(f"ShadowLens Doctor ({mode_label}): overall_status={overall}, docker={docker_status}")
        recommendations = sanitized_dict.get("recommendations")
        if isinstance(recommendations, list):
            for rec in recommendations[:10]:
                print(f"- {rec}")
    return 0


def _run_governance(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    base_url = _resolve_base_url(args.base_url)
    token = _resolve_token(args.token)
    api = _api_v1_prefix(base_url)
    with _make_client(transport=transport) as client:
        overview = _request_json(client, "GET", f"{api}/projects/overview/governance", token)

    sanitized = sanitize_mcp_payload(overview)
    if args.json:
        print(json.dumps(sanitized, ensure_ascii=False, indent=2))
        return 0

    data = _as_dict(sanitized)
    by_domain = _as_dict(data.get("by_domain"))
    by_sev = _as_dict(data.get("by_severity"))
    sca = _as_dict(data.get("reachable_sca_summary"))
    print(
        f"ShadowLens Governance: projects={data.get('total_projects', 0)}, "
        f"active={data.get('active_findings', 0)}, "
        f"suppressed={data.get('suppressed_findings', 0)} "
        f"({data.get('suppression_reduction_pct', 0.0)}% reduced)"
    )
    if by_domain:
        print("By Domain: " + ", ".join(f"{k}={v}" for k, v in by_domain.items()))
    if by_sev:
        print("By Severity: " + ", ".join(f"{k}={v}" for k, v in by_sev.items()))
    if sca:
        print(
            f"Reachable SCA: projects={sca.get('projects_with_sca', 0)}, "
            f"reachable={sca.get('reachable_confirmed', 0)}, "
            f"imported_only={sca.get('imported_only', 0)}, "
            f"unreachable={sca.get('unreachable_dependency', 0)}"
        )
    top = data.get("top_priority_findings")
    if isinstance(top, list):
        for item in top[:8]:
            if isinstance(item, dict):
                print(
                    f"- [{item.get('severity', 'info')}] {item.get('project_name', '')}: "
                    f"{item.get('title', '')} ({item.get('file_path', '')}:{item.get('line_start', '')})"
                )
    return 0


def _run_benchmark(
    args: argparse.Namespace,
    *,
    transport: httpx.BaseTransport | None = None,
) -> int:
    if args.limit is not None and args.limit <= 0:
        raise ValueError("--limit must be > 0.")

    base_url = _resolve_base_url(args.base_url)
    token = _resolve_token(args.token)
    api = _api_v1_prefix(base_url)

    with _make_client(transport=transport) as client:
        if args.action == "runs":
            params: dict[str, Any] | None = {"suite": args.suite} if args.suite else None
            payload = _request_json(
                client, "GET", f"{api}/benchmark-lab/runs", token, params=params
            )
        elif args.action == "run":
            params = {"suite": args.suite or "offline"}
            payload = _request_json(
                client, "POST", f"{api}/benchmark-lab/run-offline", token, params=params
            )
        else:
            cmp_params: dict[str, Any] = {}
            if args.project_id:
                cmp_params["project_id"] = args.project_id.strip()
            if args.limit is not None:
                cmp_params["limit"] = args.limit
            payload = _request_json(
                client, "GET", f"{api}/benchmark-lab/compare", token, params=cmp_params or None
            )

    sanitized = sanitize_mcp_payload(payload)
    if args.json:
        print(json.dumps(sanitized, ensure_ascii=False, indent=2))
        return 0

    data = _as_dict(sanitized)
    if args.action == "runs":
        runs = _as_list(data.get("runs"))
        print(f"ShadowLens Benchmark Runs: count={len(runs)}")
    elif args.action == "run":
        print(
            f"ShadowLens Benchmark Run ({data.get('suite', args.suite or 'offline')}): "
            f"run_id={data.get('run_id', data.get('id', 'n/a'))}, "
            f"status={data.get('status', 'completed')}"
        )
    else:
        groups = _as_list(data.get("groups"))
        print(f"ShadowLens Benchmark Compare: groups={len(groups)}")
    return 0


def _run_mcp_serve(args: argparse.Namespace) -> int:
    if args.timeout <= 0:
        raise ValueError("--timeout must be > 0.")
    api_url = _mcp_endpoint_url(args.base_url)
    api_token = _resolve_token(args.token, required=False)
    serve_fn = _cli_attr("run_stdio_server", run_stdio_server)
    return serve_fn(api_url=api_url, api_token=api_token, timeout=args.timeout)
