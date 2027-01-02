"""Isolated same-origin GraphQL live security probe."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from app.utils.redaction import redact_secrets

from .common import _build_same_origin_url, _make_finding, _redact_obj

_MAX_GQL_RESPONSE_BYTES = 262_144


async def probe_graphql_live(
    base_url: str,
    endpoint: str = "/graphql",
    transport: httpx.AsyncBaseTransport | None = None,
    auth_headers: dict[str, str] | None = None,
    timeout_s: float = 10.0,
    diff_query: str | None = None,
) -> dict[str, Any]:
    """Probe a same-origin GraphQL endpoint for introspection, batching, and unauth exposure."""
    url = _build_same_origin_url(base_url, endpoint)
    verdict: dict[str, Any] = {
        "target_url": url,
        "reachable": False,
        "introspection_enabled": False,
        "alias_probe_allowed": False,
        "array_batch_allowed": False,
        "batch_allowed": False,
        "unauth_data_exposed": False,
        "schema_types_sample": [],
        "findings": [],
        "samples": {},
        "error": None,
    }
    introspection_query = (
        "{ __schema { queryType { name } mutationType { name } "
        "types { name kind fields { name } } } }"
    )
    alias_query = "{ a1: __typename a2: __typename a3: __typename a4: __typename a5: __typename }"
    batch_payload = [{"query": "{ __typename }"} for _ in range(3)]

    async with httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(timeout_s),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        try:
            # 1) Introspection probe
            r_intro = await _bounded_gql_post(
                client, url, json_body={"query": introspection_query}, timeout_s=timeout_s
            )
            verdict["reachable"] = True
            intro_json = _safe_json(r_intro)
            schema = (
                intro_json.get("data", {}).get("__schema")
                if isinstance(intro_json, dict) and isinstance(intro_json.get("data"), dict)
                else None
            )
            if isinstance(schema, dict) and isinstance(schema.get("types"), list):
                verdict["introspection_enabled"] = True
                type_names = [
                    str(t.get("name"))
                    for t in schema["types"]
                    if isinstance(t, dict)
                    and isinstance(t.get("name"), str)
                    and not t["name"].startswith("__")
                ][:20]
                verdict["schema_types_sample"] = type_names
                verdict["samples"]["introspection"] = _redact_obj(
                    {"status": r_intro.status_code, "types": type_names}
                )
                verdict["findings"].append(
                    _make_finding(
                        "graphql",
                        "GQL-LIVE-INTROSPECTION",
                        "medium",
                        "GraphQL introspection enabled on live endpoint",
                        {"types_count": len(schema["types"]), "sample": type_names[:8]},
                        "CWE-200",
                    )
                )
            else:
                verdict["samples"]["introspection"] = _redact_obj(
                    {"status": r_intro.status_code, "body": r_intro.text[:200]}
                )

            # 2) Bounded alias & array-batch probe (non-destructive)
            r_alias = await _bounded_gql_post(
                client, url, json_body={"query": alias_query}, timeout_s=timeout_s
            )
            alias_json = _safe_json(r_alias)
            alias_data = alias_json.get("data") if isinstance(alias_json, dict) else None
            if (
                r_alias.status_code == 200
                and isinstance(alias_data, dict)
                and all(f"a{i}" in alias_data for i in range(1, 6))
            ):
                verdict["alias_probe_allowed"] = True

            r_batch = await _bounded_gql_post(
                client, url, json_body=batch_payload, timeout_s=timeout_s
            )
            batch_json = _safe_json(r_batch)
            if (
                r_batch.status_code == 200
                and isinstance(batch_json, list)
                and len(batch_json) >= 3
                and all(isinstance(item, dict) and "data" in item for item in batch_json[:3])
            ):
                verdict["array_batch_allowed"] = True

            verdict["batch_allowed"] = bool(
                verdict["alias_probe_allowed"] or verdict["array_batch_allowed"]
            )
            if verdict["batch_allowed"]:
                verdict["findings"].append(
                    _make_finding(
                        "graphql",
                        "GQL-LIVE-BATCH-ALLOWED",
                        "medium",
                        "GraphQL accepts unbounded-style alias or array batch queries",
                        {
                            "alias_probe_allowed": verdict["alias_probe_allowed"],
                            "array_batch_allowed": verdict["array_batch_allowed"],
                        },
                        "CWE-770",
                    )
                )

            # 3) Optional unauth vs auth diff
            if auth_headers and diff_query:
                r_unauth = await _bounded_gql_post(
                    client, url, json_body={"query": diff_query}, timeout_s=timeout_s
                )
                r_auth = await _bounded_gql_post(
                    client,
                    url,
                    json_body={"query": diff_query},
                    headers=auth_headers,
                    timeout_s=timeout_s,
                )
                u_json = _safe_json(r_unauth)
                a_json = _safe_json(r_auth)
                u_data = u_json.get("data") if isinstance(u_json, dict) else None
                a_data = a_json.get("data") if isinstance(a_json, dict) else None
                verdict["samples"]["auth_diff"] = _redact_obj(
                    {
                        "unauth_status": r_unauth.status_code,
                        "auth_status": r_auth.status_code,
                        "unauth_keys": sorted(u_data.keys()) if isinstance(u_data, dict) else [],
                        "auth_keys": sorted(a_data.keys()) if isinstance(a_data, dict) else [],
                    }
                )
                if (
                    r_unauth.status_code == 200
                    and isinstance(u_data, dict)
                    and any(v is not None for v in u_data.values())
                    and isinstance(a_data, dict)
                    and set(u_data.keys()) == set(a_data.keys())
                ):
                    verdict["unauth_data_exposed"] = True
                    verdict["findings"].append(
                        _make_finding(
                            "graphql",
                            "GQL-LIVE-UNAUTH-DATA",
                            "high",
                            "GraphQL query returned identical non-empty data without auth headers",
                            verdict["samples"]["auth_diff"],
                            "CWE-862",
                        )
                    )
            elif verdict["introspection_enabled"] and verdict["schema_types_sample"]:
                verdict["unauth_data_exposed"] = True
        except Exception as exc:
            verdict["error"] = redact_secrets(f"{type(exc).__name__}: {exc}")[:240]
    return verdict


async def _bounded_gql_post(
    client: httpx.AsyncClient,
    url: str,
    *,
    json_body: Any,
    timeout_s: float,
    headers: dict[str, str] | None = None,
    max_bytes: int = _MAX_GQL_RESPONSE_BYTES,
) -> httpx.Response:
    """Stream POST response with hard byte cap and wall-clock deadline."""

    async def _do_stream() -> httpx.Response:
        async with client.stream("POST", url, json=json_body, headers=headers) as resp:
            chunks: list[bytes] = []
            total = 0
            async for chunk in resp.aiter_bytes():
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"GraphQL response exceeded {max_bytes} bytes limit")
                chunks.append(chunk)
            return httpx.Response(
                status_code=resp.status_code,
                headers=resp.headers,
                content=b"".join(chunks),
                request=resp.request,
            )

    return await asyncio.wait_for(_do_stream(), timeout=max(0.5, float(timeout_s)))


def _safe_json(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        return None


__all__ = [
    "_MAX_GQL_RESPONSE_BYTES",
    "probe_graphql_live",
    "_bounded_gql_post",
    "_safe_json",
]
