"""HTTP transport, URL/auth resolution, file I/O, and payload helpers for the CLI."""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, NoReturn

import httpx

from app.mcp.protocol import sanitize_mcp_text
from app.mcp.stdio_server import DEFAULT_API_URL

from .constants import _EXT_TO_LANGUAGE


class _CliParser(argparse.ArgumentParser):
    """Exit with code 1 on argument errors so code 2 stays reserved for gate failures."""

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        print(f"{self.prog}: error: {message}", file=sys.stderr)
        sys.exit(1)


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _scrub(text: str, token: str = "") -> str:
    return sanitize_mcp_text(text, token or None)


def _safe_url_for_log(raw_url: str) -> str:
    parts = urllib.parse.urlsplit(raw_url)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def _resolve_base_url(raw: str | None) -> str:
    candidate = (
        raw or os.environ.get("SHADOWLENS_URL") or os.environ.get("SHADOWLENS_API_URL") or ""
    ).strip()
    if not candidate:
        raise ValueError("ShadowLens API URL required via --base-url or SHADOWLENS_URL.")
    parts = urllib.parse.urlsplit(candidate)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError(
            f"Invalid --base-url (must be http:// or https://): {_safe_url_for_log(candidate)!r}"
        )
    return candidate.rstrip("/")


def _api_v1_prefix(base_url: str) -> str:
    cleaned = base_url.rstrip("/")
    if cleaned.endswith("/api/v1/mcp"):
        return cleaned.removesuffix("/mcp")
    if cleaned.endswith("/api/v1"):
        return cleaned
    return f"{cleaned}/api/v1"


def _mcp_endpoint_url(raw_base_url: str | None) -> str:
    candidate = (
        raw_base_url
        or os.environ.get("SHADOWLENS_URL")
        or os.environ.get("SHADOWLENS_API_URL")
        or ""
    ).strip()
    if not candidate:
        return DEFAULT_API_URL
    cleaned = candidate.rstrip("/")
    if cleaned.endswith("/mcp"):
        return cleaned
    return f"{_api_v1_prefix(cleaned)}/mcp"


def _resolve_token(raw: str | None, *, required: bool = True) -> str:
    token = (
        raw
        if raw is not None
        else os.environ.get("SHADOWLENS_TOKEN") or os.environ.get("SHADOWLENS_API_TOKEN") or ""
    ).strip()
    if required and not token:
        raise ValueError("Authentication token required via --token or SHADOWLENS_TOKEN.")
    return token


def _make_client(
    *,
    timeout: float = 30.0,
    transport: httpx.BaseTransport | None = None,
) -> httpx.Client:
    return httpx.Client(timeout=timeout, follow_redirects=False, transport=transport)


def _request_json(
    client: httpx.Client,
    method: str,
    url: str,
    token: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
) -> Any:
    safe_url = _safe_url_for_log(url)
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
    }
    if json_body is not None:
        headers["Content-Type"] = "application/json"

    try:
        response = client.request(method, url, headers=headers, json=json_body, params=params)
    except httpx.HTTPError as exc:
        raise RuntimeError(
            f"API request failed for {safe_url}: {_scrub(str(exc), token)}"
        ) from None

    if response.status_code >= 400:
        detail = ""
        try:
            body = response.json()
            if isinstance(body, dict) and body.get("detail"):
                detail = f": {_scrub(str(body['detail']), token)}"
        except ValueError:
            pass
        raise RuntimeError(
            f"API request failed with HTTP {response.status_code} for {safe_url}{detail}"
        )

    try:
        return response.json()
    except ValueError as exc:
        raise ValueError(f"API returned invalid JSON for {safe_url}: {exc}") from None


def _request_bytes(
    client: httpx.Client,
    method: str,
    url: str,
    token: str,
    *,
    params: dict[str, Any] | None = None,
) -> tuple[bytes, dict[str, str]]:
    safe_url = _safe_url_for_log(url)
    headers = {"Authorization": f"Bearer {token}"}
    try:
        response = client.request(method, url, headers=headers, params=params)
    except httpx.HTTPError as exc:
        raise RuntimeError(
            f"API request failed for {safe_url}: {_scrub(str(exc), token)}"
        ) from None

    if response.status_code >= 400:
        detail = ""
        try:
            body = response.json()
            if isinstance(body, dict) and body.get("detail"):
                detail = f": {_scrub(str(body['detail']), token)}"
        except ValueError:
            pass
        raise RuntimeError(
            f"API request failed with HTTP {response.status_code} for {safe_url}{detail}"
        )

    return response.content, dict(response.headers)


def _write_output_file(raw_path: str, data: bytes) -> Path:
    if not raw_path or "\x00" in raw_path:
        raise ValueError("Invalid output file path.")
    target = Path(raw_path)
    if target.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink output path: {raw_path}")
    if target.exists() and target.is_dir():
        raise ValueError(f"Output path is a directory: {raw_path}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".shadowlens-out-", dir=str(target.parent))
    try:
        with os.fdopen(fd, "wb") as tmp_file:
            tmp_file.write(data)
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return target


def _infer_language(file_path: Path, raw_language: str | None) -> str:
    if raw_language and raw_language.strip():
        return raw_language.strip().lower()
    return _EXT_TO_LANGUAGE.get(file_path.suffix.lower(), "text")


def _fetch_task_and_findings(
    client: httpx.Client,
    api: str,
    task_id: str,
    token: str,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    encoded_task = urllib.parse.quote(task_id, safe="")
    task_data = _request_json(client, "GET", f"{api}/agent-tasks/{encoded_task}", token)
    findings: list[dict[str, Any]] = []
    skip = 0
    page_size = 500
    while True:
        batch = _request_json(
            client,
            "GET",
            f"{api}/agent-tasks/{encoded_task}/findings",
            token,
            params={"skip": skip, "limit": page_size},
        )
        if not isinstance(batch, list):
            raise ValueError("API returned non-list findings payload.")
        findings.extend(item for item in batch if isinstance(item, dict))
        if len(batch) < page_size:
            break
        skip += page_size
    return _as_dict(task_data), findings


def _attach_patch_verification(
    findings: list[dict[str, Any]],
    pv_map: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    if not isinstance(pv_map, dict) or not pv_map:
        return findings
    enriched: list[dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        raw_meta = item.get("finding_metadata")
        meta = dict(raw_meta) if isinstance(raw_meta, dict) else {}
        if not isinstance(item.get("patch_verification"), dict) and not isinstance(
            meta.get("patch_verification"), dict
        ):
            fid = str(item.get("id") or item.get("finding_id") or "").strip()
            candidate_id = str(item.get("candidate_id") or meta.get("candidate_id") or "").strip()
            pv_entry = pv_map.get(fid)
            if not isinstance(pv_entry, dict) and candidate_id:
                pv_entry = pv_map.get(candidate_id)
            if isinstance(pv_entry, dict):
                copy = dict(item)
                meta["patch_verification"] = pv_entry
                copy["finding_metadata"] = meta
                enriched.append(copy)
                continue
        enriched.append(item)
    return enriched
