"""Probe container script, canary sidecar server, URL lock, and ManagedLiveStack probe mixin."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import inspect
import json
import math
import time
import urllib.parse
from collections.abc import Mapping
from contextlib import suppress
from typing import TYPE_CHECKING, Any

import docker  # type: ignore[import-untyped]

from . import _ls_attr
from .models_and_helpers import (
    _ALLOWED_HTTP_METHODS,
    _MAX_BODY_PREVIEW_CHARS,
    _URI_SCHEME_RE,
    DEFAULT_BASE_SANDBOX_IMAGE,
    DEFAULT_CANARY_PORT,
    _validate_header_or_cookie_map,
    logger,
)

if TYPE_CHECKING:
    from .models_and_helpers import StackBlueprint

_PROBE_SCRIPT = r"""
import base64
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

req_data = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
base_url = str(req_data["base_url"]).rstrip("/")
base_parsed = urllib.parse.urlsplit(base_url)
expected_port = base_parsed.port or (443 if base_parsed.scheme == "https" else 80)

method = str(req_data.get("method", "GET")).upper()
raw_path = str(req_data.get("path", "/") or "/")

if any(ch in raw_path for ch in ("\r", "\n", "\x00")) or raw_path.startswith("//") or raw_path.startswith("\\"):
    print(json.dumps({
        "status_code": 0,
        "headers": {},
        "set_cookies": [],
        "body_preview": "",
        "duration_ms": 0,
        "error": "Off-origin or malformed path blocked",
    }))
    sys.exit(0)

path_head = raw_path.split("?", 1)[0].split("#", 1)[0]
if "://" in path_head or (":" in path_head.split("/", 1)[0] and not path_head.startswith("/")):
    parsed = urllib.parse.urlsplit(raw_path)
    actual_port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if (
        parsed.scheme != base_parsed.scheme
        or parsed.hostname != base_parsed.hostname
        or actual_port != expected_port
        or parsed.username is not None
        or parsed.password is not None
    ):
        print(json.dumps({
            "status_code": 0,
            "headers": {},
            "set_cookies": [],
            "body_preview": "",
            "duration_ms": 0,
            "error": f"Off-origin URL blocked: {parsed.scheme}://{parsed.netloc}",
        }))
        sys.exit(0)
    url = raw_path
else:
    if not raw_path.startswith("/"):
        raw_path = "/" + raw_path
    url = base_url + raw_path

params = req_data.get("params") or {}
if params:
    sep = "&" if "?" in url else "?"
    url = url + sep + urllib.parse.urlencode(params, doseq=True)

final_parsed = urllib.parse.urlsplit(url)
final_port = final_parsed.port or (443 if final_parsed.scheme == "https" else 80)
if (
    final_parsed.scheme != base_parsed.scheme
    or final_parsed.hostname != base_parsed.hostname
    or final_port != expected_port
    or final_parsed.username is not None
    or final_parsed.password is not None
):
    print(json.dumps({
        "status_code": 0,
        "headers": {},
        "set_cookies": [],
        "body_preview": "",
        "duration_ms": 0,
        "error": "Off-origin URL blocked after normalization",
    }))
    sys.exit(0)

headers = {str(k): str(v) for k, v in (req_data.get("headers") or {}).items()}
cookies = req_data.get("cookies") or {}
if cookies:
    ck = "; ".join(f"{k}={v}" for k, v in cookies.items())
    headers["Cookie"] = (headers["Cookie"] + "; " + ck) if headers.get("Cookie") else ck

body = req_data.get("body")
data_bytes = None
if body is not None:
    if isinstance(body, (dict, list)):
        data_bytes = json.dumps(body).encode("utf-8")
        headers.setdefault("Content-Type", "application/json")
    else:
        data_bytes = str(body).encode("utf-8")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):
        return None


timeout_s = min(max(float(req_data.get("timeout", 10.0)), 0.5), 30.0)
burst_count = max(1, min(int(req_data.get("burst_count", 1) or 1), 20))


def _do_one(barrier=None):
    opener = urllib.request.build_opener(_NoRedirectHandler())
    request = urllib.request.Request(url, data=data_bytes, headers=headers, method=method)
    if barrier is not None:
        try:
            barrier.wait()
        except Exception as exc:
            return {
                "status_code": 0,
                "headers": {},
                "set_cookies": [],
                "body_preview": "",
                "duration_ms": 0,
                "error": f"{type(exc).__name__}: {exc}",
            }
    started = time.monotonic()
    try:
        with opener.open(request, timeout=timeout_s) as resp:
            raw = resp.read(16384)
            return {
                "status_code": int(resp.status),
                "headers": {k: v for k, v in resp.headers.items()},
                "set_cookies": resp.headers.get_all("Set-Cookie") or [],
                "body_preview": raw.decode("utf-8", errors="replace")[:3500],
                "duration_ms": int((time.monotonic() - started) * 1000),
                "error": None,
            }
    except urllib.error.HTTPError as exc:
        raw = exc.read(16384) if exc.fp else b""
        return {
            "status_code": int(exc.code),
            "headers": {k: v for k, v in exc.headers.items()} if exc.headers else {},
            "set_cookies": (exc.headers.get_all("Set-Cookie") or []) if exc.headers else [],
            "body_preview": raw.decode("utf-8", errors="replace")[:3500],
            "duration_ms": int((time.monotonic() - started) * 1000),
            "error": None,
        }
    except Exception as exc:
        return {
            "status_code": 0,
            "headers": {},
            "set_cookies": [],
            "body_preview": "",
            "duration_ms": int((time.monotonic() - started) * 1000),
            "error": f"{type(exc).__name__}: {exc}",
        }


if burst_count <= 1:
    print(json.dumps(_do_one()))
else:
    import threading

    _barrier = threading.Barrier(burst_count, timeout=min(timeout_s, 5.0))
    _results = [None] * burst_count

    def _worker(idx):
        _results[idx] = _do_one(_barrier)

    _threads = [threading.Thread(target=_worker, args=(i,)) for i in range(burst_count)]
    for _t in _threads:
        _t.start()
    for _t in _threads:
        _t.join(timeout=timeout_s + 5.0)
    print(
        json.dumps(
            [
                r
                if r is not None
                else {
                    "status_code": 0,
                    "headers": {},
                    "set_cookies": [],
                    "body_preview": "",
                    "duration_ms": int(timeout_s * 1000),
                    "error": "TimeoutError: burst thread did not finish",
                }
                for r in _results
            ]
        )
    )
"""


_CANARY_SERVER_SCRIPT = r"""
import base64
import json
import os
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 8088
HITS_PATH = "/tmp/canary_hits.jsonl"
MAX_HITS = 500
_LOCK = threading.Lock()
_hit_count = 0

if os.path.exists(HITS_PATH):
    try:
        with open(HITS_PATH, "r", encoding="utf-8", errors="replace") as _fh:
            _hit_count = sum(1 for _ in _fh)
    except OSError:
        _hit_count = 0

_PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)
_GIF_1X1 = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
_SVG_1X1 = b'<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>'


def _record_hit(method, path, query, user_agent, content_length):
    global _hit_count
    entry = {
        "method": method,
        "path": path[:512],
        "query": query[:1024],
        "user_agent": user_agent[:256],
        "content_length": content_length,
        "ts": time.time(),
    }
    line = json.dumps(entry, ensure_ascii=True) + "\n"
    with _LOCK:
        if _hit_count >= MAX_HITS:
            return
        try:
            with open(HITS_PATH, "a", encoding="utf-8") as fh:
                fh.write(line)
            _hit_count += 1
        except OSError:
            pass


class _CanaryHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def _send(self, content_type, body):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-ShadowLens-Canary", "ok")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _handle(self):
        parsed = urllib.parse.urlsplit(self.path)
        raw_cl = self.headers.get("Content-Length", "0")
        try:
            content_length = max(0, int(raw_cl))
        except (TypeError, ValueError):
            content_length = 0
        if self.command in ("POST", "PUT") and content_length > 0:
            self.rfile.read(min(content_length, 4096))

        if parsed.path in ("/ping", "/health"):
            self._send("text/plain", b"SHADOWLENS_CANARY_OK")
            return

        _record_hit(
            self.command,
            parsed.path,
            parsed.query,
            self.headers.get("User-Agent", ""),
            content_length,
        )
        lower_path = parsed.path.lower()
        if lower_path.endswith(".png"):
            self._send("image/png", _PNG_1X1)
        elif lower_path.endswith(".gif"):
            self._send("image/gif", _GIF_1X1)
        elif lower_path.endswith(".svg"):
            self._send("image/svg+xml", _SVG_1X1)
        elif lower_path.endswith(".json"):
            body = json.dumps({"canary": "SHADOWLENS_CANARY_OK", "path": parsed.path}).encode("utf-8")
            self._send("application/json", body)
        else:
            body = f"SHADOWLENS_CANARY_OK:{parsed.path}".encode("utf-8", errors="replace")
            self._send("text/plain", body)

    do_GET = _handle
    do_HEAD = _handle
    do_POST = _handle
    do_PUT = _handle


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), _CanaryHandler)
    server.daemon_threads = True
    server.serve_forever()
"""


def _validate_and_lock_probe_url(base_url: str, raw_path: str) -> tuple[str | None, str | None]:
    """Validate and lock a probe path strictly to ``base_url`` (``http://app:<port>``).

    Returns ``(locked_path_or_url, error_message)``.
    """
    if not isinstance(raw_path, str):
        return (None, 'Invalid probe path type')
    cleaned = raw_path.strip() or '/'
    if any(ch in cleaned for ch in ('\r', '\n', '\x00')) or any(ch.isspace() for ch in cleaned):
        return (None, 'Malformed probe path containing whitespace or control characters')
    if cleaned.startswith('//') or cleaned.startswith('\\'):
        return (None, f'Off-origin protocol-relative URL blocked: {cleaned}')
    base_parsed = _ls_attr('urllib', urllib).parse.urlsplit(base_url.rstrip('/'))
    expected_scheme = base_parsed.scheme
    expected_host = base_parsed.hostname
    try:
        expected_port = base_parsed.port or (443 if expected_scheme == 'https' else 80)
    except ValueError:
        return (None, f'Invalid probe base URL port: {base_url}')
    path_head = cleaned.split('?', 1)[0].split('#', 1)[0]
    if _ls_attr('_URI_SCHEME_RE', _URI_SCHEME_RE).match(path_head) or '://' in path_head:
        parsed = _ls_attr('urllib', urllib).parse.urlsplit(cleaned)
        try:
            actual_port = parsed.port or (443 if parsed.scheme == 'https' else 80)
        except ValueError:
            return (None, f'Malformed probe URL port: {cleaned}')
        if parsed.scheme != expected_scheme or parsed.hostname != expected_host or actual_port != expected_port or (parsed.username is not None) or (parsed.password is not None):
            return (None, f'Off-origin URL blocked: {parsed.scheme}://{parsed.netloc or parsed.path}')
        normalized = cleaned
    else:
        if not cleaned.startswith('/'):
            cleaned = '/' + cleaned
        normalized = base_url.rstrip('/') + cleaned
    final_parsed = _ls_attr('urllib', urllib).parse.urlsplit(normalized)
    try:
        final_port = final_parsed.port or (443 if final_parsed.scheme == 'https' else 80)
    except ValueError:
        return (None, f'Malformed probe URL port after normalization: {cleaned}')
    if final_parsed.scheme != expected_scheme or final_parsed.hostname != expected_host or final_port != expected_port or (final_parsed.username is not None) or (final_parsed.password is not None):
        return (None, f'Off-origin URL blocked after normalization: {cleaned}')
    return (normalized, None)


def _probe_error_dict(error: str, *, duration_ms: int = 0) -> dict[str, Any]:
    return {
        "status_code": 0,
        "headers": {},
        "set_cookies": [],
        "body_preview": "",
        "duration_ms": duration_ms,
        "error": error,
    }


def _run_stack_coro_sync(awaitable: Any) -> Any:
    try:
        _ls_attr('asyncio', asyncio).get_running_loop()
    except RuntimeError:
        return _ls_attr('asyncio', asyncio).run(awaitable)

    async def _wrap() -> Any:
        return await awaitable
    with _ls_attr('concurrent', concurrent).futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(_ls_attr('asyncio', asyncio).run, _wrap()).result()


def _stack_probe_sync(stack: Any, method: str, path: str, *, headers: dict[str, str] | None=None, body: Any=None, timeout: float=8.0) -> dict[str, Any]:
    if hasattr(stack, '_probe_http_sync') and callable(stack._probe_http_sync):
        return dict(stack._probe_http_sync(method, path, headers=headers, body=body, timeout=timeout))
    if hasattr(stack, 'probe_http') and callable(stack.probe_http):
        res = stack.probe_http(method=method, path=path, headers=headers, body=body, timeout=timeout)
        if _ls_attr('inspect', inspect).isawaitable(res):
            res = _ls_attr('_run_stack_coro_sync', _run_stack_coro_sync)(res)
        return dict(res) if isinstance(res, Mapping) else {'status_code': 0, 'error': 'Invalid probe result'}
    return {'status_code': 0, 'error': 'Stack provides no HTTP probe method'}


class _CanaryAndProbeMixin:
    """Isolated probe-container, canary sidecar, and HTTP burst helpers for ManagedLiveStack."""

    # Host (ManagedLiveStack) state consumed by this mixin; declared for type checking only.
    _stack_id: str
    _blueprint: StackBlueprint
    _startup_timeout: float
    _containers: list[Any]
    _probe_container: Any
    _canary_container: Any
    _app_container: Any
    _runtime_notes: str

    if TYPE_CHECKING:

        @property
        def base_url(self) -> str: ...

        def _create_hardened_container(self, client: docker.DockerClient, *, role: str, image: str, command: list[str] | str, alias: str | None, mem_limit: str | None=None, pids_limit: int | None=None, nano_cpus: int | None=None, read_only: bool=True, tmpfs: dict[str, str] | None=None, environment: dict[str, str] | None=None, user: str='65534:65534', volumes: dict[str, dict[str, str]] | None=None, working_dir: str | None=None, entrypoint: list[str] | str | None=None, attach_internal_network: bool=True, network_mode: str | None=None) -> Any: ...

    def _start_probe_container(self, client: docker.DockerClient) -> Any:
        probe = self._create_hardened_container(client, role='probe', image=_ls_attr('DEFAULT_BASE_SANDBOX_IMAGE', DEFAULT_BASE_SANDBOX_IMAGE), command=['sleep', 'infinity'], alias='probe', mem_limit='256m', pids_limit=128, read_only=True, user='65534:65534', tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=64m', '/var/tmp': 'rw,nosuid,nodev,mode=1777,size=32m'})
        probe.start()
        self._probe_container = probe
        return probe

    def _start_canary_sidecar(self, client: docker.DockerClient) -> Any | None:
        canary: Any = None
        try:
            canary = self._create_hardened_container(client, role='canary', image=_ls_attr('DEFAULT_BASE_SANDBOX_IMAGE', DEFAULT_BASE_SANDBOX_IMAGE), command=['python3', '-I', '-c', _ls_attr('_CANARY_SERVER_SCRIPT', _CANARY_SERVER_SCRIPT)], alias='canary', mem_limit='64m', pids_limit=32, read_only=True, user='65534:65534', tmpfs={'/tmp': 'rw,nosuid,nodev,mode=1777,size=8m'})
            canary.start()
            deadline = _ls_attr('time', time).monotonic() + 8.0
            while _ls_attr('time', time).monotonic() < deadline:
                res = canary.exec_run(['python3', '-I', '-c', f"import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:{_ls_attr('DEFAULT_CANARY_PORT', DEFAULT_CANARY_PORT)}/ping', timeout=1).read().decode())"], user='65534:65534')
                raw_out = res.output[0] if isinstance(res.output, tuple) else res.output or b''
                if res.exit_code == 0 and b'SHADOWLENS_CANARY_OK' in (raw_out or b''):
                    self._canary_container = canary
                    return canary
                _ls_attr('time', time).sleep(0.25)
            raise RuntimeError('Canary sidecar failed readiness check on /ping')
        except Exception as exc:
            logger.warning('Failed to start canary sidecar (stack=%s); continuing without OOB canary: %s', self._stack_id, exc)
            if canary is not None:
                if canary in self._containers:
                    self._containers.remove(canary)
                with _ls_attr('suppress', suppress)(Exception):
                    canary.remove(force=True, v=True)
            self._canary_container = None
            return None

    def read_canary_hits(self, token: str | None=None) -> list[dict[str, Any]]:
        """Read recorded OOB/SSRF hits from the isolated canary sidecar via host exec."""
        if self._canary_container is None:
            return []
        res = self._canary_container.exec_run(['sh', '-c', 'cat /tmp/canary_hits.jsonl 2>/dev/null || true'], user='65534:65534', demux=True)
        if res.exit_code != 0:
            return []
        raw_out = res.output if isinstance(res.output, tuple) else (res.output, b'')
        stdout = (raw_out[0] or b'').decode('utf-8', errors='replace')
        hits: list[dict[str, Any]] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = _ls_attr('json', json).loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict):
                continue
            if token and token not in f"{entry.get('path') or ''}{entry.get('query') or ''}":
                continue
            hits.append(entry)
        return hits

    async def aread_canary_hits(self, token: str | None=None) -> list[dict[str, Any]]:
        """Async wrapper around ``read_canary_hits``."""
        hits: list[dict[str, Any]] = await _ls_attr('asyncio', asyncio).to_thread(self.read_canary_hits, token)
        return hits

    def _probe_http_sync(self, method: str, path: str, headers: dict[str, str] | None=None, params: dict[str, Any] | None=None, body: Any=None, cookies: dict[str, str] | None=None, timeout: float=10.0) -> dict[str, Any]:
        if self._probe_container is None:
            raise RuntimeError('ManagedLiveStack has not been started')
        if not _ls_attr('math', math).isfinite(timeout) or timeout <= 0:
            raise ValueError('Probe timeout must be a positive finite number')
        norm_method = str(method or 'GET').strip().upper()
        if norm_method not in _ls_attr('_ALLOWED_HTTP_METHODS', _ALLOWED_HTTP_METHODS):
            return _ls_attr('_probe_error_dict', _probe_error_dict)(f'Unsupported HTTP method: {norm_method!r}')
        locked_url, err = _ls_attr('_validate_and_lock_probe_url', _validate_and_lock_probe_url)(self.base_url, path)
        if err is not None or locked_url is None:
            return _ls_attr('_probe_error_dict', _probe_error_dict)(err or 'Off-origin URL blocked')
        safe_headers = _ls_attr('_validate_header_or_cookie_map', _validate_header_or_cookie_map)(headers, label='headers')
        safe_cookies = _ls_attr('_validate_header_or_cookie_map', _validate_header_or_cookie_map)(cookies, label='cookies')
        payload = {'base_url': self.base_url, 'method': norm_method, 'path': locked_url, 'headers': safe_headers, 'params': params or {}, 'body': body, 'cookies': safe_cookies, 'timeout': min(max(float(timeout), 0.5), 30.0)}
        b64 = _ls_attr('base64', base64).b64encode(_ls_attr('json', json).dumps(payload).encode('utf-8')).decode('ascii')
        started = _ls_attr('time', time).monotonic()
        res = self._probe_container.exec_run(['python3', '-I', '-c', _ls_attr('_PROBE_SCRIPT', _PROBE_SCRIPT), b64], user='65534:65534', demux=True)
        raw_out = res.output if isinstance(res.output, tuple) else (res.output, b'')
        stdout = (raw_out[0] or b'').decode('utf-8', errors='replace').strip()
        stderr = (raw_out[1] or b'').decode('utf-8', errors='replace').strip()
        try:
            parsed = _ls_attr('json', json).loads(stdout)
            if isinstance(parsed, dict):
                return {'status_code': int(parsed.get('status_code', 0)), 'headers': dict(parsed.get('headers') or {}), 'set_cookies': list(parsed.get('set_cookies') or []), 'body_preview': str(parsed.get('body_preview') or '')[:_ls_attr('_MAX_BODY_PREVIEW_CHARS', _MAX_BODY_PREVIEW_CHARS)], 'duration_ms': int(parsed.get('duration_ms', 0)), 'error': parsed.get('error')}
        except Exception:
            pass
        return _ls_attr('_probe_error_dict', _probe_error_dict)(f'Probe execution failed (rc={res.exit_code}): {(stderr or stdout)[:300]}', duration_ms=int((_ls_attr('time', time).monotonic() - started) * 1000))

    def _probe_http_burst_sync(self, method: str, path: str, *, concurrency: int, headers: dict[str, str] | None=None, params: dict[str, Any] | None=None, body: Any=None, cookies: dict[str, str] | None=None, timeout: float=10.0) -> list[dict[str, Any]]:
        if self._probe_container is None:
            raise RuntimeError('ManagedLiveStack has not been started')
        if not _ls_attr('math', math).isfinite(timeout) or timeout <= 0:
            raise ValueError('Probe timeout must be a positive finite number')
        count = max(1, min(int(concurrency), 20))
        norm_method = str(method or 'POST').strip().upper()
        if norm_method not in _ls_attr('_ALLOWED_HTTP_METHODS', _ALLOWED_HTTP_METHODS) or norm_method == 'DELETE':
            return [_ls_attr('_probe_error_dict', _probe_error_dict)(f'Burst refuses HTTP method: {norm_method!r}')] * count
        locked_url, err = _ls_attr('_validate_and_lock_probe_url', _validate_and_lock_probe_url)(self.base_url, path)
        if err is not None or locked_url is None:
            return [_ls_attr('_probe_error_dict', _probe_error_dict)(err or 'Off-origin URL blocked')] * count
        safe_headers = _ls_attr('_validate_header_or_cookie_map', _validate_header_or_cookie_map)(headers, label='headers')
        safe_cookies = _ls_attr('_validate_header_or_cookie_map', _validate_header_or_cookie_map)(cookies, label='cookies')
        effective_timeout = min(max(float(timeout), 0.5), 30.0)
        payload = {'base_url': self.base_url, 'method': norm_method, 'path': locked_url, 'headers': safe_headers, 'params': params or {}, 'body': body, 'cookies': safe_cookies, 'timeout': effective_timeout, 'burst_count': count}
        b64 = _ls_attr('base64', base64).b64encode(_ls_attr('json', json).dumps(payload).encode('utf-8')).decode('ascii')
        started = _ls_attr('time', time).monotonic()
        res = self._probe_container.exec_run(['python3', '-I', '-c', _ls_attr('_PROBE_SCRIPT', _PROBE_SCRIPT), b64], user='65534:65534', demux=True)
        raw_out = res.output if isinstance(res.output, tuple) else (res.output, b'')
        stdout = (raw_out[0] or b'').decode('utf-8', errors='replace').strip()
        stderr = (raw_out[1] or b'').decode('utf-8', errors='replace').strip()
        try:
            parsed = _ls_attr('json', json).loads(stdout)
            if isinstance(parsed, dict) and count == 1:
                parsed = [parsed]
            if isinstance(parsed, list):
                items: list[dict[str, Any]] = []
                for entry in parsed[:count]:
                    if isinstance(entry, dict):
                        items.append({'status_code': int(entry.get('status_code', 0)), 'headers': dict(entry.get('headers') or {}), 'set_cookies': list(entry.get('set_cookies') or []), 'body_preview': str(entry.get('body_preview') or '')[:_ls_attr('_MAX_BODY_PREVIEW_CHARS', _MAX_BODY_PREVIEW_CHARS)], 'duration_ms': int(entry.get('duration_ms', 0)), 'error': entry.get('error')})
                if len(items) == count:
                    return items
        except Exception:
            pass
        return [_ls_attr('_probe_error_dict', _probe_error_dict)(f'Burst probe execution failed (rc={res.exit_code}): {(stderr or stdout)[:300]}', duration_ms=int((_ls_attr('time', time).monotonic() - started) * 1000))] * count

    def _wait_app_ready_sync(self) -> None:
        health_paths = list(self._blueprint.health_paths or ['/'])
        deadline = _ls_attr('time', time).monotonic() + self._startup_timeout
        last_resp: dict[str, Any] = {}
        grace_404_cycles = 0
        while _ls_attr('time', time).monotonic() < deadline:
            if self._app_container is not None:
                with _ls_attr('suppress', suppress)(Exception):
                    self._app_container.reload()
                status = str(getattr(self._app_container, 'status', '') or '').lower()
                if status in {'exited', 'dead'}:
                    logs = ''
                    with _ls_attr('suppress', suppress)(Exception):
                        logs = self._app_container.logs(tail=40).decode('utf-8', errors='replace')
                    raise RuntimeError(f'App container exited prematurely (status={status}):\n{logs}')
            saw_404 = False
            for path in health_paths:
                last_resp = self._probe_http_sync('GET', path, timeout=3.0)
                code = int(last_resp.get('status_code', 0))
                if code > 0 and code != 404:
                    return
                if code == 404:
                    saw_404 = True
            if saw_404:
                grace_404_cycles += 1
                if grace_404_cycles >= 3:
                    warning = 'Warning: all health paths returned HTTP 404'
                    if warning not in self._runtime_notes:
                        self._runtime_notes = f'{self._runtime_notes} {warning}'.strip()
                    return
            _ls_attr('time', time).sleep(0.75)
        logs = ''
        if self._app_container is not None:
            with _ls_attr('suppress', suppress)(Exception):
                logs = self._app_container.logs(tail=40).decode('utf-8', errors='replace')
        raise RuntimeError(f'App failed readiness probe on {health_paths}: last={last_resp}\nlogs:\n{logs}')

    async def probe_http(self, method: str, path: str, headers: dict[str, str] | None=None, params: dict[str, Any] | None=None, body: Any=None, cookies: dict[str, str] | None=None, timeout: float=10.0) -> dict[str, Any]:
        """Send a locked same-origin HTTP request to ``http://app:<app_port>`` via the probe container."""
        if not _ls_attr('math', math).isfinite(timeout) or timeout <= 0:
            raise ValueError('Probe timeout must be a positive finite number')
        norm_method = str(method or 'GET').strip().upper()
        if norm_method not in _ls_attr('_ALLOWED_HTTP_METHODS', _ALLOWED_HTTP_METHODS):
            return _ls_attr('_probe_error_dict', _probe_error_dict)(f'Unsupported HTTP method: {norm_method!r}')
        _, err = _ls_attr('_validate_and_lock_probe_url', _validate_and_lock_probe_url)(self.base_url, path)
        if err is not None:
            return _ls_attr('_probe_error_dict', _probe_error_dict)(err)
        effective_timeout = min(max(float(timeout), 0.5), 30.0)
        try:
            result: dict[str, Any] = await _ls_attr('asyncio', asyncio).wait_for(_ls_attr('asyncio', asyncio).to_thread(self._probe_http_sync, norm_method, path, headers, params, body, cookies, effective_timeout), timeout=effective_timeout + 5.0)
            return result
        except TimeoutError:
            return _ls_attr('_probe_error_dict', _probe_error_dict)(f'Probe timed out after {effective_timeout:.1f}s', duration_ms=int(effective_timeout * 1000))

    async def probe_http_burst(self, method: str, path: str, *, concurrency: int=5, headers: dict[str, str] | None=None, params: dict[str, Any] | None=None, body: Any=None, cookies: dict[str, str] | None=None, timeout: float=10.0) -> list[dict[str, Any]]:
        """Fire barrier-synchronized concurrent HTTP requests inside the probe container."""
        if not _ls_attr('math', math).isfinite(timeout) or timeout <= 0:
            raise ValueError('Probe timeout must be a positive finite number')
        count = max(1, min(int(concurrency), 20))
        norm_method = str(method or 'POST').strip().upper()
        if norm_method not in _ls_attr('_ALLOWED_HTTP_METHODS', _ALLOWED_HTTP_METHODS) or norm_method == 'DELETE':
            return [_ls_attr('_probe_error_dict', _probe_error_dict)(f'Burst refuses HTTP method: {norm_method!r}')] * count
        _, err = _ls_attr('_validate_and_lock_probe_url', _validate_and_lock_probe_url)(self.base_url, path)
        if err is not None:
            return [_ls_attr('_probe_error_dict', _probe_error_dict)(err)] * count
        effective_timeout = min(max(float(timeout), 0.5), 30.0)
        try:
            results: list[dict[str, Any]] = await _ls_attr('asyncio', asyncio).wait_for(_ls_attr('asyncio', asyncio).to_thread(self._probe_http_burst_sync, norm_method, path, concurrency=count, headers=headers, params=params, body=body, cookies=cookies, timeout=effective_timeout), timeout=effective_timeout + 10.0)
            return results
        except TimeoutError:
            return [_ls_attr('_probe_error_dict', _probe_error_dict)(f'Burst probe timed out after {effective_timeout:.1f}s', duration_ms=int(effective_timeout * 1000))] * count
