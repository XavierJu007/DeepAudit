"""Wave 11 deterministic fuzz & state-machine suite for blind_repro and live_authz/seed_pkg.

Covers:
- Same-origin URL locking, mocked ExternalStagingHttpTransport (DNS pinning, header/cookie
  control-char rejection, byte caps, zero real network), and burst executor guards.
- Curl / raw-HTTP deterministic step parsing across valid & malformed inputs.
- Multi-step chain state cookie/header/CSRF propagation, template substitution, and ad-hoc
  unauth vs unauth-step login transitions (including composite chain end-to-end).
- Session runner role harvesting, tool-call parsing, JWT forge guard, and blind attempt loop.
- Transcript/payload secret scrubbing, source-leak stripping, and ReDoS latency bounds.
- Malformed SQL/JS/TS/Python seed parsers, workspace discovery confinement, Spring YAML/
  properties configs, Java session header scanning, HTTP auth parsers, and fake-container
  DB account/session seeding guards.
"""

from __future__ import annotations

import base64
import json
import random
import socket
import string
import tempfile
import time
import urllib.parse
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from app.services.audit_engine.blind_repro.chain_runner import (
    _parse_deterministic_step_request,
    _scrub_chain_evidence,
    run_composite_chain_live_verification,
)
from app.services.audit_engine.blind_repro.config_and_redaction import (
    _MAX_BODY_PREVIEW_CHARS,
    _MAX_BURST_CONCURRENCY,
    _MAX_RESPONSE_BYTES,
    _redact_body_text,
    _redact_cookie_string,
    _redact_mapping,
    _redact_text_secrets,
    build_blind_finding_brief,
    redact_blind_repro_payload,
    redact_transcript_entry,
    sanitize_live_verification_for_response,
)
from app.services.audit_engine.blind_repro.session_runner import (
    _apply_session_to_request,
    _extract_action_from_llm_turn,
    _handle_blind_jwt_forge_tool,
    _harvest_session_from_step,
    _parse_login_request_identity,
    _run_single_blind_attempt,
)
from app.services.audit_engine.blind_repro.transports import (
    ExternalStagingHttpTransport,
    _ChainStateTransport,
    _extract_json_dot_path,
    _extract_runtime_state,
    _lock_same_origin_url,
    _merge_chain_state_into_request,
    _substitute_chain_state,
    execute_blind_http_burst,
)
from app.services.audit_engine.live_authz.redaction_and_jar import MultiRoleSessionJar
from app.services.audit_engine.live_authz.seed_pkg.constants import (
    _DEFAULT_LOGIN_PATHS,
    _DEFAULT_REGISTER_PATHS,
    _LOGIN_ROUTE_TOKENS,
    _REGISTER_ROUTE_TOKENS,
    _SEED_MAX_DEPTH,
    _SEED_MAX_FILES,
    _SQL_SESSION_HEADER_NAME_RE,
    _UNSAFE_SPRING_LOC_RE,
)
from app.services.audit_engine.live_authz.seed_pkg.db_accounts import (
    _detect_hash_encoder,
    _exec_mysql_sql_b64,
    _find_managed_db_container,
    _seed_generic_sql_accounts,
    _seed_ruoyi_mysql_accounts,
)
from app.services.audit_engine.live_authz.seed_pkg.db_sessions import (
    _format_sql_user_fk_literal,
    _seed_generic_sql_sessions,
)
from app.services.audit_engine.live_authz.seed_pkg.http_auth import (
    _attempt_http_register,
    _build_login_payload_candidates,
    _extract_auth_paths,
    _extract_login_credentials,
    _parse_set_cookies,
)
from app.services.audit_engine.live_authz.seed_pkg.seed_discovery import (
    _discover_seed_accounts,
    _parse_py_seed_accounts,
)
from app.services.audit_engine.live_authz.seed_pkg.seed_parsers import (
    _clean_plaintext_password,
    _extract_first_js_call_arg,
    _looks_like_password_hash,
    _parse_js_seed_accounts,
    _parse_sql_seed_accounts,
    _resolve_js_literal_expr,
    _split_js_fallback_branches,
    _split_sql_values_tuples,
    _strip_balanced_outer_parens,
    _strip_js_line_comment,
    _strip_sql_comments,
    _unescape_js_literal,
)
from app.services.audit_engine.live_authz.seed_pkg.spring_config import (
    _collect_bounded_spring_configs,
    _parse_spring_config_session_and_locations,
    _scan_java_session_header,
    _split_data_locations,
    _strip_yaml_comment_and_quotes,
)

SEED = 20270102
_ALPHANUM = string.ascii_letters + string.digits


def _rand_token(rng: random.Random, min_len: int = 12, max_len: int = 28) -> str:
    length = rng.randint(min_len, max_len)
    return "".join(rng.choices(_ALPHANUM, k=length))


def _effective_port(parsed: urllib.parse.SplitResult) -> int:
    if parsed.port is not None:
        return parsed.port
    return 443 if parsed.scheme.lower() == "https" else 80


def _ok_resp(
    status: int = 200,
    *,
    headers: dict[str, Any] | None = None,
    set_cookies: list[str] | None = None,
    body: str = '{"ok": true}',
    duration_ms: int = 5,
    error: str | None = None,
) -> dict[str, Any]:
    return {
        "status_code": status,
        "headers": dict(headers or {}),
        "set_cookies": list(set_cookies or []),
        "body_preview": body,
        "duration_ms": duration_ms,
        "error": error,
    }


class _ScriptedLLM:
    def __init__(self, turns: list[dict[str, Any]]) -> None:
        self._turns = list(turns)
        self.calls: list[dict[str, Any]] = []

    async def chat_completion(
        self,
        *,
        messages: list[dict[str, Any]],
        temperature: float = 0.0,
        max_tokens: int = 1024,
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        del temperature, max_tokens
        self.calls.append({"messages": list(messages), "tools": tools})
        if not self._turns:
            return {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "report_incomplete",
                        "evidence_summary": "No scripted turns remaining",
                    }
                )
            }
        return self._turns.pop(0)


class _FakeDbContainer:
    def __init__(
        self,
        handler: Any,
        *,
        role: str = "mysql",
        managed: bool = True,
    ) -> None:
        self._handler = handler
        self.commands: list[tuple[list[str], dict[str, str], str]] = []
        self.attrs = {
            "Config": {
                "Labels": {
                    "shadowlens.managed": "true" if managed else "false",
                    "shadowlens.role": role,
                }
            }
        }

    def exec_run(
        self,
        cmd: list[str],
        *,
        environment: dict[str, str],
        demux: bool = True,
    ) -> SimpleNamespace:
        del demux
        sql = base64.b64decode(environment["SL_SQL_B64"]).decode("utf-8")
        self.commands.append((cmd, dict(environment), sql))
        rc, out, err = self._handler(sql, environment)
        return SimpleNamespace(
            exit_code=rc,
            output=(out.encode("utf-8"), err.encode("utf-8")),
        )


# ===========================================================================
# 1. blind_repro/transports.py — URL locking, mocked ExternalStaging, burst
# ===========================================================================


def test_fuzz_lock_same_origin_url_rejects_pivots_and_malformed() -> None:
    rng = random.Random(SEED)
    bases = (
        "https://app.example.test",
        "https://app.example.test:443",
        "http://service.example.test:8080",
        "http://127.0.0.1:18080",
        "https://[::1]:8443",
    )
    evil_hosts = (
        "evil.example",
        "app.example.test.evil.example",
        "169.254.169.254",
        "[::1]",
        "localhost",
    )
    bad_schemes = ("javascript", "data", "file", "ftp", "gopher", "dict", "ldap")

    # Malformed base URLs are always rejected.
    for bad_base in ("", "ftp://example.com", "not-a-url", "://missing-scheme"):
        locked, err = _lock_same_origin_url(bad_base, "/api/health")
        assert locked is None and err

    for _ in range(250):
        base = rng.choice(bases)
        bp = urllib.parse.urlsplit(base)
        expected = (bp.scheme.lower(), (bp.hostname or "").lower(), _effective_port(bp))
        category = rng.choice(("cross_host", "userinfo", "scheme", "ctrl", "proto_rel", "port"))
        if category == "cross_host":
            target = f"{bp.scheme}://{rng.choice(evil_hosts)}/api/{_rand_token(rng, 4, 8)}"
        elif category == "userinfo":
            sep = rng.choice(("@", "\\@"))
            target = f"{bp.scheme}://{bp.hostname}{sep}{rng.choice(evil_hosts)}/api"
        elif category == "scheme":
            target = f"{rng.choice(bad_schemes)}:{_rand_token(rng, 4, 10)}"
        elif category == "ctrl":
            ch = rng.choice(("\r", "\n", "\x00"))
            target = f"/api/{_rand_token(rng, 3, 6)}{ch}X-Injected: 1"
        elif category == "proto_rel":
            prefix = rng.choice(("//", "\\\\", "\\"))
            target = f"{prefix}{rng.choice(evil_hosts)}/steal"
        else:
            bad_port = rng.choice(("abc", "99999", "8080x", str(rng.randint(60000, 65500))))
            alt_scheme = "http" if bp.scheme == "https" else "https"
            target = rng.choice(
                (
                    f"{bp.scheme}://{bp.netloc.split(':')[0]}:{bad_port}/api",
                    f"{alt_scheme}://{bp.netloc}/api",
                )
            )
            if bp.hostname == "::1":
                target = f"{bp.scheme}://[::1]:{bad_port}/api"
        locked, err = _lock_same_origin_url(base, target)
        assert locked is None, f"expected block for base={base!r} target={target!r}, got {locked!r}"
        assert err

    # Valid same-origin paths and URLs always preserve origin invariants.
    for _ in range(150):
        base = rng.choice(bases)
        bp = urllib.parse.urlsplit(base)
        expected = (bp.scheme.lower(), (bp.hostname or "").lower(), _effective_port(bp))
        seg = _rand_token(rng, 3, 10)
        q = f"?k={_rand_token(rng, 3, 8)}" if rng.random() < 0.5 else ""
        variant = rng.choice(
            (
                f"/api/{seg}{q}",
                f"api/{seg}{q}",
                f"{base}/api/{seg}{q}",
            )
        )
        locked, err = _lock_same_origin_url(base, variant)
        assert err is None and locked is not None
        fp = urllib.parse.urlsplit(locked)
        assert (fp.scheme.lower(), (fp.hostname or "").lower(), _effective_port(fp)) == expected
        assert fp.username is None and fp.password is None and "@" not in fp.netloc
        assert not any(c in locked for c in ("\r", "\n", "\x00"))

    # Explicit port 0 is always rejected (not treated as default port 80/443).
    for zero_base, zero_target in (
        ("http://example.com", "http://example.com:0/foo"),
        ("https://example.com", "https://example.com:0/foo"),
        ("http://example.com", "http://example.com:00/foo"),
        ("http://example.com:0", "/foo"),
        ("https://example.com:0", "/foo"),
    ):
        locked_zero, err_zero = _lock_same_origin_url(zero_base, zero_target)
        assert locked_zero is None and err_zero, (
            f"expected port-0 block for base={zero_base!r} target={zero_target!r}, got {locked_zero!r}"
        )

    # Default port equivalence (explicit :443 on https / :80 on http).
    locked_https, err_https = _lock_same_origin_url(
        "https://app.example.test", "https://app.example.test:443/v1/ok"
    )
    assert err_https is None and locked_https == "https://app.example.test:443/v1/ok"
    locked_http, err_http = _lock_same_origin_url(
        "http://app.example.test:80", "http://app.example.test/v1/ok"
    )
    assert err_http is None and locked_http == "http://app.example.test/v1/ok"


@pytest.mark.asyncio
async def test_fuzz_external_staging_transport_mocked_zero_network(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorded_requests: list[httpx.Request] = []
    client_flags: list[dict[str, Any]] = []
    huge_payload = b"A" * (_MAX_RESPONSE_BYTES * 2 + 512)

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        recorded_requests.append(request)
        if request.url.path == "/api/big":
            return httpx.Response(200, content=huge_payload, headers={"X-Size": "big"})
        return httpx.Response(
            302,
            headers=[
                ("Location", "https://evil.example/bounce"),
                ("Set-Cookie", "sid=abc123456; Path=/; HttpOnly"),
                ("Set-Cookie", "csrf=tok987654; Path=/"),
            ],
            text='{"ok": true}',
        )

    real_async_client = httpx.AsyncClient

    def _fake_async_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        client_flags.append(dict(kwargs))
        kwargs["transport"] = httpx.MockTransport(_mock_handler)
        return real_async_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _fake_async_client)

    def _public_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
        del host, kwargs
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    async with ExternalStagingHttpTransport(
        "https://staging.example.test",
        allow_private_staging=False,
        resolver=_public_resolver,
    ) as tr:
        assert client_flags[0]["follow_redirects"] is False
        assert client_flags[0]["trust_env"] is False

        # DNS pinning, SNI preservation, Host preservation, no redirect following.
        resp = await tr.probe_http(
            "POST",
            "/api/login",
            headers={"X-Custom": "v1"},
            cookies={"a": "1", "b": "2"},
            body={"user": "alice"},
        )
        assert resp["status_code"] == 302
        assert len(resp["set_cookies"]) == 2
        assert resp["error"] is None
        req = recorded_requests[-1]
        assert req.url.host == "93.184.216.34"
        assert req.headers["host"] == "staging.example.test"
        assert req.extensions.get("sni_hostname") == "staging.example.test"
        assert "a=1" in req.headers["cookie"] and "b=2" in req.headers["cookie"]

        # Response body cap strictly enforced.
        big = await tr.probe_http("GET", "/api/big")
        assert big["status_code"] == 200
        assert len(big["body_preview"]) == _MAX_BODY_PREVIEW_CHARS

        # Header / cookie control chars, bad method, bad timeout, cross-origin rejected pre-send.
        sent_before = len(recorded_requests)
        assert (await tr.probe_http("TRACE", "/api/login"))["error"]
        assert (await tr.probe_http("GET", "/api/login", timeout=float("nan")))["error"]
        assert (await tr.probe_http("GET", "/api/login", timeout=float("inf")))["error"]
        assert (await tr.probe_http("GET", "/api/login", timeout=0.0))["error"]
        assert (await tr.probe_http("GET", "/api/login", headers={"X-Bad": "a\r\nb"}))["error"]
        assert (await tr.probe_http("GET", "/api/login", headers={"X-Bad\x00": "a"}))["error"]
        assert (await tr.probe_http("GET", "/api/login", cookies={"c": "v\nInjected"}))["error"]
        assert (await tr.probe_http("GET", "https://evil.example/api"))["error"]
        assert len(recorded_requests) == sent_before

    # DNS rebinding check: second resolution returning metadata IP blocks request.
    calls = 0

    def _rebinding_resolver(host: str, port: int, **kwargs: Any) -> list[Any]:
        nonlocal calls
        del host, kwargs
        calls += 1
        ip = "93.184.216.34" if calls == 1 else "169.254.169.254"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    async with ExternalStagingHttpTransport(
        "https://rebind.example.test",
        allow_private_staging=False,
        resolver=_rebinding_resolver,
    ) as tr_rebind:
        blocked = await tr_rebind.probe_http("GET", "/api/secret")
        assert blocked["status_code"] == 0
        assert "policy blocked" in (blocked["error"] or "").lower()


@pytest.mark.asyncio
async def test_fuzz_execute_blind_http_burst_guards_and_aggregation() -> None:
    rng = random.Random(SEED + 1)
    hit_count = 0
    secret = f"tok_{_rand_token(rng, 16, 20)}"

    class _FakeBurstTransport:
        base_url = "http://127.0.0.1:18080"

        async def probe_http(self, **kwargs: Any) -> dict[str, Any]:
            nonlocal hit_count
            del kwargs
            hit_count += 1
            status = rng.choice((200, 200, 409, 500, 0))
            dur = rng.randint(1, 200)
            if status == 0:
                return _ok_resp(0, body="", duration_ms=dur, error=f"err leak {secret}")
            return _ok_resp(
                status,
                headers={"Authorization": f"Bearer {secret}", "X-Seq": str(hit_count)},
                body=f'{{"code":{status},"secret":"{secret}","n":{hit_count % 3}}}',
                duration_ms=dur,
            )

    tr = _FakeBurstTransport()
    # Forbidden methods, concurrency values, cross-origin URLs, and destructive paths.
    for bad_method in ("DELETE", "TRACE", "CONNECT", "BOGUS"):
        res = await execute_blind_http_burst(tr, method=bad_method, path="/api/redeem")
        assert res["burst_count"] == 0 and res["error"]
    for bad_conc in (True, False, 0, -3, _MAX_BURST_CONCURRENCY + 1, "5", None):
        res = await execute_blind_http_burst(
            tr,
            method="POST",
            path="/api/redeem",
            concurrency=bad_conc,  # type: ignore[arg-type]
        )
        assert res["burst_count"] == 0 and res["error"]
    for bad_path in (
        "https://evil.example/api/redeem",
        "/logout",
        "/api/%6cogout",
        "/api/%256cogout",
        "/api/v1/foo%2f..%2frevoke",
        "/api/v1/sign-out/",
        "/users/reset-password",
        "/api/v1/foo/../revoke",
        "/account/deactivate",
    ):
        res = await execute_blind_http_burst(tr, method="POST", path=bad_path, concurrency=2)
        assert res["burst_count"] == 0 and res["error"], f"expected refusal for {bad_path!r}"
    assert hit_count == 0

    # Valid bursts: histogram sums match concurrency, latency stats consistent, secrets scrubbed.
    for _ in range(15):
        conc = rng.randint(1, _MAX_BURST_CONCURRENCY)
        res = await execute_blind_http_burst(
            tr,
            method=rng.choice(("GET", "POST", "PUT", "PATCH")),
            path="/api/coupons/redeem",
            concurrency=conc,
            extra_secrets=(secret,),
        )
        assert res["error"] is None
        assert res["burst_count"] == conc
        assert sum(res["status_histogram"].values()) == conc
        assert sum(res["body_hash_counts"].values()) == conc
        assert res["success_count"] + res["error_count"] <= conc
        lat = res["latency_ms"]
        assert lat["min"] <= lat["median"] <= lat["max"]
        assert lat["spread_ms"] == lat["max"] - lat["min"]
        assert len(res["samples"]) <= 3
        serialized = json.dumps(res["samples"])
        assert secret not in serialized
        assert secret[3:] not in serialized


# ===========================================================================
# 2. blind_repro/chain_runner.py — curl / raw-HTTP parser fuzz
# ===========================================================================


def test_fuzz_curl_and_raw_http_step_parser() -> None:
    rng = random.Random(SEED + 2)
    methods = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

    # Structured dict precedence & resilience against non-mapping nested fields.
    structured = _parse_deterministic_step_request(
        {"request": {"method": "patch", "url": "/api/v1/item", "headers": "bad", "params": 42}},
        {"poc_script": "GET /ignored"},
    )
    assert structured == {
        "method": "PATCH",
        "path": "/api/v1/item",
        "headers": None,
        "params": None,
        "body": None,
        "cookies": None,
    }

    # Regression tests: option args with '/' and escaped quotes in -d "..." never corrupt parsing.
    accept_hdr = _parse_deterministic_step_request(
        {"poc_script": "curl -H 'Accept: application/json' https://example.com/api/items"}, {}
    )
    assert accept_hdr == {
        "method": "GET",
        "path": "/api/items",
        "headers": {"Accept": "application/json"},
        "params": None,
        "body": None,
        "cookies": None,
    }
    slash_in_data = _parse_deterministic_step_request(
        {"poc_script": 'curl -d \'{"a":"x/y"}\' https://example.com/api/login'}, {}
    )
    assert slash_in_data == {
        "method": "POST",
        "path": "/api/login",
        "headers": None,
        "params": None,
        "body": {"a": "x/y"},
        "cookies": None,
    }
    escaped_quotes = _parse_deterministic_step_request(
        {"poc_script": r'curl -X POST -d "{\"a\":1}" https://example.com/api'}, {}
    )
    assert escaped_quotes == {
        "method": "POST",
        "path": "/api",
        "headers": None,
        "params": None,
        "body": {"a": 1},
        "cookies": None,
    }
    skipped_opt_url = _parse_deterministic_step_request(
        {"poc_script": "curl -u admin:p/w -b 'sid=/foo' --url=https://example.com/api/me"}, {}
    )
    assert skipped_opt_url is not None and skipped_opt_url["path"] == "/api/me"
    assert (
        _parse_deterministic_step_request(
            {"poc_script": "curl -X GET 'unclosed https://example.com/api"}, {}
        )
        is None
    )

    # Fuzz valid curl commands including header values with '/' and line continuations.
    for _ in range(200):
        method = rng.choice(methods)
        seg = _rand_token(rng, 3, 10)
        query = f"?q={_rand_token(rng, 2, 6)}&n={rng.randint(0, 99)}" if rng.random() < 0.5 else ""
        path = f"/api/{seg}{query}"
        url = (
            f"https://target.example.test{path}"
            if rng.random() < 0.6
            else f"http://127.0.0.1:8080{path}"
        )
        quote = rng.choice(("'", '"'))
        h_name = f"X-{_rand_token(rng, 3, 8)}"
        h_val = _rand_token(rng, 4, 12)
        flag_m = rng.choice(("-X", "--request"))
        flag_h = rng.choice(("-H", "--header"))
        include_data = rng.random() < 0.5
        parts = ["curl"]
        if rng.random() < 0.8:
            parts.append(f"{flag_m} {method}")
        parts.append(f"{flag_h} {quote}{h_name}: {h_val}{quote}")
        expected_body: Any = None
        if include_data:
            flag_d = rng.choice(("-d", "--data", "--data-raw", "--data-binary"))
            if rng.random() < 0.6:
                expected_body = {"k": _rand_token(rng, 3, 8)}
                parts.append(f"{flag_d} '{json.dumps(expected_body)}'")
            else:
                expected_body = f"a={_rand_token(rng, 3, 8)}"
                parts.append(f"{flag_d} {quote}{expected_body}{quote}")
        parts.append(url)
        sep = " \\\n  " if rng.random() < 0.25 else " "
        cmd = sep.join(parts)

        parsed = _parse_deterministic_step_request({"poc_script": cmd}, {})
        assert parsed is not None
        assert parsed["path"] == path
        assert parsed["headers"] == {h_name: h_val}
        if include_data:
            assert parsed["body"] == expected_body
        if "-X" in cmd or "--request" in cmd:
            assert parsed["method"] == method
        else:
            assert parsed["method"] == ("POST" if include_data else "GET")

    # Fuzz raw HTTP lines & garbage/malformed inputs — zero exceptions, strict output shape.
    for _ in range(150):
        kind = rng.choice(("raw_http", "garbage", "incomplete_curl"))
        if kind == "raw_http":
            m = rng.choice(methods)
            p = f"/{_rand_token(rng, 2, 12)}"
            tail = rng.choice(("", " HTTP/1.1\r\nHost: x\r\n\r\n", " HTTP/2\n"))
            text = f"{m.lower() if rng.random() < 0.3 else m} {p}{tail}"
            out = _parse_deterministic_step_request({"poc_script": text}, {})
            assert out is not None and out["method"] == m and out["path"] == p
        elif kind == "incomplete_curl":
            out = _parse_deterministic_step_request(
                {"poc_script": f"curl -X POST -H 'X-A: 1' -d '{_rand_token(rng, 3, 8)}'"}, {}
            )
            assert out is None
        else:
            alphabet = string.printable + "中文\x00'\"\\/-:"
            noise = "".join(rng.choices(alphabet, k=rng.randint(0, 120)))
            out = _parse_deterministic_step_request({"poc_script": noise}, {"poc_code": noise})
            assert out is None or (isinstance(out, dict) and "method" in out and "path" in out)


# ===========================================================================
# 3. Chain state extraction, substitution, merging & multi-step transitions
# ===========================================================================


def test_fuzz_runtime_state_extraction_and_template_substitution() -> None:
    rng = random.Random(SEED + 3)

    # _extract_json_dot_path handles nested dicts, ASCII list indices, OOB, negatives, empty parts.
    payload = {"data": {"items": [{"id": 101, "name": "alpha"}, {"id": 202, "flag": True}]}}
    assert _extract_json_dot_path(payload, "data.items.0.id") == 101
    assert _extract_json_dot_path(payload, "data.items.1.name") is None
    assert _extract_json_dot_path(payload, "data.items.99.id") is None
    assert _extract_json_dot_path(payload, "data.items.-1.id") is None
    assert _extract_json_dot_path(payload, "data..items.0.id") is None
    assert _extract_json_dot_path(payload, "") is None
    assert _extract_json_dot_path([1, 2], "²") is None
    assert _extract_json_dot_path([1, 2], "٣") is None

    # Fuzz _extract_runtime_state with nested JSON, headers, set_cookies, and bad regexes.
    bad_regexes = ("[unclosed", "(?P<bad", "*invalid", "a{9,1}")
    for _ in range(100):
        sid = _rand_token(rng, 10, 20)
        csrf = _rand_token(rng, 10, 20)
        tok = _rand_token(rng, 14, 24)
        oid = str(rng.randint(1, 99999))
        use_hdr_sc = rng.random() < 0.4
        headers: dict[str, Any] = {
            "X-CSRF-Token": csrf,
            "Authorization": f"Bearer {tok}",
        }
        set_cookies: list[str] = []
        if use_hdr_sc:
            headers["Set-Cookie"] = [f"sid={sid}; Path=/; HttpOnly", "empty=; Path=/"]
        else:
            set_cookies = [f"sid={sid}; Path=/; HttpOnly", "malformed_no_eq"]
        body_obj = {
            "data": {"order_id": oid, "enabled": True},
            "meta": {"trace": f"tr_{oid}"},
        }
        cookies, ext_headers, values, secrets_found = _extract_runtime_state(
            _ok_resp(200, headers=headers, set_cookies=set_cookies, body=json.dumps(body_obj)),
            extract_spec={"trace_id": "meta.trace", "bool_skip": "data.enabled", "miss": "a.b.c"},
            extract_regex={"bad": rng.choice(bad_regexes), "tr_re": r"(tr_\d+)"},
        )
        assert cookies == {"sid": sid}
        assert ext_headers["X-CSRF-Token"] == csrf
        assert ext_headers["Authorization"] == f"Bearer {tok}"
        assert values["order_id"] == oid
        assert values["data.order_id"] == oid
        assert values["trace_id"] == f"tr_{oid}"
        assert values["tr_re"] == f"tr_{oid}"
        assert "bool_skip" not in values and "miss" not in values and "bad" not in values
        assert sid in secrets_found and csrf in secrets_found and tok in secrets_found

    # Expired/deleted cookies and cookie attribute names are ignored in _extract_runtime_state.
    exp_cookies, exp_headers, exp_values, exp_secrets = _extract_runtime_state(
        _ok_resp(
            200,
            set_cookies=[
                "sid=deleted; Max-Age=0; Path=/",
                "old=abc123456; Max-Age=-1; Path=/",
                "zero2=xyz987654; Max-Age=00; Path=/",
                "gone=deleted; Path=/",
                'qdel="deleted"; Path=/',
                "Path=/; HttpOnly",
                "Secure=1; SameSite=Lax",
                "csrf_bad=deleted; Path=/",
                "live=valid_cookie_999; Max-Age=3600; Path=/; HttpOnly",
            ],
        )
    )
    assert exp_cookies == {"live": "valid_cookie_999"}
    assert exp_headers == {}
    assert exp_values == {"live": "valid_cookie_999"}
    assert exp_secrets == ["valid_cookie_999"]

    # Single-pass substitution prevents recursive template expansion bombs.
    vals = {"a": "{{b}}", "b": "{{a}}", "id": "42"}
    assert _substitute_chain_state("{{a}}/{{b}}/{{id}}/{{missing}}", vals) == (
        "{{b}}/{{a}}/42/{{missing}}"
    )
    assert _substitute_chain_state({"x": ["{{id}}", 7]}, vals) == {"x": ["42", 7]}

    # _merge_chain_state_into_request: include_auth=False strips auth state; case-insensitive override.
    chain_state = {
        "cookies": {"sid": "minted_sid"},
        "headers": {"Authorization": "Bearer minted_tok", "X-CSRF-Token": "minted_csrf"},
        "values": {"order_id": "77"},
    }
    p_noauth, h_noauth, _, b_noauth, c_noauth = _merge_chain_state_into_request(
        chain_state,
        path="/orders/{{order_id}}",
        headers=None,
        params=None,
        body={"id": "{{order_id}}"},
        cookies=None,
        include_auth=False,
    )
    assert p_noauth == "/orders/77"
    assert b_noauth == {"id": "77"}
    assert h_noauth is None and c_noauth is None

    _, h_auth, _, _, c_auth = _merge_chain_state_into_request(
        chain_state,
        path="/orders/{{order_id}}",
        headers={"authorization": "Bearer override_tok"},
        params=None,
        body=None,
        cookies={"sid": "override_sid"},
        include_auth=True,
    )
    assert h_auth == {"X-CSRF-Token": "minted_csrf", "authorization": "Bearer override_tok"}
    assert c_auth == {"sid": "override_sid"}


@pytest.mark.asyncio
async def test_chain_state_multi_step_auth_and_unauth_transitions_matrix() -> None:
    rng = random.Random(SEED + 4)

    # Randomized state-machine fuzzing across 60 multi-step traces on _ChainStateTransport.
    for trace_idx in range(60):
        chain_state: dict[str, Any] = {"cookies": {}, "headers": {}, "values": {}}
        extra_secrets: list[str] = []
        seen_calls: list[dict[str, Any]] = []
        minted_cookie = f"mint_c_{trace_idx}_{_rand_token(rng, 8, 12)}"
        minted_csrf = f"mint_x_{trace_idx}_{_rand_token(rng, 8, 12)}"
        minted_bearer = f"mint_b_{trace_idx}_{_rand_token(rng, 8, 12)}"

        class _StateInner:
            base_url = "http://127.0.0.1:18080"

            def __init__(
                self,
                calls: list[dict[str, Any]],
                cookie_val: str,
                csrf_val: str,
                bearer_val: str,
            ) -> None:
                self._calls = calls
                self._cookie_val = cookie_val
                self._csrf_val = csrf_val
                self._bearer_val = bearer_val

            async def probe_http(self, **kwargs: Any) -> dict[str, Any]:
                self._calls.append(dict(kwargs))
                path = kwargs["path"]
                if path == "/login":
                    return _ok_resp(
                        200,
                        headers={"X-CSRF-Token": self._csrf_val},
                        set_cookies=[f"sid={self._cookie_val}; Path=/; HttpOnly"],
                        body=json.dumps({"access_token": self._bearer_val}),
                    )
                if path == "/public-decoy":
                    return _ok_resp(
                        200,
                        headers={"X-CSRF-Token": "decoy_csrf_should_not_clobber"},
                        set_cookies=["sid=decoy_sid_should_not_clobber; Path=/"],
                        body='{"access_token":"decoy_tok_should_not_clobber"}',
                    )
                return _ok_resp(200, body='{"ok": true}')

        inner = _StateInner(seen_calls, minted_cookie, minted_csrf, minted_bearer)

        # Phase 1: unauth step login mints session even with effective_role="unauth" or None.
        eff_login = rng.choice(("unauth", None))
        has_sessions = rng.choice((True, False))
        p_login = _ChainStateTransport(
            inner,
            chain_state,
            extra_secrets,
            allow_chain_auth=False,
            step_role="unauth",
            has_sessions=has_sessions,
        )
        await p_login.probe_http_with_role("POST", "/login", effective_role=eff_login)
        assert seen_calls[-1]["headers"] is None and seen_calls[-1]["cookies"] is None
        assert chain_state["cookies"]["sid"] == minted_cookie
        assert chain_state["headers"]["X-CSRF-Token"] == minted_csrf
        assert chain_state["headers"]["Authorization"] == f"Bearer {minted_bearer}"
        assert minted_cookie in extra_secrets and minted_bearer in extra_secrets

        # Phase 2: ad-hoc unauth & cross-role decoy probes inside auth step never clobber
        # chain_state["cookies"] or chain_state["headers"].
        p_auth = _ChainStateTransport(
            inner,
            chain_state,
            extra_secrets,
            allow_chain_auth=True,
            step_role="user_a",
            has_sessions=has_sessions,
        )
        for _ in range(rng.randint(1, 4)):
            probe_role = rng.choice(("unauth", "user_a", "user_b"))
            if probe_role == "user_b" and not has_sessions:
                probe_role = "unauth"
            target = "/public-decoy" if probe_role != "user_a" else "/api/me"
            await p_auth.probe_http_with_role("GET", target, effective_role=probe_role)
            if probe_role == "unauth" or (probe_role == "user_b" and has_sessions):
                assert seen_calls[-1]["cookies"] is None
                assert seen_calls[-1]["headers"] is None
                assert chain_state["cookies"]["sid"] == minted_cookie
                assert chain_state["headers"]["X-CSRF-Token"] == minted_csrf
                assert chain_state["headers"]["Authorization"] == f"Bearer {minted_bearer}"
                assert chain_state["values"]["sid"] == minted_cookie
                assert chain_state["values"]["csrf_token"] == minted_csrf
                assert chain_state["values"]["token"] == minted_bearer
                assert chain_state["values"]["access_token"] == minted_bearer
            else:
                assert seen_calls[-1]["cookies"] == {"sid": minted_cookie}
                assert seen_calls[-1]["headers"]["X-CSRF-Token"] == minted_csrf
                assert seen_calls[-1]["headers"]["Authorization"] == f"Bearer {minted_bearer}"

        # Phase 3: cross-role probe inside an unauth step must not clobber either.
        if has_sessions:
            fresh_state: dict[str, Any] = {"cookies": {}, "headers": {}, "values": {}}
            p_unauth_cross = _ChainStateTransport(
                inner,
                fresh_state,
                [],
                allow_chain_auth=False,
                step_role="unauth",
                has_sessions=True,
            )
            await p_unauth_cross.probe_http_with_role(
                "GET", "/public-decoy", effective_role="user_b"
            )
            assert fresh_state["cookies"] == {} and fresh_state["headers"] == {}
            assert fresh_state["values"] == {}

    # Non-auth values can still be extracted during update_auth=False without clobbering auth keys.
    decoy_state: dict[str, Any] = {
        "cookies": {"sid": "real_sid_1234", "custom_ck": "real_ck_1234"},
        "headers": {"Authorization": "Bearer real_tok_1234", "X-CSRF-Token": "real_csrf_1234"},
        "values": {
            "sid": "real_sid_1234",
            "custom_ck": "real_ck_1234",
            "token": "real_tok_1234",
            "access_token": "real_tok_1234",
            "auth_token": "real_tok_1234",
            "csrf_token": "real_csrf_1234",
        },
    }
    decoy_secrets: list[str] = []

    class _DecoyValueInner:
        base_url = "http://127.0.0.1:18080"

        async def probe_http(self, **kwargs: Any) -> dict[str, Any]:
            del kwargs
            return _ok_resp(
                200,
                headers={"X-CSRF-Token": "decoy_csrf_9999", "X-Access-Token": "decoy_xat_9999"},
                set_cookies=["sid=decoy_sid_9999; Path=/", "custom_ck=decoy_ck_9999; Path=/"],
                body=json.dumps(
                    {
                        "data": {
                            "access_token": "decoy_tok_9999",
                            "csrf_token": "decoy_csrf_9999",
                            "order_id": "ord-42",
                        }
                    }
                ),
            )

    p_decoy = _ChainStateTransport(
        _DecoyValueInner(),
        decoy_state,
        decoy_secrets,
        allow_chain_auth=True,
        step_role="user_a",
        has_sessions=True,
    )
    await p_decoy.probe_http_with_role("GET", "/decoy", effective_role="unauth")
    assert decoy_state["values"]["sid"] == "real_sid_1234"
    assert decoy_state["values"]["custom_ck"] == "real_ck_1234"
    assert decoy_state["values"]["token"] == "real_tok_1234"
    assert decoy_state["values"]["access_token"] == "real_tok_1234"
    assert decoy_state["values"]["auth_token"] == "real_tok_1234"
    assert decoy_state["values"]["csrf_token"] == "real_csrf_1234"
    assert "x_access_token" not in decoy_state["values"]
    assert "data.access_token" not in decoy_state["values"]
    assert "data.csrf_token" not in decoy_state["values"]
    assert decoy_state["values"]["order_id"] == "ord-42"
    assert "decoy_tok_9999" in decoy_secrets and "decoy_sid_9999" in decoy_secrets

    # End-to-end composite chain verification (zero real sockets) + secret scrubbing + immutability.
    recorded: list[dict[str, Any]] = []
    login_sid = f"sid_mint_{_rand_token(rng, 10, 14)}"
    login_tok = f"tok_mint_{_rand_token(rng, 12, 16)}"
    login_csrf = f"csrf_mint_{_rand_token(rng, 10, 14)}"
    user_b_tok = f"tok_userb_{_rand_token(rng, 12, 16)}"

    class _ChainFakeTransport:
        base_url = "http://127.0.0.1:18080"

        async def probe_http(self, **kwargs: Any) -> dict[str, Any]:
            recorded.append(dict(kwargs))
            path = kwargs["path"]
            hdrs = kwargs.get("headers") or {}
            cks = kwargs.get("cookies") or {}
            if path == "/api/login":
                return _ok_resp(
                    200,
                    headers={
                        "Authorization": f"Bearer {login_tok}",
                        "X-CSRF-Token": login_csrf,
                    },
                    set_cookies=[f"sid={login_sid}; Path=/; HttpOnly"],
                    body='{"ok": true}',
                )
            if path == "/api/public":
                return _ok_resp(
                    200,
                    headers={"X-CSRF-Token": "decoy_csrf_9999"},
                    set_cookies=["sid=decoy_sid_9999; Path=/"],
                    body='{"public": true}',
                )
            if path == "/api/me":
                if (
                    cks.get("sid") == login_sid
                    and hdrs.get("Authorization") == f"Bearer {login_tok}"
                    and hdrs.get("X-CSRF-Token") == login_csrf
                ):
                    return _ok_resp(200, body='{"marker":"CHAIN_ME_OK"}')
                return _ok_resp(401, body='{"error":"unauth"}')
            if path == "/api/b-only":
                if hdrs.get("Authorization") == f"Bearer {user_b_tok}" and "sid" not in cks:
                    return _ok_resp(200, body='{"marker":"ROLE_SWITCH_OK"}')
                return _ok_resp(403, body='{"error":"wrong_role"}')
            return _ok_resp(404, body='{"error":"not_found"}')

    jar = MultiRoleSessionJar()
    jar.set_session("user_a", headers={"Authorization": "Bearer static_user_a_9999"})
    jar.set_session("user_b", headers={"Authorization": f"Bearer {user_b_tok}"})
    findings = {
        "f1": {"finding_id": "f1", "poc_script": "POST /api/login"},
        "f2": {"finding_id": "f2", "poc_script": "GET /api/me"},
        "f3": {"finding_id": "f3", "poc_script": "GET /api/b-only"},
    }
    chain = {
        "chain_id": "w11-composite",
        "steps": [
            {"step": 1, "finding_id": "f1", "role": "unauth"},
            {"step": 2, "finding_id": "f2"},
            {"step": 3, "finding_id": "f3", "role": "user_b"},
        ],
    }
    chain_snapshot = json.dumps(chain, sort_keys=True)
    llm = _ScriptedLLM(
        [
            {
                "content": json.dumps(
                    {"action": "http", "method": "POST", "path": "/api/login", "role": "unauth"}
                )
            },
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "live_reproduced",
                        "evidence_summary": f"Login minted token {login_tok}",
                    }
                )
            },
            {
                "content": json.dumps(
                    {"action": "http", "method": "GET", "path": "/api/public", "role": "unauth"}
                )
            },
            {"content": json.dumps({"action": "http", "method": "GET", "path": "/api/me"})},
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "live_reproduced",
                        "evidence_summary": "Verified CHAIN_ME_OK on /api/me",
                    }
                )
            },
            {"content": json.dumps({"action": "http", "method": "GET", "path": "/api/b-only"})},
            {
                "content": json.dumps(
                    {
                        "action": "verdict",
                        "verdict": "live_reproduced",
                        "evidence_summary": "Verified ROLE_SWITCH_OK after switching to user_b",
                    }
                )
            },
        ]
    )

    res = await run_composite_chain_live_verification(
        chain, findings, _ChainFakeTransport(), sessions=jar, llm_service=llm
    )
    assert json.dumps(chain, sort_keys=True) == chain_snapshot
    assert res["live_verified"] is True
    assert res["verification_status"] == "confirmed"
    assert res["live_chain_evidence"]["steps_verified"] == 3
    evidence_json = json.dumps(res["live_chain_evidence"])
    for sec in (login_sid, login_tok, login_csrf, user_b_tok):
        assert sec not in evidence_json
        assert sec[3:] not in evidence_json

    # Edge cases: empty chain, >max_steps, forge_jwt refused outside ManagedStackHttpTransport, 403 downgrade.
    empty_res = await run_composite_chain_live_verification(
        {"steps": []}, findings, _ChainFakeTransport()
    )
    assert empty_res["live_verified"] is False
    assert empty_res["verification_status"] == "static_hypothesis"

    too_long = await run_composite_chain_live_verification(
        {"steps": [{"finding_id": "f1"}] * 6},
        findings,
        _ChainFakeTransport(),
        max_steps=5,
    )
    assert too_long["live_verified"] is False

    forge_refused = await run_composite_chain_live_verification(
        {"steps": [{"finding_id": "f1", "action": "forge_jwt", "claims": {"sub": "admin"}}]},
        findings,
        _ChainFakeTransport(),
    )
    assert forge_refused["live_verified"] is False
    assert forge_refused["live_chain_evidence"]["step_results"][0]["verdict"] == "env_error"

    unrepro = await run_composite_chain_live_verification(
        {"steps": [{"finding_id": "f3"}]},
        findings,
        _ChainFakeTransport(),
    )
    assert unrepro["live_verified"] is False
    assert unrepro["verification_status"] == "unreproducible"


# ===========================================================================
# 4. blind_repro/session_runner.py — harvesting, tool parsing, blind loop
# ===========================================================================


@pytest.mark.asyncio
async def test_session_runner_role_harvesting_and_blind_attempt_loop() -> None:
    rng = random.Random(SEED + 5)

    # _parse_login_request_identity across JSON, nested user, form-encoded, and garbage.
    assert _parse_login_request_identity({"username": "alice", "password": "pw1"}) == (
        "alice",
        "pw1",
    )
    assert _parse_login_request_identity('{"user":{"email":"a@b.test","passwd":"pw2"}}') == (
        "a@b.test",
        "pw2",
    )
    assert _parse_login_request_identity("login=bob&pwd=pw3") == ("bob", "pw3")
    assert _parse_login_request_identity("{not-json") == (None, None)
    assert _parse_login_request_identity(12345) == (None, None)

    # _harvest_session_from_step slot assignment, dedupe, secret registration, and recipe capture.
    jar = MultiRoleSessionJar()
    admin_pw = f"AdmPw_{_rand_token(rng, 8, 12)}"
    admin_tok = f"AdmTok_{_rand_token(rng, 12, 16)}"
    user_tok = f"UsrTok_{_rand_token(rng, 12, 16)}"

    # Non-login path / GET / 401 never harvest.
    assert (
        _harvest_session_from_step(
            jar,
            method="GET",
            path="/api/login",
            req_headers=None,
            req_body={"username": "admin", "password": admin_pw},
            resp=_ok_resp(200, body=json.dumps({"token": admin_tok})),
        )
        == []
    )
    assert (
        _harvest_session_from_step(
            jar,
            method="POST",
            path="/api/items",
            req_headers=None,
            req_body={"username": "admin", "password": admin_pw},
            resp=_ok_resp(200, body=json.dumps({"token": admin_tok})),
        )
        == []
    )
    assert (
        _harvest_session_from_step(
            jar,
            method="POST",
            path="/api/login",
            req_headers=None,
            req_body={"username": "admin", "password": admin_pw},
            resp=_ok_resp(401, body=json.dumps({"token": admin_tok})),
        )
        == []
    )
    assert jar.available_roles() == []

    # Admin login populates admin slot, adds X-Session-Token when hinted, registers secrets & recipe.
    secs = _harvest_session_from_step(
        jar,
        method="POST",
        path="/api/auth/login",
        req_headers={"X-Client": "web", "Authorization": "Bearer stale_should_strip"},
        req_body={"username": "superadmin", "password": admin_pw},
        resp=_ok_resp(200, body=json.dumps({"token": admin_tok, "user_id": 1})),
        finding_hint_text="Send X-Session-Token header",
    )
    assert admin_pw in secs and admin_tok in secs
    assert jar.available_roles() == ["admin"]
    assert jar.as_headers("admin")["X-Session-Token"] == admin_tok
    assert "Authorization" not in jar.get_login_recipes()["admin"]["headers"]

    # Regular user fills user_a without clobbering admin; duplicate admin login does not overwrite user_a.
    _harvest_session_from_step(
        jar,
        method="POST",
        path="/api/auth/login",
        req_headers=None,
        req_body={"username": "superadmin", "password": admin_pw},
        resp=_ok_resp(200, body=json.dumps({"token": "dup_admin_tok_12345"})),
    )
    _harvest_session_from_step(
        jar,
        method="POST",
        path="/api/auth/login",
        req_headers=None,
        req_body={"username": "alice", "password": "AlicePassword1!"},
        resp=_ok_resp(200, body=json.dumps({"token": user_tok, "user_id": 2})),
    )
    assert jar.available_roles() == ["user_a", "admin"]
    assert jar.get_session("user_a")["username"] == "alice"  # type: ignore[index]

    # _apply_session_to_request honors unauth and case-insensitive header overrides.
    assert _apply_session_to_request(jar, "unauth", {"X-A": "1"}, None) == ({"X-A": "1"}, None)
    assert _apply_session_to_request(jar, "nonexistent", {"X-A": "1"}, None) == ({"X-A": "1"}, None)
    merged_h, _ = _apply_session_to_request(
        jar, "admin", {"authorization": "Bearer custom_override"}, None
    )
    assert merged_h is not None and merged_h["authorization"] == "Bearer custom_override"
    assert "Authorization" not in merged_h

    # _extract_action_from_llm_turn parses tool calls (even malformed JSON args) & JSON content.
    assert _extract_action_from_llm_turn(
        {"tool_calls": [{"function": {"name": "blind_http_request", "arguments": "{malformed"}}]}
    ) == ("http", {})
    assert _extract_action_from_llm_turn(
        {"tool_calls": [{"function": {"name": "jwt_forge", "arguments": {"mode": "decode"}}}]}
    ) == ("jwt_forge", {"mode": "decode"})
    assert _extract_action_from_llm_turn(
        {"content": '```json\n{"action":"burst","path":"/api/go"}\n```'}
    ) == ("burst", {"action": "burst", "path": "/api/go"})
    assert _extract_action_from_llm_turn({"content": "plain non-json reply"}) is None

    # _handle_blind_jwt_forge_tool refuses non-ManagedStackHttpTransport.
    class _ExtLike:
        base_url = "http://127.0.0.1:18080"

        async def probe_http(self, **kwargs: Any) -> dict[str, Any]:
            del kwargs
            return _ok_resp(200, body="ok")

    assert "error" in _handle_blind_jwt_forge_tool(_ExtLike(), {"mode": "alg_none"})

    # _run_single_blind_attempt: fenced response, unknown role rejected, secrets scrubbed from obs,
    # bare-200 live_reproduced downgraded to report_incomplete.
    llm = _ScriptedLLM(
        [
            {
                "tool_calls": [
                    {
                        "id": "call-1",
                        "function": {
                            "name": "blind_http_request",
                            "arguments": json.dumps(
                                {"method": "GET", "path": "/api/ping", "role": "ghost_role"}
                            ),
                        },
                    }
                ]
            },
            {
                "tool_calls": [
                    {
                        "id": "call-2",
                        "function": {
                            "name": "blind_http_request",
                            "arguments": json.dumps(
                                {"method": "GET", "path": "/api/ping", "role": "admin"}
                            ),
                        },
                    }
                ]
            },
            {
                "tool_calls": [
                    {
                        "id": "call-3",
                        "function": {
                            "name": "submit_blind_verdict",
                            "arguments": json.dumps(
                                {
                                    "verdict": "live_reproduced",
                                    "evidence_summary": "Endpoint returned HTTP 200 ok",
                                }
                            ),
                        },
                    }
                ]
            },
        ]
    )

    class _PingTransport:
        base_url = "http://127.0.0.1:18080"
        calls = 0

        async def probe_http(self, **kwargs: Any) -> dict[str, Any]:
            del kwargs
            self.calls += 1
            return _ok_resp(200, headers={"X-Leak": admin_tok}, body=f"ok {admin_tok}")

    ping_tr = _PingTransport()
    verdict, _, _, downgrade, transcript = await _run_single_blind_attempt(
        blind_brief={"title": "Ping bug"},
        transport=ping_tr,
        llm_service=llm,
        max_steps=3,
        canary_token="sl_canary_test01",
        sessions=jar,
        session_secrets=jar.secret_values(),
        suggested_role="admin",
    )
    assert ping_tr.calls == 1  # unknown role never reached transport
    assert verdict == "report_incomplete" and downgrade is not None
    assert len(transcript) == 2
    # Check LLM observations used untrusted fencing and never leaked admin_tok.
    tool_msgs = [m for m in llm.calls[-1]["messages"] if m.get("role") == "tool"]
    assert len(tool_msgs) == 2
    assert "<UNTRUSTED_CODE_" in tool_msgs[1]["content"]
    assert admin_tok not in tool_msgs[1]["content"]
    assert admin_tok[3:] not in tool_msgs[1]["content"]


# ===========================================================================
# 5. Secret scrubbing, source-leak stripping, and ReDoS latency bounds
# ===========================================================================


def test_fuzz_secret_scrubbing_and_source_leak_stripping() -> None:
    rng = random.Random(SEED + 6)

    for _ in range(150):
        pw = _rand_token(rng, 12, 20)
        tok = _rand_token(rng, 16, 28)
        sid = _rand_token(rng, 14, 24)
        csrf = _rand_token(rng, 12, 20)
        api_key = _rand_token(rng, 16, 24)
        scheme = rng.choice(("Bearer", "Basic", "Token", "Digest"))
        secrets = (pw, tok, sid, csrf, api_key)

        body_choice = rng.choice(("json_obj", "json_str", "trunc_json", "kv_text"))
        if body_choice == "json_obj":
            req_body: Any = {"username": "alice", "password": pw, "note": f"ctx {tok}"}
            resp_body = json.dumps({"access_token": tok, "nested": {"api_key": api_key}})
        elif body_choice == "json_str":
            req_body = json.dumps({"password": pw, "token": tok})
            resp_body = json.dumps({"data": {"secret": csrf}})
        elif body_choice == "trunc_json":
            req_body = f'{{"password":"{pw}","extra":"'
            resp_body = f'{{"access_token":"{tok}","truncated":'
        else:
            req_body = f"username=alice&password={pw}&token={tok}"
            resp_body = f"Authorization: {scheme} {tok}\nX-Api-Key: {api_key}\npassword={pw}"

        entry = {
            "step": 1,
            "request": {
                "method": "POST",
                "path": f"/api/login?token={tok}",
                "headers": {
                    "Authorization": f"{scheme} {tok}",
                    "Cookie": f"sid={sid}; csrf={csrf}",
                    "X-Custom": f"echo {api_key}",
                },
                "params": {"api_key": api_key, "q": f"search {pw}"},
                "cookies": {"sid": sid},
                "body": req_body,
            },
            "status_code": 200,
            "headers": {
                "Set-Cookie": [f"sid={sid}; Path=/; HttpOnly; SameSite=Lax; Secure"],
                "X-CSRF-Token": csrf,
                "X-Echo": f"leaked {tok}",
            },
            "set_cookies": [f"sid={sid}; Path=/; HttpOnly; SameSite=Lax"],
            "body_preview": resp_body,
            "error": f"upstream failed with {pw} and {tok}",
            "canary_hits": [
                {
                    "path": f"/sl_canary_abc?tok={tok}",
                    "query": f"k={api_key}",
                    "headers": {"Authorization": f"{scheme} {tok}"},
                    "token_matched": True,
                }
            ],
            "burst_summary": {"samples": [{"body_preview": f"hit {sid} {csrf}"}]},
        }

        redacted = redact_transcript_entry(entry, extra_secrets=secrets)
        dumped = json.dumps(redacted)
        for sec in secrets:
            assert sec not in dumped, f"secret {sec!r} leaked in redacted transcript"
            assert sec[3:] not in dumped, f"secret suffix {sec[3:]!r} leaked in transcript"
        assert " len=" not in _redact_text_secrets(dumped, secrets)
        assert "Path=/" in redacted["set_cookies"][0]
        assert "HttpOnly" in redacted["set_cookies"][0]
        assert "SameSite=Lax" in redacted["set_cookies"][0]
        assert redacted["canary_hits"][0]["token_matched"] is True

    # Payload-level redaction strips stored credential blobs & ciphertext keys.
    payload = {
        "evidence_summary": f"observed Bearer {tok} in response",
        "error": f"err {pw}",
        "downgrade_reason": f"why {csrf}",
        "staging_credentials": {"pw": pw},
        "staging_credentials_encrypted": "gAAAAAB...",
        "role_credentials": {"admin": {"password": pw}},
        "role_credentials_encrypted": "gAAAAAB...",
        "http_transcript": [{"body_preview": f"raw {api_key}"}],
    }
    clean_payload = redact_blind_repro_payload(payload, extra_secrets=(pw, tok, csrf, api_key))
    assert clean_payload is not None
    for forbidden_key in (
        "staging_credentials",
        "staging_credentials_encrypted",
        "role_credentials",
        "role_credentials_encrypted",
    ):
        assert forbidden_key not in clean_payload
    clean_dump = json.dumps(clean_payload)
    for sec in (pw, tok, csrf, api_key):
        assert sec not in clean_dump

    # _scrub_chain_evidence recurses cleanly through nested dicts/lists/strings.
    scrubbed_chain = _scrub_chain_evidence(
        {"a": [f"tok={tok}", {"password": pw}], "n": 42}, (tok, pw)
    )
    assert tok not in json.dumps(scrubbed_chain) and pw not in json.dumps(scrubbed_chain)
    assert scrubbed_chain["n"] == 42

    # URL-encoded extra secrets (quote and quote_plus) and staging_url credentials are redacted.
    url_secret = "p@ss/word 123"
    q_secret = urllib.parse.quote(url_secret, safe="")
    qp_secret = urllib.parse.quote_plus(url_secret)
    scrubbed_url_sec = _redact_text_secrets(
        f"raw={url_secret} q={q_secret} qp={qp_secret} slash=p%40ss%2Fword123",
        (url_secret, "p@ss/word123"),
    )
    for leaked in (url_secret, q_secret, qp_secret, "p%40ss%2Fword123"):
        assert leaked not in scrubbed_url_sec

    sanitized_cfg = sanitize_live_verification_for_response(
        {
            "mode": "external_staging",
            "staging_url": "https://user:s3cr3tPass@staging.example.test?token=ghp_1234567890abcdef",
        }
    )
    assert sanitized_cfg is not None
    assert "s3cr3tPass" not in str(sanitized_cfg["staging_url"])
    assert "ghp_1234567890abcdef" not in str(sanitized_cfg["staging_url"])
    clean_cfg = sanitize_live_verification_for_response(
        {"mode": "external_staging", "staging_url": "https://staging.example.test:8443"}
    )
    assert clean_cfg is not None and clean_cfg["staging_url"] == "https://staging.example.test:8443"

    # Cookie & mapping helpers handle empty/weird inputs cleanly.
    assert _redact_cookie_string("") == ""
    assert _redact_body_text('{"ok": true}') == '{"ok": true}'
    assert _redact_mapping({"X-Safe": ["a", {"secret": tok}]}, (tok,))["X-Safe"][1]["secret"] != tok

    # build_blind_finding_brief strips host paths, source file:line, snippets, and line refs.
    brief = build_blind_finding_brief(
        {
            "title": "SQLi in /Users/dev/app/src/orders.py:42 line 42",
            "summary": "See C:\\repo\\app.py:10 and 第 42 行 executing SELECT * FROM users WHERE id = user_input",
            "file_path": "src/orders.py",
            "code_snippet": "SELECT * FROM users WHERE id = user_input",
            "reproduction_steps": ["Call /api/orders from orders.py:42-48"],
            "evidence_chain": [
                {
                    "file_path": "src/db.py",
                    "code_snippet": "cursor.execute(raw_query_string_value)",
                }
            ],
        }
    )
    brief_dump = json.dumps(brief, ensure_ascii=False)
    for leak in (
        "/Users/dev",
        "C:\\repo",
        "src/orders.py",
        "orders.py:42",
        "SELECT * FROM users WHERE id = user_input",
        "cursor.execute(raw_query_string_value)",
        "第 42 行",
    ):
        assert leak not in brief_dump

    # Adversarial ReDoS timing checks (< 50ms each).
    adversarial_inputs = (
        "password=" + "[REDACTED]" * 2000 + "!",
        "password=" + "a" * 5000 + " token=" + "[a" * 2000,
        "x=" + "a" * 2000 + " password=" + " " * 2000 + "secret",
        "Bearer " + "x" * 6000 + " cookie=" + "a=b;" * 800,
    )
    for sample in adversarial_inputs:
        t0 = time.monotonic()
        _redact_text_secrets(sample, ("secret_value_1234",))
        elapsed_ms = (time.monotonic() - t0) * 1000
        assert elapsed_ms < 50.0, f"_redact_text_secrets took {elapsed_ms:.1f}ms"


# ===========================================================================
# 6. live_authz/seed_pkg — SQL, JS/TS, Python parsers & workspace discovery
# ===========================================================================


def test_fuzz_seed_sql_js_py_parsers_malformed_and_roundtrip(tmp_path: Path) -> None:
    rng = random.Random(SEED + 7)

    # SQL comment stripper & tuple splitter on malformed/edge inputs.
    assert _strip_sql_comments("SELECT 'a--b' /* c */ -- d\nFROM t") == "SELECT 'a--b'  \nFROM t"
    assert _strip_sql_comments("/* unclosed comment") == ""
    assert _split_sql_values_tuples("('a', 'b''c', 'd\\'e', (1, 2), true, NULL), ('x')", 0) == [
        ["a", "b'c", "d'e", None, "true", None],
        ["x"],
    ]
    assert _split_sql_values_tuples("('unclosed", 0) == []
    assert _split_sql_values_tuples("('alice', bcrypt('secret123'))", 0) == [["alice", None]]
    assert _split_sql_values_tuples("('alice', 'secret123' || 'extra')", 0) == [["alice", None]]
    assert _split_sql_values_tuples("('alice', ('nested'))", 0) == [["alice", None]]
    assert (
        _parse_sql_seed_accounts(
            "INSERT INTO users (username, password) VALUES ('alice', bcrypt('secret123'));",
            "bcrypt.sql",
        )
        == []
    )

    # Valid multi-row SQL inserts with schema prefix, {noop}, bcrypt hash rejection, role flags.
    sql_doc = """
    -- Header comment
    INSERT INTO public.users (username, email, password, role, is_admin) VALUES
      ('root_acc', 'root@ex.test', '{noop}PlainAdmin9!', 'ROLE_ADMIN', true),
      ('bob', 'bob@ex.test', '$2b$12$abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH', 'user', false),
      ('carol', 'carol@ex.test', 'CarolPass99!', 'member', 0);
    INSERT INTO orders (username, password) VALUES ('nope', 'NotUserTable!');
    INSERT INTO users (username, password) VALUES ('mismatch', 'pw1', 'extra');
    """
    sql_accs = _parse_sql_seed_accounts(sql_doc, "data.sql")
    assert len(sql_accs) == 2
    assert sql_accs[0].username == "root_acc"
    assert sql_accs[0].password == "PlainAdmin9!"
    assert sql_accs[0].role_hint == "admin" and sql_accs[0].role_from_field is True
    assert sql_accs[1].username == "carol" and sql_accs[1].role_hint == "user"

    # Password hash detection & plaintext cleaner invariants.
    for h in (
        "$2a$10$abc",
        "$2b$12$xyz",
        "$argon2id$v=19$m=65536",
        "pbkdf2_sha256$10000$s$d",
        "{bcrypt}xyz",
        "a" * 32,
        "b" * 64,
        "",
    ):
        assert _looks_like_password_hash(h) is True
        assert _clean_plaintext_password(h) is None
    assert _clean_plaintext_password("ab") is None
    assert _clean_plaintext_password("bad\r\npw") is None
    assert _clean_plaintext_password("x" * 129) is None
    assert _clean_plaintext_password("{noop}ValidPass1") == "ValidPass1"

    # Fuzz malformed SQL inputs — zero crashes and fast execution.
    sql_frags = (
        "INSERT INTO users (username, password) VALUES ",
        "('a', 'b')",
        "/* comment ",
        "-- line\n",
        "'",
        '"',
        "\\",
        "(",
        ")",
        ",",
        "NULL",
        "TRUE",
        "bcrypt",
    )
    for _ in range(120):
        blob = "".join(rng.choices(sql_frags, k=rng.randint(1, 25)))
        res = _parse_sql_seed_accounts(blob, "fuzz.sql")
        assert isinstance(res, list)

    # JS/TS seed helpers and parser (fallback chains, hash calls, cyclic vars, malformed fuzz).
    assert _strip_js_line_comment("'http://a//b' // comment") == "'http://a//b' "
    assert _strip_balanced_outer_parens("(('ok'))") == "'ok'"
    assert _split_js_fallback_branches("env.PW || 'fallback' ?? 'last'") == [
        "env.PW",
        "'fallback'",
        "'last'",
    ]
    assert _unescape_js_literal(r"a\'b", "'") == "a'b"
    assert _extract_first_js_call_arg("'pw123', 10)", 0) == "'pw123'"
    assert _resolve_js_literal_expr("(process.env.PW || 'Adm1n!') // cmt", {}) == "Adm1n!"

    js_doc = """
    const ADMIN_PW = process.env.ADMIN_PW || 'SeedAdmin42!';
    const A = B;
    const B = A;
    const users = [
      { username: 'admin', email: 'a@ex.test', password: bcrypt.hash(ADMIN_PW, 10), isAdmin: true },
      { email: 'u1@ex.test', password: process.env.USER_PW || 'UserPass42!', role: 'member' },
    ];
    """
    js_accs = _parse_js_seed_accounts(js_doc, "seed.ts")
    assert len(js_accs) == 2
    assert js_accs[0].password == "SeedAdmin42!" and js_accs[0].role_hint == "admin"
    assert js_accs[1].password == "UserPass42!" and js_accs[1].role_hint == "user"

    js_frags = (
        "const x = ",
        "{username: ",
        "password: ",
        "|| ",
        "?? ",
        "bcrypt.hash(",
        "'",
        '"',
        "(",
        ")",
        "{",
        "}",
        "//cmt\n",
        "\\",
    )
    for _ in range(120):
        blob = "".join(rng.choices(js_frags, k=rng.randint(1, 30)))
        assert isinstance(_parse_js_seed_accounts(blob, "fuzz.js"), list)

    # Python AST parser: syntax errors, null bytes before/after 4096 bytes, hash calls, kwargs.
    py_doc = (
        'PW_CONST = "PyUserPass9!"\n'
        'u1 = dict(username="admin", password=bcrypt.hashpw(b"PyAdminPass9!", salt), is_admin=True)\n'
        'u2 = {"email": "py@ex.test", "password": PW_CONST, "role": "user", **extra}\n'
    )
    py_accs = _parse_py_seed_accounts(py_doc, "seed.py")
    assert len(py_accs) == 2
    assert {a.password for a in py_accs} == {"PyAdminPass9!", "PyUserPass9!"}
    assert _parse_py_seed_accounts("def broken(:", "bad.py") == []
    assert _parse_py_seed_accounts("x = 1\x00y = 2", "nul1.py") == []
    assert _parse_py_seed_accounts(" " * 5000 + "\x00", "nul2.py") == []

    # Workspace discovery confinement: skips .git/tests, symlinks outside root, binary files, depth/file caps.
    root = tmp_path / "proj"
    outside = tmp_path / "outside.sql"
    outside.write_text(
        "INSERT INTO users (username, password) VALUES ('escape', 'EscapePass1!');",
        encoding="utf-8",
    )
    root.mkdir()
    (root / "data.sql").write_text(
        "INSERT INTO users (username, password, role) VALUES ('alice', 'AlicePass1!', 'user');",
        encoding="utf-8",
    )
    (root / "demo.sql").write_bytes(
        b"\x00\x01INSERT INTO users (username, password) VALUES ('bin', 'BinPass1!');"
    )
    (root / "seed_link.sql").symlink_to(outside)
    for skip_dir in (".git", "tests", "node_modules"):
        d = root / skip_dir
        d.mkdir()
        (d / "seed.sql").write_text(
            "INSERT INTO users (username, password) VALUES ('skip', 'SkipPass1!');",
            encoding="utf-8",
        )
    deep = root / ("/".join(f"d{i}" for i in range(_SEED_MAX_DEPTH + 2)))
    deep.mkdir(parents=True)
    (deep / "seed.sql").write_text(
        "INSERT INTO users (username, password) VALUES ('deep', 'DeepPass1!');",
        encoding="utf-8",
    )
    # Create more than _SEED_MAX_FILES candidate files to verify cap.
    many_dir = root / "seeds"
    many_dir.mkdir()
    for idx in range(_SEED_MAX_FILES + 5):
        (many_dir / f"seed_{idx}.sql").write_text(
            f"INSERT INTO users (username, password) VALUES ('u{idx}', 'UserPass{idx:02d}!');",
            encoding="utf-8",
        )

    assert _discover_seed_accounts(None) == ([], [])
    assert _discover_seed_accounts(tmp_path / "missing") == ([], [])
    accs, scanned = _discover_seed_accounts(root)
    usernames = {a.username for a in accs}
    assert "alice" in usernames
    assert {"escape", "bin", "skip", "deep"}.isdisjoint(usernames)
    assert len(scanned) <= _SEED_MAX_FILES


# ===========================================================================
# 7. Spring YAML/properties configs & Java session header scanning
# ===========================================================================


def test_fuzz_spring_config_and_java_header_scanner(tmp_path: Path) -> None:
    rng = random.Random(SEED + 8)

    assert _strip_yaml_comment_and_quotes('  "X-Auth" # comment') == "X-Auth"
    assert _strip_yaml_comment_and_quotes("'a # b' # trailing") == "a # b"
    assert _strip_yaml_comment_and_quotes('"unclosed') == '"unclosed'
    assert _split_data_locations("[classpath:a.sql, classpath:bad;rm, 'classpath:b.sql']") == [
        "classpath:a.sql",
        "classpath:b.sql",
    ]

    # Precedence: application.yml beats application-dev.yml; unsafe headers/cookies/locations blocked.
    configs = [
        (
            "application-dev.yml",
            "app:\n  session:\n    header-name: X-Dev-Token\n    cookie-name: dev_sid\n",
        ),
        (
            "application.yml",
            '---\napp:\n  session:\n    header-name: "X-Prod-Token" # cmt\n'
            "spring:\n  sql:\n    init:\n      data-locations:\n"
            "        - classpath:data.sql\n        - classpath:evil.sql;id\n"
            '        - "classpath:extra.sql"\n...\n',
        ),
    ]
    hdr, ck, locs = _parse_spring_config_session_and_locations(configs)
    assert hdr == "X-Prod-Token"
    assert ck == "dev_sid"
    assert locs == ["classpath:data.sql", "classpath:extra.sql"]

    # .properties parsing including ':' separator and comments.
    props_hdr, props_ck, props_locs = _parse_spring_config_session_and_locations(
        [
            (
                "application.properties",
                "# comment\n! alt comment\n"
                "app.session.header-name: X-Prop-Tok\n"
                "app.session.cookie-name=prop_sid\n"
                "spring.sql.init.data-locations=classpath:p1.sql,classpath:bad|cmd\n",
            )
        ]
    )
    assert props_hdr == "X-Prop-Tok"
    assert props_ck == "prop_sid"
    assert props_locs == ["classpath:p1.sql"]

    # Fuzz 200 malformed YAML & properties configs verifying strict safety regex invariants.
    hdr_values = (
        "X-Good-Token",
        "X-Bad\r\nEvil: 1",
        "bad;value",
        "a",
        "X" * 80,
        '"unclosed',
        "tok # comment",
        "foo\x00bar",
        "  'X_Quoted_1'  ",
    )
    loc_values = (
        "classpath:data.sql",
        "classpath:evil;rm",
        "classpath:a|b",
        "classpath:a`id`",
        "classpath:$(cmd)",
        "classpath:a\nb",
        "classpath:ok.sql, classpath:bad<>sql",
    )
    for _ in range(200):
        if rng.random() < 0.5:
            indent = " " * rng.choice((0, 2, 4, 8))
            content = "\n".join(
                (
                    rng.choice(("---", "app:", "  " + indent + "bad line no colon")),
                    f"{indent}session:",
                    f"{indent}  header-name: {rng.choice(hdr_values)}",
                    f"{indent}  cookie-name: {rng.choice(hdr_values)}",
                    "spring:",
                    "  sql:",
                    "    init:",
                    "      data-locations:",
                    f"        - {rng.choice(loc_values)}",
                    f"        - {rng.choice(loc_values)}",
                )
            )
            name = "application.yml"
        else:
            sep = rng.choice(("=", ":"))
            content = "\n".join(
                (
                    f"app.session.header-name{sep}{rng.choice(hdr_values)}",
                    f"app.session.cookie-name{sep}{rng.choice(hdr_values)}",
                    f"spring.sql.init.data-locations{sep}{rng.choice(loc_values)}",
                    "malformed line without separator",
                )
            )
            name = "application.properties"

        h, c, dl = _parse_spring_config_session_and_locations([(name, content)])
        if h is not None:
            assert _SQL_SESSION_HEADER_NAME_RE.match(h), f"unsafe header emitted: {h!r}"
        if c is not None:
            assert _SQL_SESSION_HEADER_NAME_RE.match(c), f"unsafe cookie emitted: {c!r}"
        for loc in dl:
            assert not _UNSAFE_SPRING_LOC_RE.search(loc), f"unsafe location emitted: {loc!r}"

    # Workspace collection & Java session header scanner confinement.
    root = tmp_path / "spring_proj"
    root.mkdir()
    outside_yml = tmp_path / "application.yml"
    outside_yml.write_text("app:\n  session:\n    header-name: X-Escape\n", encoding="utf-8")
    (root / "application-link.yml").symlink_to(outside_yml)
    (root / "application.properties").write_bytes(b"\x00binary")
    java_dir = root / "src/main/java"
    java_dir.mkdir(parents=True)
    (java_dir / "AuthFilter.java").write_text(
        'request.getHeader("Authorization");\n'
        'request.getHeader("Cookie");\n'
        'request.getHeader("X-Tenant-Token");\n',
        encoding="utf-8",
    )
    outside_java = tmp_path / "SessionInterceptor.java"
    outside_java.write_text('request.getHeader("X-Outside-Hdr");', encoding="utf-8")
    (java_dir / "SessionInterceptor.java").symlink_to(outside_java)

    collected = _collect_bounded_spring_configs(root)
    assert collected == []
    assert _scan_java_session_header(root) == "X-Tenant-Token"
    assert _scan_java_session_header(None) is None
    assert _scan_java_session_header(tmp_path / "missing") is None


# ===========================================================================
# 8. HTTP auth parsers & fake-container DB account/session seeding guards
# ===========================================================================


def test_fuzz_http_auth_and_db_seeding_guards() -> None:
    rng = random.Random(SEED + 9)

    # _parse_set_cookies drops deleted/expired/attr-only entries and preserves '=' padding.
    jar = _parse_set_cookies(
        [
            "sid=YWJj==; Path=/; HttpOnly",
            "old=xyz; Max-Age=0; Path=/",
            "neg=xyz; Max-Age=-1; Path=/",
            "neg2=xyz; max-age=-3600; HttpOnly",
            "zero2=xyz; Max-Age=00; Path=/",
            "gone=deleted; Path=/",
            "n=null; Path=/",
            "empty=; Path=/",
            "Path=/; HttpOnly",
            "no_equals_sign",
        ]
    )
    assert jar == {"sid": "YWJj=="}

    # _extract_login_credentials rejects errors, guards, bad envelopes, bool codes, and bad tokens.
    bad_resps = (
        _ok_resp(0, body='{"token":"valid_token_1234"}'),
        _ok_resp(401, body='{"token":"valid_token_1234"}'),
        _ok_resp(200, body='{"token":"valid_token_1234"}', error="timeout"),
        _ok_resp(200, body='{"code":500,"token":"valid_token_1234"}'),
        _ok_resp(200, body='{"code":false,"token":"should_not_extract_1234"}'),
        _ok_resp(200, body='{"code":true,"token":"should_not_extract_1234"}'),
        _ok_resp(200, body='{"success":false,"token":"valid_token_1234"}'),
        _ok_resp(200, body='{"ok":false,"token":"valid_token_1234"}'),
        _ok_resp(200, body='{"token":"short"}'),
        _ok_resp(200, body='{"token":"has space token"}'),
        _ok_resp(200, body='{"token":"has\x00nul_token"}'),
        _ok_resp(
            302,
            headers={"Location": "/login?error=1"},
            set_cookies=["sid=bad_sess_1234; Path=/"],
        ),
        _ok_resp(
            200,
            headers={"Content-Type": "text/html"},
            body='<html><form><input type="password"></form>Sign in</html>',
        ),
    )
    for bad in bad_resps:
        assert _extract_login_credentials(bad) == ({}, {}, None)

    # _attempt_http_register also rejects boolean code=false (False == 0).
    class _BoolCodeRegisterStack:
        def _probe_http_sync(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            del args, kwargs
            return _ok_resp(200, body='{"code":false,"user":{"id":7}}')

    assert _attempt_http_register(
        _BoolCodeRegisterStack(), ("/register",), "alice", "Pw12345!"
    ) == (
        False,
        None,
        {},
        {},
    )

    tok = _rand_token(rng, 16, 24)
    hdrs, cks, uid = _extract_login_credentials(
        _ok_resp(
            200,
            headers={"X-Session-Token": tok},
            set_cookies=["sid=good_sess_1234; Path=/"],
            body=json.dumps({"code": 0, "data": {"user": {"id": 99, "accessToken": tok}}}),
        )
    )
    assert hdrs["Authorization"] == f"Bearer {tok}"
    assert hdrs["X-Session-Token"] == tok
    assert cks == {"sid": "good_sess_1234"}
    assert uid == 99

    # _extract_auth_paths ignores GET/dynamic/non-'/' routes & honors max_paths.
    routes = [
        {"method": "GET", "path": "/api/login"},
        {"method": "POST", "path": "/api/{tenant}/login"},
        {"method": "POST", "path": "relative/login"},
        {"method": "POST", "path": "/login"},
        {"method": "POST", "path": "/v2/users"},
    ]
    login_paths = _extract_auth_paths(
        routes, defaults=_DEFAULT_LOGIN_PATHS, tokens=_LOGIN_ROUTE_TOKENS, max_paths=5
    )
    assert login_paths[0] == "/login"
    assert len(login_paths) == 5
    reg_paths = _extract_auth_paths(
        routes,
        defaults=_DEFAULT_REGISTER_PATHS,
        tokens=_REGISTER_ROUTE_TOKENS,
        extra_paired_register_from_logins=("/v2/users/login",),
        max_paths=12,
    )
    assert "/v2/users" in reg_paths

    # _build_login_payload_candidates deduplicates candidates.
    cands = _build_login_payload_candidates(
        "/api/auth/token", username="alice", email="a@ex.test", password="pw1", is_ruoyi=True
    )
    assert len(cands) >= 3
    seen_keys = {
        (
            (h or {}).get("Content-Type", "application/json"),
            b if isinstance(b, str) else json.dumps(b, sort_keys=True),
        )
        for h, b in cands
    }
    assert len(seen_keys) == len(cands)

    # _detect_hash_encoder safety invariants.
    assert _detect_hash_encoder([], has_salt_column=False)[0] is None
    assert _detect_hash_encoder(["a" * 32], has_salt_column=False)[0] is None
    assert _detect_hash_encoder(["a" * 64], has_salt_column=True)[0] is None
    assert _detect_hash_encoder(["unknown_fmt"], has_salt_column=False)[0] is None
    assert _detect_hash_encoder(["pbkdf2_sha256$100$salt$abcd"], has_salt_column=False)[0] is None
    assert (
        _detect_hash_encoder(["pbkdf2_sha256$9999999$salt$abcd"], has_salt_column=False)[0] is None
    )
    enc_fn, enc_label = _detect_hash_encoder(
        ["pbkdf2_sha256$1000$abcd$" + "0" * 64], has_salt_column=False
    )
    assert enc_fn is not None and enc_label == "pbkdf2_sha256"
    assert enc_fn("secret").startswith("pbkdf2_sha256$1000$")

    # _format_sql_user_fk_literal blocks SQL injection across column types.
    sqli_inputs = (
        "1; DROP TABLE users;--",
        "1' OR '1'='1",
        "abc\x00def",
        "",
        "   ",
        "a" * 100,
    )
    for bad_uid in sqli_inputs:
        for dtype in ("bigint", "varchar(36)", ""):
            assert _format_sql_user_fk_literal(bad_uid, dtype) is None
    assert _format_sql_user_fk_literal("42", "integer") == "42"
    assert _format_sql_user_fk_literal("abc", "integer") is None
    assert _format_sql_user_fk_literal("user-uuid_1", "varchar(64)") == "'user-uuid_1'"

    # External staging stack never exposes managed DB container.
    ext_stack = SimpleNamespace(mode="external_staging", _containers=[_FakeDbContainer(None)])
    assert _find_managed_db_container(ext_stack) == (None, None)

    # _exec_mysql_sql_b64 sanitizes unsafe db_name to "app".
    c_b64 = _FakeDbContainer(lambda sql, env: (0, "ok", ""))
    assert _exec_mysql_sql_b64(c_b64, "bad;db", "pw", "SELECT 1;") == (0, "ok", "")
    assert c_b64.commands[0][1]["SL_DB_NAME"] == "app"

    # _seed_ruoyi_mysql_accounts seeds admin + lowpriv role via fake container.
    def _ruoyi_handler(sql: str, _env: dict[str, str]) -> tuple[int, str, str]:
        if sql == "SHOW TABLES;":
            return (0, "sys_user\nsys_user_role\nsys_role\nsys_role_menu\nsys_menu", "")
        if "FROM sys_role;" in sql:
            return (0, "1\tadmin\n2\tcommon", "")
        if "SELECT COUNT(*)" in sql:
            return (0, "0", "")
        if "INSERT INTO sys_role " in sql:
            return (0, "99", "")
        if "INSERT INTO sys_user " in sql:
            return (0, "101", "")
        return (0, "", "")

    ruoyi_c = _FakeDbContainer(_ruoyi_handler)
    ids, notes = _seed_ruoyi_mysql_accounts(
        ruoyi_c,
        "rydb",
        "rootpw",
        {"admin": ("sl_adm_1", "PwOne1!"), "user_a": ("sl_usr_1", "PwTwo2!"), "bad": ("BAD!", "x")},
    )
    assert set(ids) == {"admin", "user_a"}
    assert "PwOne1!" not in " ".join(notes) and "PwTwo2!" not in " ".join(notes)

    # _seed_generic_sql_accounts refuses unsupported NOT NULL columns without default.
    def _strict_col_handler(sql: str, _env: dict[str, str]) -> tuple[int, str, str]:
        if sql == "SHOW TABLES;":
            return (0, "users", "")
        if "INFORMATION_SCHEMA.COLUMNS" in sql:
            return (
                0,
                "\n".join(
                    (
                        "id\tNO\t\tauto_increment\tint",
                        "username\tNO\t\t\tvarchar",
                        "password_hash\tNO\t\t\tvarchar",
                        "tenant_code\tNO\t\t\tvarchar",
                    )
                ),
                "",
            )
        if "SELECT password_hash FROM users" in sql:
            return (0, "pbkdf2_sha256$1000$abcd$" + "0" * 64, "")
        return (0, "", "")

    strict_ids, strict_notes = _seed_generic_sql_accounts(
        "mysql", _FakeDbContainer(_strict_col_handler), "appdb", "pw", {"user_a": ("sl_u1", "pw1")}
    )
    assert strict_ids == {}
    assert any("unsupported required column" in n for n in strict_notes)

    # _seed_generic_sql_sessions inserts sessions without leaking plaintext tokens into notes.
    inserted_sqls: list[str] = []

    def _sess_handler(sql: str, _env: dict[str, str]) -> tuple[int, str, str]:
        if "pg_tables" in sql:
            return (0, "users\nuser_sessions\nbad;table", "")
        if "table_name = 'user_sessions'" in sql:
            return (
                0,
                "\n".join(
                    (
                        "token\tNO\t\tNO\tvarchar",
                        "user_id\tNO\t\tNO\tinteger",
                        "expires_at\tYES\t\tNO\ttimestamp",
                    )
                ),
                "",
            )
        if "table_name = 'users'" in sql:
            return (
                0,
                "\n".join(
                    (
                        "id\tNO\t\tYES\tinteger",
                        "username\tNO\t\tNO\tvarchar",
                        "role\tYES\t\tNO\tvarchar",
                    )
                ),
                "",
            )
        if sql.startswith("SELECT id, username, role FROM users"):
            return (0, "1\tadmin\tadmin\n2\talice\tuser\n3\tbob\tuser\nbad\tinv\tuser", "")
        if sql.startswith("INSERT INTO user_sessions"):
            inserted_sqls.append(sql)
            return (0, "", "")
        return (1, "", "unexpected")

    proj_dir = Path(__file__).parent  # contains no application.yml -> skipped cleanly
    no_hdr_sess, no_hdr_notes = _seed_generic_sql_sessions(
        "postgres",
        _FakeDbContainer(_sess_handler, role="postgres"),
        "app",
        "pw",
        project_root=proj_dir,
    )
    assert no_hdr_sess == {}
    assert any("no session header/cookie name" in n for n in no_hdr_notes)

    # With a real Spring config in a temp dir via monkeypatch-free directory creation under pytest tmp.
    with _temp_spring_dir("app:\n  session:\n    header-name: X-Sess-Tok\n") as sp_dir:
        seeded, s_notes = _seed_generic_sql_sessions(
            "postgres",
            _FakeDbContainer(_sess_handler, role="postgres"),
            "app",
            "pw",
            project_root=sp_dir,
        )
    assert set(seeded) == {"admin", "user_a", "user_b"}
    assert len(inserted_sqls) == 3
    notes_joined = " ".join(s_notes)
    for role_data in seeded.values():
        tok_val = role_data["headers"]["X-Sess-Tok"]
        assert tok_val not in notes_joined


class _temp_spring_dir:
    """Minimal context manager creating an isolated application.yml directory."""

    def __init__(self, yaml_text: str) -> None:
        self._yaml_text = yaml_text
        self._path: Path | None = None

    def __enter__(self) -> Path:
        self._tmp = tempfile.TemporaryDirectory()
        self._path = Path(self._tmp.name)
        (self._path / "application.yml").write_text(self._yaml_text, encoding="utf-8")
        return self._path

    def __exit__(self, *exc: Any) -> None:
        del exc
        self._tmp.cleanup()
