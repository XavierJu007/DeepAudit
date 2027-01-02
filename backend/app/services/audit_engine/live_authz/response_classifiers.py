"""Transport normalization, authz response classifiers, IDOR detection, and direct-pass evidence."""

from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import inspect
import json
import re
import time
import urllib.parse
from collections.abc import Mapping, Sequence
from typing import Any

from . import _la_attr
from .redaction_and_jar import (
    _AUTH_ERROR_CODES,
    _AUTH_ERROR_MSG_RE,
    _BUSINESS_ERROR_CODES,
    _BUSINESS_ERROR_MSG_RE,
    _DYNAMIC_SEG_RE,
    _HTML_FORBIDDEN_MARKER_RE,
    _HTML_LOGIN_CUE_RE,
    _HTML_LOGIN_FORM_RE,
    _LOGIN_REDIRECT_RE,
    _MAX_BODY_PREVIEW_CHARS,
    _OWNERSHIP_PATH_RE,
    _PRIVILEGED_GUARD_RE,
    _PRIVILEGED_PATH_RE,
    _PUBLIC_SAFE_PATHS,
    _REDACTED,
    _SELF_PROFILE_ADMIN_EXCLUDE_RE,
    _SELF_PROFILE_PATH_RE,
    _STRONG_DENIAL_MSG_RE,
    _TRIVIAL_BODY_RE,
    _redact_body_preview,
    _redact_cookie_header,
    _redact_headers,
    _redact_obj,
    _redact_text,
)


def _extract_routes(route_matrix: Any) -> list[dict[str, Any]]:
    if route_matrix is None:
        return []
    if isinstance(route_matrix, Mapping):
        raw = route_matrix.get("routes") or []
    elif isinstance(route_matrix, list):
        raw = route_matrix
    else:
        raw = getattr(route_matrix, "routes", None) or []
    out: list[dict[str, Any]] = []
    for item in raw:
        if isinstance(item, Mapping):
            out.append(dict(item))
        elif hasattr(item, "__dict__"):
            out.append(dict(vars(item)))
    return out


def _is_external_staging_transport(transport: Any) -> bool:
    if type(transport).__name__ == "ExternalStagingHttpTransport":
        return True
    return bool(getattr(transport, "is_external_staging", False))


def _run_awaitable_sync(awaitable: Any) -> Any:
    try:
        _la_attr('asyncio', asyncio).get_running_loop()
    except RuntimeError:
        return _la_attr('asyncio', asyncio).run(awaitable)

    async def _wrap() -> Any:
        return await awaitable
    with _la_attr('concurrent', concurrent).futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(_la_attr('asyncio', asyncio).run, _wrap()).result()


def _normalize_response(raw: Any, duration_ms: int) -> dict[str, Any]:
    if isinstance(raw, Mapping):
        status = raw.get('status_code')
        if status is None:
            status = raw.get('status', 0)
        body = raw.get('body_preview')
        if body is None:
            body = raw.get('body')
        if body is None:
            body = raw.get('text', '')
        if isinstance(body, (dict, list)):
            body_text = _la_attr('json', json).dumps(body, ensure_ascii=False)
        elif isinstance(body, (bytes, bytearray)):
            body_text = body.decode('utf-8', errors='replace')
        else:
            body_text = str(body or '')
        headers = dict(raw.get('headers') or {})
        set_cookies = raw.get('set_cookies')
        if set_cookies is None:
            sc_hdr = next((v for k, v in headers.items() if str(k).lower() == 'set-cookie'), None)
            if isinstance(sc_hdr, list):
                set_cookies = [str(x) for x in sc_hdr]
            elif sc_hdr:
                set_cookies = [str(sc_hdr)]
            else:
                set_cookies = []
        return {'status_code': int(status or 0), 'headers': headers, 'set_cookies': list(set_cookies), 'body_preview': body_text[:_la_attr('_MAX_BODY_PREVIEW_CHARS', _MAX_BODY_PREVIEW_CHARS)], 'body_truncated': bool(raw.get('body_truncated')) or len(body_text) > _la_attr('_MAX_BODY_PREVIEW_CHARS', _MAX_BODY_PREVIEW_CHARS), 'duration_ms': int(raw.get('duration_ms', duration_ms) or 0), 'error': raw.get('error')}
    status = getattr(raw, 'status_code', 0)
    raw_headers = getattr(raw, 'headers', None) or {}
    headers = dict(raw_headers.items()) if hasattr(raw_headers, 'items') else {}
    resp_set_cookies: list[str] = []
    if hasattr(raw_headers, 'get_list'):
        resp_set_cookies = list(raw_headers.get_list('set-cookie'))
    text = getattr(raw, 'text', None)
    if text is None:
        content = getattr(raw, 'content', b'')
        text = content.decode('utf-8', errors='replace') if isinstance(content, bytes) else str(content)
    text_str = str(text or '')
    return {'status_code': int(status or 0), 'headers': headers, 'set_cookies': resp_set_cookies, 'body_preview': text_str[:_la_attr('_MAX_BODY_PREVIEW_CHARS', _MAX_BODY_PREVIEW_CHARS)], 'body_truncated': len(text_str) > _la_attr('_MAX_BODY_PREVIEW_CHARS', _MAX_BODY_PREVIEW_CHARS), 'duration_ms': duration_ms, 'error': None}


def _invoke_transport(transport: Any, method: str, path: str, *, headers: dict[str, str], cookies: dict[str, str], json_body: Any=None) -> dict[str, Any]:
    started = _la_attr('time', time).monotonic()
    try:
        if hasattr(transport, 'probe_http') and callable(transport.probe_http):
            result = transport.probe_http(method=method, path=path, headers=headers or None, cookies=cookies or None, body=json_body)
        elif hasattr(transport, 'request') and callable(transport.request):
            result = transport.request(method, path, headers=headers or None, cookies=cookies or None, json_body=json_body)
        elif callable(transport):
            result = transport(method, path, headers=headers or None, cookies=cookies or None, json_body=json_body)
        else:
            raise TypeError('transport must provide .request(), .probe_http(), or be callable')
        if _la_attr('inspect', inspect).isawaitable(result):
            result = _la_attr('_run_awaitable_sync', _run_awaitable_sync)(result)
        duration_ms = int((_la_attr('time', time).monotonic() - started) * 1000)
        normalized: dict[str, Any] = _la_attr('_normalize_response', _normalize_response)(result, duration_ms)
        return normalized
    except Exception as exc:
        return {'status_code': 0, 'headers': {}, 'set_cookies': [], 'body_preview': '', 'duration_ms': int((_la_attr('time', time).monotonic() - started) * 1000), 'error': f'{type(exc).__name__}: {exc}'}


def _header_lower(headers: Mapping[str, Any], name: str) -> str:
    target = name.lower()
    for k, v in headers.items():
        if str(k).lower() == target:
            return str(v)
    return ""


def _is_complete_body_preview(resp: Mapping[str, Any]) -> bool:
    """Return False when body_preview may be truncated (unsafe for equality matching)."""
    if resp.get('body_truncated'):
        return False
    body = str(resp.get('body_preview') or '')
    if len(body) >= _la_attr('_MAX_BODY_PREVIEW_CHARS', _MAX_BODY_PREVIEW_CHARS):
        return False
    headers = resp.get('headers') or {}
    content_encoding = _la_attr('_header_lower', _header_lower)(headers, 'content-encoding').strip().lower()
    if not content_encoding or content_encoding == 'identity':
        content_length_raw = _la_attr('_header_lower', _header_lower)(headers, 'content-length').strip()
        if content_length_raw.isdigit() and int(content_length_raw) > len(body.encode('utf-8')):
            return False
    return True


def _is_html_response(resp: Mapping[str, Any]) -> bool:
    """Return True for HTML responses (ignoring leading HTML comments)."""
    headers = resp.get('headers') or {}
    stripped = str(resp.get('body_preview') or '').strip()
    if stripped.startswith(('{', '[')):
        return False
    if 'text/html' in _la_attr('_header_lower', _header_lower)(headers, 'content-type').lower():
        return True
    cur = stripped
    while cur.startswith('<!--'):
        end = cur.find('-->', 4)
        if end == -1:
            break
        cur = cur[end + 3:].lstrip()
    return cur.lower().startswith(('<!doctype html', '<html'))


def _classify_response_guard(resp: Mapping[str, Any]) -> tuple[bool, str | None]:
    """Return ``(is_guarded, reason)`` covering 401/403, login redirects, HTML login/403, and JSON auth errors."""
    if resp.get('error') or int(resp.get('status_code', 0) or 0) == 0:
        return (False, None)
    status = int(resp.get('status_code', 0))
    headers = resp.get('headers') or {}
    body = str(resp.get('body_preview') or '')
    if status == 401:
        return (True, 'status_401')
    if status == 403:
        return (True, 'status_403')
    if status in {301, 302, 303, 307, 308}:
        location = _la_attr('_header_lower', _header_lower)(headers, 'location')
        if location and _la_attr('_LOGIN_REDIRECT_RE', _LOGIN_REDIRECT_RE).search(location):
            return (True, 'redirect_to_login')
    stripped = body.strip()
    if stripped.startswith('{'):
        try:
            parsed = _la_attr('json', json).loads(stripped)
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            code = None
            for key in ('code', 'status', 'errcode', 'error_code'):
                if key in parsed and parsed[key] is not None:
                    code = parsed[key]
                    break
            if code in _la_attr('_AUTH_ERROR_CODES', _AUTH_ERROR_CODES):
                return (True, f'json_auth_code_{code}')
            msg_parts = [str(parsed[k]) for k in ('msg', 'message', 'error', 'detail') if isinstance(parsed.get(k), str) and parsed[k].strip()]
            combined_msg = ' '.join(msg_parts)
            if combined_msg:
                if code in {301, '301'} and _la_attr('_AUTH_ERROR_MSG_RE', _AUTH_ERROR_MSG_RE).search(combined_msg):
                    return (True, 'json_auth_code_301')
                if _la_attr('_STRONG_DENIAL_MSG_RE', _STRONG_DENIAL_MSG_RE).search(combined_msg):
                    return (True, 'json_auth_msg')
                if code not in {0, 200, '0', '200'} and parsed.get('success') is not True and _la_attr('_AUTH_ERROR_MSG_RE', _AUTH_ERROR_MSG_RE).search(combined_msg):
                    return (True, 'json_auth_msg')
    content_type = _la_attr('_header_lower', _header_lower)(headers, 'content-type').lower()
    if not stripped.startswith(('{', '[')) and ('text/html' in content_type or stripped.lower().startswith(('<!doctype html', '<html'))):
        if _la_attr('_HTML_LOGIN_FORM_RE', _HTML_LOGIN_FORM_RE).search(body) and _la_attr('_HTML_LOGIN_CUE_RE', _HTML_LOGIN_CUE_RE).search(body):
            return (True, 'html_login_page')
        if _la_attr('_HTML_FORBIDDEN_MARKER_RE', _HTML_FORBIDDEN_MARKER_RE).search(body):
            return (True, 'html_forbidden_page')
    return (False, None)


def _is_business_error_or_validation_failure(resp: Mapping[str, Any]) -> bool:
    """Return True when a 2xx JSON object carries a business or validation error."""
    if resp.get('error'):
        return False
    status = int(resp.get('status_code', 0) or 0)
    if not 200 <= status < 300:
        return False
    stripped = str(resp.get('body_preview') or '').strip()
    if not stripped.startswith('{'):
        return False
    try:
        parsed = _la_attr('json', json).loads(stripped)
    except ValueError:
        return False
    if not isinstance(parsed, dict):
        return False
    if parsed.get('success') is False or parsed.get('ok') is False:
        return True
    msg_parts = [str(parsed[k]) for k in ('msg', 'message', 'error', 'detail') if isinstance(parsed.get(k), str) and parsed[k].strip()]
    combined_msg = ' '.join(msg_parts)
    code = None
    code_key = None
    for key in ('code', 'status', 'errcode', 'error_code'):
        if key in parsed and parsed[key] is not None:
            code = parsed[key]
            code_key = key
            break
    has_envelope_field = bool(combined_msg or any(parsed.get(k) is not None for k in ('code', 'errcode', 'error_code')))
    if code in _la_attr('_BUSINESS_ERROR_CODES', _BUSINESS_ERROR_CODES) and (code_key != 'status' or has_envelope_field):
        return True
    if not isinstance(code, bool) and code in {0, 200, '0', '200'}:
        return False
    return bool(combined_msg and _la_attr('_BUSINESS_ERROR_MSG_RE', _BUSINESS_ERROR_MSG_RE).search(combined_msg))


def _is_accessible(resp: Mapping[str, Any]) -> bool:
    if resp.get('error'):
        return False
    status = int(resp.get('status_code', 0) or 0)
    if not 200 <= status < 300:
        return False
    guarded, _ = _la_attr('_classify_response_guard', _classify_response_guard)(resp)
    if guarded:
        return False
    return not _la_attr('_is_business_error_or_validation_failure', _is_business_error_or_validation_failure)(resp)


def _is_dynamic_path(path: str) -> bool:
    return any(_la_attr('_DYNAMIC_SEG_RE', _DYNAMIC_SEG_RE).match(seg) for seg in path.split('/') if seg)


def _substitute_canary_path(path: str, *, canary_id: str) -> str:
    parts: list[str] = []
    for seg in path.split('/'):
        match = _la_attr('_DYNAMIC_SEG_RE', _DYNAMIC_SEG_RE).match(seg)
        if not match:
            parts.append(seg)
            continue
        conv = (match.group('conv') or '').lower()
        if conv == 'int' and (not canary_id.isdigit()):
            parts.append('1')
        else:
            parts.append(_la_attr('urllib', urllib).parse.quote(str(canary_id), safe=''))
    out = '/'.join(parts)
    return out if out.startswith('/') else '/' + out


def _is_intentionally_public_route(route: Mapping[str, Any], path: str) -> bool:
    norm = '/' + path.strip('/').lower() if path.strip('/') else '/'
    if norm in _la_attr('_PUBLIC_SAFE_PATHS', _PUBLIC_SAFE_PATHS):
        return True
    if any(norm.endswith(sfx) for sfx in ('/login', '/logout', '/log-out', '/signin', '/signout', '/sign-out', '/register', '/health', '/healthz', '/openapi.json')):
        return True
    return route.get('guard_status') == 'public_declared' and (not route.get('anomaly'))


def _is_privileged_route(route: Mapping[str, Any], path: str) -> bool:
    if route.get('guard_status') == 'explicit_authz':
        guards = ' '.join(str(g) for g in route.get('guards') or [])
        if _la_attr('_PRIVILEGED_GUARD_RE', _PRIVILEGED_GUARD_RE).search(guards):
            return True
    if _la_attr('_SELF_PROFILE_PATH_RE', _SELF_PROFILE_PATH_RE).search(path) and (not _la_attr('_SELF_PROFILE_ADMIN_EXCLUDE_RE', _SELF_PROFILE_ADMIN_EXCLUDE_RE).search(path)):
        return False
    if _la_attr('_PRIVILEGED_PATH_RE', _PRIVILEGED_PATH_RE).search(path):
        return True
    return False


def _body_contains_identifier(body: str, identifier: str | int | None) -> bool:
    if identifier is None:
        return False
    tok = str(identifier).strip()
    if not tok or (tok in {'0', '1'} and len(tok) == 1):
        if not tok:
            return False
        return bool(_la_attr('re', re).search(f"""(?:["\\'](?:id|user_id|userId|uid)["\\']\\s*:\\s*["\\']?{_la_attr('re', re).escape(tok)}["\\']?\\b)""", body))
    return bool(_la_attr('re', re).search(f"(?<![A-Za-z0-9_]){_la_attr('re', re).escape(tok)}(?![A-Za-z0-9_])", body))


def _canonical_body(body: str) -> str:
    stripped = (body or '').strip()
    if not stripped:
        return ''
    if stripped.startswith(('{', '[')):
        try:
            dumped: str = _la_attr('json', json).dumps(_la_attr('json', json).loads(stripped), sort_keys=True, ensure_ascii=False)
            return dumped
        except ValueError:
            pass
    collapsed: str = _la_attr('re', re).sub('\\s+', ' ', stripped)
    return collapsed


def _detect_horizontal_idor(*, path: str, user_a_resp: Mapping[str, Any], user_b_resp: Mapping[str, Any], user_a_id: str | int | None, user_a_username: str | None, user_b_id: str | int | None, target_is_user_a_id: bool) -> tuple[bool, str | None]:
    if not (_la_attr('_is_accessible', _is_accessible)(user_a_resp) and _la_attr('_is_accessible', _is_accessible)(user_b_resp)):
        return (False, None)
    body_a = str(user_a_resp.get('body_preview') or '')
    body_b = str(user_b_resp.get('body_preview') or '')
    if _la_attr('_TRIVIAL_BODY_RE', _TRIVIAL_BODY_RE).match(body_b.strip()):
        return (False, None)
    has_a_id = _la_attr('_body_contains_identifier', _body_contains_identifier)(body_b, user_a_id)
    has_a_name = _la_attr('_body_contains_identifier', _body_contains_identifier)(body_b, user_a_username)
    has_b_id_only = user_b_id is not None and str(user_b_id) != str(user_a_id) and _la_attr('_body_contains_identifier', _body_contains_identifier)(body_b, user_b_id) and (not has_a_id) and (not has_a_name)
    if has_b_id_only:
        return (False, None)
    if target_is_user_a_id and (has_a_id or has_a_name):
        return (True, 'user_b accessed resource containing user_a identifier')
    canon_a = _la_attr('_canonical_body', _canonical_body)(body_a)
    canon_b = _la_attr('_canonical_body', _canonical_body)(body_b)
    if canon_a and canon_a == canon_b and (not _la_attr('_TRIVIAL_BODY_RE', _TRIVIAL_BODY_RE).match(canon_a)) and (target_is_user_a_id or _la_attr('_OWNERSHIP_PATH_RE', _OWNERSHIP_PATH_RE).search(path)):
        return (True, 'user_b received identical substantive resource body as user_a')
    return (False, None)


_CONFIRMED_AUTHZ_VERDICTS: frozenset[str] = frozenset(
    {
        "confirmed_unauth_exposure",
        "confirmed_vertical_privesc",
        "confirmed_horizontal_idor",
        "confirmed_bypass",
        "confirmed_idor",
        "unauth_leak",
    }
)


_ROUTE_TOKEN_RE = re.compile(r"/[A-Za-z0-9._~:/{}-]+")


def _body_sha256(body_preview: str) -> str:
    if not body_preview:
        return ''
    digest: str = _la_attr('hashlib', hashlib).sha256(body_preview.encode('utf-8', errors='replace')).hexdigest()
    return digest


def _build_direct_pass_evidence(*, verdict: str, method: str, route_path: str, probed_path: str, evidence_step: Mapping[str, Any], counter_steps: Sequence[Mapping[str, Any]], reason: str) -> dict[str, Any]:
    baseline_step = counter_steps[0] if counter_steps else None
    raw_req = evidence_step.get('request')
    req_obj: Mapping[str, Any] = raw_req if isinstance(raw_req, Mapping) else {}
    resp_body = str(evidence_step.get('body_preview') or '')
    baseline_body = str(baseline_step.get('body_preview') or '') if baseline_step else ''
    comparisons = [{'role': str(step.get('role') or ''), 'status_code': int(step.get('status_code', 0) or 0), 'body_sha256': _la_attr('_body_sha256', _body_sha256)(str(step.get('body_preview') or '')), 'guard_reason': step.get('guard_reason')} for step in counter_steps if isinstance(step, Mapping)]
    return {'verdict': verdict, 'method': str(method or req_obj.get('method') or 'GET').upper(), 'route_path': route_path, 'path': str(req_obj.get('path') or probed_path or route_path), 'role': str(evidence_step.get('role') or ''), 'status_code': int(evidence_step.get('status_code', 0) or 0), 'body_sha256': _la_attr('_body_sha256', _body_sha256)(resp_body), 'response_snippet': resp_body[:500], 'baseline_role': str(baseline_step.get('role') or '') if baseline_step else None, 'baseline_status_code': int(baseline_step.get('status_code', 0) or 0) if baseline_step else None, 'baseline_body_sha256': _la_attr('_body_sha256', _body_sha256)(baseline_body) if baseline_step else None, 'baseline_guard_reason': baseline_step.get('guard_reason') if baseline_step else None, 'comparisons': comparisons, 'reason': reason}


def _finding_attr(item: Any, key: str) -> Any:
    if isinstance(item, Mapping):
        return item.get(key)
    return getattr(item, key, None)


def _norm_route_for_match(raw: str) -> str:
    cleaned = str(raw or '').strip().split('?', 1)[0].split('#', 1)[0]
    if not cleaned:
        return ''
    if '://' in cleaned:
        cleaned = _la_attr('urllib', urllib).parse.urlsplit(cleaned).path
    if not cleaned.startswith('/'):
        return ''
    norm = '/' + cleaned.strip('/') if cleaned.strip('/') else '/'
    return norm.lower()


def _extract_finding_route_paths(finding: Any) -> set[str]:
    found: set[str] = set()
    for key in ('endpoint', 'route_path', 'path', 'url'):
        val = _la_attr('_finding_attr', _finding_attr)(finding, key)
        if isinstance(val, str) and (norm := _la_attr('_norm_route_for_match', _norm_route_for_match)(val)):
            found.add(norm)
    for key in ('title', 'summary'):
        text = _la_attr('_finding_attr', _finding_attr)(finding, key)
        if isinstance(text, str):
            for tok in _la_attr('_ROUTE_TOKEN_RE', _ROUTE_TOKEN_RE).findall(text):
                if len(tok) >= 2 and (norm := _la_attr('_norm_route_for_match', _norm_route_for_match)(tok)):
                    found.add(norm)
    return found


def _route_path_matches(candidate: str, probe_route: str, probe_path: str) -> bool:
    if not candidate:
        return False
    if candidate in {probe_route, probe_path}:
        return True
    if probe_route and probe_route != '/':
        cand_segs = [s for s in candidate.strip('/').split('/') if s]
        route_segs = [s for s in probe_route.strip('/').split('/') if s]
        if len(cand_segs) == len(route_segs) and len(route_segs) >= 2:
            if all((c == r or _la_attr('_DYNAMIC_SEG_RE', _DYNAMIC_SEG_RE).match(r) or _la_attr('_DYNAMIC_SEG_RE', _DYNAMIC_SEG_RE).match(c) for c, r in zip(cand_segs, route_segs, strict=True))):
                return True
    return False


def extract_confirmed_authz_direct_pass(probe_result: Mapping[str, Any] | Sequence[Any] | None, findings: Sequence[Any] | None=None) -> list[dict[str, Any]]:
    """Extract deterministic, redacted direct-pass evidence dicts for confirmed authz findings."""
    if probe_result is None:
        return []
    if isinstance(probe_result, Mapping):
        raw_records = probe_result.get('findings') or []
        if not isinstance(raw_records, Sequence) or isinstance(raw_records, (str, bytes, bytearray)):
            return []
    elif isinstance(probe_result, Sequence) and not isinstance(probe_result, (str, bytes, bytearray)):
        raw_records = probe_result
    else:
        return []
    extracted: list[dict[str, Any]] = []
    for rec in raw_records:
        if not isinstance(rec, Mapping):
            continue
        verdict = str(rec.get('verdict') or '').strip()
        if verdict not in _la_attr('_CONFIRMED_AUTHZ_VERDICTS', _CONFIRMED_AUTHZ_VERDICTS):
            continue
        existing = rec.get('direct_pass_evidence')
        if isinstance(existing, Mapping):
            dp = {**dict(existing), 'response_snippet': _la_attr('_redact_body_preview', _redact_body_preview)(str(existing.get('response_snippet') or ''))[:500], 'comparisons': [dict(c) for c in existing.get('comparisons') or [] if isinstance(c, Mapping)]}
        else:
            ev_list = rec.get('evidence') or []
            ev_step = ev_list[0] if isinstance(ev_list, Sequence) and ev_list else {}
            if not isinstance(ev_step, Mapping):
                ev_step = {}
            counter_raw = rec.get('counter_evidence') or []
            sanitized_ev = {**dict(ev_step), 'body_preview': _la_attr('_redact_body_preview', _redact_body_preview)(str(ev_step.get('body_preview') or ''))}
            sanitized_counters = [{**dict(c), 'body_preview': _la_attr('_redact_body_preview', _redact_body_preview)(str(c.get('body_preview') or ''))} for c in (counter_raw if isinstance(counter_raw, Sequence) else []) if isinstance(c, Mapping)]
            dp = _la_attr('_build_direct_pass_evidence', _build_direct_pass_evidence)(verdict=verdict, method=str(rec.get('method') or 'GET').upper(), route_path=str(rec.get('path') or ''), probed_path=str(rec.get('probed_path') or rec.get('path') or ''), evidence_step=sanitized_ev, counter_steps=sanitized_counters, reason=_la_attr('_redact_text', _redact_text)(str(rec.get('reason') or '')))
            if not dp['role'] and rec.get('role'):
                dp['role'] = str(rec['role'])
            if not dp['status_code'] and rec.get('status_code'):
                dp['status_code'] = int(rec['status_code'] or 0)
        if findings is not None:
            norm_route = _la_attr('_norm_route_for_match', _norm_route_for_match)(str(dp.get('route_path') or ''))
            norm_probed = _la_attr('_norm_route_for_match', _norm_route_for_match)(str(dp.get('path') or ''))
            dp_method = str(dp.get('method') or '').upper()
            matched_ids: list[str] = []
            for finding in findings:
                fid = _la_attr('_finding_attr', _finding_attr)(finding, 'finding_id') or _la_attr('_finding_attr', _finding_attr)(finding, 'id')
                if not fid:
                    continue
                f_method = str(_la_attr('_finding_attr', _finding_attr)(finding, 'method') or '').strip().upper()
                if f_method and dp_method and (dp_method != 'ANY') and (f_method != dp_method):
                    continue
                f_paths = _la_attr('_extract_finding_route_paths', _extract_finding_route_paths)(finding)
                if any(_la_attr('_route_path_matches', _route_path_matches)(fp, norm_route, norm_probed) for fp in f_paths):
                    fid_str = str(fid)
                    if fid_str not in matched_ids:
                        matched_ids.append(fid_str)
            dp['matched_finding_ids'] = matched_ids
        extracted.append(dp)
    return extracted


def _build_evidence_step(*, role: str, method: str, probed_path: str, req_headers: Mapping[str, str], req_cookies: Mapping[str, str], json_body: Any, resp: Mapping[str, Any], guarded: bool, guard_reason: str | None, secret_values: Sequence[str]) -> dict[str, Any]:
    sanitized_req_cookies = dict.fromkeys(sorted(req_cookies), _la_attr('_REDACTED', _REDACTED))
    return {'role': role, 'request': {'method': method, 'path': _la_attr('_redact_text', _redact_text)(probed_path, secret_values), 'headers': _la_attr('_redact_headers', _redact_headers)(req_headers, secret_values), 'cookies': sanitized_req_cookies, 'body': _la_attr('_redact_obj', _redact_obj)(json_body, secret_values) if json_body is not None else None}, 'status_code': int(resp.get('status_code', 0) or 0), 'headers': _la_attr('_redact_headers', _redact_headers)(resp.get('headers') or {}, secret_values), 'set_cookies': [_la_attr('_redact_cookie_header', _redact_cookie_header)(str(sc), is_set_cookie=True) for sc in resp.get('set_cookies') or []], 'body_preview': _la_attr('_redact_body_preview', _redact_body_preview)(str(resp.get('body_preview') or ''), secret_values), 'duration_ms': int(resp.get('duration_ms', 0) or 0), 'guarded': guarded, 'guard_reason': guard_reason, 'error': _la_attr('_redact_text', _redact_text)(str(resp['error']), secret_values) if resp.get('error') else None}
