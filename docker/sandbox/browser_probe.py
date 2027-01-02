#!/usr/bin/env python3
"""Isolated headless Chromium probe executed inside deepaudit/sandbox-browser:latest.

Reads ONE bounded JSON job (<= 256 KiB) from stdin, enforces strict same-origin
request routing against ``target_url``'s origin, and emits ONE strictly redacted
JSON result line to stdout.
"""

from __future__ import annotations

import html
import json
import re
import sys
import urllib.parse
from typing import Any

MAX_JOB_BYTES = 256 * 1024
MAX_ITEMS = 20
MAX_TEXT_LEN = 512
DEFAULT_TIMEOUT_MS = 15_000
MIN_TIMEOUT_MS = 1_000
MAX_TIMEOUT_MS = 60_000
VALID_MODES = frozenset({"dom_xss", "stored_xss", "reflected_xss", "postmessage", "csrf"})
VALID_SETUP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
CSRF_ACCEPTED_STATUSES = frozenset({200, 201, 202, 204, 301, 302, 303, 307, 308})
CSRF_FIELD_RE = re.compile(r"(?:csrf|xsrf|authenticity_token|^_?token$)", re.I)
CSRF_REJECTION_PATH_RE = re.compile(
    r"(?:^|/)(?:log[-_]?in|sign[-_]?in|auth(?:enticate)?|sso|oauth|error|errors|denied|forbidden|unauthori[sz]ed|401|403|csrf[-_]?error)(?:/|$|\.)",
    re.I,
)
CSRF_HEADER_NAMES = frozenset({"x-csrf-token", "x-xsrf-token", "x-csrftoken", "csrf-token"})
SENSITIVE_KV_RE = re.compile(
    r"(?i)(\b(?:authorization|proxy-authorization|set-cookie|cookie|api[-_ ]?key|token|password|passwd|secret)\s*[:=]\s*)([^\s,;&\"']+)"
)
INIT_CANARY_SCRIPT = """
(() => {
  window.__shadowlens_canary_hit = false;
  window.__shadowlens_canary_hits = [];
  window.__slCanary = (tag) => {
    window.__shadowlens_canary_hit = true;
    window.__shadowlens_canary_hits.push(String(tag || "hit"));
  };
})();
"""
DOM_ACTIVE_MATCH_SCRIPT = """
(canary) => {
  const hits = [];
  if (!canary) return hits;
  const push = (val) => {
    if (hits.length < 20) hits.push(String(val).slice(0, 512));
  };
  for (const el of document.querySelectorAll("script")) {
    const txt = el.textContent || "";
    const src = el.getAttribute("src") || "";
    if (txt.includes(canary) || src.includes(canary)) {
      push(`<script> contains canary`);
    }
  }
  for (const el of document.querySelectorAll("*")) {
    for (const attr of el.attributes) {
      const name = attr.name.toLowerCase();
      const val = attr.value || "";
      if (!val.includes(canary)) continue;
      if (name.startsWith("on")) {
        push(`<${el.tagName.toLowerCase()} ${name}> contains canary`);
      } else if (
        (name === "href" || name === "src" || name === "action" || name === "formaction") &&
        val.trim().toLowerCase().startsWith("javascript:")
      ) {
        push(`<${el.tagName.toLowerCase()} ${name}="javascript:..."> contains canary`);
      }
    }
    if (hits.length >= 20) break;
  }
  return hits;
}
"""
CSRF_FORM_SCAN_SCRIPT = """
() => {
  const csrfRe = /(?:csrf|xsrf|authenticity_token|^_?token$)/i;
  const findings = [];
  for (const form of document.querySelectorAll("form")) {
    const method = (form.getAttribute("method") || "GET").toUpperCase();
    if (!["POST", "PUT", "PATCH", "DELETE"].includes(method)) continue;
    let hasToken = false;
    for (const input of form.querySelectorAll("input, textarea, select")) {
      const name = input.getAttribute("name") || "";
      if (csrfRe.test(name)) {
        hasToken = true;
        break;
      }
    }
    if (!hasToken && findings.length < 20) {
      findings.push(`form method=${method} action=${form.getAttribute("action") || ""} missing csrf token`);
    }
  }
  return findings;
}
"""


def _redact_text(value: Any, max_len: int = MAX_TEXT_LEN) -> str:
    text = str(value) if value is not None else ""
    text = SENSITIVE_KV_RE.sub(r"\1[REDACTED]", text)
    return text[:max_len]


def _redact_list(values: list[Any]) -> list[str]:
    return [_redact_text(item) for item in values[:MAX_ITEMS]]


def _origin_tuple(url: str) -> tuple[str, str, int] | None:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, parsed.hostname.lower(), port)


def _is_same_origin_redirect(
    current_url: str, location: str, target_origin: tuple[str, str, int]
) -> bool:
    if not location:
        return True
    resolved = urllib.parse.urljoin(current_url, location)
    return _origin_tuple(resolved) == target_origin


def _is_csrf_rejection_redirect(status: int, location: str | None) -> bool:
    if status not in REDIRECT_STATUSES or not location:
        return False
    parsed = urllib.parse.urlsplit(location)
    if CSRF_REJECTION_PATH_RE.search(parsed.path or ""):
        return True
    query = (parsed.query or "").lower()
    return any(tok in query for tok in ("error=", "csrf=", "unauthorized=", "login="))


def _merge_cdp_headers(
    base_headers: dict[str, Any], extra_headers: dict[str, str]
) -> list[dict[str, str]]:
    merged: dict[str, str] = {str(k): str(v) for k, v in base_headers.items()}
    lower_keys = {k.lower(): k for k in merged}
    for key, val in extra_headers.items():
        existing = lower_keys.get(key.lower())
        if existing is not None:
            merged.pop(existing, None)
        merged[key] = val
    return [{"name": k, "value": v} for k, v in merged.items()]


def _emit(
    *,
    confirmed: bool = False,
    mode: str = "",
    evidence_kind: str = "none",
    canary_triggered: bool = False,
    dialog_messages: list[str] | None = None,
    console_hits: list[str] | None = None,
    dom_matches: list[str] | None = None,
    final_status: int | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    return {
        "confirmed": bool(confirmed),
        "mode": _redact_text(mode, 64),
        "evidence_kind": _redact_text(evidence_kind, 64),
        "canary_triggered": bool(canary_triggered),
        "dialog_messages": _redact_list(dialog_messages or []),
        "console_hits": _redact_list(console_hits or []),
        "dom_matches": _redact_list(dom_matches or []),
        "final_status": int(final_status) if isinstance(final_status, int) else None,
        "error": _redact_text(error) if error else None,
    }


def _resolve_same_origin_url(raw_url: str, target_url: str, target_origin: tuple[str, str, int]) -> str:
    resolved = urllib.parse.urljoin(target_url, raw_url)
    if _origin_tuple(resolved) != target_origin:
        raise ValueError("cross_origin_url_blocked")
    return resolved


def _prepare_navigation_url(target_url: str, mode: str, payload: str) -> str:
    if not payload:
        return target_url
    encoded = urllib.parse.quote(payload, safe="")
    if "__PAYLOAD__" in target_url:
        return target_url.replace("__PAYLOAD__", encoded)
    if payload in target_url or encoded in target_url:
        return target_url
    parsed = urllib.parse.urlsplit(target_url)
    if mode == "dom_xss" and not parsed.fragment:
        return urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, parsed.query, payload)
        )
    if mode == "reflected_xss" and not parsed.query:
        return urllib.parse.urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, f"q={encoded}", parsed.fragment)
        )
    return target_url


def _normalize_cookies(
    raw_cookies: Any, target_url: str, target_origin: tuple[str, str, int]
) -> list[dict[str, Any]]:
    if not isinstance(raw_cookies, list):
        return []
    target_host = target_origin[1]
    normalized: list[dict[str, Any]] = []
    for entry in raw_cookies[:MAX_ITEMS]:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        value = entry.get("value")
        if not isinstance(name, str) or not name or value is None:
            continue
        cookie: dict[str, Any] = {"name": name, "value": str(value)}
        raw_url = entry.get("url")
        raw_domain = entry.get("domain")
        if isinstance(raw_url, str) and raw_url:
            cookie["url"] = _resolve_same_origin_url(raw_url, target_url, target_origin)
        elif isinstance(raw_domain, str) and raw_domain:
            cleaned_domain = raw_domain.lstrip(".").lower()
            if cleaned_domain != target_host:
                raise ValueError("cross_origin_cookie_blocked")
            cookie["domain"] = raw_domain
            cookie["path"] = str(entry.get("path") or "/")
        else:
            cookie["url"] = target_url
        for opt in ("httpOnly", "secure"):
            if isinstance(entry.get(opt), bool):
                cookie[opt] = entry[opt]
        same_site = entry.get("sameSite")
        if same_site in ("Strict", "Lax", "None"):
            cookie["sameSite"] = same_site
        normalized.append(cookie)
    return normalized


def _sanitize_headers(raw_headers: Any) -> dict[str, str]:
    if not isinstance(raw_headers, dict):
        return {}
    cleaned: dict[str, str] = {}
    for key, val in raw_headers.items():
        if isinstance(key, str) and key and val is not None:
            cleaned[key] = str(val)
    return cleaned


def _execute_setup_requests(
    page: Any,
    setup_requests: Any,
    target_url: str,
    target_origin: tuple[str, str, int],
    timeout_ms: int,
    base_headers: dict[str, str] | None = None,
) -> None:
    if not isinstance(setup_requests, list):
        return
    for req in setup_requests[:MAX_ITEMS]:
        if not isinstance(req, dict):
            continue
        method = str(req.get("method") or "POST").upper()
        if method not in VALID_SETUP_METHODS:
            raise ValueError("unsupported_setup_method")
        raw_url = str(req.get("url") or target_url)
        url = _resolve_same_origin_url(raw_url, target_url, target_origin)
        merged_headers = dict(base_headers or {})
        req_headers = _sanitize_headers(req.get("headers"))
        lower_keys = {k.lower(): k for k in merged_headers}
        for key, val in req_headers.items():
            existing = lower_keys.get(key.lower())
            if existing is not None:
                merged_headers.pop(existing, None)
            merged_headers[key] = val
        kwargs: dict[str, Any] = {
            "method": method,
            "headers": merged_headers,
            "timeout": timeout_ms,
            "max_redirects": 0,
        }
        if req.get("json") is not None:
            kwargs["data"] = json.dumps(req["json"])
            if not any(k.lower() == "content-type" for k in kwargs["headers"]):
                kwargs["headers"]["Content-Type"] = "application/json"
        elif isinstance(req.get("form"), dict):
            kwargs["form"] = {str(k): str(v) for k, v in req["form"].items()}
        elif req.get("data") is not None:
            kwargs["data"] = str(req["data"])
        page.request.fetch(url, **kwargs)


def _load_and_validate_job(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_JOB_BYTES:
        raise ValueError("job_too_large")
    if not raw.strip():
        raise ValueError("empty_job")
    job = json.loads(raw.decode("utf-8"))
    if not isinstance(job, dict):
        raise ValueError("invalid_job_object")
    mode = str(job.get("mode") or "").strip().lower()
    if mode not in VALID_MODES:
        raise ValueError(f"unsupported_mode:{mode}")
    target_url = str(job.get("target_url") or "").strip()
    origin = _origin_tuple(target_url)
    if origin is None:
        raise ValueError("invalid_target_url")
    timeout_raw = job.get("timeout_ms", DEFAULT_TIMEOUT_MS)
    try:
        timeout_ms = int(timeout_raw)
    except (TypeError, ValueError):
        timeout_ms = DEFAULT_TIMEOUT_MS
    timeout_ms = max(MIN_TIMEOUT_MS, min(timeout_ms, MAX_TIMEOUT_MS))
    return {
        "mode": mode,
        "target_url": target_url,
        "target_origin": origin,
        "setup_requests": job.get("setup_requests") or [],
        "payload": str(job.get("payload") or ""),
        "canary": str(job.get("canary") or ""),
        "headers": _sanitize_headers(job.get("headers")),
        "cookies": job.get("cookies") or [],
        "postmessage_payload": job.get("postmessage_payload"),
        "csrf_form": job.get("csrf_form") if isinstance(job.get("csrf_form"), dict) else None,
        "timeout_ms": timeout_ms,
    }


def run_probe(job: dict[str, Any]) -> dict[str, Any]:
    from playwright.sync_api import sync_playwright

    mode: str = job["mode"]
    target_url: str = job["target_url"]
    target_origin: tuple[str, str, int] = job["target_origin"]
    payload: str = job["payload"]
    canary: str = job["canary"]
    timeout_ms: int = job["timeout_ms"]
    dialog_messages: list[str] = []
    console_hits: list[str] = []
    dom_matches: list[str] = []
    final_status: int | None = None
    canary_triggered = False
    evidence_kind = "none"
    confirmed = False

    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            headless=True,
            args=[
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-gpu",
                "--disable-extensions",
                "--disable-background-networking",
            ],
        )
        try:
            # Never set extra_http_headers on the context: inject job["headers"]
            # strictly per verified same-origin request in CDP Request stage so
            # auth headers cannot leak across cross-origin requests or redirects.
            context = browser.new_context(
                service_workers="block",
                accept_downloads=False,
                bypass_csp=False,
            )

            extra_headers: dict[str, str] = job["headers"]

            def _attach_cdp_origin_guard(target_page: Any) -> None:
                cdp = context.new_cdp_session(target_page)
                cdp.send(
                    "Fetch.enable",
                    {
                        "patterns": [
                            {"urlPattern": "*", "requestStage": "Request"},
                            {"urlPattern": "*", "requestStage": "Response"},
                        ]
                    },
                )

                def _on_paused(ev: dict[str, Any]) -> None:
                    req_id = ev["requestId"]
                    req = ev.get("request") or {}
                    url = str(req.get("url") or "")
                    status = ev.get("responseStatusCode")
                    try:
                        if status is None:
                            if _origin_tuple(url) != target_origin:
                                cdp.send(
                                    "Fetch.failRequest",
                                    {"requestId": req_id, "errorReason": "BlockedByClient"},
                                )
                                return
                            if extra_headers:
                                hdrs = _merge_cdp_headers(req.get("headers") or {}, extra_headers)
                                cdp.send(
                                    "Fetch.continueRequest",
                                    {"requestId": req_id, "headers": hdrs},
                                )
                            else:
                                cdp.send("Fetch.continueRequest", {"requestId": req_id})
                            return

                        if int(status) in REDIRECT_STATUSES:
                            resp_headers = {
                                str(h.get("name") or "").lower(): str(h.get("value") or "")
                                for h in (ev.get("responseHeaders") or [])
                            }
                            loc = resp_headers.get("location", "")
                            if loc and not _is_same_origin_redirect(url, loc, target_origin):
                                cdp.send(
                                    "Fetch.failRequest",
                                    {"requestId": req_id, "errorReason": "BlockedByClient"},
                                )
                                return
                        cdp.send("Fetch.continueResponse", {"requestId": req_id})
                    except Exception:
                        pass

                cdp.on("Fetch.requestPaused", _on_paused)

            cookies = _normalize_cookies(job["cookies"], target_url, target_origin)
            if cookies:
                context.add_cookies(cookies)

            context.on("page", _attach_cdp_origin_guard)
            page = context.new_page()
            _attach_cdp_origin_guard(page)
            page.set_default_timeout(timeout_ms)
            page.add_init_script(INIT_CANARY_SCRIPT)

            def _on_dialog(dialog: Any) -> None:
                try:
                    if len(dialog_messages) < MAX_ITEMS:
                        dialog_messages.append(_redact_text(dialog.message))
                finally:
                    try:
                        dialog.dismiss()
                    except Exception:
                        pass

            def _on_console(msg: Any) -> None:
                try:
                    text = msg.text or ""
                    if canary and canary in text and len(console_hits) < MAX_ITEMS:
                        console_hits.append(_redact_text(text))
                except Exception:
                    pass

            page.on("dialog", _on_dialog)
            page.on("console", _on_console)

            if mode == "csrf":
                csrf_form = job["csrf_form"]
                if csrf_form and csrf_form.get("action"):
                    action_url = _resolve_same_origin_url(
                        str(csrf_form["action"]), target_url, target_origin
                    )
                    req_method = str(csrf_form.get("method") or "POST").upper()
                    if req_method not in STATE_CHANGING_METHODS:
                        raise ValueError("csrf_method_not_state_changing")
                    raw_fields = csrf_form.get("fields")
                    fields = raw_fields if isinstance(raw_fields, dict) else {}
                    has_csrf_field = any(CSRF_FIELD_RE.search(str(k)) for k in fields)
                    inputs_html = "".join(
                        f'<input type="hidden" name="{html.escape(str(k), quote=True)}" '
                        f'value="{html.escape(str(v), quote=True)}">'
                        for k, v in fields.items()
                    )
                    form_html = (
                        "<!doctype html><html><body>"
                        f'<form id="sl-csrf" method="POST" action="{html.escape(action_url, quote=True)}">'
                        f"{inputs_html}</form></body></html>"
                    )
                    page.set_content(form_html, wait_until="load")
                    csrf_responses: list[Any] = []
                    csrf_failures: list[str] = []

                    def _on_csrf_resp(resp: Any) -> None:
                        if (
                            not csrf_responses
                            and _origin_tuple(resp.url) == target_origin
                            and resp.request.method.upper() in STATE_CHANGING_METHODS
                        ):
                            csrf_responses.append(resp)

                    def _on_csrf_fail(req: Any) -> None:
                        if (
                            not csrf_failures
                            and _origin_tuple(req.url) == target_origin
                            and req.method.upper() in STATE_CHANGING_METHODS
                        ):
                            csrf_failures.append(str(req.failure or "request_failed"))

                    page.on("response", _on_csrf_resp)
                    page.on("requestfailed", _on_csrf_fail)
                    # Use HTMLFormElement.prototype.submit to avoid DOM clobbering
                    # when form fields contain an input named "submit".
                    page.evaluate(
                        "() => HTMLFormElement.prototype.submit.call(document.getElementById('sl-csrf'))"
                    )
                    waited_ms = 0
                    while not csrf_responses and not csrf_failures and waited_ms < timeout_ms:
                        step = min(50, timeout_ms - waited_ms)
                        page.wait_for_timeout(step)
                        waited_ms += step

                    if csrf_responses:
                        response = csrf_responses[0]
                        final_status = response.status
                        # Inspect all_headers() so browser-managed Cookie headers are visible.
                        req_headers = {
                            k.lower(): v for k, v in response.request.all_headers().items()
                        }
                        sent_cookie = bool(req_headers.get("cookie"))
                        sent_csrf_header = any(h in req_headers for h in CSRF_HEADER_NAMES)
                        resp_location = response.headers.get("location")
                        rejected_redirect = _is_csrf_rejection_redirect(final_status, resp_location)
                        if (
                            sent_cookie
                            and not has_csrf_field
                            and not sent_csrf_header
                            and final_status in CSRF_ACCEPTED_STATUSES
                            and not rejected_redirect
                        ):
                            confirmed = True
                            evidence_kind = "csrf_state_change_accepted"
                            dom_matches.append(
                                f"cross-origin form POST accepted with status {final_status} without csrf token"
                            )
                        else:
                            evidence_kind = "csrf_blocked_or_unconfirmed"
                    else:
                        evidence_kind = "csrf_blocked_or_unconfirmed"
                else:
                    response = page.goto(target_url, wait_until="load", timeout=timeout_ms)
                    final_status = response.status if response is not None else None
                    dom_matches = page.evaluate(CSRF_FORM_SCAN_SCRIPT) or []
                    if dom_matches:
                        evidence_kind = "missing_csrf_token_form"
                return _emit(
                    confirmed=confirmed,
                    mode=mode,
                    evidence_kind=evidence_kind,
                    canary_triggered=False,
                    dialog_messages=dialog_messages,
                    console_hits=console_hits,
                    dom_matches=dom_matches,
                    final_status=final_status,
                )

            if mode == "stored_xss":
                _execute_setup_requests(
                    page,
                    job["setup_requests"],
                    target_url,
                    target_origin,
                    timeout_ms,
                    base_headers=job["headers"],
                )
                nav_url = target_url
            else:
                nav_url = _prepare_navigation_url(target_url, mode, payload)

            response = page.goto(nav_url, wait_until="load", timeout=timeout_ms)
            final_status = response.status if response is not None else None

            if mode == "postmessage":
                page.wait_for_timeout(200)
                pm_payload = (
                    job["postmessage_payload"]
                    if job["postmessage_payload"] is not None
                    else payload
                )
                page.evaluate("data => window.postMessage(data, '*')", pm_payload)

            page.wait_for_timeout(500)

            js_hit = bool(page.evaluate("() => Boolean(window.__shadowlens_canary_hit)"))
            dialog_hit = any(
                (canary in msg) if canary else bool(msg) for msg in dialog_messages
            )
            console_exec_hit = bool(
                canary and any(f"SL_EXEC:{canary}" in hit for hit in console_hits)
            )
            dom_matches = page.evaluate(DOM_ACTIVE_MATCH_SCRIPT, canary) or []

            if js_hit:
                canary_triggered = True
                confirmed = True
                evidence_kind = "canary_js_execution"
            elif dialog_hit:
                canary_triggered = True
                confirmed = True
                evidence_kind = "dialog_execution"
            elif console_exec_hit:
                canary_triggered = True
                confirmed = True
                evidence_kind = "console_js_execution"
            elif dom_matches:
                evidence_kind = "dom_active_markup"

            return _emit(
                confirmed=confirmed,
                mode=mode,
                evidence_kind=evidence_kind,
                canary_triggered=canary_triggered,
                dialog_messages=dialog_messages,
                console_hits=console_hits,
                dom_matches=dom_matches,
                final_status=final_status,
            )
        finally:
            browser.close()


def main() -> int:
    mode = ""
    try:
        raw = sys.stdin.buffer.readline(MAX_JOB_BYTES + 1)
        job = _load_and_validate_job(raw.rstrip(b"\r\n"))
        mode = job["mode"]
        result = run_probe(job)
    except Exception as exc:
        result = _emit(mode=mode, error=str(exc))
        sys.stdout.write(json.dumps(result, ensure_ascii=True) + "\n")
        sys.stdout.flush()
        return 1
    sys.stdout.write(json.dumps(result, ensure_ascii=True) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
