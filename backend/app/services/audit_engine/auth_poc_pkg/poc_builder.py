"""2-step authenticated static curl and Burp Repeater PoC template synthesis."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from . import _auth_attr
from .text_and_paths import _normalize_endpoint


def build_authenticated_poc_steps(
    *,
    method: str,
    target_uri: str,
    auth_bootstrap: dict[str, Any],
    content_type: str | None = None,
    body_str: str = "",
    params: tuple[str, ...] = (),
    zh: bool = False,
) -> dict[str, Any]:
    """Build 2-step authenticated static curl & Burp Repeater templates (never executed).

    Step 1 acquires an authenticated token or session cookie from ``login_endpoint``.
    Step 2 replays the exploit request carrying ``Authorization: Bearer <TOKEN>`` or
    ``Cookie: <SESSION>``.
    """
    normalize_endpoint: Callable[[str], str] = _auth_attr(
        "_normalize_endpoint", _normalize_endpoint
    )

    mechanism = str(auth_bootstrap.get("mechanism") or "authenticated")
    login_endpoint = normalize_endpoint(str(auth_bootstrap.get("login_endpoint") or "/login"))
    login_ct = str(auth_bootstrap.get("login_content_type") or "application/json")
    auth_kind = str(auth_bootstrap.get("auth_kind") or "").lower()
    raw_header = str(auth_bootstrap.get("cookie_or_header") or "").strip()

    if not auth_kind:
        auth_kind = "cookie" if raw_header.lower().startswith("cookie:") else "bearer"
    if not raw_header:
        raw_header = (
            "Cookie: <SESSION>" if auth_kind == "cookie" else "Authorization: Bearer <TOKEN>"
        )

    if login_ct == "application/x-www-form-urlencoded":
        login_body = "username=<TEST_USER>&password=<TEST_PASS>"
        login_data_flag = f"  --data '{login_body}'"
    else:
        login_ct = "application/json"
        login_body = '{"username": "<TEST_USER>", "password": "<TEST_PASS>"}'
        login_data_flag = f"  --data-raw '{login_body}'"

    step1_curl_lines = [
        f"curl -i -sS -X POST 'http://<TARGET_HOST>{login_endpoint}' \\",
        f"  -H 'Content-Type: {login_ct}' \\",
        login_data_flag,
    ]
    step1_curl = "\n".join(step1_curl_lines)

    upper_method = method.upper()
    step2_curl_lines = [f"curl -i -sS -X {upper_method} 'http://<TARGET_HOST>{target_uri}' \\"]
    if content_type:
        step2_curl_lines.append(f"  -H 'Content-Type: {content_type}' \\")
    if body_str:
        step2_curl_lines.append(f"  -H '{raw_header}' \\")
        if content_type == "application/json":
            step2_curl_lines.append(f"  --data-raw '{body_str}'")
        else:
            step2_curl_lines.append(f"  --data '{body_str}'")
    else:
        step2_curl_lines.append(f"  -H '{raw_header}'")
    step2_curl = "\n".join(step2_curl_lines)

    step1_http_lines = [
        f"POST {login_endpoint} HTTP/1.1",
        "Host: <TARGET_HOST>",
        f"Content-Type: {login_ct}",
        "",
        login_body,
    ]
    step1_http = "\n".join(step1_http_lines)

    step2_http_lines = [
        f"{upper_method} {target_uri} HTTP/1.1",
        "Host: <TARGET_HOST>",
        raw_header,
    ]
    if content_type:
        step2_http_lines.append(f"Content-Type: {content_type}")
    if body_str:
        step2_http_lines.append("")
        step2_http_lines.append(body_str)
    step2_http = "\n".join(step2_http_lines)

    poc_script = (
        "# Static Verification Request Template (Not Executed)\n"
        f"# Step 1: Login / Token Acquisition ({mechanism}) - curl\n"
        f"{step1_curl}\n\n"
        "# Step 2: Authenticated Verification Request - curl\n"
        f"{step2_curl}\n\n"
        f"# Burp Repeater (HTTP/1.1) - Step 1: Login ({mechanism})\n"
        f"{step1_http}\n\n"
        "# Burp Repeater (HTTP/1.1) - Step 2: Authenticated Verification Request\n"
        f"{step2_http}"
    )

    param_desc = ", ".join(params) if params else "<PARAM_VALUE>"
    token_label = "<SESSION>" if auth_kind == "cookie" else "<TOKEN>"
    if zh:
        reproduction_steps = [
            (
                f"步骤 1（身份认证，{mechanism}）：在授权测试环境中将 <TARGET_HOST> 及 <TEST_USER>/<TEST_PASS> "
                f"替换为测试账号，向 POST {login_endpoint} 发送登录请求并提取 {token_label}（{raw_header}）。"
            ),
            (
                f"步骤 2（携带认证凭据触发目标接口）：使用 curl 或 Burp Repeater 携带 {raw_header} "
                f"向 {upper_method} {target_uri.split('?', 1)[0]} 发送请求，并将受控测试值填入参数 {param_desc}（<PARAM_VALUE>）。"
            ),
        ]
    else:
        reproduction_steps = [
            (
                f"Step 1 (Authenticate via {mechanism}): In an authorized test environment, replace "
                f"<TARGET_HOST> and <TEST_USER>/<TEST_PASS>, send POST {login_endpoint}, and capture "
                f"{token_label} for '{raw_header}'."
            ),
            (
                f"Step 2 (Send Authenticated Request): Replay {upper_method} {target_uri.split('?', 1)[0]} "
                f"via curl or Burp Repeater with '{raw_header}' and a controlled test value for "
                f"{param_desc} (<PARAM_VALUE>)."
            ),
        ]

    return {
        "poc_script": poc_script,
        "step1_curl": step1_curl,
        "step2_curl": step2_curl,
        "step1_http_raw": step1_http,
        "step2_http_raw": step2_http,
        "reproduction_steps": reproduction_steps,
        "auth_header_or_cookie": raw_header,
    }
