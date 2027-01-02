"""Rendering of static HTTP templates, expected observations, and reproduction steps."""

from __future__ import annotations

import json
from typing import Any

from ..auth_poc_harness import build_authenticated_poc_steps
from ..blackboard.models import CandidateFinding
from .common import _PATH_PARAM_RE, _GroundedEndpoint, _norm_path


def _prepare_request_parts(endpoint: _GroundedEndpoint) -> tuple[str, str, str | None, str]:
    method = endpoint.method.upper()
    rendered_path = _PATH_PARAM_RE.sub("<PARAM_VALUE>", endpoint.path)
    has_path_placeholder = "<PARAM_VALUE>" in rendered_path

    primary_params = list(endpoint.params)
    if not primary_params and not has_path_placeholder:
        primary_params = ["param"]

    use_body = method in {"POST", "PUT", "PATCH"}
    query_str = ""
    body_str = ""
    content_type: str | None = None

    if use_body:
        if endpoint.prefer_json:
            content_type = "application/json"
            body_obj = dict.fromkeys(primary_params or ["input"], "<PARAM_VALUE>")
            body_str = json.dumps(body_obj, ensure_ascii=False)
        else:
            content_type = "application/x-www-form-urlencoded"
            body_str = "&".join(f"{name}=<PARAM_VALUE>" for name in (primary_params or ["input"]))
    elif primary_params:
        query_str = "&".join(f"{name}=<PARAM_VALUE>" for name in primary_params)

    target_uri = f"{rendered_path}?{query_str}" if query_str else rendered_path
    return method, target_uri, content_type, body_str


def _render_http_template(
    endpoint: _GroundedEndpoint,
    *,
    auth_bootstrap: dict[str, Any] | None = None,
    zh: bool = False,
) -> tuple[str, list[str] | None]:
    method, target_uri, content_type, body_str = _prepare_request_parts(endpoint)

    if isinstance(auth_bootstrap, dict) and auth_bootstrap.get("requires_auth") is True:
        auth_poc = build_authenticated_poc_steps(
            method=method,
            target_uri=target_uri,
            auth_bootstrap=auth_bootstrap,
            content_type=content_type,
            body_str=body_str,
            params=endpoint.params,
            zh=zh,
        )
        return str(auth_poc["poc_script"]), list(auth_poc["reproduction_steps"])

    # Build curl block
    curl_lines = [f"curl -i -sS -X {method} 'http://<TARGET_HOST>{target_uri}' \\"]
    if content_type:
        curl_lines.append(f"  -H 'Content-Type: {content_type}' \\")
    if body_str:
        curl_lines.append("  -H 'Authorization: <AUTH_HEADER_OR_COOKIE>' \\")
        if content_type == "application/json":
            curl_lines.append(f"  --data-raw '{body_str}'")
        else:
            curl_lines.append(f"  --data '{body_str}'")
    else:
        curl_lines.append("  -H 'Authorization: <AUTH_HEADER_OR_COOKIE>'")
    curl_block = "\n".join(curl_lines)

    # Build raw HTTP/1.1 Burp Repeater block
    http_lines = [
        f"{method} {target_uri} HTTP/1.1",
        "Host: <TARGET_HOST>",
        "Authorization: <AUTH_HEADER_OR_COOKIE>",
    ]
    if content_type:
        http_lines.append(f"Content-Type: {content_type}")
    if body_str:
        http_lines.append("")
        http_lines.append(body_str)
    http_block = "\n".join(http_lines)

    rendered = (
        "# Static Verification Request Template (Not Executed)\n"
        "# curl\n"
        f"{curl_block}\n\n"
        "# Burp Repeater (HTTP/1.1)\n"
        f"{http_block}"
    )
    return rendered, None


def _expected_observation_for_finding(
    finding: CandidateFinding,
    *,
    has_http: bool,
    zh: bool,
) -> str:
    cwe = (finding.cwe_id or "").upper().strip()
    vtype = (finding.vulnerability_type or "").lower()
    sink_ref = (
        f"{_norm_path(finding.file_path)}:{finding.line_start}"
        if finding.file_path and finding.line_start
        else _norm_path(finding.file_path) or "the cited sink"
    )

    if cwe == "CWE-89" or "sql" in vtype:
        return (
            f"在授权测试环境中替换 <PARAM_VALUE> 发送对比请求时，响应结果集、布尔/时延差异或数据库查询日志（位于 {sink_ref}）反映输入改变了 SQL 查询结构（静态推导预期，未实际执行）。"
            if zh
            else f"When comparing benign vs. boundary values for <PARAM_VALUE> in an authorized test environment, response row counts, timing/boolean behavior, or DB logs at {sink_ref} indicate the input alters the SQL query structure (static expectation; not executed)."
        )
    if cwe in {"CWE-22", "CWE-23", "CWE-36"} or "traversal" in vtype or "path" in vtype:
        return (
            f"在授权测试环境中向 {sink_ref} 传入受控路径边界输入时，服务端未拒绝越界路径解析并尝试读取或写入基目录之外的目标路径（静态推导预期，未实际执行）。"
            if zh
            else f"When supplying a controlled path boundary test value to {sink_ref} in an authorized test environment, path normalization fails to confine resolution within the intended base directory (static expectation; not executed)."
        )
    if cwe in {"CWE-78", "CWE-77", "CWE-94", "CWE-917", "CWE-1336"} or any(
        k in vtype for k in ("command", "code_injection", "rce", "ssti", "expression")
    ):
        return (
            f"在授权测试环境中向 {sink_ref} 提供无害表达式或受控标记值时，响应内容或服务端进程/日志出现对应的求值或执行痕迹（静态推导预期，未实际执行）。"
            if zh
            else f"When supplying a benign marker or harmless test expression to {sink_ref} in an authorized test environment, the response or server telemetry reflects evaluation/execution at the sink (static expectation; not executed)."
        )
    if cwe == "CWE-918" or "ssrf" in vtype:
        return (
            f"在授权测试环境中将 <PARAM_VALUE> 指向受控测试回调地址时，服务端在 {sink_ref} 发起出站请求且受控监听器收到对应访问记录（静态推导预期，未实际执行）。"
            if zh
            else f"When pointing <PARAM_VALUE> to an authorized test listener, the server initiates an outbound request at {sink_ref} and the listener records the request (static expectation; not executed)."
        )
    if cwe == "CWE-502" or "deserial" in vtype:
        return (
            f"在授权测试环境中向 {sink_ref} 提交受控序列化测试数据时，反序列化入口在无类型白名单校验的情况下完成对象实例化并触发预期回调/异常日志（静态推导预期，未实际执行）。"
            if zh
            else f"When submitting a controlled serialized test object to {sink_ref} in an authorized test environment, the deserializer instantiates untrusted types without allowlist rejection (static expectation; not executed)."
        )
    if cwe in {"CWE-284", "CWE-287", "CWE-306", "CWE-639", "CWE-862", "CWE-863"} or any(
        k in vtype for k in ("auth", "idor", "access_control", "privilege")
    ):
        return (
            f"在授权测试环境中使用低权限凭据或未携带目标资源权限上下文访问 {sink_ref} 时，接口仍返回 HTTP 200 及越权资源数据或完成状态变更，而非返回 401/403（静态推导预期，未实际执行）。"
            if zh
            else f"When invoking {sink_ref} in an authorized test environment with a lower-privileged session or cross-tenant identifier, the handler succeeds (e.g. HTTP 200) instead of rejecting with 401/403 (static expectation; not executed)."
        )
    if cwe == "CWE-79" or "xss" in vtype:
        return (
            "在授权测试环境中提交无害 HTML 边界标记后，响应页面或前端渲染上下文未进行输出编码，原文出现在 DOM/HTML 响应中（静态推导预期，未实际执行）。"
            if zh
            else "When submitting a benign HTML marker in an authorized test environment, the marker is reflected or rendered unencoded in the response/DOM context (static expectation; not executed)."
        )
    if cwe == "CWE-434" or "upload" in vtype:
        return (
            f"在授权测试环境中上传受控非预期扩展名/MIME 测试文件时，{sink_ref} 未拦截并落盘至可访问目录（静态推导预期，未实际执行）。"
            if zh
            else f"When uploading a controlled test file with a disallowed extension/type in an authorized test environment, {sink_ref} persists it without strict type/location enforcement (static expectation; not executed)."
        )

    if has_http:
        return (
            f"在授权测试环境中替换占位符发送该请求后，服务端沿证据链执行至 {sink_ref} 并返回符合该缺陷特征的响应状态、数据变化或服务端日志（静态推导预期，未实际执行）。"
            if zh
            else f"After replacing placeholders and sending the request in an authorized test environment, execution reaches {sink_ref} and produces the expected status, data, or telemetry confirming the flaw (static expectation; not executed)."
        )
    return (
        f"在授权测试或单元测试环境中按上述代码路径触发 {sink_ref} 后，可观察到缺少防护校验导致的不安全状态变更或异常行为（静态推导预期，未实际执行）。"
        if zh
        else f"When exercising the cited call path into {sink_ref} in an authorized test environment, the missing guard allows the unsafe behavior or state change to be observed (static expectation; not executed)."
    )


def _build_reproduction_steps(
    finding: CandidateFinding,
    endpoint: _GroundedEndpoint | None,
    *,
    zh: bool,
    auth_steps: list[str] | None = None,
) -> list[str]:
    steps: list[str] = []
    if auth_steps:
        steps.extend(auth_steps)
    elif endpoint is not None:
        param_desc = ", ".join(endpoint.params) if endpoint.params else "<PARAM_VALUE>"
        if zh:
            steps.append(
                "准备授权测试环境，将模板中的 <TARGET_HOST> 替换为测试服务地址，并将 <AUTH_HEADER_OR_COOKIE> 替换为有效测试会话凭据。"
            )
            steps.append(
                f"使用 curl 或 Burp Repeater 向 {endpoint.method} {endpoint.path} 发送静态请求模板，并将受控测试值填入参数 {param_desc}（<PARAM_VALUE>）。"
            )
        else:
            steps.append(
                "Prepare an authorized test environment and replace <TARGET_HOST> and <AUTH_HEADER_OR_COOKIE> with test-instance values."
            )
            steps.append(
                f"Send the static request template to {endpoint.method} {endpoint.path} via curl or Burp Repeater with a controlled test value for {param_desc} (<PARAM_VALUE>)."
            )
    else:
        source = finding.evidence_chain[0] if finding.evidence_chain else None
        source_loc = (
            f"{_norm_path(source.file_path)}:{source.line_start}"
            if source
            else (
                f"{_norm_path(finding.file_path)}:{finding.line_start}"
                if finding.file_path and finding.line_start
                else _norm_path(finding.file_path) or "target module"
            )
        )
        source_sym = (source.symbol if source else finding.symbol_name) or ""
        sym_suffix = f" ({source_sym})" if source_sym else ""
        if zh:
            steps.append(
                f"在授权本地/测试环境中加载代码并定位非 HTTP 触发入口 {source_loc}{sym_suffix}。"
            )
            steps.append(
                "构造受控输入或配置前置条件，通过单元测试、CLI 调用或应用生命周期钩子触发该代码路径。"
            )
        else:
            steps.append(
                f"In an authorized local or test environment, locate the non-HTTP entry point at {source_loc}{sym_suffix}."
            )
            steps.append(
                "Trigger the code path with controlled input or preconditions via a targeted unit test, CLI invocation, or application lifecycle hook."
            )

    # Cite grounded propagation/sink hops cleanly
    if finding.evidence_chain:
        hop_refs = [
            f"{_norm_path(s.file_path)}:{s.line_start}" + (f" ({s.symbol})" if s.symbol else "")
            for s in finding.evidence_chain
        ]
        chain_str = " -> ".join(hop_refs)
        if zh:
            steps.append(
                f"核对数据流与触发点：{chain_str}，确认输入在到达最终汇聚点前未经过有效校验或隔离。"
            )
        else:
            steps.append(
                f"Verify propagation along the grounded hops ({chain_str}) and confirm no effective guard blocks the input before the sink."
            )
    return steps
