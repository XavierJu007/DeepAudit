"""Static gRPC .proto schema and server configuration security modeling."""

from __future__ import annotations

import re
from typing import Any

from . import _pm_attr
from .common import _add_finding, _extract_brace_block, _line_of
from .constants import _LOOPBACK_RE


def _parse_proto(rel_path: str, text: str) -> list[dict[str, Any]]:
    line_of = _pm_attr("_line_of", _line_of)
    extract_brace_block = _pm_attr("_extract_brace_block", _extract_brace_block)
    cleaned = re.sub(r"//[^\n]*", "", text)
    cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.S)
    pkg_m = re.search(r"\bpackage\s+([A-Za-z0-9_.]+)\s*;", cleaned)
    pkg = pkg_m.group(1) if pkg_m else ""
    services: list[dict[str, Any]] = []
    for sm in re.finditer(r"\bservice\s+([A-Za-z_]\w*)\s*\{", cleaned):
        svc_name = sm.group(1)
        svc_line = line_of(text, sm.start())
        block, _ = extract_brace_block(cleaned, sm.end() - 1)
        rpcs: list[dict[str, Any]] = []
        for rm in re.finditer(
            r"\brpc\s+([A-Za-z_]\w*)\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*returns\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)",
            block,
        ):
            rpcs.append(
                {
                    "name": rm.group(1),
                    "request_type": rm.group(3),
                    "response_type": rm.group(5),
                    "client_streaming": bool(rm.group(2)),
                    "server_streaming": bool(rm.group(4)),
                    "line": svc_line + line_of(block, rm.start()) - 1,
                }
            )
        services.append(
            {
                "file_path": rel_path,
                "line": svc_line,
                "package": pkg,
                "service": svc_name,
                "rpcs": rpcs,
            }
        )
    return services


def _scan_grpc_source(
    rel_path: str,
    text: str,
    suffix: str,
    grpc_state: dict[str, Any],
    findings: list[dict[str, Any]],
    seen: set[str],
) -> None:
    if "grpc" not in text.lower() and "GrpcService" not in text and "ProtoReflectionService" not in text:
        return
    line_of = _pm_attr("_line_of", _line_of)
    loopback_re = _pm_attr("_LOOPBACK_RE", _LOOPBACK_RE)
    add_finding = _pm_attr("_add_finding", _add_finding)

    lines = text.splitlines()
    server_pat = {
        ".py": re.compile(r"\bgrpc(?:\.aio)?\.server\s*\("),
        ".go": re.compile(r"\bgrpc\.NewServer\s*\("),
        ".java": re.compile(r"@GrpcService\b|\b(?:Netty)?ServerBuilder\.forPort\s*\("),
    }.get(suffix, re.compile(r"\bnew\s+grpc\.Server\s*\("))
    reflection_pat = re.compile(
        r"\b(?:reflection\.enable_server_reflection|reflection\.Register|ProtoReflectionService|ReflectionService)\b"
    )
    interceptor_pat = re.compile(
        r"\b(?:UnaryInterceptor|ChainUnaryInterceptor|StreamInterceptor|ChainStreamInterceptor"
        r"|ServerInterceptor|interceptors\s*=|AuthInterceptor|metadata\.FromIncomingContext"
        r"|invocation_metadata)\b"
    )
    insecure_pat = re.compile(
        r"\b(?:add_insecure_port|WithInsecure|insecure\.NewCredentials|usePlaintext"
        r"|ServerCredentials\.createInsecure|credentials\.createInsecure)\s*\("
    )

    reflection_hit = bool(reflection_pat.search(text))
    has_interceptor = bool(interceptor_pat.search(text))
    insecure_hit = False

    for rm in reflection_pat.finditer(text):
        ln = line_of(text, rm.start())
        add_finding(
            findings,
            seen,
            protocol="grpc",
            rule_id="GRPC-REFLECTION-ENABLED",
            severity="medium",
            title="gRPC server reflection enabled",
            file_path=rel_path,
            line=ln,
            evidence=lines[ln - 1],
            remediation="Disable gRPC reflection in production or restrict it to authenticated internal tools.",
            cwe="CWE-200",
        )

    for im in insecure_pat.finditer(text):
        ln = line_of(text, im.start())
        line_text = lines[ln - 1]
        if loopback_re.search(line_text):
            continue
        insecure_hit = True
        add_finding(
            findings,
            seen,
            protocol="grpc",
            rule_id="GRPC-INSECURE-TRANSPORT",
            severity="high",
            title="gRPC uses insecure plaintext transport outside loopback",
            file_path=rel_path,
            line=ln,
            evidence=line_text,
            remediation="Enable TLS/mTLS transport credentials for non-loopback gRPC endpoints.",
            cwe="CWE-319",
        )

    for sm in server_pat.finditer(text):
        ln = line_of(text, sm.start())
        fw = {".py": "grpcio", ".go": "grpc-go", ".java": "grpc-java"}.get(suffix, "grpc-js")
        grpc_state["servers"].append(
            {
                "file_path": rel_path,
                "line": ln,
                "framework": fw,
                "reflection_enabled": reflection_hit,
                "has_auth_interceptor": has_interceptor,
                "insecure_transport": insecure_hit,
            }
        )
        if not has_interceptor:
            add_finding(
                findings,
                seen,
                protocol="grpc",
                rule_id="GRPC-MISSING-AUTH-INTERCEPTOR",
                severity="high",
                title=f"gRPC server ({fw}) lacks unary/stream auth interceptor",
                file_path=rel_path,
                line=ln,
                evidence=lines[ln - 1],
                remediation="Register unary and stream authentication/authorization interceptors on the gRPC server.",
                cwe="CWE-862",
            )
