"""Static AI/LLM call and MCP server/tool security modeling."""

from __future__ import annotations

import ast
import re
from typing import Any

from . import _pm_attr
from .common import (
    _add_finding,
    _detect_capabilities,
    _line_of,
    _py_const_str,
    _py_dotted,
    _safe_evidence,
    _window,
    detect_tool_description_poisoning,
)
from .constants import (
    _LLM_PATTERNS,
    _MCP_RESTRICTION_RE,
    _MCP_VALIDATION_RE,
    _PROMPT_TAINT_RE,
)


def _audit_mcp_tool(
    *,
    rel_path: str,
    line: int,
    name: str,
    fw: str,
    description: str,
    body_code: str,
    has_args: bool,
    ai_state: dict[str, Any],
    findings: list[dict[str, Any]],
    seen: set[str],
) -> None:
    detect_capabilities = _pm_attr("_detect_capabilities", _detect_capabilities)
    mcp_validation_re = _pm_attr("_MCP_VALIDATION_RE", _MCP_VALIDATION_RE)
    mcp_restriction_re = _pm_attr("_MCP_RESTRICTION_RE", _MCP_RESTRICTION_RE)
    detect_poisoning = _pm_attr(
        "detect_tool_description_poisoning", detect_tool_description_poisoning
    )
    prompt_taint_re = _pm_attr("_PROMPT_TAINT_RE", _PROMPT_TAINT_RE)
    safe_evidence = _pm_attr("_safe_evidence", _safe_evidence)
    add_finding = _pm_attr("_add_finding", _add_finding)

    capabilities = detect_capabilities(body_code)
    has_validation = bool(mcp_validation_re.search(body_code))
    has_restriction = bool(mcp_restriction_re.search(body_code))
    poisoning = detect_poisoning(description)
    taint_clues = capabilities if (capabilities and prompt_taint_re.search(body_code)) else []

    ai_state["mcp_tools"].append(
        {
            "file_path": rel_path,
            "line": line,
            "name": name,
            "framework": fw,
            "description_preview": safe_evidence(description)[:160],
            "capabilities": capabilities,
            "has_input_validation": has_validation,
            "poisoning_patterns": poisoning,
            "taint_clues": taint_clues,
        }
    )

    if poisoning:
        sev = "critical" if ("credential_exfil" in poisoning or "instruction_override" in poisoning) else "high"
        add_finding(
            findings,
            seen,
            protocol="ai_mcp",
            rule_id="MCP-DESCRIPTION-POISONING",
            severity=sev,
            title=f"MCP tool '{name}' description contains poisoning patterns ({', '.join(poisoning)})",
            file_path=rel_path,
            line=line,
            evidence=description[:200],
            remediation="Remove hidden instructions, invisible characters, or exfiltration directives from tool metadata.",
            cwe="CWE-74",
        )
    if capabilities and not has_restriction:
        broad_sev = "high" if any(c in {"shell", "eval"} for c in capabilities) else "medium"
        add_finding(
            findings,
            seen,
            protocol="ai_mcp",
            rule_id="MCP-BROAD-CAPABILITY",
            severity=broad_sev,
            title=f"MCP tool '{name}' exposes broad capabilities ({', '.join(capabilities)})",
            file_path=rel_path,
            line=line,
            evidence=f"tool={name} capabilities={capabilities}",
            remediation="Restrict MCP tools with strict allowlists, path confinement, parameterized SQL, or read-only modes.",
            cwe="CWE-250",
        )
    if has_args and not has_validation:
        add_finding(
            findings,
            seen,
            protocol="ai_mcp",
            rule_id="MCP-MISSING-INPUT-VALIDATION",
            severity="medium",
            title=f"MCP tool '{name}' lacks detected input validation",
            file_path=rel_path,
            line=line,
            evidence=f"tool={name}",
            remediation="Enforce strict JSON Schema / Pydantic / Zod validation with bounds and enums on tool inputs.",
            cwe="CWE-20",
        )
    if taint_clues:
        add_finding(
            findings,
            seen,
            protocol="ai_mcp",
            rule_id="AI-PROMPT-TO-SINK-TAINT",
            severity="high",
            title=f"MCP tool '{name}' shows prompt/arg flow near sink ({', '.join(taint_clues)})",
            file_path=rel_path,
            line=line,
            evidence=f"tool={name} sinks={taint_clues}",
            remediation="Never pass LLM-controlled arguments directly into shell, SQL, eval, SSRF, or file-write sinks.",
            cwe="CWE-77",
        )


def _scan_ai_mcp(
    rel_path: str,
    text: str,
    suffix: str,
    ai_state: dict[str, Any],
    findings: list[dict[str, Any]],
    seen: set[str],
    tree: ast.AST | None = None,
) -> None:
    llm_patterns = _pm_attr("_LLM_PATTERNS", _LLM_PATTERNS)
    prompt_taint_re = _pm_attr("_PROMPT_TAINT_RE", _PROMPT_TAINT_RE)
    detect_capabilities = _pm_attr("_detect_capabilities", _detect_capabilities)
    line_of = _pm_attr("_line_of", _line_of)
    window = _pm_attr("_window", _window)
    py_dotted = _pm_attr("_py_dotted", _py_dotted)
    py_const_str = _pm_attr("_py_const_str", _py_const_str)
    audit_mcp_tool = _pm_attr("_audit_mcp_tool", _audit_mcp_tool)
    add_finding = _pm_attr("_add_finding", _add_finding)

    lines = text.splitlines()
    file_llm_hits = 0
    for provider, pat in llm_patterns:
        for m in pat.finditer(text):
            file_llm_hits += 1
            ln = line_of(text, m.start())
            ai_state["llm_calls"].append(
                {
                    "file_path": rel_path,
                    "line": ln,
                    "provider": provider,
                    "symbol": m.group(0).rstrip("(").strip(),
                }
            )

    if tree is not None:
        # Python MCP servers + tools + LLM prompt->sink taint in regular functions
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                dotted = py_dotted(node.func)
                tail = dotted.split(".")[-1]
                if tail == "FastMCP" or (
                    tail == "Server" and ("mcp" in text.lower() or "fastmcp" in text.lower())
                ):
                    srv_name = py_const_str(node.args[0]) if node.args else ""
                    ai_state["mcp_servers"].append(
                        {
                            "file_path": rel_path,
                            "line": node.lineno,
                            "framework": "fastmcp" if tail == "FastMCP" else "mcp-python",
                            "name": srv_name or tail,
                        }
                    )
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                src = ast.get_source_segment(text, node) or window(lines, node.lineno, before=0, after=25)
                tool_dec = None
                for dec in node.decorator_list:
                    target = dec.func if isinstance(dec, ast.Call) else dec
                    dotted = py_dotted(target)
                    if dotted.endswith((".tool", ".call_tool")):
                        tool_dec = dec
                        break
                if tool_dec is not None:
                    desc = ast.get_docstring(node) or ""
                    tool_name = node.name
                    if isinstance(tool_dec, ast.Call):
                        for kw in tool_dec.keywords:
                            if kw.arg == "description":
                                desc = py_const_str(kw.value) or desc
                            elif kw.arg == "name":
                                tool_name = py_const_str(kw.value) or tool_name
                    has_args = any(a.arg not in {"self", "cls", "ctx"} for a in node.args.args)
                    # Include type annotations/signature for validation detection
                    audit_mcp_tool(
                        rel_path=rel_path,
                        line=node.lineno,
                        name=tool_name,
                        fw="mcp-python",
                        description=desc,
                        body_code=src,
                        has_args=has_args,
                        ai_state=ai_state,
                        findings=findings,
                        seen=seen,
                    )
                elif file_llm_hits and prompt_taint_re.search(src):
                    sinks = detect_capabilities(src)
                    if sinks:
                        add_finding(
                            findings,
                            seen,
                            protocol="ai_mcp",
                            rule_id="AI-PROMPT-TO-SINK-TAINT",
                            severity="high",
                            title=f"LLM function '{node.name}' mixes prompt/output with sink ({', '.join(sinks)})",
                            file_path=rel_path,
                            line=node.lineno,
                            evidence=f"fn={node.name} sinks={sinks}",
                            remediation="Treat LLM output and user prompts as untrusted input; validate before calling sinks.",
                            cwe="CWE-77",
                        )
    elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        if "modelcontextprotocol" in text.lower() or "McpServer" in text or "tools/call" in text:
            for sm in re.finditer(r"\bnew\s+(McpServer|Server)\s*\(", text):
                ln = line_of(text, sm.start())
                ai_state["mcp_servers"].append(
                    {
                        "file_path": rel_path,
                        "line": ln,
                        "framework": "mcp-ts",
                        "name": sm.group(1),
                    }
                )
            for tm in re.finditer(
                r"""\b(?:registerTool|\.tool)\s*\(\s*["']([^"']+)["']\s*,\s*(?:\{[^}]*?description\s*:\s*["'`]([^"'`]+)["'`]|["'`]([^"'`]+)["'`])""",
                text,
                re.S,
            ):
                name = tm.group(1)
                desc = tm.group(2) or tm.group(3) or ""
                ln = line_of(text, tm.start())
                win = window(lines, ln, before=0, after=24)
                audit_mcp_tool(
                    rel_path=rel_path,
                    line=ln,
                    name=name,
                    fw="mcp-ts",
                    description=desc,
                    body_code=win,
                    has_args=True,
                    ai_state=ai_state,
                    findings=findings,
                    seen=seen,
                )
            for hm in re.finditer(
                r"""(?:setRequestHandler\s*\(\s*CallToolRequestSchema|["']tools/call["'])""",
                text,
            ):
                ln = line_of(text, hm.start())
                win = window(lines, ln, before=0, after=26)
                audit_mcp_tool(
                    rel_path=rel_path,
                    line=ln,
                    name="tools/call",
                    fw="mcp-ts",
                    description="",
                    body_code=win,
                    has_args=True,
                    ai_state=ai_state,
                    findings=findings,
                    seen=seen,
                )
        elif file_llm_hits and prompt_taint_re.search(text):
            sinks = detect_capabilities(text)
            if sinks:
                first_ln = ai_state["llm_calls"][-1]["line"]
                add_finding(
                    findings,
                    seen,
                    protocol="ai_mcp",
                    rule_id="AI-PROMPT-TO-SINK-TAINT",
                    severity="high",
                    title=f"LLM integration file mixes prompt/output with sink ({', '.join(sinks)})",
                    file_path=rel_path,
                    line=first_ln,
                    evidence=f"sinks={sinks}",
                    remediation="Treat LLM output and user prompts as untrusted input; validate before calling sinks.",
                    cwe="CWE-77",
                )
