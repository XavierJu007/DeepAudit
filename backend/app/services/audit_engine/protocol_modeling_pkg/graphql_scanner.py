"""Static GraphQL SDL and multi-language resolver security modeling."""

from __future__ import annotations

import ast
import re
from typing import Any

from . import _pm_attr
from .common import (
    _add_finding,
    _extract_brace_block,
    _is_id_arg,
    _line_of,
    _py_dotted,
    _window,
)
from .constants import (
    _AUTH_RE,
    _CONFIG_SUFFIXES,
    _GQL_IMPORT_RE,
    _GQL_INTROSPECTION_DEV_GUARD_RE,
    _GQL_INTROSPECTION_ON_RE,
    _GQL_LIMIT_RE,
    _OWNER_CHECK_RE,
)


def _parse_graphql_sdl(rel_path: str, text: str) -> dict[str, Any]:
    cleaned = re.sub(r"#[^\n]*", "", text)
    extract_brace_block = _pm_attr("_extract_brace_block", _extract_brace_block)
    is_id_arg = _pm_attr("_is_id_arg", _is_id_arg)
    types: list[str] = []
    queries: list[dict[str, Any]] = []
    mutations: list[dict[str, Any]] = []
    subscriptions: list[str] = []

    for m in re.finditer(
        r"\b(?:extend\s+)?(type|input|enum|interface)\s+([A-Za-z_]\w*)[^{]*\{",
        cleaned,
    ):
        kind, name = m.group(1), m.group(2)
        block, _ = extract_brace_block(cleaned, m.end() - 1)
        if kind == "type" and name in {"Query", "Mutation", "Subscription"}:
            for line in block.splitlines():
                fm = re.match(r"^\s*([A-Za-z_]\w*)\s*(?:\(([^)]*)\))?\s*:", line)
                if not fm:
                    continue
                fname = fm.group(1)
                raw_args = fm.group(2) or ""
                arg_names = re.findall(r"([A-Za-z_]\w*)\s*:", raw_args)
                id_args = [a for a in arg_names if is_id_arg(a)]
                entry = {"name": fname, "args": arg_names, "id_args": id_args}
                if name == "Query":
                    queries.append(entry)
                elif name == "Mutation":
                    mutations.append(entry)
                else:
                    subscriptions.append(fname)
        else:
            types.append(name)

    return {
        "file_path": rel_path,
        "types": types,
        "queries": queries,
        "mutations": mutations,
        "subscriptions": subscriptions,
    }


def _py_analyze_graphql(
    rel_path: str,
    text: str,
    tree: ast.AST,
    resolvers: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    seen: set[str],
) -> None:
    lines = text.splitlines()
    py_dotted = _pm_attr("_py_dotted", _py_dotted)
    window = _pm_attr("_window", _window)
    auth_re = _pm_attr("_AUTH_RE", _AUTH_RE)
    is_id_arg = _pm_attr("_is_id_arg", _is_id_arg)
    owner_check_re = _pm_attr("_OWNER_CHECK_RE", _OWNER_CHECK_RE)
    add_finding = _pm_attr("_add_finding", _add_finding)

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        dec_names = [py_dotted(d.func if isinstance(d, ast.Call) else d) for d in node.decorator_list]
        is_strawberry = any(
            d.endswith((".field", ".mutation", ".subscription"))
            and ("strawberry" in d or d in {"query.field", "mutation.field", "subscription.field"})
            for d in dec_names
        )
        is_ariadne = any(
            re.search(r"(?:^|\.)(?:query|mutation|subscription)\.field$", d) for d in dec_names
        )
        is_graphene = node.name.startswith("resolve_") and any(
            a.arg in {"info", "root"} for a in node.args.args
        )
        if not (is_strawberry or is_ariadne or is_graphene):
            continue

        fw = "strawberry" if is_strawberry else ("ariadne" if is_ariadne else "graphene")
        is_mutation = any("mutation" in d.lower() for d in dec_names)
        src = ast.get_source_segment(text, node) or window(lines, node.lineno, before=0, after=25)
        dec_src = " ".join(dec_names)
        auth_markers = sorted(set(auth_re.findall(dec_src + "\n" + src)))
        arg_names = [a.arg for a in node.args.args]
        id_args = [a for a in arg_names if is_id_arg(a)]
        has_owner_check = bool(owner_check_re.search(src))

        resolvers.append(
            {
                "file_path": rel_path,
                "line": node.lineno,
                "name": node.name,
                "framework": fw,
                "is_mutation": is_mutation,
                "has_auth_guard": bool(auth_markers),
                "auth_markers": auth_markers[:5],
                "id_arg_names": id_args,
            }
        )
        if not auth_markers:
            add_finding(
                findings,
                seen,
                protocol="graphql",
                rule_id="GQL-RESOLVER-MISSING-AUTH",
                severity="high" if is_mutation else "medium",
                title=f"GraphQL resolver '{node.name}' lacks authz guard",
                file_path=rel_path,
                line=node.lineno,
                evidence=f"{fw} resolver {node.name}({', '.join(arg_names)})",
                remediation="Enforce authentication and permission checks on this resolver or via schema directive.",
                cwe="CWE-862",
            )
        if id_args and not has_owner_check:
            add_finding(
                findings,
                seen,
                protocol="graphql",
                rule_id="GQL-IDOR-HINT",
                severity="high" if not auth_markers else "medium",
                title=f"GraphQL resolver '{node.name}' accepts object ID without ownership check",
                file_path=rel_path,
                line=node.lineno,
                evidence=f"id_args={id_args} in {node.name}",
                remediation="Verify object ownership or tenant scoping against the authenticated principal.",
                cwe="CWE-639",
            )


def _scan_graphql_text(
    rel_path: str,
    text: str,
    suffix: str,
    gql_state: dict[str, Any],
    findings: list[dict[str, Any]],
    seen: set[str],
    tree: ast.AST | None = None,
) -> bool:
    config_suffixes = _pm_attr("_CONFIG_SUFFIXES", _CONFIG_SUFFIXES)
    gql_import_re = _pm_attr("_GQL_IMPORT_RE", _GQL_IMPORT_RE)
    gql_limit_re = _pm_attr("_GQL_LIMIT_RE", _GQL_LIMIT_RE)
    gql_introspection_on_re = _pm_attr("_GQL_INTROSPECTION_ON_RE", _GQL_INTROSPECTION_ON_RE)
    gql_introspection_dev_guard_re = _pm_attr(
        "_GQL_INTROSPECTION_DEV_GUARD_RE", _GQL_INTROSPECTION_DEV_GUARD_RE
    )
    auth_re = _pm_attr("_AUTH_RE", _AUTH_RE)
    owner_check_re = _pm_attr("_OWNER_CHECK_RE", _OWNER_CHECK_RE)
    line_of = _pm_attr("_line_of", _line_of)
    window = _pm_attr("_window", _window)
    extract_brace_block = _pm_attr("_extract_brace_block", _extract_brace_block)
    is_id_arg = _pm_attr("_is_id_arg", _is_id_arg)
    add_finding = _pm_attr("_add_finding", _add_finding)
    py_analyze_graphql = _pm_attr("_py_analyze_graphql", _py_analyze_graphql)

    is_config = suffix in config_suffixes
    has_gql_signal = bool(gql_import_re.search(text))
    if not has_gql_signal and not (is_config and "graphql" in text.lower()):
        return False

    lines = text.splitlines()
    for m in gql_limit_re.finditer(text):
        marker = m.group(0)
        if marker not in gql_state["limit_markers"]:
            gql_state["limit_markers"].append(marker)

    for m in gql_introspection_on_re.finditer(text):
        ln = line_of(text, m.start())
        ctx = window(lines, ln, before=2, after=2)
        if gql_introspection_dev_guard_re.search(ctx):
            continue
        gql_state["introspection_enabled"] = True
        prod_hint = "prod" in rel_path.lower() or bool(re.search(r"\bprod(?:uction)?\b", ctx, re.I))
        ev = m.group(0) if is_config else lines[ln - 1]
        add_finding(
            findings,
            seen,
            protocol="graphql",
            rule_id="GQL-INTROSPECTION-ENABLED",
            severity="medium",
            title="GraphQL introspection or playground enabled"
            + (" in production config" if prod_hint else ""),
            file_path=rel_path,
            line=ln,
            evidence=ev,
            remediation="Disable introspection and interactive playgrounds outside local development.",
            cwe="CWE-200",
        )

    if tree is not None:
        py_analyze_graphql(rel_path, text, tree, gql_state["resolvers"], findings, seen)
    elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        # NestJS @Query / @Mutation / @Subscription
        for m in re.finditer(
            r"@(Query|Mutation|Subscription)\s*\([^)]*\)\s*(?:async\s+)?([A-Za-z_]\w*)\s*\(([^)]*)\)",
            text,
        ):
            op, name, args_str = m.group(1), m.group(2), m.group(3)
            ln = line_of(text, m.start())
            win = window(lines, ln, before=4, after=18)
            auth_markers = sorted(set(auth_re.findall(win)))
            arg_names = re.findall(r"(?:@Args\(['\"]([^'\"]+)['\"]\)|([A-Za-z_]\w*)\s*:)", args_str)
            flat_args = [a or b for a, b in arg_names if (a or b)]
            id_args = [a for a in flat_args if is_id_arg(a)]
            is_mut = op == "Mutation"
            gql_state["resolvers"].append(
                {
                    "file_path": rel_path,
                    "line": ln,
                    "name": name,
                    "framework": "nestjs-graphql",
                    "is_mutation": is_mut,
                    "has_auth_guard": bool(auth_markers),
                    "auth_markers": auth_markers[:5],
                    "id_arg_names": id_args,
                }
            )
            if not auth_markers:
                add_finding(
                    findings,
                    seen,
                    protocol="graphql",
                    rule_id="GQL-RESOLVER-MISSING-AUTH",
                    severity="high" if is_mut else "medium",
                    title=f"GraphQL resolver '{name}' lacks authz guard",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Add @UseGuards(...) or explicit authorization inside the resolver.",
                    cwe="CWE-862",
                )
            if id_args and not owner_check_re.search(win):
                add_finding(
                    findings,
                    seen,
                    protocol="graphql",
                    rule_id="GQL-IDOR-HINT",
                    severity="high" if not auth_markers else "medium",
                    title=f"GraphQL resolver '{name}' accepts object ID without ownership check",
                    file_path=rel_path,
                    line=ln,
                    evidence=f"id_args={id_args} in {name}",
                    remediation="Verify object ownership or tenant scoping against the authenticated principal.",
                    cwe="CWE-639",
                )

        # Apollo / graphql-yoga / express-graphql resolver map: Query: { field: (parent, args, ctx) => ... }
        for bm in re.finditer(r"\b(Query|Mutation|Subscription)\s*:\s*\{", text):
            op = bm.group(1)
            is_mut = op == "Mutation"
            block, _ = extract_brace_block(text, bm.end() - 1)
            base_line = line_of(text, bm.start())
            for fm in re.finditer(
                r"(?m)^\s*(?:async\s+)?([A-Za-z_]\w*)\s*(?::\s*(?:async\s*)?(?:function\s*)?\(([^)]*)\)\s*(?:=>)?|\(([^)]*)\)\s*\{)",
                block,
            ):
                name = fm.group(1)
                args_str = fm.group(2) if fm.group(2) is not None else (fm.group(3) or "")
                ln = base_line + line_of(block, fm.start()) - 1
                win = window(lines, ln, before=0, after=16)
                auth_markers = sorted(set(auth_re.findall(win)))
                id_args = [a for a in re.findall(r"\b([A-Za-z_]\w*)\b", args_str) if is_id_arg(a)]
                gql_state["resolvers"].append(
                    {
                        "file_path": rel_path,
                        "line": ln,
                        "name": name,
                        "framework": "graphql-js",
                        "is_mutation": is_mut,
                        "has_auth_guard": bool(auth_markers),
                        "auth_markers": auth_markers[:5],
                        "id_arg_names": id_args,
                    }
                )
                if not auth_markers:
                    add_finding(
                        findings,
                        seen,
                        protocol="graphql",
                        rule_id="GQL-RESOLVER-MISSING-AUTH",
                        severity="high" if is_mut else "medium",
                        title=f"GraphQL {op.lower()} resolver '{name}' lacks authz guard",
                        file_path=rel_path,
                        line=ln,
                        evidence=lines[ln - 1],
                        remediation="Check context.user and enforce RBAC/ownership inside the resolver.",
                        cwe="CWE-862",
                    )
                if id_args and not owner_check_re.search(win):
                    add_finding(
                        findings,
                        seen,
                        protocol="graphql",
                        rule_id="GQL-IDOR-HINT",
                        severity="high" if not auth_markers else "medium",
                        title=f"GraphQL resolver '{name}' accepts object ID without ownership check",
                        file_path=rel_path,
                        line=ln,
                        evidence=f"id_args={id_args} in {name}",
                        remediation="Verify object ownership or tenant scoping against context.user.",
                        cwe="CWE-639",
                    )
    elif suffix == ".go":
        for m in re.finditer(
            r"func\s*\(\s*\w+\s+\*(query|mutation|subscription)Resolver\s*\)\s*([A-Za-z_]\w*)\s*\(([^)]*)\)",
            text,
        ):
            op, name, args_str = m.group(1), m.group(2), m.group(3)
            ln = line_of(text, m.start())
            win = window(lines, ln, before=0, after=22)
            auth_markers = sorted(set(auth_re.findall(win)))
            id_args = [a for a in re.findall(r"\b([A-Za-z_]\w*)\b", args_str) if is_id_arg(a)]
            is_mut = op == "mutation"
            gql_state["resolvers"].append(
                {
                    "file_path": rel_path,
                    "line": ln,
                    "name": name,
                    "framework": "gqlgen",
                    "is_mutation": is_mut,
                    "has_auth_guard": bool(auth_markers),
                    "auth_markers": auth_markers[:5],
                    "id_arg_names": id_args,
                }
            )
            if not auth_markers:
                add_finding(
                    findings,
                    seen,
                    protocol="graphql",
                    rule_id="GQL-RESOLVER-MISSING-AUTH",
                    severity="high" if is_mut else "medium",
                    title=f"GraphQL resolver '{name}' lacks authz guard",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Enforce authentication and authorization middleware or resolver checks.",
                    cwe="CWE-862",
                )
            if id_args and not owner_check_re.search(win):
                add_finding(
                    findings,
                    seen,
                    protocol="graphql",
                    rule_id="GQL-IDOR-HINT",
                    severity="high" if not auth_markers else "medium",
                    title=f"GraphQL resolver '{name}' accepts object ID without ownership check",
                    file_path=rel_path,
                    line=ln,
                    evidence=f"id_args={id_args} in {name}",
                    remediation="Check object ownership/tenant ID against the authenticated context user.",
                    cwe="CWE-639",
                )
    elif suffix == ".java":
        for m in re.finditer(
            r"@(QueryMapping|MutationMapping|SubscriptionMapping|SchemaMapping)\b[^\n]*\n(?:\s*@\w+[^\n]*\n)*\s*(?:public|private|protected)?\s*[\w<>,\s]+\s+([A-Za-z_]\w*)\s*\(([^)]*)\)",
            text,
        ):
            op, name, args_str = m.group(1), m.group(2), m.group(3)
            ln = line_of(text, m.start())
            win = window(lines, ln, before=3, after=18)
            auth_markers = sorted(set(auth_re.findall(win)))
            id_args = [a for a in re.findall(r"\b([A-Za-z_]\w*)\b", args_str) if is_id_arg(a)]
            is_mut = op == "MutationMapping"
            gql_state["resolvers"].append(
                {
                    "file_path": rel_path,
                    "line": ln,
                    "name": name,
                    "framework": "graphql-java",
                    "is_mutation": is_mut,
                    "has_auth_guard": bool(auth_markers),
                    "auth_markers": auth_markers[:5],
                    "id_arg_names": id_args,
                }
            )
            if not auth_markers:
                add_finding(
                    findings,
                    seen,
                    protocol="graphql",
                    rule_id="GQL-RESOLVER-MISSING-AUTH",
                    severity="high" if is_mut else "medium",
                    title=f"GraphQL resolver '{name}' lacks authz guard",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Add @PreAuthorize or explicit authorization checks on the resolver method.",
                    cwe="CWE-862",
                )
            if id_args and not owner_check_re.search(win):
                add_finding(
                    findings,
                    seen,
                    protocol="graphql",
                    rule_id="GQL-IDOR-HINT",
                    severity="high" if not auth_markers else "medium",
                    title=f"GraphQL resolver '{name}' accepts object ID without ownership check",
                    file_path=rel_path,
                    line=ln,
                    evidence=f"id_args={id_args} in {name}",
                    remediation="Verify object ownership or tenant scoping against the authenticated principal.",
                    cwe="CWE-639",
                )
    return True
