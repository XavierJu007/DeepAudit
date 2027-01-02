"""Java and Kotlin Tree-sitter structural AST security scanners."""

from __future__ import annotations

import re
from typing import Any

from tree_sitter import Node

from . import _ar_attr
from .common import (
    _collect_dynamic_vars,
    _emit,
    _is_const_expr,
    _is_dynamic_string_expr,
    _node_text,
    _strip_quotes,
    _walk,
)
from .constants import (
    _JVM_JNDI_CTX_RE,
    _JVM_OIS_RE,
    _JVM_SPEL_CTX_RE,
    _SHELL_BINARIES,
    _SHELL_FLAGS,
    _SQL_METHODS_JVM,
)


def _collect_jvm_context(
    root: Node, lang: str, src: bytes, has_jndi_ctx: bool
) -> tuple[set[str], set[str], set[str], set[str], set[str]]:
    walk = _ar_attr("_walk", _walk)
    node_text = _ar_attr("_node_text", _node_text)
    jvm_spel_ctx_re = _ar_attr("_JVM_SPEL_CTX_RE", _JVM_SPEL_CTX_RE)

    simple_ctx_vars: set[str] = set()
    spel_vars: set[str] = set()
    jndi_vars: set[str] = set()
    runtime_vars: set[str] = set()
    safe_ois_vars: set[str] = set()

    def _record(var_name: str, type_txt: str, init_txt: str) -> None:
        if not var_name:
            return
        if "SimpleEvaluationContext" in type_txt or "SimpleEvaluationContext" in init_txt:
            simple_ctx_vars.add(var_name)
        if jvm_spel_ctx_re.search(type_txt) or jvm_spel_ctx_re.search(init_txt):
            spel_vars.add(var_name)
        if (
            "InitialContext" in type_txt
            or "InitialDirContext" in type_txt
            or "InitialContext" in init_txt
            or "InitialDirContext" in init_txt
            or (has_jndi_ctx and type_txt.rsplit(".", 1)[-1] == "Context")
        ):
            jndi_vars.add(var_name)
        if "Runtime.getRuntime()" in init_txt:
            runtime_vars.add(var_name)
        if "ValidatingObjectInputStream" in type_txt or "ValidatingObjectInputStream" in init_txt:
            safe_ois_vars.add(var_name)

    for node in walk(root):
        if lang == "java":
            if node.type in {"local_variable_declaration", "field_declaration"}:
                type_node = node.child_by_field_name("type")
                type_txt = node_text(type_node, src) if type_node else ""
                for child in node.named_children:
                    if child.type == "variable_declarator":
                        name_n = child.child_by_field_name("name")
                        val_n = child.child_by_field_name("value")
                        if name_n is not None:
                            _record(
                                node_text(name_n, src),
                                type_txt,
                                node_text(val_n, src) if val_n else "",
                            )
            elif node.type == "formal_parameter":
                type_node = node.child_by_field_name("type")
                name_n = node.child_by_field_name("name")
                if name_n is not None:
                    _record(
                        node_text(name_n, src),
                        node_text(type_node, src) if type_node else "",
                        "",
                    )
            elif node.type == "method_invocation":
                name_n = node.child_by_field_name("name")
                obj_n = node.child_by_field_name("object")
                if name_n and obj_n and node_text(name_n, src) == "setObjectInputFilter":
                    safe_ois_vars.add(node_text(obj_n, src))
        else:
            if node.type == "property_declaration" and len(node.named_children) >= 2:
                vd = next(
                    (c for c in node.named_children if c.type == "variable_declaration"), None
                )
                if vd is not None:
                    type_n = next((c for c in vd.named_children if c.type == "user_type"), None)
                    ident_n = next(
                        (c for c in vd.named_children if c.type == "simple_identifier"), None
                    )
                    if ident_n is not None:
                        _record(
                            node_text(ident_n, src),
                            node_text(type_n, src) if type_n else "",
                            node_text(node.named_children[-1], src),
                        )
            elif node.type == "parameter":
                ident_n = next(
                    (c for c in node.named_children if c.type == "simple_identifier"), None
                )
                type_n = next((c for c in node.named_children if c.type == "user_type"), None)
                if ident_n is not None:
                    _record(
                        node_text(ident_n, src),
                        node_text(type_n, src) if type_n else "",
                        "",
                    )
            elif node.type == "call_expression":
                ch = node.named_children
                if len(ch) >= 2 and ch[0].type == "navigation_expression":
                    nav_txt = node_text(ch[0], src)
                    if nav_txt.endswith(".setObjectInputFilter"):
                        safe_ois_vars.add(nav_txt.rsplit(".", 1)[0].rstrip("?"))
    return simple_ctx_vars, spel_vars, jndi_vars, runtime_vars, safe_ois_vars


def _has_safe_spel_get_value_chain(
    node: Node, lang: str, src: bytes, simple_ctx_vars: set[str]
) -> bool:
    node_text = _ar_attr("_node_text", _node_text)
    args_text = ""
    if lang == "java":
        parent = node.parent
        if (
            parent is not None
            and parent.type == "method_invocation"
            and parent.child_by_field_name("object") == node
        ):
            pname = parent.child_by_field_name("name")
            pargs = parent.child_by_field_name("arguments")
            if pname and pargs and node_text(pname, src) == "getValue":
                args_text = node_text(pargs, src)
    else:
        nav = node.parent
        call = nav.parent if nav is not None and nav.type == "navigation_expression" else None
        if (
            call is not None
            and call.type == "call_expression"
            and len(call.named_children) >= 2
            and call.named_children[0] == nav
            and nav is not None
            and len(nav.named_children) >= 2
            and nav.named_children[0] == node
            and node_text(nav.named_children[1], src).lstrip("?.") == "getValue"
        ):
            args_text = node_text(call.named_children[1], src)
    if not args_text or "StandardEvaluationContext" in args_text:
        return False
    if "SimpleEvaluationContext" in args_text:
        return True
    return any(re.search(rf"\b{re.escape(v)}\b", args_text) for v in simple_ctx_vars)


def _extract_jvm_exec_array_elems(arg: Node, lang: str, src: bytes) -> list[Node] | None:
    node_text = _ar_attr("_node_text", _node_text)
    inner = arg.named_children[0] if arg.type == "value_argument" and arg.named_children else arg
    if lang == "java" and inner.type == "array_creation_expression":
        init = next((c for c in inner.named_children if c.type == "array_initializer"), None)
        return list(init.named_children) if init is not None else []
    if lang == "kotlin" and inner.type == "call_expression" and len(inner.named_children) >= 2:
        fn_txt = node_text(inner.named_children[0], src)
        if fn_txt in {"arrayOf", "listOf"}:
            holder = next(
                (c for c in inner.named_children[1].named_children if c.type == "value_arguments"),
                None,
            )
            if holder is not None:
                return [
                    c.named_children[0] if c.named_children else c
                    for c in holder.named_children
                    if c.type == "value_argument"
                ]
    return None


def _scan_java_kotlin(
    root: Node,
    src: bytes,
    lang: str,
    file_path: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    emit = _ar_attr("_emit", _emit)
    walk = _ar_attr("_walk", _walk)
    node_text = _ar_attr("_node_text", _node_text)
    strip_quotes = _ar_attr("_strip_quotes", _strip_quotes)
    is_const_expr = _ar_attr("_is_const_expr", _is_const_expr)
    is_dynamic_string_expr = _ar_attr("_is_dynamic_string_expr", _is_dynamic_string_expr)
    collect_dynamic_vars = _ar_attr("_collect_dynamic_vars", _collect_dynamic_vars)
    collect_jvm_context = _ar_attr("_collect_jvm_context", _collect_jvm_context)
    has_safe_spel_chain = _ar_attr("_has_safe_spel_get_value_chain", _has_safe_spel_get_value_chain)
    extract_exec_array = _ar_attr("_extract_jvm_exec_array_elems", _extract_jvm_exec_array_elems)
    jvm_ois_re = _ar_attr("_JVM_OIS_RE", _JVM_OIS_RE)
    jvm_spel_ctx_re = _ar_attr("_JVM_SPEL_CTX_RE", _JVM_SPEL_CTX_RE)
    jvm_jndi_ctx_re = _ar_attr("_JVM_JNDI_CTX_RE", _JVM_JNDI_CTX_RE)
    sql_methods_jvm = _ar_attr("_SQL_METHODS_JVM", _SQL_METHODS_JVM)
    shell_binaries = _ar_attr("_SHELL_BINARIES", _SHELL_BINARIES)
    shell_flags = _ar_attr("_SHELL_FLAGS", _SHELL_FLAGS)

    source_text = src.decode("utf-8", errors="ignore")
    has_ois = bool(jvm_ois_re.search(source_text))
    has_spel = bool(jvm_spel_ctx_re.search(source_text))
    has_jndi = bool(jvm_jndi_ctx_re.search(source_text))
    simple_ctx_vars, spel_vars, jndi_vars, runtime_vars, safe_ois_vars = collect_jvm_context(
        root, lang, src, has_jndi
    )
    dyn_vars = collect_dynamic_vars(root, lang, src)

    for node in walk(root):
        line = node.start_point.row + 1
        if lang == "java" and node.type == "method_invocation":
            name_node = node.child_by_field_name("name")
            obj_node = node.child_by_field_name("object")
            args_node = node.child_by_field_name("arguments")
            if not name_node or not args_node:
                continue
            method = node_text(name_node, src)
            obj_text = node_text(obj_node, src) if obj_node else ""
            args = [c for c in args_node.named_children if c.type != "comment"]
        elif lang == "kotlin" and node.type == "call_expression":
            children = node.named_children
            if len(children) < 2 or children[0].type != "navigation_expression":
                continue
            nav_text = node_text(children[0], src)
            if "." not in nav_text:
                continue
            obj_text, method = nav_text.rsplit(".", 1)
            obj_text = obj_text.rstrip("?")
            args_holder = next(
                (c for c in children[1].named_children if c.type == "value_arguments"),
                None,
            )
            args = (
                [c for c in args_holder.named_children if c.type == "value_argument"]
                if args_holder
                else []
            )
        else:
            continue

        if method in sql_methods_jvm and args:
            if is_dynamic_string_expr(args[0], lang, src, dyn_vars):
                emit(
                    out,
                    seen,
                    pattern_id="ast-jvm-sqli-statement",
                    title=f"{lang.title()} SQL injection via dynamic Statement.{method}()",
                    title_zh=f"{lang.title()} AST 检出 Statement.{method}() 动态拼接 SQL 注入",
                    cwe_id="CWE-89",
                    severity="critical",
                    category="sqli",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Use PreparedStatement with positional ? placeholders instead of string concatenation.",
                )

        if (
            method == "exec"
            and ("Runtime.getRuntime()" in obj_text or obj_text in runtime_vars)
            and args
        ):
            array_elems = extract_exec_array(args[0], lang, src)
            is_cmdi = False
            if array_elems is not None:
                if (
                    len(array_elems) >= 3
                    and strip_quotes(node_text(array_elems[0], src)) in shell_binaries
                    and strip_quotes(node_text(array_elems[1], src)) in shell_flags
                    and not is_const_expr(array_elems[2], lang)
                ):
                    is_cmdi = True
            elif not is_const_expr(args[0], lang):
                is_cmdi = True
            if is_cmdi:
                emit(
                    out,
                    seen,
                    pattern_id="ast-jvm-cmdi-runtime-exec",
                    title=f"{lang.title()} command injection via Runtime.getRuntime().exec()",
                    title_zh=f"{lang.title()} AST 检出 Runtime.getRuntime().exec() 命令注入",
                    cwe_id="CWE-78",
                    severity="critical",
                    category="cmdi",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Use ProcessBuilder with a fixed executable and discrete argument list.",
                )

        if (
            method == "readObject"
            and obj_text not in safe_ois_vars
            and (has_ois or "ois" in obj_text.lower() or "objectinput" in obj_text.lower())
        ):
            emit(
                out,
                seen,
                pattern_id="ast-jvm-deser-objectinputstream",
                title=f"{lang.title()} unsafe deserialization via ObjectInputStream.readObject()",
                title_zh=f"{lang.title()} AST 检出 ObjectInputStream.readObject() 不安全反序列化",
                cwe_id="CWE-502",
                severity="critical",
                category="deserialization",
                file_path=file_path,
                line=line,
                lines=lines,
                remediation="Avoid native Java deserialization; use typed JSON/Protobuf or enforce ObjectInputFilter.",
            )

        if method == "parseExpression" and args:
            is_spel_recv = "SpelExpressionParser" in obj_text or obj_text in spel_vars or has_spel
            if (
                is_spel_recv
                and not is_const_expr(args[0], lang)
                and not has_safe_spel_chain(node, lang, src, simple_ctx_vars)
            ):
                emit(
                    out,
                    seen,
                    pattern_id="ast-jvm-spel-parse-expression",
                    title=f"{lang.title()} SpEL expression injection via parseExpression()",
                    title_zh=f"{lang.title()} AST 检出 SpEL parseExpression() 动态表达式注入",
                    cwe_id="CWE-917",
                    severity="critical",
                    category="expression_injection",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Avoid parsing untrusted SpEL expressions or restrict evaluation with SimpleEvaluationContext.",
                )

        if method in {"lookup", "doLookup"} and args:
            is_jndi_recv = (
                "InitialContext" in obj_text
                or "InitialDirContext" in obj_text
                or obj_text in jndi_vars
                or (has_jndi and obj_text.lower().endswith(("ctx", "context")))
            )
            if is_jndi_recv and not is_const_expr(args[0], lang):
                emit(
                    out,
                    seen,
                    pattern_id="ast-jvm-jndi-initialcontext-lookup",
                    title=f"{lang.title()} JNDI injection via InitialContext.{method}()",
                    title_zh=f"{lang.title()} AST 检出 InitialContext.{method}() 动态 JNDI 注入",
                    cwe_id="CWE-917",
                    severity="critical",
                    category="jndi_injection",
                    file_path=file_path,
                    line=line,
                    lines=lines,
                    remediation="Restrict JNDI lookup names to a strict static allow-list or java:comp/env/ bindings.",
                )
