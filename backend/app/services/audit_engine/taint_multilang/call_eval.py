"""Call expression dispatch, language sink lookup, and bottom-up callee summary evaluation."""

from __future__ import annotations

import re
from typing import Any

from tree_sitter import Node

from ..interproc_dispatch import canonicalize_access_path
from ..sanitizer_semantics import assess_sanitizer
from . import _tm_attr
from .ast_helpers import (
    _call_target_and_args,
    _extract_params_from_sig,
    _node_text,
    _normalize_var_key,
    _string_literal_value,
    _summary_get,
)
from .lang_calls import _LangCallEvalBase
from .models import (
    _NON_CONTAINING_PATH_SAN_LABELS,
    _SHELL_BINS,
    _WEAK_TRANSFORM_CALL_NAMES,
)
from .sink_tables import (
    _CSHARP_SINKS,
    _GO_SINKS,
    _JS_SINKS,
    _JVM_SINKS,
    _PHP_SINKS,
    _PY_SINKS,
    _RUST_SINKS,
    _SQL_METHOD_NAMES,
)


class _CallEvalBase(_LangCallEvalBase):
    """Top-level call evaluation dispatcher across sanitizers, sinks, and callee summaries."""

    def _eval_python_go_js_jvm_call(
        self,
        node: Node,
        callee: str,
        bare: str,
        args: list[Node],
        kw_args: dict[str, Node],
        line: int,
    ) -> set[str] | None:
        # Python subprocess shell=False handling + yaml.load(SafeLoader)
        if self.lang == "python":
            if callee.startswith("subprocess.") and bare in {
                "Popen",
                "run",
                "call",
                "check_output",
                "check_call",
            }:
                shell_kw = kw_args.get("shell")
                shell_txt = _node_text(shell_kw).strip() if shell_kw is not None else ""
                if shell_txt == "False":
                    self._add_unique(self.sanitizers, "shell=False")
                    return set()
                if args:
                    if shell_txt == "True" or args[0].type != "list":
                        py_origins = self._eval_expr(args[0])
                        if py_origins:
                            self._record_sink(line, callee, py_origins)
                        return py_origins
                    return set()
            if callee == "yaml.load":
                loader_kw = kw_args.get("Loader")
                if loader_kw and "SafeLoader" in _node_text(loader_kw):
                    self._add_unique(self.sanitizers, "SafeLoader")
                    return set()

        # Go exec.Command / exec.CommandContext("sh", "-c", ...) handling
        if self.lang == "go" and callee in {"exec.Command", "exec.CommandContext"} and args:
            offset = 1 if callee == "exec.CommandContext" else 0
            if len(args) > offset:
                cmd0 = _string_literal_value(args[offset], "go")
                if cmd0 in _SHELL_BINS and len(args) >= offset + 3:
                    flag = _string_literal_value(args[offset + 1], "go")
                    if flag == "-c":
                        go_origins: set[str] = set()
                        for a in args[offset + 2 :]:
                            go_origins.update(self._eval_expr(a))
                        if go_origins:
                            self._record_sink(line, callee, go_origins)
                        return go_origins
                elif cmd0 is None:
                    go_cmd_origins = self._eval_expr(args[offset])
                    if go_cmd_origins:
                        self._record_sink(line, callee, go_cmd_origins)
                    return go_cmd_origins
                self._add_unique(self.sanitizers, "constant_argv")
                return set()

        # Node child_process spawn / spawnSync / execFile / execFileSync precision check
        if (
            self.lang in {"javascript", "typescript"}
            and bare in {"spawn", "spawnSync", "execFile", "execFileSync"}
            and args
        ):
            cmd0 = _string_literal_value(args[0], self.lang)
            opts_text = _node_text(args[2]) if len(args) >= 3 else ""
            shell_true = bool(re.search(r"\bshell\s*:\s*true\b", opts_text))
            if cmd0 is not None and cmd0 not in _SHELL_BINS and not shell_true:
                self._add_unique(self.sanitizers, "constant_argv")
                return set()
            js_origins: set[str] = set()
            for a in args[:2]:
                js_origins.update(self._eval_expr(a))
            if js_origins:
                self._record_sink(line, callee or bare, js_origins)
            return js_origins

        # Java / Kotlin safe deserialization & expression context markers
        if self.lang in {"java", "kotlin"}:
            call_text = _node_text(node)
            if "SimpleEvaluationContext" in callee or "SimpleEvaluationContext" in call_text:
                self.safe_context_markers.add("SimpleEvaluationContext")
                if bare in {"parseExpression", "getValue"}:
                    self._add_unique(self.sanitizers, "SimpleEvaluationContext")
                    return set()
            if "SafeConstructor" in callee or "SafeConstructor" in call_text:
                self.safe_context_markers.add("SafeConstructor")
                self._add_unique(self.sanitizers, "SafeConstructor")
                return set()
            if "ObjectInputFilter" in callee or "ObjectInputFilter" in call_text:
                self.safe_context_markers.add("ObjectInputFilter")
                self._add_unique(self.sanitizers, "ObjectInputFilter")
            if (
                bare in {"parseExpression", "getValue"}
                and "SimpleEvaluationContext" in self.safe_context_markers
            ):
                self._add_unique(self.sanitizers, "SimpleEvaluationContext")
                return set()
            if (
                bare == "load"
                and "Yaml" in callee
                and "SafeConstructor" in self.safe_context_markers
            ):
                self._add_unique(self.sanitizers, "SafeConstructor")
                return set()

        return None

    def _lookup_lang_sink(
        self, callee: str, bare: str, receiver: Node | None
    ) -> tuple[str, tuple[int, ...] | None] | None:
        sink_spec: tuple[str, tuple[int, ...] | None] | None = None
        if self.lang == "python":
            sink_spec = _PY_SINKS.get(callee) or _PY_SINKS.get(bare)
        elif self.lang in {"javascript", "typescript"}:
            sink_spec = _JS_SINKS.get(callee) or _JS_SINKS.get(bare)
            if sink_spec and bare in {"exec", "execSync"} and receiver is not None:
                recv_txt = _node_text(receiver)
                if "re" in recv_txt.lower() or "regex" in recv_txt.lower():
                    sink_spec = None
        elif self.lang in {"java", "kotlin"}:
            sink_spec = _JVM_SINKS.get(callee) or _JVM_SINKS.get(bare)
            if sink_spec is None and bare == "exec" and "Runtime" in callee:
                sink_spec = ("cmd_exec", (0,))
            elif sink_spec is None and bare == "lookup" and receiver is not None:
                recv_low = _node_text(receiver).lower()
                if any(tok in recv_low for tok in ("context", "jndi", "ctx")):
                    sink_spec = ("jndi", (0,))
            elif sink_spec is None and bare == "evaluate" and receiver is not None:
                recv_low = _node_text(receiver).lower()
                if any(
                    tok in recv_low
                    for tok in ("groovy", "engine", "velocity", "mvel", "spel", "shell")
                ):
                    sink_spec = ("code_eval", (0,))
            elif sink_spec is None and bare == "eval" and receiver is not None:
                recv_low = _node_text(receiver).lower()
                if any(tok in recv_low for tok in ("engine", "mvel", "script")):
                    sink_spec = ("code_eval", (0,))
            elif bare == "load" and receiver is not None and "yaml" in _node_text(receiver).lower():
                sink_spec = ("deser", (0,))
        elif self.lang == "go":
            sink_spec = _GO_SINKS.get(callee)
        elif self.lang == "php":
            sink_spec = _PHP_SINKS.get(callee) or _PHP_SINKS.get(bare)
        elif self.lang == "csharp":
            sink_spec = _CSHARP_SINKS.get(callee) or _CSHARP_SINKS.get(bare)
            if sink_spec is not None and bare == "GetAsync" and receiver is not None:
                recv_key = _normalize_var_key(receiver, self.lang)
                recv_low = _node_text(receiver).lower()
                if not (
                    (recv_key and recv_key in self.http_client_vars)
                    or "http" in recv_low
                    or "client" in recv_low
                ):
                    sink_spec = None
        elif self.lang == "rust":
            sink_spec = _RUST_SINKS.get(callee)
            if sink_spec is None and bare == "open" and "File::" in callee:
                sink_spec = ("path_io", (0,))
            elif sink_spec is None and bare == "get" and receiver is not None:
                recv_key = _normalize_var_key(receiver, "rust")
                recv_low = _node_text(receiver).lower()
                if (
                    (recv_key and recv_key in self.http_client_vars)
                    or "reqwest" in recv_low
                    or "http_client" in recv_low
                    or recv_low == "client"
                ):
                    sink_spec = ("ssrf", (0,))
        return sink_spec

    def _eval_callee_summary_call(
        self,
        summary: Any,
        callee: str,
        bare: str,
        args: list[Node],
        kw_args: dict[str, Node],
        line: int,
    ) -> set[str]:
        sum_to_sink = set(_summary_get(summary, "tainted_params_to_sink", ()) or ())
        sum_to_ret = set(_summary_get(summary, "tainted_params_to_return", ()) or ())
        sum_sig = str(_summary_get(summary, "signature", "") or "")
        sum_params = _extract_params_from_sig(sum_sig) if sum_sig else []
        ret_origins: set[str] = set()
        for idx, arg in enumerate(args):
            arg_taint = self._eval_expr(arg)
            if not arg_taint:
                continue
            pname = sum_params[idx] if idx < len(sum_params) else None
            if sum_to_sink and (pname in sum_to_sink if pname else True):
                self._record_sink(line, bare or callee, arg_taint)
            if sum_to_ret and (pname in sum_to_ret if pname else True):
                ret_origins.update(arg_taint)
        for kname, kval in kw_args.items():
            arg_taint = self._eval_expr(kval)
            if not arg_taint:
                continue
            if kname in sum_to_sink:
                self._record_sink(line, bare or callee, arg_taint)
            if kname in sum_to_ret:
                ret_origins.update(arg_taint)
        return ret_origins

    def _eval_call(self, node: Node) -> set[str]:
        callee, receiver, args, kw_args = _call_target_and_args(node, self.lang)
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        line = self._line(node)

        # Rust sqlx::query / diesel::sql_query, Command::new, parse::<num>(), format!, unsafe ops
        if self.lang == "rust":
            rust_res = self._eval_rust_call(node, callee, bare, receiver, args, line)
            if rust_res is not None:
                return rust_res

        # Sanitizer call check: strong defenses kill taint; bypassable or
        # non-containing transforms record context and keep taint alive.
        assess_fn = _tm_attr("assess_sanitizer", assess_sanitizer)
        san_label = self._match_sanitizer(callee, receiver)
        if san_label is not None:
            call_text = _node_text(node)
            if san_label in _NON_CONTAINING_PATH_SAN_LABELS:
                self._add_unique(self.sanitizers, san_label)
            else:
                eval_res = assess_fn(call_text, lang=self.lang)
                if eval_res.classification == "weak_bypassable":
                    self._record_bypassable_guard(line, eval_res, call_text)
                else:
                    self._add_unique(self.sanitizers, san_label)
                    if (
                        self.lang == "csharp"
                        and san_label in {"int.TryParse", "Guid.TryParse"}
                        and len(args) >= 2
                    ):
                        out_name = (
                            args[1].child_by_field_name("name")
                            if args[1].type == "declaration_expression"
                            else args[1]
                        )
                        if out_name is not None:
                            self._assign(_normalize_var_key(out_name, self.lang), set())
                    return set()
        elif bare in _WEAK_TRANSFORM_CALL_NAMES:
            call_text = _node_text(node)
            eval_res = assess_fn(call_text, lang=self.lang)
            if eval_res.classification == "weak_bypassable":
                self._record_bypassable_guard(line, eval_res, call_text)

        # Prepared statement creation (Java / PHP).
        if bare in {"prepareStatement", "prepare"} and args:
            sql_taint = self._eval_expr(args[0])
            if sql_taint:
                self._record_sink(line, callee, sql_taint)
            else:
                self._add_unique(self.sanitizers, "parameterized_sql")
            return set()

        # C/C++ specialized handling.
        if self.lang in {"c", "cpp"}:
            c_res = self._eval_c_call(bare, args, line)
            if c_res is not None:
                return c_res

        # Python / Go / JS / JVM specialized handling.
        lang_res = self._eval_python_go_js_jvm_call(node, callee, bare, args, kw_args, line)
        if lang_res is not None:
            return lang_res

        # PHP prepared-statement binding, cURL URL propagation, Laravel/ThinkPHP, safe unserialize.
        if self.lang == "php":
            php_res = self._eval_php_call(callee, bare, receiver, args, line)
            if php_res is not None:
                return php_res

        # C# XmlDocument / BinaryFormatter handling.
        if self.lang == "csharp":
            cs_res = self._eval_csharp_call(node, bare, receiver, args, line)
            if cs_res is not None:
                return cs_res

        # Java StringBuilder.append / C# StringBuilder.Append / Rust String::push_str mutation propagation
        if (
            (
                bare in {"append", "push_str", "WriteString"}
                or (self.lang == "csharp" and bare in {"Append", "AppendLine", "AppendFormat"})
            )
            and receiver is not None
            and args
        ):
            recv_key = _normalize_var_key(receiver, self.lang)
            arg_taint: set[str] = set()
            for a in args:
                arg_taint.update(self._eval_expr(a))
            if recv_key and arg_taint:
                merged = self._lookup_var(recv_key) | arg_taint
                self._assign(recv_key, merged)
                return merged
            return self._eval_expr(receiver) | arg_taint

        # SQL execution sinks
        if bare in _SQL_METHOD_NAMES or callee in {"mysqli_query", "mysql_query"}:
            return self._eval_sql_call(line, callee or bare, receiver, args)

        # Java PreparedStatement setString/setInt marks parameterized_sql.
        if self.lang in {"java", "kotlin"} and bare in {
            "setString",
            "setInt",
            "setLong",
            "setObject",
        }:
            self._add_unique(self.sanitizers, "parameterized_sql")
            return set()

        # Java/Kotlin safe YAML load when SafeConstructor was configured on receiver.
        if (
            self.lang in {"java", "kotlin"}
            and bare == "load"
            and receiver is not None
            and "yaml" in _node_text(receiver).lower()
            and "SafeConstructor" in self.safe_context_markers
        ):
            self._add_unique(self.sanitizers, "SafeConstructor")
            return set()

        # Language-specific sink table lookup.
        sink_spec = self._lookup_lang_sink(callee, bare, receiver)
        if sink_spec is not None:
            _, arg_idxs = sink_spec
            chosen = args if arg_idxs is None else [args[i] for i in arg_idxs if i < len(args)]
            sink_origins: set[str] = set()
            for a in chosen:
                sink_origins.update(self._eval_expr(a))
            if sink_origins:
                self._record_sink(line, callee or bare, sink_origins)
            return sink_origins

        # Bottom-up callee_summaries lookup.
        summary = self._find_callee_summary(callee)
        if summary is not None:
            return self._eval_callee_summary_call(summary, callee, bare, args, kw_args, line)

        # Field-sensitive getter/key lookup (e.g. dto.get("safe"), user.getName()).
        if receiver is not None and not self._find_callee_summary(callee):
            ap = canonicalize_access_path(node, self.lang)
            if ap and "." in ap:
                field_hit = self._lookup_field_access(ap)
                if field_hit is not None:
                    return field_hit

        # Default conservative propagation for unsummarized helper calls (e.g. fmt.Sprintf, format!, trim).
        origins: set[str] = set()
        if receiver is not None and node.type not in {
            "object_creation_expression",
            "new_expression",
        }:
            origins.update(self._eval_expr(receiver))
        for a in args:
            origins.update(self._eval_expr(a))
        for kval in kw_args.values():
            origins.update(self._eval_expr(kval))
        return origins
