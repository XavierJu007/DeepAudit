"""Language-specific call evaluators for SQL, Rust, C/C++, PHP, Python, Go, JS, and Java."""

from __future__ import annotations

import re

from tree_sitter import Node

from ...taint_flow_multilang import (
    _C_FORMAT_FUNCS,
    _C_SANITIZING_COPY,
    _C_UNSAFE_SINKS,
    _PHP_NAMED_PLACEHOLDER_RE,
    _PHP_REQUEST_METHODS,
    _PHP_SQL_METHODS,
    _RUST_INLINE_FMT_VAR_RE,
    _SHELL_BINS,
    _call_target_and_args,
    _extract_rust_command_chain,
    _extract_rust_sqlx_chain,
    _is_string_literal_node,
    _node_text,
    _normalize_var_key,
    _rust_parse_numeric_type,
    _string_literal_value,
)
from ..models import _CALL_NODE_TYPES, _IMPLICIT_SOURCE, _FlowValue
from .closures import _ClosuresBase


class _LangCallsBase(_ClosuresBase):
    """Per-language specialized call evaluators (SQL, Rust, C/C++, PHP, Python/Go/JS/Java)."""

    def _eval_sql_call(
        self, abs_line: int, callee: str, receiver: Node | None, args: list[Node]
    ) -> _FlowValue:
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        if self.lang == "go" and bare in {"QueryContext", "ExecContext", "QueryRowContext"}:
            sql_idx = 1
        elif self.lang == "php" and bare == "mysqli_query":
            sql_idx = 1
        else:
            sql_idx = 0
        if sql_idx >= len(args):
            return _FlowValue()
        sql_arg = args[sql_idx]
        sql_val = _string_literal_value(sql_arg, self.lang)
        extra_args = args[sql_idx + 1 :]
        recv_key = _normalize_var_key(receiver, self.lang) if receiver is not None else None
        is_prepared = bare in {"execute", "executeQuery"} and (
            recv_key in self.prepared_vars
            or (self.lang == "php" and recv_key in self.php_bound_stmt_vars)
        )
        if (
            not is_prepared
            and bare in {"execute", "executeQuery"}
            and receiver is not None
            and receiver.type in _CALL_NODE_TYPES
        ):
            rcallee, _, rargs, _ = _call_target_and_args(receiver, self.lang)
            rbare = rcallee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
            if (
                rbare in {"prepare", "prepareStatement"}
                and rargs
                and self._eval_expr(rargs[0]).is_empty()
            ):
                is_prepared = True
        if is_prepared:
            combined = _FlowValue()
            for a in extra_args:
                combined = combined.merge(self._eval_expr(a))
            if not combined.is_empty():
                self._record_sink(
                    abs_line,
                    "sql_exec",
                    callee or bare,
                    combined,
                    forced_sanitizer="parameterized_sql",
                )
            else:
                self._add_guard("parameterized_sql")
            return _FlowValue()
        has_placeholder = (
            sql_val is not None
            and bool(extra_args)
            and (
                "?" in sql_val
                or "%s" in sql_val
                or bool(re.search(r"\$\d+", sql_val))
                or (self.lang == "php" and bool(_PHP_NAMED_PLACEHOLDER_RE.search(sql_val)))
            )
        )
        if has_placeholder:
            combined = _FlowValue()
            for a in extra_args:
                combined = combined.merge(self._eval_expr(a))
            if not combined.is_empty():
                self._record_sink(
                    abs_line,
                    "sql_exec",
                    callee or bare,
                    combined,
                    forced_sanitizer="parameterized_sql",
                )
            else:
                self._add_guard("parameterized_sql")
            return _FlowValue()
        sql_flow = self._eval_expr(sql_arg)
        if not sql_flow.is_empty():
            self._record_sink(abs_line, "sql_exec", callee or bare, sql_flow)
        return sql_flow

    def _eval_rust_bind_args(self, node: Node) -> _FlowValue:
        combined = _FlowValue()
        cur: Node | None = node
        while cur is not None and cur.type == "call_expression":
            callee, recv, args, _ = _call_target_and_args(cur, "rust")
            bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
            if bare == "bind":
                for a in args:
                    combined = combined.merge(self._eval_expr(a))
                cur = recv
                continue
            break
        return combined

    def _handle_rust_sqlx_chain(self, chain_node: Node) -> bool:
        has_bind, query_node = _extract_rust_sqlx_chain(chain_node)
        if query_node is None:
            return False
        q_callee, _, q_args, _ = _call_target_and_args(query_node, "rust")
        q_flow = self._eval_expr(q_args[0]) if q_args else _FlowValue()
        if not q_flow.is_empty():
            self._record_sink(
                self._abs_line(query_node), "sql_exec", q_callee or "sqlx::query", q_flow
            )
        elif has_bind:
            bound = self._eval_rust_bind_args(chain_node)
            if not bound.is_empty():
                self._record_sink(
                    self._abs_line(query_node),
                    "sql_exec",
                    q_callee or "sqlx::query",
                    bound,
                    forced_sanitizer="parameterized_sql",
                )
            else:
                self._add_guard("parameterized_sql")
        return True

    def _record_rust_command_flow(
        self,
        abs_line: int,
        cmd_bin: str,
        has_dash_c: bool,
        arg_flow: _FlowValue,
    ) -> _FlowValue:
        if cmd_bin == "__dynamic__" or cmd_bin in _SHELL_BINS:
            if not arg_flow.is_empty() and (cmd_bin == "__dynamic__" or has_dash_c):
                self._record_sink(abs_line, "cmd_exec", "Command::new", arg_flow)
            return arg_flow
        if not arg_flow.is_empty():
            self._record_sink(
                abs_line,
                "cmd_exec",
                "Command::new",
                arg_flow,
                forced_sanitizer="constant_argv",
            )
        else:
            self._add_guard("constant_argv")
        return _FlowValue()

    def _eval_rust_call(
        self,
        node: Node,
        callee: str,
        bare: str,
        receiver: Node | None,
        args: list[Node],
        abs_line: int,
    ) -> _FlowValue | None:
        if (
            bare in {"execute", "load", "fetch_all", "fetch_one", "fetch_optional", "fetch"}
            and receiver is not None
            and receiver.type == "call_expression"
            and self._handle_rust_sqlx_chain(receiver)
        ):
            return _FlowValue()
        if self._handle_rust_sqlx_chain(node):
            return _FlowValue()
        parsed_num = _rust_parse_numeric_type(node)
        if parsed_num is not None:
            label = f"parse::<{parsed_num}>()"
            self._add_guard(label)
            recv_flow = self._eval_expr(receiver) if receiver is not None else _FlowValue()
            return recv_flow.with_strong(label)
        if node.type == "macro_invocation" and callee == "format!":
            combined = _FlowValue()
            for a in args:
                lit = _string_literal_value(a, "rust")
                if lit is not None:
                    for vname in _RUST_INLINE_FMT_VAR_RE.findall(lit):
                        combined = combined.merge(self._lookup(vname))
                else:
                    combined = combined.merge(self._eval_expr(a))
            return combined
        cmd_bin, has_dash_c, cmd_args = _extract_rust_command_chain(node)
        if cmd_bin is not None:
            arg_flow = _FlowValue()
            for a in cmd_args:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            return self._record_rust_command_flow(abs_line, cmd_bin, has_dash_c, arg_flow)
        if bare in {"arg", "args"} and receiver is not None:
            recv_key = _normalize_var_key(receiver, "rust")
            if recv_key and recv_key in self.rust_cmd_vars:
                var_bin, var_dash_c = self.rust_cmd_vars[recv_key]
                arg_flow = _FlowValue()
                for a in args:
                    items = a.named_children if a.type == "array_expression" else [a]
                    for item in items:
                        if _string_literal_value(item, "rust") in {"-c", "/c", "/C", "-Command"}:
                            var_dash_c = True
                        else:
                            arg_flow = arg_flow.merge(self._eval_expr(item))
                self.rust_cmd_vars[recv_key] = (var_bin, var_dash_c)
                return self._record_rust_command_flow(abs_line, var_bin, var_dash_c, arg_flow)
        return None

    def _eval_c_cpp_call(
        self, bare: str, args: list[Node], abs_line: int
    ) -> _FlowValue | None:
        if bare in _C_SANITIZING_COPY:
            self._add_guard(bare)
            src_flow = self._eval_expr(args[1]) if len(args) >= 2 else _FlowValue()
            if args:
                self._assign(_normalize_var_key(args[0], self.lang), src_flow.with_strong(bare))
            return src_flow.with_strong(bare)
        if bare in {"snprintf", "vsnprintf"}:
            self._add_guard(bare)
            if len(args) >= 3 and not _is_string_literal_node(args[2], self.lang):
                fmt_flow = self._eval_expr(args[2])
                if not fmt_flow.is_empty():
                    self._record_sink(abs_line, "unsafe_mem", bare, fmt_flow)
            return _FlowValue()
        if bare in _C_FORMAT_FUNCS:
            fmt_idx = _C_FORMAT_FUNCS[bare]
            if fmt_idx < len(args) and not _is_string_literal_node(args[fmt_idx], self.lang):
                fmt_flow = self._eval_expr(args[fmt_idx])
                if not fmt_flow.is_empty():
                    self._record_sink(abs_line, "unsafe_mem", bare, fmt_flow)
            return _FlowValue()
        if bare in _C_UNSAFE_SINKS:
            _, arg_idxs, _ = _C_UNSAFE_SINKS[bare]
            sink_kind = (
                "cmd_exec"
                if bare
                in {"system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve"}
                else "unsafe_mem"
            )
            chosen = args if arg_idxs is None else [args[i] for i in arg_idxs if i < len(args)]
            combined = _FlowValue()
            for a in chosen:
                combined = combined.merge(self._eval_expr(a))
            if not combined.is_empty():
                if (
                    bare in {"strcpy", "strcat", "memcpy", "memmove", "sprintf", "vsprintf"}
                    and args
                ):
                    self._assign(_normalize_var_key(args[0], self.lang), combined)
                self._record_sink(abs_line, sink_kind, bare, combined)
            return combined
        return None

    def _eval_python_go_js_java_call(
        self,
        node: Node,
        callee: str,
        bare: str,
        args: list[Node],
        kw_args: dict[str, Node],
        abs_line: int,
    ) -> _FlowValue | None:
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
                arg_flow = self._eval_expr(args[0]) if args else _FlowValue()
                if shell_txt == "False":
                    if not arg_flow.is_empty():
                        self._record_sink(
                            abs_line,
                            "cmd_exec",
                            callee,
                            arg_flow,
                            forced_sanitizer="shell=False",
                        )
                    else:
                        self._add_guard("shell=False")
                    return _FlowValue()
                if args and (shell_txt == "True" or args[0].type != "list"):
                    if not arg_flow.is_empty():
                        self._record_sink(abs_line, "cmd_exec", callee, arg_flow)
                    return arg_flow
                return _FlowValue()
            if (
                callee == "yaml.load"
                and kw_args.get("Loader")
                and "SafeLoader" in _node_text(kw_args["Loader"])
            ):
                arg_flow = self._eval_expr(args[0]) if args else _FlowValue()
                if not arg_flow.is_empty():
                    self._record_sink(
                        abs_line, "deser", callee, arg_flow, forced_sanitizer="SafeLoader"
                    )
                else:
                    self._add_guard("SafeLoader")
                return _FlowValue()

        if self.lang == "go" and callee in {"exec.Command", "exec.CommandContext"} and args:
            offset = 1 if callee == "exec.CommandContext" else 0
            if len(args) > offset:
                cmd0 = _string_literal_value(args[offset], "go")
                if (
                    cmd0 in _SHELL_BINS
                    and len(args) >= offset + 3
                    and _string_literal_value(args[offset + 1], "go") == "-c"
                ):
                    arg_flow = _FlowValue()
                    for a in args[offset + 2 :]:
                        arg_flow = arg_flow.merge(self._eval_expr(a))
                    if not arg_flow.is_empty():
                        self._record_sink(abs_line, "cmd_exec", callee, arg_flow)
                    return arg_flow
                if cmd0 is None:
                    cmd_flow = self._eval_expr(args[offset])
                    if not cmd_flow.is_empty():
                        self._record_sink(abs_line, "cmd_exec", callee, cmd_flow)
                    return cmd_flow
                arg_flow = _FlowValue()
                for a in args[offset + 1 :]:
                    arg_flow = arg_flow.merge(self._eval_expr(a))
                if not arg_flow.is_empty():
                    self._record_sink(
                        abs_line,
                        "cmd_exec",
                        callee,
                        arg_flow,
                        forced_sanitizer="constant_argv",
                    )
                else:
                    self._add_guard("constant_argv")
                return _FlowValue()

        if (
            self.lang in {"javascript", "typescript"}
            and bare in {"spawn", "spawnSync", "execFile", "execFileSync"}
            and args
        ):
            cmd0 = _string_literal_value(args[0], self.lang)
            opts_text = _node_text(args[2]) if len(args) >= 3 else ""
            shell_true = bool(re.search(r"\bshell\s*:\s*true\b", opts_text))
            arg_flow = _FlowValue()
            for a in args[:2]:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            if cmd0 is not None and cmd0 not in _SHELL_BINS and not shell_true:
                if not arg_flow.is_empty():
                    self._record_sink(
                        abs_line,
                        "cmd_exec",
                        callee or bare,
                        arg_flow,
                        forced_sanitizer="constant_argv",
                    )
                else:
                    self._add_guard("constant_argv")
                return _FlowValue()
            if not arg_flow.is_empty():
                self._record_sink(abs_line, "cmd_exec", callee or bare, arg_flow)
            return arg_flow

        if self.lang in {"java", "kotlin"}:
            call_text = _node_text(node)
            if "SimpleEvaluationContext" in call_text:
                self.safe_context_markers.add("SimpleEvaluationContext")
                if bare in {"parseExpression", "getValue"}:
                    self._add_guard("SimpleEvaluationContext")
                    return _FlowValue()
            if "SafeConstructor" in call_text:
                self.safe_context_markers.add("SafeConstructor")
                self._add_guard("SafeConstructor")
                return _FlowValue()
            if "ObjectInputFilter" in call_text:
                self.safe_context_markers.add("ObjectInputFilter")
                self._add_guard("ObjectInputFilter")
            if (
                bare in {"parseExpression", "getValue"}
                and "SimpleEvaluationContext" in self.safe_context_markers
            ):
                self._add_guard("SimpleEvaluationContext")
                return _FlowValue()
            if bare in {"setString", "setInt", "setLong", "setObject"}:
                arg_flow = _FlowValue()
                for a in args[1:]:
                    arg_flow = arg_flow.merge(self._eval_expr(a))
                if not arg_flow.is_empty():
                    self._record_sink(
                        abs_line,
                        "sql_exec",
                        callee or bare,
                        arg_flow,
                        forced_sanitizer="parameterized_sql",
                    )
                else:
                    self._add_guard("parameterized_sql")
                return _FlowValue()
        return None

    def _eval_php_call(
        self,
        callee: str,
        bare: str,
        receiver: Node | None,
        args: list[Node],
        abs_line: int,
    ) -> _FlowValue | None:
        if bare in {"bindParam", "bindValue", "bind_param", "mysqli_stmt_bind_param"}:
            stmt_node = args[0] if bare == "mysqli_stmt_bind_param" and args else receiver
            stmt_key = _normalize_var_key(stmt_node, "php") if stmt_node is not None else None
            if stmt_key and stmt_key not in self.php_tainted_stmt_vars:
                self.php_bound_stmt_vars.add(stmt_key)
            arg_flow = _FlowValue()
            start_idx = 2 if bare == "mysqli_stmt_bind_param" else 1
            for a in args[start_idx:]:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            if stmt_key in self.php_bound_stmt_vars and not arg_flow.is_empty():
                self._record_sink(
                    abs_line,
                    "sql_exec",
                    callee or bare,
                    arg_flow,
                    forced_sanitizer="parameterized_sql",
                )
            return _FlowValue()
        if bare == "curl_setopt" and len(args) >= 3 and "CURLOPT_URL" in _node_text(args[1]):
            ch_key = _normalize_var_key(args[0], "php")
            url_flow = self._eval_expr(args[2])
            if ch_key and not url_flow.is_empty():
                self._assign(ch_key, self._lookup(ch_key).merge(url_flow))
            return url_flow
        if (
            bare == "unserialize"
            and len(args) >= 2
            and re.search(r"allowed_classes['\"]?\s*=>\s*false", _node_text(args[1]), re.I)
        ):
            arg_flow = self._eval_expr(args[0])
            if not arg_flow.is_empty():
                self._record_sink(
                    abs_line,
                    "deser",
                    callee or bare,
                    arg_flow,
                    forced_sanitizer="allowed_classes=false",
                )
            else:
                self._add_guard("allowed_classes=false")
            return _FlowValue()
        if receiver is None and bare == "input":
            return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=callee or bare)
        if receiver is not None and bare in _PHP_REQUEST_METHODS:
            recv_key = _normalize_var_key(receiver, "php")
            recv_low = (recv_key or _node_text(receiver)).strip().lower()
            if recv_key in self.php_request_vars or recv_low in {
                "$request",
                "$req",
                "request",
                "req",
            }:
                existing = self._lookup(recv_key) if recv_key else _FlowValue()
                return (
                    existing
                    if not existing.is_empty()
                    else _FlowValue.from_origin(
                        _IMPLICIT_SOURCE, "", display_path=callee or bare
                    )
                )
        if bare in _PHP_SQL_METHODS and (
            "DB::" in callee
            or "Db::" in callee
            or bare in {"whereRaw", "selectRaw", "orderByRaw", "havingRaw"}
        ):
            return self._eval_sql_call(abs_line, callee or bare, receiver, args)
        return None
