"""Language-specific call evaluators for SQL, Rust, C/C++, PHP, and C#."""

from __future__ import annotations

import re

from tree_sitter import Node

from .ast_helpers import (
    _call_target_and_args,
    _extract_rust_command_chain,
    _extract_rust_sqlx_chain,
    _is_string_literal_node,
    _node_text,
    _normalize_var_key,
    _rust_parse_numeric_type,
    _string_literal_value,
)
from .models import _SHELL_BINS, _UNBOUNDED_SCANF_RE
from .sink_tables import (
    _C_FORMAT_FUNCS,
    _C_SANITIZING_COPY,
    _C_SCANF_FUNCS,
    _C_UNSAFE_SINKS,
    _PHP_NAMED_PLACEHOLDER_RE,
    _PHP_REQUEST_METHODS,
    _PHP_SQL_METHODS,
    _RUST_INLINE_FMT_VAR_RE,
)
from .state_and_guards import _TaintAnalyzerBase


class _LangCallEvalBase(_TaintAnalyzerBase):
    """Specialized per-language call evaluation handlers for SQL, Rust, C/C++, PHP, and C#."""

    def _eval_sql_call(
        self,
        line: int,
        callee: str,
        receiver: Node | None,
        args: list[Node],
    ) -> set[str]:
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        if self.lang == "go" and bare in {"QueryContext", "ExecContext", "QueryRowContext"}:
            sql_idx = 1
        elif self.lang == "php" and bare == "mysqli_query":
            sql_idx = 1
        else:
            sql_idx = 0
        if sql_idx >= len(args):
            return set()
        sql_arg = args[sql_idx]
        sql_val = _string_literal_value(sql_arg, self.lang)
        has_extra = len(args) > sql_idx + 1
        recv_key = _normalize_var_key(receiver, self.lang) if receiver is not None else None
        if (
            bare in {"execute", "executeQuery"}
            and receiver is not None
            and receiver.type
            in {
                "call_expression",
                "member_call_expression",
                "method_invocation",
            }
        ):
            rcallee, _, rargs, _ = _call_target_and_args(receiver, self.lang)
            rbare = rcallee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
            if rbare in {"prepare", "prepareStatement"} and rargs and not self._eval_expr(rargs[0]):
                self._add_unique(self.sanitizers, "parameterized_sql")
                return set()
        if bare in {"execute", "executeQuery"} and (
            recv_key in self.prepared_vars
            or (self.lang == "php" and recv_key in self.php_bound_stmt_vars)
        ):
            self._add_unique(self.sanitizers, "parameterized_sql")
            return set()
        has_placeholder = (
            sql_val is not None
            and has_extra
            and (
                "?" in sql_val
                or "%s" in sql_val
                or bool(re.search(r"\$\d+", sql_val))
                or (self.lang == "php" and bool(_PHP_NAMED_PLACEHOLDER_RE.search(sql_val)))
            )
        )
        if has_placeholder:
            self._add_unique(self.sanitizers, "parameterized_sql")
            return set()
        sql_taint = self._eval_expr(sql_arg)
        if sql_taint:
            self._record_sink(line, callee or bare, sql_taint)
        return sql_taint

    def _inspect_csharp_object_init(self, node: Node, target_key: str | None = None) -> bool:
        """Inspect a C# ``object_creation_expression`` initializer for XML/deser/HTTP traits.

        Returns True when an ``XmlDocument`` explicitly sets a non-null ``XmlResolver``.
        """
        typ = _node_text(node.child_by_field_name("type")).strip()
        bare_typ = typ.rsplit(".", 1)[-1]
        if target_key:
            if bare_typ == "BinaryFormatter":
                self.binary_formatter_vars.add(target_key)
            elif bare_typ == "HttpClient":
                self.http_client_vars.add(target_key)
        init = node.child_by_field_name("initializer")
        if init is None:
            return False
        unsafe_xml = False
        for child in init.named_children:
            if child.type != "assignment_expression":
                continue
            left = _node_text(child.child_by_field_name("left")).strip()
            right = child.child_by_field_name("right")
            right_txt = _node_text(right).strip()
            if left == "DtdProcessing" and "DtdProcessing.Prohibit" in right_txt:
                self._add_unique(self.sanitizers, "DtdProcessing.Prohibit")
            elif left == "XmlResolver":
                if right is not None and right.type == "null_literal":
                    self._add_unique(self.sanitizers, "XmlResolver = null")
                    if target_key:
                        self.xml_unsafe_resolver_vars.discard(target_key)
                elif bare_typ == "XmlDocument" and right is not None:
                    unsafe_xml = True
                    if target_key:
                        self.xml_unsafe_resolver_vars.add(target_key)
                    self._add_unique(self.unsafe_constructs, "XmlDocument.XmlResolver")
                    self._add_unique(self.sinks_reached, f"{self._line(node)}:XmlDocument")
        return unsafe_xml

    def _eval_rust_call(
        self,
        node: Node,
        callee: str,
        bare: str,
        receiver: Node | None,
        args: list[Node],
        line: int,
    ) -> set[str] | None:
        if (
            bare in {"execute", "load", "fetch_all", "fetch_one", "fetch_optional", "fetch"}
            and receiver is not None
            and receiver.type == "call_expression"
        ):
            has_bind, query_node = _extract_rust_sqlx_chain(receiver)
            if query_node is not None:
                q_callee, _, q_args, _ = _call_target_and_args(query_node, "rust")
                if q_args:
                    q_taint = self._eval_expr(q_args[0])
                    if q_taint:
                        self._record_sink(
                            self._line(query_node), q_callee or "sqlx::query", q_taint
                        )
                    elif has_bind:
                        self._add_unique(self.sanitizers, "parameterized_sql")
                if has_bind:
                    self._add_unique(self.sanitizers, "parameterized_sql")
                return set()

        has_bind, query_node = _extract_rust_sqlx_chain(node)
        if query_node is not None:
            q_callee, _, q_args, _ = _call_target_and_args(query_node, "rust")
            if q_args:
                q_taint = self._eval_expr(q_args[0])
                if q_taint:
                    self._record_sink(self._line(query_node), q_callee or "sqlx::query", q_taint)
                elif has_bind:
                    self._add_unique(self.sanitizers, "parameterized_sql")
            if has_bind:
                self._add_unique(self.sanitizers, "parameterized_sql")
                return set()
            return set()

        parsed_num = _rust_parse_numeric_type(node)
        if parsed_num is not None:
            self._add_unique(self.sanitizers, f"parse::<{parsed_num}>()")
            return set()

        if node.type == "macro_invocation" and callee == "format!":
            fmt_origins: set[str] = set()
            for a in args:
                lit = _string_literal_value(a, "rust")
                if lit is not None:
                    for vname in _RUST_INLINE_FMT_VAR_RE.findall(lit):
                        fmt_origins.update(self._lookup_var(vname))
                else:
                    fmt_origins.update(self._eval_expr(a))
            return fmt_origins

        cmd_bin, has_dash_c, cmd_args = _extract_rust_command_chain(node)
        if cmd_bin is not None:
            is_shell = cmd_bin == "__dynamic__" or cmd_bin in _SHELL_BINS
            if is_shell:
                if cmd_bin in _SHELL_BINS and has_dash_c:
                    self._add_unique(self.unsafe_constructs, f'Command::new("{cmd_bin}")')
                chain_arg_origins: set[str] = set()
                for a in cmd_args:
                    chain_arg_origins.update(self._eval_expr(a))
                if chain_arg_origins and (cmd_bin == "__dynamic__" or has_dash_c):
                    self._add_unique(
                        self.unsafe_constructs,
                        f'Command::new("{cmd_bin}")'
                        if cmd_bin != "__dynamic__"
                        else "Command::new(var)",
                    )
                    self._record_sink(line, "Command::new", chain_arg_origins)
                return chain_arg_origins
            # Constant non-shell Command::new("echo").arg(x) is safe from shell injection.
            self._add_unique(self.sanitizers, "constant_argv")
            return set()

        if bare in {"arg", "args"} and receiver is not None:
            recv_key = _normalize_var_key(receiver, "rust")
            if recv_key and recv_key in self.rust_cmd_vars:
                var_bin, var_dash_c = self.rust_cmd_vars[recv_key]
                var_arg_origins: set[str] = set()
                for a in args:
                    items = a.named_children if a.type == "array_expression" else [a]
                    for item in items:
                        val = _string_literal_value(item, "rust")
                        if val in {"-c", "/c", "/C", "-Command"}:
                            var_dash_c = True
                        else:
                            var_arg_origins.update(self._eval_expr(item))
                self.rust_cmd_vars[recv_key] = (var_bin, var_dash_c)
                if var_bin == "__dynamic__" or var_bin in _SHELL_BINS:
                    if var_arg_origins and (var_bin == "__dynamic__" or var_dash_c):
                        self._add_unique(
                            self.unsafe_constructs,
                            f'Command::new("{var_bin}")'
                            if var_bin != "__dynamic__"
                            else "Command::new(var)",
                        )
                        self._record_sink(line, "Command::new", var_arg_origins)
                    return var_arg_origins
                self._add_unique(self.sanitizers, "constant_argv")
                return set()

        if bare == "transmute" and ("mem::transmute" in callee or callee == "transmute"):
            self._add_unique(self.unsafe_constructs, "transmute")
            tx_origins: set[str] = set()
            for a in args:
                tx_origins.update(self._eval_expr(a))
            if tx_origins:
                self._record_sink(line, "transmute", tx_origins)
            return tx_origins

        if bare in {"from_raw_parts", "from_raw_parts_mut"}:
            self._add_unique(self.unsafe_constructs, "from_raw_parts")
            raw_origins: set[str] = set()
            for a in args:
                raw_origins.update(self._eval_expr(a))
            if raw_origins:
                self._record_sink(line, bare, raw_origins)
            return raw_origins

        return None

    def _eval_c_call(self, bare: str, args: list[Node], line: int) -> set[str] | None:
        if bare in _C_SANITIZING_COPY:
            self._add_unique(self.sanitizers, bare)
            if args:
                dst_key = _normalize_var_key(args[0], self.lang)
                self._assign(dst_key, set())
            return set()
        if bare in {"snprintf", "vsnprintf"}:
            self._add_unique(self.sanitizers, bare)
            if args:
                dst_key = _normalize_var_key(args[0], self.lang)
                self._assign(dst_key, set())
            if len(args) >= 3 and not _is_string_literal_node(args[2], self.lang):
                fmt_taint = self._eval_expr(args[2])
                if fmt_taint:
                    self._add_unique(self.unsafe_constructs, f"{bare}(var)")
                    self._record_sink(line, bare, fmt_taint)
            return set()
        if bare in _C_FORMAT_FUNCS:
            fmt_idx = _C_FORMAT_FUNCS[bare]
            if fmt_idx < len(args) and not _is_string_literal_node(args[fmt_idx], self.lang):
                fmt_taint = self._eval_expr(args[fmt_idx])
                if fmt_taint:
                    self._add_unique(self.unsafe_constructs, f"{bare}(var)")
                    self._record_sink(line, bare, fmt_taint)
            return set()
        if bare in _C_SCANF_FUNCS:
            fmt_idx = _C_SCANF_FUNCS[bare]
            if fmt_idx < len(args):
                fmt_val = _string_literal_value(args[fmt_idx], self.lang) or ""
                if _UNBOUNDED_SCANF_RE.search(fmt_val):
                    self._add_unique(self.unsafe_constructs, f"{bare}(%s)")
                    self._add_unique(self.sinks_reached, f"{line}:{bare}")
            return set()
        if bare in _C_UNSAFE_SINKS:
            u_label, arg_idxs, always_flag = _C_UNSAFE_SINKS[bare]
            if always_flag:
                self._add_unique(self.unsafe_constructs, u_label)
                self._add_unique(self.sinks_reached, f"{line}:{bare}")
            if bare in {"strcpy", "strcat"} and len(args) >= 2:
                src_taint = self._eval_expr(args[1])
                dst_key = _normalize_var_key(args[0], self.lang)
                if src_taint:
                    self._assign(dst_key, src_taint)
                    self._record_sink(line, bare, src_taint)
                return src_taint
            if bare in {"memcpy", "memmove"} and len(args) >= 3:
                src_taint = self._eval_expr(args[1])
                len_taint = self._eval_expr(args[2])
                dst_key = _normalize_var_key(args[0], self.lang)
                if src_taint:
                    self._assign(dst_key, src_taint)
                combined = src_taint | len_taint
                if combined:
                    self._record_sink(line, bare, combined)
                return src_taint
            if bare in {"sprintf", "vsprintf"} and len(args) >= 2:
                all_taint: set[str] = set()
                for a in args[1:]:
                    all_taint.update(self._eval_expr(a))
                dst_key = _normalize_var_key(args[0], self.lang)
                if all_taint:
                    self._assign(dst_key, all_taint)
                    self._record_sink(line, bare, all_taint)
                return all_taint
            c_origins: set[str] = set()
            chosen = args if arg_idxs is None else [args[i] for i in arg_idxs if i < len(args)]
            for a in chosen:
                c_origins.update(self._eval_expr(a))
            if c_origins:
                self._record_sink(line, bare, c_origins)
            return c_origins
        return None

    def _eval_php_call(
        self,
        callee: str,
        bare: str,
        receiver: Node | None,
        args: list[Node],
        line: int,
    ) -> set[str] | None:
        if bare in {"bindParam", "bindValue", "bind_param", "mysqli_stmt_bind_param"}:
            stmt_node = args[0] if bare == "mysqli_stmt_bind_param" and args else receiver
            stmt_key = _normalize_var_key(stmt_node, "php") if stmt_node is not None else None
            if stmt_key and stmt_key not in self.php_tainted_stmt_vars:
                self.php_bound_stmt_vars.add(stmt_key)
            return set()
        if bare == "mysqli_stmt_execute" and args:
            stmt_key = _normalize_var_key(args[0], "php")
            if stmt_key and (stmt_key in self.prepared_vars or stmt_key in self.php_bound_stmt_vars):
                self._add_unique(self.sanitizers, "parameterized_sql")
                return set()
            stmt_taint = self._eval_expr(args[0])
            if stmt_taint:
                self._record_sink(line, callee or bare, stmt_taint)
            return stmt_taint
        if bare == "curl_setopt" and len(args) >= 3 and "CURLOPT_URL" in _node_text(args[1]):
            ch_key = _normalize_var_key(args[0], "php")
            url_taint = self._eval_expr(args[2])
            if ch_key and url_taint:
                self._assign(ch_key, self._lookup_var(ch_key) | url_taint)
            return url_taint
        if receiver is None and bare == "input":
            return {"input()"}
        if receiver is not None and bare in _PHP_REQUEST_METHODS:
            recv_key = _normalize_var_key(receiver, "php")
            recv_low = (recv_key or _node_text(receiver)).strip().lower()
            if recv_key in self.php_request_vars or recv_low in {
                "$request",
                "$req",
                "request",
                "req",
            }:
                existing = self._lookup_var(recv_key) if recv_key else set()
                return existing or {f"$request->{bare}"}
        if bare in _PHP_SQL_METHODS and (
            "DB::" in callee
            or "Db::" in callee
            or bare in {"whereRaw", "selectRaw", "orderByRaw", "havingRaw"}
        ):
            return self._eval_sql_call(line, callee or bare, receiver, args)
        if (
            bare == "unserialize"
            and len(args) >= 2
            and re.search(r"allowed_classes['\"]?\s*=>\s*false", _node_text(args[1]), re.I)
        ):
            self._add_unique(self.sanitizers, "allowed_classes=false")
            return set()
        return None

    def _eval_csharp_call(
        self,
        node: Node,
        bare: str,
        receiver: Node | None,
        args: list[Node],
        line: int,
    ) -> set[str] | None:
        if node.type == "object_creation_expression":
            self._inspect_csharp_object_init(node)
            if bare == "XmlDocument":
                return set()
            return None
        if bare in {"Load", "LoadXml"} and receiver is not None:
            recv_key = _normalize_var_key(receiver, self.lang)
            inline_unsafe = (
                receiver.type == "object_creation_expression"
                and self._inspect_csharp_object_init(receiver)
            )
            if inline_unsafe or (recv_key and recv_key in self.xml_unsafe_resolver_vars):
                xml_origins: set[str] = set()
                for a in args:
                    xml_origins.update(self._eval_expr(a))
                if xml_origins:
                    self._record_sink(line, "XmlDocument", xml_origins)
                else:
                    self._add_unique(self.sinks_reached, f"{line}:XmlDocument")
                return xml_origins
        elif bare == "Deserialize" and receiver is not None:
            recv_key = _normalize_var_key(receiver, self.lang)
            recv_txt = _node_text(receiver)
            if (
                recv_key and recv_key in self.binary_formatter_vars
            ) or "BinaryFormatter" in recv_txt:
                bf_origins: set[str] = set()
                for a in args:
                    bf_origins.update(self._eval_expr(a))
                if bf_origins:
                    self._record_sink(line, "BinaryFormatter.Deserialize", bf_origins)
                return bf_origins
        return None
