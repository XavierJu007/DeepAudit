"""Language-specific call evaluators for SQL, Rust, C/C++, PHP, C#, Ruby, JVM, and Next/GraphQL."""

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
from .models import _COMMENT_TYPES, _SHELL_BINS, _UNBOUNDED_SCANF_RE
from .sink_tables import (
    _C_FORMAT_FUNCS,
    _C_SANITIZING_COPY,
    _C_SCANF_FUNCS,
    _C_UNSAFE_SINKS,
    _JS_NEXT_SOURCE_CALLS,
    _JVM_REQUEST_METHODS,
    _PHP_NAMED_PLACEHOLDER_RE,
    _PHP_REQUEST_METHODS,
    _PHP_SQL_METHODS,
    _RUBY_REQUEST_SOURCE_RE,
    _RUBY_SANITIZERS,
    _RUBY_SINKS,
    _RUBY_SOURCE_BARE_NAMES,
    _RUBY_SOURCE_ROOTS,
    _RUBY_SQL_METHODS,
    _RUST_INLINE_FMT_VAR_RE,
)
from .state_and_guards import _TaintAnalyzerBase

_CSHARP_DESER_TYPES = frozenset(
    {
        "BinaryFormatter",
        "LosFormatter",
        "NetDataContractSerializer",
        "SoapFormatter",
        "ObjectStateFormatter",
    }
)
_CSHARP_HTTP_CLIENT_METHODS = frozenset(
    {
        "GetAsync",
        "GetStringAsync",
        "GetByteArrayAsync",
        "GetStreamAsync",
        "PostAsync",
        "PutAsync",
        "DeleteAsync",
        "SendAsync",
        "DownloadString",
        "DownloadStringAsync",
        "DownloadData",
        "OpenRead",
    }
)
_RUST_HTTP_CLIENT_METHODS = frozenset({"post", "put", "delete", "patch", "head"})
_RUBY_NAMED_PARAM_RE = re.compile(r"(?<!:):[A-Za-z_]\w*")
_RUBY_BARE_SANITIZERS = frozenset(
    {"sanitize", "escape_javascript", "sanitize_sql_like", "sanitize_sql_array"}
)


def _ruby_call_parts(node: Node) -> tuple[str, Node | None, str, list[Node]]:
    """Extract ``(callee, receiver, bare_method, args)`` from a Ruby Tree-sitter call node."""
    if node.type != "call":
        callee, recv, args, _ = _call_target_and_args(node, "ruby")
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        return callee, recv, bare, args
    receiver = node.child_by_field_name("receiver")
    meth = node.child_by_field_name("method")
    bare = _node_text(meth).strip()
    recv_txt = _node_text(receiver).strip() if receiver is not None else ""
    callee = f"{recv_txt}.{bare}" if recv_txt else bare
    args_node = node.child_by_field_name("arguments")
    args = (
        [c for c in args_node.named_children if c.type not in _COMMENT_TYPES]
        if args_node is not None
        else []
    )
    return callee, receiver, bare, args


class _LangCallEvalBase(_TaintAnalyzerBase):
    """Specialized per-language call evaluation handlers for SQL, Rust, C/C++, PHP, C#, Ruby, JVM, and Next/GraphQL."""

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
            if bare_typ in _CSHARP_DESER_TYPES:
                self.binary_formatter_vars.add(target_key)
            elif bare_typ in {"HttpClient", "WebClient"}:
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
            if left == "DtdProcessing":
                if "DtdProcessing.Prohibit" in right_txt:
                    self._add_unique(self.sanitizers, "DtdProcessing.Prohibit")
                elif "DtdProcessing.Parse" in right_txt:
                    if target_key:
                        self.xml_unsafe_resolver_vars.add(target_key)
                    self._add_unique(
                        self.unsafe_constructs, "XmlReaderSettings.DtdProcessing.Parse"
                    )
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

    def _handle_rust_sqlx(self, target: Node) -> bool:
        has_bind, query_node = _extract_rust_sqlx_chain(target)
        if query_node is None:
            return False
        q_callee, _, q_args, _ = _call_target_and_args(query_node, "rust")
        if q_args:
            q_taint = self._eval_expr(q_args[0])
            if q_taint:
                self._record_sink(self._line(query_node), q_callee or "sqlx::query", q_taint)
            elif has_bind:
                self._add_unique(self.sanitizers, "parameterized_sql")
        elif has_bind:
            self._add_unique(self.sanitizers, "parameterized_sql")
        return True

    def _record_rust_cmd(
        self, line: int, cmd_bin: str, has_dash_c: bool, origins: set[str]
    ) -> set[str]:
        if cmd_bin == "__dynamic__" or cmd_bin in _SHELL_BINS:
            if origins and (cmd_bin == "__dynamic__" or has_dash_c):
                label = (
                    f'Command::new("{cmd_bin}")'
                    if cmd_bin != "__dynamic__"
                    else "Command::new(var)"
                )
                self._add_unique(self.unsafe_constructs, label)
                self._record_sink(line, "Command::new", origins)
            elif cmd_bin in _SHELL_BINS and has_dash_c:
                self._add_unique(self.unsafe_constructs, f'Command::new("{cmd_bin}")')
            return origins
        # Constant non-shell Command::new("echo").arg(x) is safe from shell injection.
        self._add_unique(self.sanitizers, "constant_argv")
        return set()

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
            and self._handle_rust_sqlx(receiver)
        ):
            return set()
        if self._handle_rust_sqlx(node):
            return set()

        parsed_num = _rust_parse_numeric_type(node)
        if parsed_num is not None:
            self._add_unique(self.sanitizers, f"parse::<{parsed_num}>()")
            return set()

        if bare == "file_name" and receiver is not None and not args:
            recv_txt = _node_text(receiver)
            if "Path::new" in recv_txt or "PathBuf::from" in recv_txt:
                self._add_unique(self.sanitizers, "basename")
                return set()

        if bare in _RUST_HTTP_CLIENT_METHODS and receiver is not None and args:
            recv_key = _normalize_var_key(receiver, "rust")
            recv_low = _node_text(receiver).lower()
            if (
                (recv_key and recv_key in self.http_client_vars)
                or "reqwest" in recv_low
                or "http_client" in recv_low
            ):
                http_origins = self._eval_expr(args[0])
                if http_origins:
                    self._record_sink(line, f"reqwest::Client::{bare}", http_origins)
                return http_origins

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
            chain_arg_origins: set[str] = set()
            for a in cmd_args:
                chain_arg_origins.update(self._eval_expr(a))
            return self._record_rust_cmd(line, cmd_bin, has_dash_c, chain_arg_origins)

        if bare in {"arg", "args"} and receiver is not None:
            recv_key = _normalize_var_key(receiver, "rust")
            if recv_key and recv_key in self.rust_cmd_vars:
                var_bin, var_dash_c = self.rust_cmd_vars[recv_key]
                var_arg_origins: set[str] = set()
                for a in args:
                    items = a.named_children if a.type == "array_expression" else [a]
                    for item in items:
                        if _string_literal_value(item, "rust") in {"-c", "/c", "/C", "-Command"}:
                            var_dash_c = True
                        else:
                            var_arg_origins.update(self._eval_expr(item))
                self.rust_cmd_vars[recv_key] = (var_bin, var_dash_c)
                return self._record_rust_cmd(line, var_bin, var_dash_c, var_arg_origins)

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
            if stmt_key and (
                stmt_key in self.prepared_vars or stmt_key in self.php_bound_stmt_vars
            ):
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
        if bare == "HtmlEncode" and receiver is not None:
            recv_txt = _node_text(receiver)
            if any(tok in recv_txt for tok in ("WebUtility", "HttpUtility", "AntiXssEncoder")):
                label = "HttpUtility.HtmlEncode" if "HttpUtility" in recv_txt else "html_escape"
                self._add_unique(self.sanitizers, label)
                return set()
        if bare == "Create" and receiver is not None and "XmlReader" in _node_text(receiver):
            if len(args) >= 2:
                settings_key = _normalize_var_key(args[1], self.lang)
                inline_parse = args[
                    1
                ].type == "object_creation_expression" and "DtdProcessing.Parse" in _node_text(
                    args[1]
                )
                if inline_parse or (settings_key and settings_key in self.xml_unsafe_resolver_vars):
                    xml_origins = self._eval_expr(args[0])
                    if xml_origins:
                        self._record_sink(line, "XmlReader.Create", xml_origins)
                    return xml_origins
            return set()
        if bare in {"Load", "LoadXml"} and receiver is not None:
            recv_key = _normalize_var_key(receiver, self.lang)
            inline_unsafe = (
                receiver.type == "object_creation_expression"
                and self._inspect_csharp_object_init(receiver)
            )
            if inline_unsafe or (recv_key and recv_key in self.xml_unsafe_resolver_vars):
                xml_origins = set()
                for a in args:
                    xml_origins.update(self._eval_expr(a))
                if xml_origins:
                    self._record_sink(line, "XmlDocument", xml_origins)
                else:
                    self._add_unique(self.sinks_reached, f"{line}:XmlDocument")
                return xml_origins
        elif bare in {"Deserialize", "UnsafeDeserialize", "ReadObject"} and receiver is not None:
            recv_key = _normalize_var_key(receiver, self.lang)
            recv_txt = _node_text(receiver)
            matched_fmt = next((t for t in _CSHARP_DESER_TYPES if t in recv_txt), None)
            if (recv_key and recv_key in self.binary_formatter_vars) or matched_fmt is not None:
                label = (
                    f"{matched_fmt}.{bare}"
                    if matched_fmt is not None
                    else "BinaryFormatter.Deserialize"
                )
                bf_origins: set[str] = set()
                for a in args:
                    bf_origins.update(self._eval_expr(a))
                if bf_origins:
                    self._record_sink(line, label, bf_origins)
                return bf_origins
        elif bare in _CSHARP_HTTP_CLIENT_METHODS and receiver is not None and args:
            recv_key = _normalize_var_key(receiver, self.lang)
            recv_low = _node_text(receiver).lower()
            if (
                (recv_key and recv_key in self.http_client_vars)
                or "httpclient" in recv_low
                or "http_client" in recv_low
                or "webclient" in recv_low
            ):
                http_origins = self._eval_expr(args[0])
                if http_origins:
                    self._record_sink(line, f"HttpClient.{bare}", http_origins)
                return http_origins
        return None

    def _ruby_sql_is_parameterized(self, args: list[Node]) -> bool:
        if args[0].type in {"pair", "hash"}:
            return True
        first = (
            args[0].named_children[0]
            if args[0].type == "array" and len(args[0].named_children) >= 2
            else (args[0] if len(args) >= 2 else None)
        )
        if first is None:
            return False
        sql_val = _string_literal_value(first, "ruby")
        return sql_val is not None and (
            "?" in sql_val or bool(_RUBY_NAMED_PARAM_RE.search(sql_val))
        )

    def _eval_ruby_call(
        self,
        node: Node,
        callee: str = "",
        bare: str = "",
        receiver: Node | None = None,
        args: list[Node] | None = None,
        line: int | None = None,
    ) -> set[str] | None:
        if args is None:
            callee, receiver, bare, args = _ruby_call_parts(node)
        elif not bare and callee:
            bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1]
        eff_line = self._line(node) if line is None else line

        if not args and bare in _RUBY_SOURCE_BARE_NAMES:
            if receiver is None and bare in _RUBY_SOURCE_ROOTS:
                return {bare}
            if _RUBY_REQUEST_SOURCE_RE.search(callee):
                return {callee}

        san_label = _RUBY_SANITIZERS.get(callee) or (
            _RUBY_SANITIZERS.get(bare) if bare in _RUBY_BARE_SANITIZERS else None
        )
        if san_label is not None:
            self._add_unique(self.sanitizers, san_label)
            return set()

        recv_low = _node_text(receiver).strip().lower() if receiver is not None else ""
        is_db_execute = bare == "execute" and (
            recv_low in {"connection", "conn", "db"}
            or recv_low.endswith((".connection", ".conn", ".db"))
            or "activerecord" in recv_low
        )
        if bare in _RUBY_SQL_METHODS or is_db_execute:
            if not args:
                return set()
            if self._ruby_sql_is_parameterized(args):
                self._add_unique(self.sanitizers, "parameterized_sql")
                return set()
            sql_origins = self._eval_expr(args[0])
            if sql_origins:
                self._record_sink(eff_line, callee or bare, sql_origins)
            return sql_origins

        if bare in {"system", "exec", "spawn"} and args:
            cmd0 = _string_literal_value(args[0], "ruby")
            if len(args) >= 2 and cmd0 is not None and cmd0 not in _SHELL_BINS:
                self._add_unique(self.sanitizers, "constant_argv")
                return set()
            has_dash_c = (
                len(args) >= 3
                and cmd0 in _SHELL_BINS
                and _string_literal_value(args[1], "ruby") == "-c"
            )
            cmd_origins: set[str] = set()
            for a in args[2:] if has_dash_c else args:
                cmd_origins.update(self._eval_expr(a))
            if cmd_origins:
                self._record_sink(eff_line, callee or bare, cmd_origins)
            return cmd_origins

        if bare in {"send", "public_send", "__send__"}:
            if (
                not args
                or args[0].type in {"simple_symbol", "symbol"}
                or _is_string_literal_node(args[0], "ruby")
            ):
                return set()
            send_origins = self._eval_expr(args[0])
            if send_origins:
                self._record_sink(eff_line, bare, send_origins)
            return send_origins

        if bare in {"html_safe", "constantize"} and receiver is not None:
            recv_origins = self._eval_expr(receiver)
            if recv_origins:
                self._record_sink(eff_line, bare, recv_origins)
            return recv_origins

        sink_spec = _RUBY_SINKS.get(callee) or _RUBY_SINKS.get(bare)
        if sink_spec is not None:
            if bare in {"eval", "instance_eval", "class_eval", "module_eval"} and not args:
                return set()
            _, arg_idxs = sink_spec
            chosen = args if arg_idxs is None else [args[i] for i in arg_idxs if i < len(args)]
            rb_origins: set[str] = set()
            for a in chosen:
                rb_origins.update(self._eval_expr(a))
            if rb_origins:
                self._record_sink(eff_line, callee or bare, rb_origins)
            return rb_origins
        return None

    def _eval_jvm_call(
        self,
        callee: str,
        bare: str,
        receiver: Node | None,
        args: list[Node],
        line: int,
    ) -> set[str] | None:
        if bare in _JVM_REQUEST_METHODS:
            if receiver is None:
                return {bare}
            recv_taint = self._eval_expr(receiver)
            if recv_taint:
                return recv_taint
            recv_low = _node_text(receiver).strip().lower()
            if recv_low in {"call", "req", "request"} or recv_low.endswith(".request"):
                return {callee or bare}
            return set()
        if bare in {"readObject", "readUnshared"} and receiver is not None:
            recv_origins = self._eval_expr(receiver)
            if recv_origins:
                label = (
                    "ObjectInputStream"
                    if "ObjectInputStream" in _node_text(receiver)
                    else (callee or bare)
                )
                self._record_sink(line, label, recv_origins)
            return recv_origins
        if bare in {"createNativeQuery", "createSQLQuery"}:
            return self._eval_sql_call(line, callee or bare, receiver, args)
        return None

    def _eval_js_next_graphql_call(
        self,
        callee: str,
        bare: str,
        receiver: Node | None,
        args: list[Node],
        line: int,
    ) -> set[str] | None:
        if receiver is None and bare in _JS_NEXT_SOURCE_CALLS:
            return {f"{bare}()"}
        if bare in {"$queryRawUnsafe", "$executeRawUnsafe"}:
            return self._eval_sql_call(line, callee or bare, receiver, args)
        if bare in {"redirect", "permanentRedirect"} or callee == "NextResponse.redirect":
            redir_origins = self._eval_expr(args[0]) if args else set()
            if redir_origins:
                self._record_sink(line, callee or bare, redir_origins)
            return redir_origins
        return None
