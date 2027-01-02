"""Expression evaluator, assignment handler, statement walker, and _TaintAnalyzer."""

from __future__ import annotations

import re

from tree_sitter import Node

from ..interproc_dispatch import canonicalize_access_path
from .ast_helpers import (
    _call_target_and_args,
    _extract_rust_command_chain,
    _is_string_literal_node,
    _node_text,
    _normalize_var_key,
)
from .call_eval import _CallEvalBase
from .models import _COMMENT_TYPES, _IF_NODE_TYPES, MultiLangTaintResult
from .sink_tables import (
    _CS_REQUEST_SOURCE_RE,
    _PHP_INCLUDE_NODE_TYPES,
    _PHP_INT_CAST_TYPES,
    _PHP_SUPERGLOBALS,
    _PY_REQUEST_ATTRS,
    _RUST_NUMERIC_TYPES,
)


class _TaintAnalyzer(_CallEvalBase):
    """Intra-procedural AST taint analyzer across all supported language families."""

    def _eval_expr(self, node: Node | None) -> set[str]:
        if node is None or node.type in _COMMENT_TYPES:
            return set()
        ntype = node.type

        if ntype in {
            "call_expression",
            "call",
            "method_invocation",
            "invocation_expression",
            "function_call_expression",
            "member_call_expression",
            "scoped_call_expression",
            "macro_invocation",
            "object_creation_expression",
            "new_expression",
        }:
            return self._eval_call(node)

        if ntype in {"identifier", "simple_identifier", "variable_name", "interpolated_identifier"}:
            txt = _node_text(node).strip()
            if txt.startswith("$") and ntype == "interpolated_identifier":
                txt = txt[1:]
            return self._lookup_var(txt)

        if ntype in {
            "subscript",
            "subscript_expression",
            "index_expression",
            "element_access_expression",
        }:
            ap = canonicalize_access_path(node, self.lang)
            if ap and "." in ap:
                root_var = ap.split(".", 1)[0]
                if (
                    self.lang == "python"
                    and root_var == "request"
                    and "request" not in self.env
                    and ap.split(".", 1)[1].split(".", 1)[0] in _PY_REQUEST_ATTRS
                ):
                    return {"request"}
                if self.lang == "php" and root_var in _PHP_SUPERGLOBALS:
                    return {root_var}
                if self.lang == "csharp":
                    cs_src = _CS_REQUEST_SOURCE_RE.search(ap)
                    if cs_src:
                        return {cs_src.group(1)}
                field_hit = self._lookup_field_access(ap)
                if field_hit is not None:
                    return field_hit
                return set()

        if ntype in {
            "attribute",
            "member_expression",
            "field_expression",
            "selector_expression",
            "navigation_expression",
            "member_access_expression",
        }:
            key = canonicalize_access_path(node, self.lang) or _normalize_var_key(node, self.lang)
            if key:
                if key in self.env:
                    return set(self.env[key])
                if "." in key:
                    if (
                        self.lang == "python"
                        and key.startswith("request.")
                        and "request" not in self.env
                        and key.split(".", 1)[1].split(".", 1)[0] in _PY_REQUEST_ATTRS
                    ):
                        return {"request"}
                    if self.lang == "csharp":
                        cs_src = _CS_REQUEST_SOURCE_RE.search(key)
                        if cs_src:
                            return {cs_src.group(1)}
                    field_hit = self._lookup_field_access(key)
                    if field_hit is not None:
                        return field_hit
            # Also check receiver if field wasn't individually assigned.
            recv = (
                node.child_by_field_name("object")
                or node.child_by_field_name("value")
                or node.child_by_field_name("operand")
                or node.child_by_field_name("expression")
                or (node.named_children[0] if node.named_children else None)
            )
            if recv is not None and _node_text(recv) not in {"self", "this", "$this"}:
                return self._eval_expr(recv)
            return set()

        if self.lang == "php" and ntype == "cast_expression":
            cast_type = _node_text(node.child_by_field_name("type")).strip().lower()
            if cast_type in _PHP_INT_CAST_TYPES:
                label = "(int)" if cast_type in {"int", "integer"} else f"({cast_type})"
                self._add_unique(self.sanitizers, label)
                return set()

        if self.lang == "php" and ntype in _PHP_INCLUDE_NODE_TYPES:
            include_origins: set[str] = set()
            for child in node.named_children:
                include_origins.update(self._eval_expr(child))
            if include_origins:
                label = ntype.removesuffix("_expression")
                self._record_sink(self._line(node), label, include_origins)
            return include_origins

        if ntype == "unary_expression" and self.lang == "rust":
            op = _node_text(node.children[0]) if node.children else ""
            if op == "*":
                operand = node.child_by_field_name("value") or (
                    node.named_children[0] if node.named_children else None
                )
                taint = self._eval_expr(operand)
                if self.in_unsafe or taint:
                    self._add_unique(self.unsafe_constructs, "raw_ptr_deref")
                    if taint:
                        self._record_sink(self._line(node), "raw_ptr_deref", taint)
                return taint

        if _is_string_literal_node(node, self.lang):
            return set()

        if ntype in {
            "integer",
            "integer_literal",
            "decimal_integer_literal",
            "number_literal",
            "float",
            "true",
            "false",
            "null",
            "null_literal",
            "none",
            "boolean",
        }:
            return set()

        if self.lang == "csharp" and ntype == "declaration_expression":
            return set()

        # Check auth expressions inside arbitrary exprs (e.g. Python raise/call).
        if ntype == "string_content" or ntype == "string_fragment":
            return set()

        child_origins: set[str] = set()
        for child in node.named_children:
            child_origins.update(self._eval_expr(child))
        return child_origins

    def _walk_assignment(self, node: Node) -> None:
        ntype = node.type
        if ntype == "assignment":
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
        elif ntype == "assignment_expression":
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
        elif ntype == "augmented_assignment":
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs is not None and rhs is not None:
                lkey = _normalize_var_key(lhs, self.lang)
                merged = self._lookup_var(lkey or "") | self._eval_expr(rhs)
                self._assign(lkey, merged)
            return
        elif ntype in {"variable_declarator", "init_declarator"}:
            lhs = node.child_by_field_name("name") or node.child_by_field_name("declarator")
            rhs = node.child_by_field_name("value")
            if rhs is None and self.lang == "csharp" and lhs is not None:
                for child in node.named_children:
                    if child.id != lhs.id and child.type not in _COMMENT_TYPES:
                        rhs = child
                        break
        elif ntype == "let_declaration":
            lhs = node.child_by_field_name("pattern")
            rhs = node.child_by_field_name("value")
        elif ntype == "property_declaration":
            # Kotlin: val s = expr
            lhs = next((c for c in node.named_children if c.type == "variable_declaration"), None)
            if lhs is not None:
                lhs = lhs.named_children[0] if lhs.named_children else lhs
            rhs = node.named_children[-1] if len(node.named_children) >= 2 else None
        elif ntype in {"short_var_declaration", "assignment_statement"}:
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs is not None and rhs is not None:
                lefts = lhs.named_children if lhs.type == "expression_list" else [lhs]
                rights = rhs.named_children if rhs.type == "expression_list" else [rhs]
                for i, lnode in enumerate(lefts):
                    rnode = rights[i] if i < len(rights) else rights[0] if rights else None
                    l_ap = canonicalize_access_path(lnode, self.lang) or _normalize_var_key(
                        lnode, self.lang
                    )
                    if l_ap and rnode is not None and self._assign_literal_fields(l_ap, rnode):
                        continue
                    taint = self._eval_expr(rnode)
                    self._assign(l_ap, taint)
                return
            return
        else:
            return

        if lhs is None or rhs is None:
            return

        # JS/TS JSX/DOM innerHTML / outerHTML / dangerouslySetInnerHTML assignment sinks.
        if self.lang in {"javascript", "typescript"}:
            lhs_txt = _node_text(lhs).strip()
            if lhs_txt.endswith((".innerHTML", ".outerHTML")) or lhs_txt in {
                "innerHTML",
                "outerHTML",
            }:
                rhs_taint = self._eval_expr(rhs)
                if rhs_taint:
                    self._record_sink(self._line(lhs), lhs_txt.rsplit(".", 1)[-1], rhs_taint)
                return

        # C# XmlResolver / DtdProcessing / BinaryFormatter / HttpClient tracking.
        if self.lang == "csharp":
            lhs_txt = _node_text(lhs).strip()
            lkey_cs = _normalize_var_key(lhs, self.lang)
            if lhs_txt.endswith(".XmlResolver") or lhs_txt == "XmlResolver":
                owner = lhs_txt.rsplit(".", 1)[0] if "." in lhs_txt else None
                if rhs.type == "null_literal":
                    self._add_unique(self.sanitizers, "XmlResolver = null")
                    if owner:
                        self.xml_unsafe_resolver_vars.discard(owner)
                else:
                    if owner:
                        self.xml_unsafe_resolver_vars.add(owner)
                    self._add_unique(self.unsafe_constructs, "XmlDocument.XmlResolver")
                    self._add_unique(self.sinks_reached, f"{self._line(lhs)}:XmlDocument")
                return
            if lhs_txt.endswith(".DtdProcessing") or lhs_txt == "DtdProcessing":
                if "DtdProcessing.Prohibit" in _node_text(rhs):
                    self._add_unique(self.sanitizers, "DtdProcessing.Prohibit")
                return
            if rhs.type == "object_creation_expression" and lkey_cs:
                self._inspect_csharp_object_init(rhs, target_key=lkey_cs)

        # Check augmented assignment operators (+=, .=)
        op_node = node.child_by_field_name("operator")
        is_aug = op_node is not None and _node_text(op_node).strip() in {"+=", ".="}

        # Track PHP/Java prepared statement variables.
        if rhs.type in {"call_expression", "method_invocation", "member_call_expression"}:
            rcallee, _, rargs, _ = _call_target_and_args(rhs, self.lang)
            rbare = rcallee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
            if rbare in {"prepare", "prepareStatement", "mysqli_prepare"} and rargs:
                sql_idx = (
                    1
                    if (self.lang == "php" and rbare == "mysqli_prepare" and len(rargs) >= 2)
                    else 0
                )
                lkey = _normalize_var_key(lhs, self.lang)
                if lkey:
                    if not self._eval_expr(rargs[sql_idx]):
                        self.prepared_vars.add(lkey)
                        self.php_tainted_stmt_vars.discard(lkey)
                    elif self.lang == "php":
                        self.prepared_vars.discard(lkey)
                        self.php_bound_stmt_vars.discard(lkey)
                        self.php_tainted_stmt_vars.add(lkey)

        # Destructuring (JS/TS object_pattern / array_pattern, Python tuple_pattern / list_pattern).
        if lhs.type in {
            "object_pattern",
            "array_pattern",
            "tuple_pattern",
            "list_pattern",
            "pattern_list",
        }:
            rhs_taint = self._eval_expr(rhs)
            for name in self._iter_identifiers(lhs):
                self._assign(name, rhs_taint)
            return

        # C/C++ `char *p = input;` and field-sensitive subscript/attribute assignments.
        lkey = canonicalize_access_path(lhs, self.lang) or _normalize_var_key(lhs, self.lang)
        if self.lang == "rust" and lhs.type == "unary_expression":
            self._eval_expr(lhs)
        if self.lang == "rust" and lkey:
            rhs_txt = _node_text(rhs)
            if (
                "Client::new" in rhs_txt
                or "Client::builder" in rhs_txt
                or "reqwest::Client" in rhs_txt
            ):
                self.http_client_vars.add(lkey)
            if ".canonicalize(" in rhs_txt:
                self.rust_canonicalized_vars.add(lkey)
            if rhs.type == "call_expression":
                cmd_bin, var_dash_c, _ = _extract_rust_command_chain(rhs)
                if cmd_bin is not None:
                    self.rust_cmd_vars[lkey] = (cmd_bin, var_dash_c)
            if ntype == "let_declaration":
                decl_type = _node_text(node.child_by_field_name("type")).strip()
                if decl_type in _RUST_NUMERIC_TYPES and ".parse(" in rhs_txt:
                    self._add_unique(self.sanitizers, f"parse::<{decl_type}>()")
                    self._assign(lkey, set())
                    return
        if lkey and not is_aug and self._assign_literal_fields(lkey, rhs):
            return
        rhs_taint = self._eval_expr(rhs)
        if is_aug and lkey:
            rhs_taint = self._lookup_var(lkey) | rhs_taint
        self._assign(lkey, rhs_taint)

    def _walk_stmt(self, node: Node) -> None:
        if node.type in _COMMENT_TYPES:
            return
        ntype = node.type
        if ntype in {"raise_statement", "throw_statement"}:
            self._check_auth_text(_node_text(node))
            return

        if ntype == "unsafe_block" and self.lang == "rust":
            self._add_unique(self.unsafe_constructs, "unsafe_block")
            prev = self.in_unsafe
            self.in_unsafe = True
            for child in node.named_children:
                self._walk_stmt(child)
            self.in_unsafe = prev
            return

        if ntype in _IF_NODE_TYPES:
            cond = node.child_by_field_name("condition")
            conseq = node.child_by_field_name("consequence")
            alt = node.child_by_field_name("alternative")
            cond_txt = _node_text(cond)
            found_sans, checked_vars = self._check_guard_condition(cond_txt, cond)
            for s in found_sans:
                self._add_unique(self.sanitizers, s)
            is_neg = self._is_negative_guard(cond_txt)
            if found_sans and checked_vars:
                if is_neg and self._has_early_exit(conseq):
                    saved = {k: set(v) for k, v in self.env.items()}
                    if conseq is not None:
                        self._walk_stmt(conseq)
                    self.env = saved
                    if alt is not None:
                        for v in checked_vars:
                            self._assign(v, set())
                        self._walk_stmt(alt)
                        self.env = saved
                    for v in checked_vars:
                        self._assign(v, set())
                    return
                if not is_neg:
                    saved = {k: set(v) for k, v in self.env.items()}
                    for v in checked_vars:
                        self._assign(v, set())
                    if conseq is not None:
                        self._walk_stmt(conseq)
                    self.env = saved
                    if alt is not None:
                        self._walk_stmt(alt)
                    return
            if conseq is not None:
                self._walk_stmt(conseq)
            if alt is not None:
                self._walk_stmt(alt)
            return

        if ntype == "match_expression" and self.lang == "rust":
            val_node = node.child_by_field_name("value")
            body = node.child_by_field_name("body")
            if val_node is not None and val_node.type == "call_expression":
                v_callee, v_recv, _, _ = _call_target_and_args(val_node, "rust")
                if v_recv is not None and v_callee.rsplit(".", 1)[-1] in {
                    "as_str",
                    "as_ref",
                    "to_string",
                    "trim",
                }:
                    val_node = v_recv
            val_key = _normalize_var_key(val_node, "rust") if val_node else None
            body_txt = _node_text(body)
            if (
                val_key
                and '"' in body_txt
                and re.search(r"_\s*=>\s*(?:return|panic!|Err)", body_txt)
            ):
                self._add_unique(self.sanitizers, "allowlist")
                self._assign(val_key, set())
            if body is not None:
                for child in body.named_children:
                    self._walk_stmt(child)
            return

        if self.lang == "php" and ntype in _PHP_INCLUDE_NODE_TYPES:
            self._eval_expr(node)
            return

        if ntype == "echo_statement" and self.lang == "php":
            for child in node.named_children:
                taint = self._eval_expr(child)
                if taint:
                    self._record_sink(self._line(node), "echo", taint)
            return

        if ntype == "return_statement":
            for child in node.named_children:
                self.to_return.update(self._eval_expr(child))
            return

        if ntype in {
            "assignment",
            "augmented_assignment",
            "assignment_expression",
            "variable_declarator",
            "init_declarator",
            "let_declaration",
            "property_declaration",
            "short_var_declaration",
            "assignment_statement",
        }:
            self._walk_assignment(node)
            return

        if ntype in {
            "lexical_declaration",
            "variable_declaration",
            "local_variable_declaration",
            "declaration",
        }:
            for child in node.named_children:
                if child.type in {"variable_declarator", "init_declarator"}:
                    self._walk_assignment(child)
                else:
                    self._eval_expr(child)
            return

        if ntype == "expression_statement":
            for child in node.named_children:
                self._walk_stmt(child)
            return

        if self.lang == "rust" and ntype == "unary_expression":
            self._eval_expr(node)
            return

        if ntype in {
            "call_expression",
            "call",
            "method_invocation",
            "invocation_expression",
            "function_call_expression",
            "member_call_expression",
            "scoped_call_expression",
            "macro_invocation",
            "object_creation_expression",
            "new_expression",
        }:
            self._eval_call(node)
            return

        if ntype == "decorator":
            self._check_auth_text(_node_text(node))
            return

        # Check JSX dangerouslySetInnerHTML attribute.
        if self.lang in {"javascript", "typescript"} and ntype == "jsx_attribute":
            txt = _node_text(node)
            if "dangerouslySetInnerHTML" in txt:
                taint = self._eval_expr(node)
                if taint:
                    self._record_sink(self._line(node), "dangerouslySetInnerHTML", taint)
            return

        for child in node.named_children:
            self._walk_stmt(child)

    def analyze_body(self, body: Node) -> MultiLangTaintResult:
        if self.lang in {"java", "kotlin"}:
            body_text = _node_text(body)
            for marker in ("SimpleEvaluationContext", "SafeConstructor", "ObjectInputFilter"):
                if marker in body_text:
                    self.safe_context_markers.add(marker)
        children = [c for c in body.named_children if c.type not in _COMMENT_TYPES]
        if self.lang == "csharp" and body.type == "arrow_expression_clause":
            for expr in children:
                self.to_return.update(self._eval_expr(expr))
        else:
            for idx, stmt in enumerate(children):
                self._walk_stmt(stmt)
                # Rust implicit tail return expression (no trailing semicolon).
                if (
                    self.lang == "rust"
                    and idx == len(children) - 1
                    and stmt.type
                    not in {
                        "expression_statement",
                        "let_declaration",
                        "return_statement",
                        "if_expression",
                        "match_expression",
                        "unsafe_block",
                    }
                ):
                    self.to_return.update(self._eval_expr(stmt))
        return MultiLangTaintResult(
            tainted_params_to_sink={k: sorted(v) for k, v in sorted(self.to_sink.items()) if v},
            tainted_params_to_return=sorted(self.to_return),
            sanitizers=self.sanitizers[:16],
            bypassable_guards=self.bypassable_guards[:16],
            unsafe_constructs=self.unsafe_constructs[:16],
            sinks_reached=self.sinks_reached[:24],
            auth_checks=self.auth_checks[:12],
        )
