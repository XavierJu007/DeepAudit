"""Expression evaluator, assignment walker, statement walker, and _FunctionFlowWalker."""

from __future__ import annotations

import re

from tree_sitter import Node

from ...interproc_dispatch import canonicalize_access_path
from ...taint_flow_multilang import (
    _COMMENT_TYPES,
    _CS_REQUEST_SOURCE_RE,
    _IF_NODE_TYPES,
    _PHP_INCLUDE_NODE_TYPES,
    _PHP_INT_CAST_TYPES,
    _PHP_SUPERGLOBALS,
    _PY_REQUEST_ATTRS,
    _call_target_and_args,
    _extract_rust_command_chain,
    _is_string_literal_node,
    _node_text,
    _normalize_var_key,
)
from ..models import _CALL_NODE_TYPES, _IMPLICIT_SOURCE, _FlowValue
from .call_eval import _CallEvalBase


class _FunctionFlowWalker(_CallEvalBase):
    """AST def-use tracker producing field-sensitive callee edges, sinks, closures, and sanitizer metadata."""

    def _eval_expr(self, node: Node | None) -> _FlowValue:
        if node is None or node.type in _COMMENT_TYPES or self._eval_depth >= 96:
            return _FlowValue()
        self._eval_depth += 1
        try:
            return self._eval_expr_inner(node)
        finally:
            self._eval_depth -= 1

    def _eval_expr_inner(self, node: Node) -> _FlowValue:
        ntype = node.type

        if ntype in _CALL_NODE_TYPES:
            return self._eval_call(node)

        if ntype in {"identifier", "simple_identifier", "variable_name", "interpolated_identifier"}:
            txt = _node_text(node).strip()
            if txt.startswith("$") and ntype == "interpolated_identifier":
                txt = txt[1:]
            return self._lookup(txt)

        if ntype in {"await", "await_expression"}:
            kind = "rust_await" if self.lang == "rust" else "await"
            inner = node.named_children[0] if node.named_children else None
            if inner is None:
                return _FlowValue()
            captured = sorted(
                ident for ident in set(self._iter_identifiers(inner)) if ident in self.env
            )
            hop = self._make_closure_hop(kind, node, captured)
            self._active_closure_stack.append(hop)
            try:
                return self._eval_expr(inner)
            finally:
                self._active_closure_stack.pop()

        if ntype in {
            "lambda",
            "arrow_function",
            "function_expression",
            "func_literal",
            "lambda_expression",
            "closure_expression",
            "anonymous_function_creation_expression",
        }:
            cspec = self._extract_closure_spec(node)
            if cspec is not None and node.id not in self._visited_closure_nodes:
                self._visited_closure_nodes.add(node.id)
                ckind, cparams, cbody = cspec
                return self._invoke_closure(ckind, node, cparams, cbody, [])
            return _FlowValue()

        lit_flow = self._eval_literal_flow(node)
        if lit_flow is not None:
            return lit_flow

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
                    return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=ap)
                if self.lang == "php" and root_var in _PHP_SUPERGLOBALS:
                    return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=ap)
                if self.lang == "csharp" and _CS_REQUEST_SOURCE_RE.search(ap):
                    return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=ap)
                field_hit = self._lookup_field_access(ap)
                if field_hit is not None:
                    return field_hit
                return _FlowValue()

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
                    res = self.env[key].copy()
                    if not res.display_path:
                        res.display_path = key
                    return res
                if "." in key:
                    if (
                        self.lang == "python"
                        and key.startswith("request.")
                        and "request" not in self.env
                        and key.split(".", 1)[1].split(".", 1)[0] in _PY_REQUEST_ATTRS
                    ):
                        return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=key)
                    if self.lang == "csharp" and _CS_REQUEST_SOURCE_RE.search(key):
                        return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=key)
                    field_hit = self._lookup_field_access(key)
                    if field_hit is not None:
                        return field_hit
            recv = (
                node.child_by_field_name("object")
                or node.child_by_field_name("value")
                or node.child_by_field_name("operand")
                or node.child_by_field_name("expression")
                or (node.named_children[0] if node.named_children else None)
            )
            if recv is not None and _node_text(recv) not in {"self", "this", "$this"}:
                return self._eval_expr(recv)
            return _FlowValue()

        if self.lang == "php" and ntype == "cast_expression":
            cast_type = _node_text(node.child_by_field_name("type")).strip().lower()
            if cast_type in _PHP_INT_CAST_TYPES:
                label = "(int)" if cast_type in {"int", "integer"} else f"({cast_type})"
                self._add_guard(label)
                inner = node.child_by_field_name("value") or (
                    node.named_children[-1] if node.named_children else None
                )
                return self._eval_expr(inner).with_strong(label)

        if self.lang == "php" and ntype in _PHP_INCLUDE_NODE_TYPES:
            combined = _FlowValue()
            for child in node.named_children:
                combined = combined.merge(self._eval_expr(child))
            if not combined.is_empty():
                self._record_sink(
                    self._abs_line(node), "path_io", ntype.removesuffix("_expression"), combined
                )
            return combined

        if _is_string_literal_node(node, self.lang):
            return _FlowValue()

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
            "string_content",
            "string_fragment",
            "declaration_expression",
        }:
            return _FlowValue()

        combined = _FlowValue()
        for child in node.named_children:
            combined = combined.merge(self._eval_expr(child))
        return combined

    def _walk_assignment(self, node: Node) -> None:
        ntype = node.type
        if ntype in {"assignment", "assignment_expression"}:
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
        elif ntype == "augmented_assignment":
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs is not None and rhs is not None:
                lkey = _normalize_var_key(lhs, self.lang)
                if lkey:
                    self._assign(lkey, self._lookup(lkey).merge(self._eval_expr(rhs)))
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
                    if l_ap and rnode is not None:
                        if self._register_local_closure(l_ap, rnode):
                            continue
                        if self._assign_literal_fields(l_ap, rnode):
                            continue
                    self._assign(l_ap, self._eval_expr(rnode))
            return
        else:
            return

        if lhs is None or rhs is None:
            return

        if self.lang in {"javascript", "typescript"}:
            lhs_txt = _node_text(lhs).strip()
            if lhs_txt.endswith((".innerHTML", ".outerHTML")) or lhs_txt in {
                "innerHTML",
                "outerHTML",
            }:
                rhs_flow = self._eval_expr(rhs)
                if not rhs_flow.is_empty():
                    self._record_sink(
                        self._abs_line(lhs), "xss", lhs_txt.rsplit(".", 1)[-1], rhs_flow
                    )
                return

        if rhs.type in {"call_expression", "method_invocation", "member_call_expression"}:
            rcallee, _, rargs, _ = _call_target_and_args(rhs, self.lang)
            rbare = rcallee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
            if rbare in {"prepare", "prepareStatement", "mysqli_prepare"} and rargs:
                sql_idx = (
                    1
                    if (self.lang == "php" and rbare == "mysqli_prepare" and len(rargs) >= 2)
                    else 0
                )
                lkey_prep = _normalize_var_key(lhs, self.lang)
                if lkey_prep:
                    if self._eval_expr(rargs[sql_idx]).is_empty():
                        self.prepared_vars.add(lkey_prep)
                        self.php_tainted_stmt_vars.discard(lkey_prep)
                    elif self.lang == "php":
                        self.prepared_vars.discard(lkey_prep)
                        self.php_bound_stmt_vars.discard(lkey_prep)
                        self.php_tainted_stmt_vars.add(lkey_prep)

        op_node = node.child_by_field_name("operator")
        is_aug = op_node is not None and _node_text(op_node).strip() in {"+=", ".="}

        if lhs.type in {
            "object_pattern",
            "array_pattern",
            "tuple_pattern",
            "list_pattern",
            "pattern_list",
        }:
            rhs_flow = self._eval_expr(rhs)
            for name in self._iter_identifiers(lhs):
                self._assign(name, rhs_flow)
            return

        lkey = canonicalize_access_path(lhs, self.lang) or _normalize_var_key(lhs, self.lang)
        if lkey and not is_aug:
            if self._register_local_closure(lkey, rhs):
                return
            if self._assign_literal_fields(lkey, rhs):
                return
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
                if (
                    decl_type
                    and ".parse(" in rhs_txt
                    and decl_type
                    in {
                        "i8",
                        "i16",
                        "i32",
                        "i64",
                        "i128",
                        "isize",
                        "u8",
                        "u16",
                        "u32",
                        "u64",
                        "u128",
                        "usize",
                        "f32",
                        "f64",
                        "bool",
                    }
                ):
                    label = f"parse::<{decl_type}>()"
                    self._add_guard(label)
                    recv_node = rhs.child_by_field_name("function")
                    if recv_node is not None:
                        recv_obj = recv_node.child_by_field_name("value") or (
                            recv_node.named_children[0] if recv_node.named_children else None
                        )
                        self._assign(lkey, self._eval_expr(recv_obj).with_strong(label))
                    return

        rhs_flow = self._eval_expr(rhs)
        if is_aug and lkey:
            rhs_flow = self._lookup(lkey).merge(rhs_flow)
        self._assign(lkey, rhs_flow)

    def _walk_stmt(self, node: Node) -> None:
        if node.type in _COMMENT_TYPES or self._stmt_depth >= 96:
            return
        self._stmt_depth += 1
        try:
            self._walk_stmt_inner(node)
        finally:
            self._stmt_depth -= 1

    def _walk_stmt_inner(self, node: Node) -> None:
        ntype = node.type
        if ntype in {"raise_statement", "throw_statement"}:
            return

        if ntype == "unsafe_block" and self.lang == "rust":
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
            pos_s, neg_s, pos_w, neg_w = self._analyze_guard_expr(cond)
            if pos_s or neg_s or pos_w or neg_w:
                c_early = self._has_early_exit(conseq)
                a_early = alt is not None and self._has_early_exit(alt)
                saved_env = self._clone_env()
                saved_clean = set(self.clean_fields)
                if pos_s or pos_w:
                    self._apply_guard_pairs(pos_s, pos_w)
                if conseq is not None:
                    self._walk_stmt(conseq)
                after_c_env, after_c_clean = self._clone_env(), set(self.clean_fields)
                self.env, self.clean_fields = (
                    {k: v.copy() for k, v in saved_env.items()},
                    set(saved_clean),
                )
                if neg_s or neg_w:
                    self._apply_guard_pairs(neg_s, neg_w)
                if alt is not None:
                    self._walk_stmt(alt)
                after_a_env, after_a_clean = self._clone_env(), set(self.clean_fields)
                if c_early and not a_early:
                    self.env, self.clean_fields = after_a_env, after_a_clean
                elif a_early and not c_early:
                    self.env, self.clean_fields = after_c_env, after_c_clean
                elif not c_early and not a_early:
                    self._merge_envs(after_c_env, after_c_clean, after_a_env, after_a_clean)
                else:
                    self.env, self.clean_fields = saved_env, saved_clean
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
                self._apply_guard_to_vars({val_key}, ["allowlist"], [])
            if body is not None:
                for child in body.named_children:
                    self._walk_stmt(child)
            return

        if self.lang == "php" and ntype in _PHP_INCLUDE_NODE_TYPES:
            self._eval_expr(node)
            return

        if ntype == "echo_statement" and self.lang == "php":
            for child in node.named_children:
                flow = self._eval_expr(child)
                if not flow.is_empty():
                    self._record_sink(self._abs_line(node), "xss", "echo", flow)
            return

        if ntype == "function_definition" and self.lang == "python":
            name_node = node.child_by_field_name("name")
            body_node = node.child_by_field_name("body")
            params_node = node.child_by_field_name("parameters")
            if name_node is not None and body_node is not None:
                fname = _node_text(name_node).strip()
                cparams = self._iter_closure_params(params_node)
                captured = sorted(
                    ident
                    for ident in set(self._iter_identifiers(body_node))
                    if ident in self.env and ident not in set(cparams)
                )
                self.local_closures[fname] = (
                    "py_nested_def",
                    cparams,
                    body_node,
                    self._make_closure_hop("py_nested_def", node, captured),
                )
                return

        if ntype == "go_statement" and self.lang == "go":
            captured = sorted(
                ident for ident in set(self._iter_identifiers(node)) if ident in self.env
            )
            hop = self._make_closure_hop("go_goroutine", node, captured)
            self._active_closure_stack.append(hop)
            try:
                for child in node.named_children:
                    self._walk_stmt(child)
            finally:
                self._active_closure_stack.pop()
            return

        if ntype in {"await", "await_expression"}:
            self._eval_expr(node)
            return

        if ntype == "return_statement":
            for child in node.named_children:
                if child.type == "identifier":
                    cname = _node_text(child).strip()
                    if cname in self.local_closures and cname not in self._called_closures:
                        self._called_closures.add(cname)
                        ckind, cparams, cbody, c_hop = self.local_closures[cname]
                        self._invoke_closure(ckind, child, cparams, cbody, [], hop_override=c_hop)
                        continue
                flow = self._eval_expr(child)
                if self._closure_return_stack:
                    self._closure_return_stack[-1] = self._closure_return_stack[-1].merge(flow)
                else:
                    self._record_return(flow)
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

        if ntype in _CALL_NODE_TYPES:
            self._eval_call(node)
            return

        for child in node.named_children:
            self._walk_stmt(child)

    def walk(self, body: Node) -> None:
        """Walk *body* AST to populate sinks, returns, guards, closures, and callee edges."""
        children = [c for c in body.named_children if c.type not in _COMMENT_TYPES]
        if self.lang == "csharp" and body.type == "arrow_expression_clause":
            for expr in children:
                self._record_return(self._eval_expr(expr))
            return
        for idx, stmt in enumerate(children):
            self._walk_stmt(stmt)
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
                self._record_return(self._eval_expr(stmt))
        for cname, (ckind, cparams, cbody, c_hop) in list(self.local_closures.items()):
            if cname in self._called_closures or cbody.id in self._visited_closure_nodes:
                continue
            if c_hop.get("captured_vars"):
                self._visited_closure_nodes.add(cbody.id)
                self._invoke_closure(
                    ckind,
                    cbody,
                    cparams,
                    cbody,
                    [],
                    hop_override=c_hop,
                    closure_name=cname,
                )
