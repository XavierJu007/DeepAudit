"""Expression evaluator, assignment handler, statement walker, and _TaintAnalyzer."""

from __future__ import annotations

import re
from collections.abc import Sequence

from tree_sitter import Node

from . import ast_helpers as _ah
from . import models as _m
from . import sink_tables as _st
from . import state_and_guards as _sg
from .call_eval import _CallEvalBase

_CLOSURE_TYPES = _sg._fs(
    "arrow_function function_expression lambda func_literal closure_expression "
    "anonymous_function_creation_expression"
)
_IF_BRANCH_TYPES = _m._IF_NODE_TYPES | {"elif_clause", "else_if_clause"}
_STATIC_LITS = _sg._fs(
    "integer integer_literal decimal_integer_literal number_literal float true false null "
    "null_literal none boolean string_content string_fragment"
)
_MEMBER_TYPES = _sg._fs(
    "attribute member_expression field_expression selector_expression "
    "navigation_expression member_access_expression"
)
_SUBSCRIPT_TYPES = _sg._fs(
    "subscript subscript_expression index_expression element_access_expression"
)
_ASSIGN_STMT_TYPES = _sg._fs(
    "assignment augmented_assignment assignment_expression variable_declarator init_declarator "
    "let_declaration var_spec property_declaration short_var_declaration assignment_statement "
    "receive_statement"
)
_DECL_STMT_TYPES = _sg._fs(
    "lexical_declaration variable_declaration local_variable_declaration declaration var_declaration"
)
_RUST_TAIL_SKIP = _sg._fs(
    "expression_statement let_declaration return_statement return_expression "
    "if_expression match_expression unsafe_block"
)


def _member_recv(node: Node) -> Node | None:
    cf = node.child_by_field_name
    kn = node.named_children[0] if node.named_children else None
    return cf("object") or cf("value") or cf("operand") or cf("expression") or kn


def _has_early_exit(block: Node | None) -> bool:
    if block is None:
        return False
    stack, steps = [block], 0
    while stack and steps < _sg._MAX_ITER_NODES:
        steps += 1
        cur = stack.pop()
        if cur.type in _m._EARLY_EXIT_TYPES or cur.type in {"exit_statement", "throw_expression"}:
            return True
        if cur.type in {"call_expression", "macro_invocation"}:
            if re.search(r"\b(?:abort|exit|panic!|Err)\s*\(", _ah._node_text(cur)):
                return True
        if cur.type not in _IF_BRANCH_TYPES:
            stack.extend(cur.named_children)
    return False


class _TaintAnalyzer(_CallEvalBase):
    """Intra-procedural AST taint analyzer across all supported language families."""

    def _call_args(self, node: Node) -> list[Node]:
        an = node.child_by_field_name("arguments")
        return [c for c in an.named_children if c.type not in _m._COMMENT_TYPES] if an else []

    def _extract_closure_spec(self, node: Node) -> tuple[list[Node], Node] | None:
        if node.type not in _CLOSURE_TYPES or (body := node.child_by_field_name("body")) is None:
            return None
        params: list[Node] = []
        if (ps := node.child_by_field_name("parameter")) is not None:
            params.append(ps)
        elif (pl := node.child_by_field_name("parameters")) is not None:
            if pl.type == "identifier":
                params.append(pl)
            else:
                params.extend(c for c in pl.named_children if c.type not in _m._COMMENT_TYPES)
        return params, body

    def _param_name(self, pnode: Node) -> str | None:
        if pnode.type in {"identifier", "simple_identifier", "variable_name"}:
            return _ah._node_text(pnode).strip()
        if self.lang == "php" and (m := re.search(r"\$[A-Za-z_]\w*", _ah._node_text(pnode))):
            return m.group(0)
        cf = pnode.child_by_field_name
        pat = cf("pattern") or cf("name") or cf("left")
        if pat and pat.type in {"identifier", "simple_identifier", "variable_name"}:
            return _ah._node_text(pat).strip().removeprefix("mut ").strip()
        if self.lang == "go" and pnode.type == "parameter_declaration":
            idents = [c for c in pnode.named_children if c.type == "identifier"]
            return _ah._node_text(idents[0]).strip() if idents else None
        return None

    def _bind_closure_param(self, pnode: Node, taint: set[str], rhs: Node | None) -> None:
        target = pnode
        if target.type in {"required_parameter", "optional_parameter"}:
            target = target.child_by_field_name("pattern") or target
        elif target.type == "assignment_pattern":
            taint = taint | self._eval_expr(target.child_by_field_name("right"))
            target = target.child_by_field_name("left") or target
        if target.type in _sg._PATTERN_TYPES:
            if rhs is not None:
                self._bind_destructure_pattern(target, rhs, t_ov=taint)
            else:
                for name in _sg._iter_identifiers(target):
                    self._assign(name, taint)
            return
        if self.lang == "go" and target.type == "parameter_declaration":
            tn = target.child_by_field_name("type")
            ids = [
                _ah._node_text(c).strip()
                for c in target.named_children
                if c.type == "identifier" and (tn is None or c.id != tn.id)
            ]
            for ident in ids:
                self._assign(ident, taint)
            if len(ids) == 1 and rhs is not None and (rk := self._go_chan_key(rhs)):
                self.channel_aliases[ids[0]] = rk
            return
        if pname := self._param_name(target):
            unw = self._unwrap_expr(rhs) if rhs is not None else None
            if unw is not None and self._assign_literal_fields(pname, unw):
                return
            if unw is not None and unw.type not in _sg._CALL_TYPES:
                rap = _sg._canon_path(unw, self.lang)
                if rap and self._copy_path_to_var(pname, rap):
                    return
            self._assign(pname, taint)

    def _invoke_closure(
        self, cparams: list[Node], body: Node, arg_vals: Sequence[tuple[set[str], Node | None]]
    ) -> set[str]:
        if body.id in self._active_closure_ids or self._eval_depth >= _sg._MAX_AST_DEPTH:
            return set()
        self._active_closure_ids.add(body.id)
        self._eval_depth += 1
        saved_env, saved_aliases = self._snapshot_env(), dict(self.channel_aliases)
        try:
            for idx, pnode in enumerate(cparams):
                taint, rnode = arg_vals[idx] if idx < len(arg_vals) else (set(), None)
                self._bind_closure_param(pnode, taint, rnode)
            if body.type in _m._BLOCK_NODE_TYPES or body.type == "statements":
                self._closure_return_stack.append(set())
                try:
                    self._walk_stmt(body)
                finally:
                    ret_val = self._closure_return_stack.pop()
                return ret_val
            return self._eval_expr(body)
        finally:
            self._restore_env(saved_env)
            self.channel_aliases = saved_aliases
            self._active_closure_ids.discard(body.id)
            self._eval_depth -= 1

    def _invoke_promise_cb(
        self, cb_node: Node, recv_taint: set[str], payload: Node | None, line: int
    ) -> set[str]:
        inner = _sg._unwrap_parens(cb_node)
        if (cspec := self._extract_closure_spec(inner)) is not None:
            return self._invoke_closure(cspec[0], cspec[1], [(recv_taint, payload)])
        cb_name = _ah._node_text(inner).strip()
        cb_bare = cb_name.rsplit(".", 1)[-1]
        if "." not in cb_name and cb_bare in self.local_closures:
            cp, cb = self.local_closures[cb_bare]
            return self._invoke_closure(cp, cb, [(recv_taint, payload)])
        cb_recv = inner.child_by_field_name("object") if inner.type == "member_expression" else None
        if (san_lbl := self._match_sanitizer(cb_name, cb_recv)) is not None:
            self._add_unique(self.sanitizers, san_lbl)
            return set()
        if self._lookup_lang_sink(cb_name, cb_bare, cb_recv) is not None:
            if recv_taint:
                self._record_sink(line, cb_name or cb_bare, recv_taint)
            return recv_taint
        if (summary := self._find_callee_summary(cb_name)) is not None:
            args = [payload] if payload else []
            return self._eval_callee_summary_call(summary, cb_name, cb_bare, args, {}, line)
        return set(recv_taint)

    def _eval_promise_or_closure_call(self, node: Node) -> set[str] | None:
        if node.type == "new_expression" and self.lang in _sg._JS_LANGS:
            if _ah._node_text(node.child_by_field_name("constructor")).strip() != "Promise":
                return None
            args = self._call_args(node)
            if not args or (cs := self._extract_closure_spec(args[0])) is None:
                return None
            rnames = {n for p in cs[0][:2] if (n := self._param_name(p))}
            bucket: set[str] = set()
            self._promise_resolvers.append((rnames, bucket))
            try:
                self._invoke_closure(cs[0], cs[1], [])
            finally:
                self._promise_resolvers.pop()
            return bucket
        if (raw_fn := node.child_by_field_name("function")) is None:
            return None
        fn = _sg._unwrap_parens(raw_fn)
        if fn.type in _CLOSURE_TYPES and (cs := self._extract_closure_spec(fn)) is not None:
            vals = [(self._eval_expr(a), a) for a in self._call_args(node)]
            return self._invoke_closure(cs[0], cs[1], vals)
        if self.lang in _sg._JS_LANGS and fn.type == "member_expression":
            prop = _ah._node_text(fn.child_by_field_name("property")).strip()
            recv = fn.child_by_field_name("object")
            if prop in {"then", "catch", "finally"} and recv is not None:
                args, recv_taint = self._call_args(node), self._eval_expr(recv)
                if prop == "finally":
                    if args:
                        self._invoke_promise_cb(args[0], set(), None, self._line(node))
                    return recv_taint
                if not args:
                    return recv_taint
                payload, line = self._unwrap_expr(recv), self._line(node)
                cbs = args[:2] if prop == "then" else args[:1]
                res = set[str]()
                for a in cbs:
                    res.update(self._invoke_promise_cb(a, recv_taint, payload, line))
                return res
            if prop in {"resolve", "reject"} and _ah._node_text(recv).strip() == "Promise":
                return self._eval_expr(args[0]) if (args := self._call_args(node)) else set()
        if fn.type == "identifier":
            fname = _ah._node_text(fn).strip()
            if self._promise_resolvers and fname in self._promise_resolvers[-1][0]:
                for a in self._call_args(node):
                    self._promise_resolvers[-1][1].update(self._eval_expr(a))
                return set()
            if fname in self.local_closures:
                cp, cb = self.local_closures[fname]
                vals = [(self._eval_expr(a), a) for a in self._call_args(node)]
                return self._invoke_closure(cp, cb, vals)
        return None

    def _eval_call(self, node: Node) -> set[str]:
        if self._eval_depth >= _sg._MAX_AST_DEPTH:
            return set()
        self._eval_depth += 1
        try:
            custom = self._eval_promise_or_closure_call(node)
            return custom if custom is not None else super()._eval_call(node)
        finally:
            self._eval_depth -= 1

    def _eval_expr(self, node: Node | None) -> set[str]:
        if node is None or node.type in _m._COMMENT_TYPES or self._eval_depth >= _sg._MAX_AST_DEPTH:
            return set()
        self._eval_depth += 1
        try:
            return self._eval_expr_inner(node)
        finally:
            self._eval_depth -= 1

    def _lookup_path_or_source(self, ap: str) -> set[str] | None:
        root_var, sub = ap.split(".", 1)
        if self.lang == "python" and root_var == "request" and "request" not in self.env:
            if sub.split(".", 1)[0] in _st._PY_REQUEST_ATTRS:
                return {"request"}
        if self.lang == "php" and root_var in _st._PHP_SUPERGLOBALS:
            return {root_var}
        if self.lang == "csharp" and (cs_src := _st._CS_REQUEST_SOURCE_RE.search(ap)):
            return {cs_src.group(1)}
        return self._lookup_field_access(ap)

    def _eval_expr_inner(self, node: Node) -> set[str]:
        ntype, kids, cf = node.type, node.named_children, node.child_by_field_name
        kid0 = kids[0] if kids else None
        if ntype in {"await", "await_expression", "parenthesized_expression"} or (
            self.lang == "rust" and ntype == "try_expression"
        ):
            return self._eval_expr(cf("argument") or cf("value") or kid0)
        if self.lang == "go" and ntype == "unary_expression" and node.children:
            if _ah._node_text(node.children[0]).strip() == "<-":
                return self._eval_go_channel_recv(cf("operand") or kid0)
        if ntype in _CLOSURE_TYPES and (cs := self._extract_closure_spec(node)) is not None:
            saved = self._snapshot_env()
            try:
                for p in cs[0]:
                    if pn := self._param_name(p):
                        self._assign(pn, set())
                    else:
                        for ident in _sg._iter_identifiers(p):
                            self._assign(ident, set())
                return self._eval_expr(cs[1])
            finally:
                self._restore_env(saved)
        if ntype in _sg._CALL_TYPES:
            return self._eval_call(node)
        if ntype in {"identifier", "simple_identifier", "variable_name", "interpolated_identifier"}:
            txt = _ah._node_text(node).strip()
            k = txt[1:] if txt.startswith("$") and ntype == "interpolated_identifier" else txt
            return self._lookup_var(k)
        if ntype in _SUBSCRIPT_TYPES:
            if (ap := _sg._canon_path(node, self.lang)) and "." in ap:
                return hit if (hit := self._lookup_path_or_source(ap)) is not None else set()
        if ntype in _MEMBER_TYPES:
            cur: Node | None = node
            while cur and cur.type in _MEMBER_TYPES and cur.end_byte - cur.start_byte > 512:
                cur = _member_recv(cur)
            if cur is not node:
                return self._eval_expr(cur)
            recv = _member_recv(node)
            if key := (_sg._canon_path(node, self.lang) or self._safe_var_key(node)):
                if key in self.env:
                    return set(self.env[key])
                if "." in key:
                    if (hit := self._lookup_path_or_source(key)) is not None:
                        return hit
                    if recv is not None and recv.type in _MEMBER_TYPES:
                        return set()
            ok = recv is not None and (
                recv.end_byte - recv.start_byte > 16
                or _ah._node_text(recv) not in {"self", "this", "$this"}
            )
            return self._eval_expr(recv) if ok else set()
        if self.lang == "php" and ntype == "cast_expression":
            ct = _ah._node_text(cf("type")).strip().lower()
            if ct in _st._PHP_INT_CAST_TYPES:
                self._add_unique(
                    self.sanitizers, "(int)" if ct in {"int", "integer"} else f"({ct})"
                )
                return set()
        if self.lang == "php" and ntype in _st._PHP_INCLUDE_NODE_TYPES:
            if inc := set().union(*(self._eval_expr(c) for c in kids)):
                self._record_sink(self._line(node), ntype.removesuffix("_expression"), inc)
            return inc
        if (
            self.lang == "rust"
            and ntype == "unary_expression"
            and node.children
            and _ah._node_text(node.children[0]) == "*"
        ):
            taint = self._eval_expr(cf("value") or kid0)
            if self.in_unsafe or taint:
                self._add_unique(self.unsafe_constructs, "raw_ptr_deref")
                if taint:
                    self._record_sink(self._line(node), "raw_ptr_deref", taint)
            return taint
        if _ah._is_string_literal_node(node, self.lang) or ntype in _STATIC_LITS:
            return set()
        if self.lang == "csharp" and ntype == "declaration_expression":
            return set()
        return set().union(*(self._eval_expr(c) for c in kids))

    def _walk_go_multi_assign(self, lhs: Node, rhs: Node) -> None:
        lefts = lhs.named_children if lhs.type == "expression_list" else [lhs]
        rights = rhs.named_children if rhs.type == "expression_list" else [rhs]
        if len(lefts) == 2 and len(rights) == 1:
            rn = rights[0]
            if rn.type == "call_expression":
                rc, _, ra, _ = _ah._call_target_and_args(rn, "go")
                b = rc.rsplit(".", 1)[-1]
                if "strconv" in rc and b in {"Atoi", "ParseInt", "ParseUint"} and ra:
                    ek, sk = self._safe_var_key(lefts[1]), self._guard_var_key(ra[0])
                    if ek and sk and ek != "_":
                        self.atoi_err_to_var[ek] = sk
            taint = self._eval_expr(rn)
            is_rx = rn.type == "unary_expression" and bool(rn.children)
            is_rx = is_rx and _sg._tx(rn.children[0]) == "<-"
            k0 = _sg._canon_path(lefts[0], "go") or self._safe_var_key(lefts[0])
            k1 = _sg._canon_path(lefts[1], "go") or self._safe_var_key(lefts[1])
            self._assign(k0, taint)
            self._assign(k1, set() if is_rx else taint)
            return
        evaled: list[tuple[Node, Node | None, set[str]]] = []
        if len(rights) == 1 and len(lefts) > 1:
            shared = self._eval_expr(rights[0])
            evaled = [(ln, rights[0], shared) for ln in lefts]
        else:
            for i, ln in enumerate(lefts):
                rn_i = rights[i] if i < len(rights) else (rights[0] if rights else None)
                evaled.append((ln, rn_i, self._eval_expr(rn_i)))
        for lnode, rnode, taint in evaled:
            l_ap = _sg._canon_path(lnode, self.lang) or self._safe_var_key(lnode)
            if not (l_ap and rnode is not None and self._assign_literal_fields(l_ap, rnode)):
                self._assign(l_ap, taint)

    def _extract_assign_lhs_rhs(self, node: Node) -> tuple[Node | None, Node | None]:
        ntype, cf = node.type, node.child_by_field_name
        if ntype in {"assignment", "assignment_expression"}:
            return cf("left"), cf("right")
        if ntype in {"variable_declarator", "init_declarator"}:
            lhs, rhs = cf("name") or cf("declarator"), cf("value")
            if rhs is None and self.lang == "csharp" and lhs is not None:
                kids = [
                    c
                    for c in node.named_children
                    if c.id != lhs.id and c.type not in _m._COMMENT_TYPES
                ]
                rhs = kids[0] if kids else None
            return lhs, rhs
        if ntype == "let_declaration":
            return cf("pattern"), cf("value")
        if ntype == "property_declaration":
            lhs = next((c for c in node.named_children if c.type == "variable_declaration"), None)
            ln = lhs.named_children[0] if lhs and lhs.named_children else lhs
            return ln, (node.named_children[-1] if len(node.named_children) >= 2 else None)
        return None, None

    def _handle_csharp_special_assign(self, lhs: Node, rhs: Node) -> bool:
        lt = _ah._node_text(lhs).strip()
        if lt.endswith(".XmlResolver") or lt == "XmlResolver":
            owner = lt.rsplit(".", 1)[0] if "." in lt else None
            if rhs.type == "null_literal":
                self._add_unique(self.sanitizers, "XmlResolver = null")
                if owner:
                    self.xml_unsafe_resolver_vars.discard(owner)
            else:
                if owner:
                    self.xml_unsafe_resolver_vars.add(owner)
                self._add_unique(self.unsafe_constructs, "XmlDocument.XmlResolver")
                self._add_unique(self.sinks_reached, f"{self._line(lhs)}:XmlDocument")
            return True
        if lt.endswith(".DtdProcessing") or lt == "DtdProcessing":
            if "DtdProcessing.Prohibit" in _ah._node_text(rhs):
                self._add_unique(self.sanitizers, "DtdProcessing.Prohibit")
            return True
        if rhs.type == "object_creation_expression" and (lcs := self._safe_var_key(lhs)):
            self._inspect_csharp_object_init(rhs, target_key=lcs)
        return False

    def _walk_assignment(self, node: Node) -> None:
        ntype, cf = node.type, node.child_by_field_name
        if ntype == "augmented_assignment":
            if (lhs := cf("left")) is not None and (rhs := cf("right")) is not None:
                lkey = self._safe_var_key(lhs)
                self._assign(lkey, self._lookup_var(lkey or "") | self._eval_expr(rhs))
            return
        if ntype in {
            "short_var_declaration",
            "assignment_statement",
            "receive_statement",
            "var_spec",
        }:
            lhs = cf("left" if ntype != "var_spec" else "name")
            rhs = cf("right" if ntype != "var_spec" else "value")
            if lhs is not None and rhs is not None:
                self._walk_go_multi_assign(lhs, rhs)
            return
        lhs, rhs = self._extract_assign_lhs_rhs(node)
        if lhs is None or rhs is None:
            return
        if self.lang in _sg._JS_LANGS:
            lt = _ah._node_text(lhs).strip()
            if lt.endswith((".innerHTML", ".outerHTML")) or lt in {"innerHTML", "outerHTML"}:
                if rt := self._eval_expr(rhs):
                    self._record_sink(self._line(lhs), lt.rsplit(".", 1)[-1], rt)
                return
        if self.lang == "csharp" and self._handle_csharp_special_assign(lhs, rhs):
            return
        op_n = cf("operator")
        is_aug = op_n is not None and _ah._node_text(op_n).strip() in {"+=", ".="}
        eff_rhs = self._unwrap_expr(rhs) or rhs
        if eff_rhs.type in _sg._CALL_TYPES:
            rc, _, ra, _ = _ah._call_target_and_args(eff_rhs, self.lang)
            rb = rc.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
            if rb in {"prepare", "prepareStatement", "mysqli_prepare"} and ra:
                if lk := self._safe_var_key(lhs):
                    si = (
                        1 if (self.lang == "php" and rb == "mysqli_prepare" and len(ra) >= 2) else 0
                    )
                    if not self._eval_expr(ra[si]):
                        self.prepared_vars.add(lk)
                        self.php_tainted_stmt_vars.discard(lk)
                    elif self.lang == "php":
                        self.prepared_vars.discard(lk)
                        self.php_bound_stmt_vars.discard(lk)
                        self.php_tainted_stmt_vars.add(lk)
        if lhs.type in _sg._PATTERN_TYPES:
            self._bind_destructure_pattern(lhs, rhs)
            return
        lkey = _sg._canon_path(lhs, self.lang) or self._safe_var_key(lhs)
        if self.lang == "rust" and lhs.type == "unary_expression":
            self._eval_expr(lhs)
        if lkey and not is_aug and eff_rhs.type in _CLOSURE_TYPES:
            if cs := self._extract_closure_spec(eff_rhs):
                self.local_closures[lkey] = cs
                return
        if self.lang == "rust" and lkey and eff_rhs.end_byte - eff_rhs.start_byte <= 4096:
            rtxt = _ah._node_text(eff_rhs)
            if any(t in rtxt for t in ("Client::new", "Client::builder", "reqwest::Client")):
                self.http_client_vars.add(lkey)
            if ".canonicalize(" in rtxt:
                self.rust_canonicalized_vars.add(lkey)
            if eff_rhs.type == "call_expression":
                cb, vdc, _ = _ah._extract_rust_command_chain(eff_rhs)
                if cb is not None:
                    self.rust_cmd_vars[lkey] = (cb, vdc)
            if ntype == "let_declaration" and ".parse(" in rtxt:
                if (dt := _ah._node_text(cf("type")).strip()) in _st._RUST_NUMERIC_TYPES:
                    self._add_unique(self.sanitizers, f"parse::<{dt}>()")
                    self._assign(lkey, set())
                    return
        if lkey and not is_aug and self._assign_literal_fields(lkey, eff_rhs):
            return
        rhs_taint = self._eval_expr(rhs)
        val = (self._lookup_var(lkey) | rhs_taint) if (is_aug and lkey) else rhs_taint
        self._assign(lkey, val)

    def _walk_if_stmt(self, node: Node) -> None:
        cf = node.child_by_field_name
        conseq = cf("consequence") or cf("body")
        alts = node.children_by_field_name("alternative")
        sans, pos_g, neg_g = self._analyze_guard_expr(cf("condition"))
        for s in sans:
            self._add_unique(self.sanitizers, s)
        if not (pos_g or neg_g):
            if conseq is not None:
                self._walk_stmt(conseq)
            for alt in alts:
                self._walk_stmt(alt)
            return
        c_early = _has_early_exit(conseq)
        a_early = bool(alts) and all(_has_early_exit(a) for a in alts)
        saved = self._snapshot_env()
        if pos_g:
            self._apply_guards(pos_g)
        if conseq is not None:
            self._walk_stmt(conseq)
        after_c = self._snapshot_env()
        self._restore_env(saved)
        if neg_g:
            self._apply_guards(neg_g)
        for alt in alts:
            self._walk_stmt(alt)
        after_a = self._snapshot_env()
        if c_early and not a_early:
            self._restore_env(after_a)
        elif a_early and not c_early:
            self._restore_env(after_c)
        elif not c_early and not a_early:
            self._merge_envs(after_c, after_a)
        else:
            self._restore_env(saved)

    def _walk_stmt(self, node: Node) -> None:
        if node.type in _m._COMMENT_TYPES or self._stmt_depth >= _sg._MAX_AST_DEPTH:
            return
        self._stmt_depth += 1
        try:
            self._walk_stmt_inner(node)
        finally:
            self._stmt_depth -= 1

    def _walk_stmt_inner(self, node: Node) -> None:
        ntype, cf = node.type, node.child_by_field_name
        if ntype in {"raise_statement", "throw_statement"}:
            self._check_auth_text(_ah._node_text(node))
            return
        if ntype == "unsafe_block" and self.lang == "rust":
            self._add_unique(self.unsafe_constructs, "unsafe_block")
            prev, self.in_unsafe = self.in_unsafe, True
            for child in node.named_children:
                self._walk_stmt(child)
            self.in_unsafe = prev
            return
        if ntype in _IF_BRANCH_TYPES:
            self._walk_if_stmt(node)
            return
        if ntype == "match_expression" and self.lang == "rust":
            vn, body = cf("value"), cf("body")
            if vn is not None and vn.type == "call_expression":
                vc, vr, _, _ = _ah._call_target_and_args(vn, "rust")
                if vr and vc.rsplit(".", 1)[-1] in {"as_str", "as_ref", "to_string", "trim"}:
                    vn = vr
            vk = self._safe_var_key(vn) if vn else None
            if (
                vk
                and '"' in (bt := _ah._node_text(body))
                and re.search(r"_\s*=>\s*(?:return|panic!|Err)", bt)
            ):
                self._add_unique(self.sanitizers, "allowlist")
                self._assign(vk, set())
            for child in body.named_children if body is not None else ():
                self._walk_stmt(child)
            return
        if self.lang == "php" and ntype in _st._PHP_INCLUDE_NODE_TYPES:
            self._eval_expr(node)
            return
        if ntype == "echo_statement" and self.lang == "php":
            for child in node.named_children:
                if taint := self._eval_expr(child):
                    self._record_sink(self._line(node), "echo", taint)
            return
        if self.lang == "go" and ntype == "send_statement":
            cn = cf("channel") or (node.named_children[0] if node.named_children else None)
            vn = cf("value") or (node.named_children[1] if len(node.named_children) >= 2 else None)
            self._record_go_channel_send(cn, vn)
            return
        if ntype in {"return_statement", "return_expression"}:
            rt = set().union(*(self._eval_expr(c) for c in node.named_children))
            (
                self._closure_return_stack[-1] if self._closure_return_stack else self.to_return
            ).update(rt)
            return
        if ntype in _ASSIGN_STMT_TYPES:
            self._walk_assignment(node)
            return
        if ntype in _DECL_STMT_TYPES:
            for c in node.named_children:
                if c.type in {"variable_declarator", "init_declarator", "var_spec"}:
                    self._walk_assignment(c)
                else:
                    self._eval_expr(c)
            return
        if ntype == "with_statement" and self.lang == "python":
            for child in (c for c in node.named_children if c.type == "with_clause"):
                for item in child.named_children:
                    ap = _sg._kid0(item) or item if item.type == "with_item" else item
                    if ap.type == "as_pattern" and len(ap.named_children) >= 2:
                        vn, tn = ap.named_children[0], ap.named_children[1]
                        tn = _sg._kid0(tn) or tn if tn.type == "as_pattern_target" else tn
                        if tn.type in _sg._PATTERN_TYPES:
                            self._bind_destructure_pattern(tn, vn)
                        else:
                            self._assign(self._safe_var_key(tn), self._eval_expr(vn))
            if (body := cf("body")) is not None:
                self._walk_stmt(body)
            return
        if ntype in {"for_statement", "for_in_statement"}:
            ln, rn, body = cf("left"), cf("right"), cf("body")
            if self.lang == "go":
                rc = next((c for c in node.named_children if c.type == "range_clause"), None)
                if (
                    rc
                    and (rl := rc.child_by_field_name("left"))
                    and (rr := rc.child_by_field_name("right"))
                ):
                    rt = self._eval_go_channel_recv(rr)
                    for sub in rl.named_children if rl.type == "expression_list" else [rl]:
                        self._assign(self._safe_var_key(sub), rt)
            elif ln is not None and rn is not None:
                rt = self._eval_expr(rn)
                for name in _sg._iter_identifiers(ln):
                    self._assign(name, rt)
            if body is not None:
                self._walk_stmt(body)
            return
        if ntype == "expression_statement":
            for child in node.named_children:
                self._walk_stmt(child)
            return
        if ntype in {"await", "await_expression"} or (
            self.lang == "rust" and ntype == "unary_expression"
        ):
            self._eval_expr(node)
            return
        if ntype in _sg._CALL_TYPES:
            self._eval_call(node)
            return
        if ntype == "decorator":
            self._check_auth_text(_ah._node_text(node))
            return
        if self.lang in _sg._JS_LANGS and ntype == "jsx_attribute":
            if "dangerouslySetInnerHTML" in _ah._node_text(node):
                if taint := self._eval_expr(node):
                    self._record_sink(self._line(node), "dangerouslySetInnerHTML", taint)
            return
        for child in node.named_children:
            self._walk_stmt(child)

    def analyze_body(self, body: Node) -> _m.MultiLangTaintResult:
        if self.lang in _sg._JVM_LANGS:
            bt = _ah._node_text(body)
            for mk in ("SimpleEvaluationContext", "SafeConstructor", "ObjectInputFilter"):
                if mk in bt:
                    self.safe_context_markers.add(mk)
        children = [c for c in body.named_children if c.type not in _m._COMMENT_TYPES]
        if self.lang == "csharp" and body.type == "arrow_expression_clause":
            for expr in children:
                self.to_return.update(self._eval_expr(expr))
        else:
            for idx, stmt in enumerate(children):
                self._walk_stmt(stmt)
                if self.lang == "rust" and idx == len(children) - 1:
                    if stmt.type not in _RUST_TAIL_SKIP:
                        self.to_return.update(self._eval_expr(stmt))
        return _m.MultiLangTaintResult(
            tainted_params_to_sink={k: sorted(v) for k, v in sorted(self.to_sink.items()) if v},
            tainted_params_to_return=sorted(self.to_return),
            sanitizers=self.sanitizers[:16],
            bypassable_guards=self.bypassable_guards[:16],
            unsafe_constructs=self.unsafe_constructs[:16],
            sinks_reached=self.sinks_reached[:24],
            auth_checks=self.auth_checks[:12],
        )
