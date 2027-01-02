"""Closure extraction, invocation, and promise/callback combinator tracking."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from tree_sitter import Node

from ...taint_flow_multilang import _COMMENT_TYPES, _node_text
from ..models import _FlowValue, _line_snippet
from . import _ex_attr
from .guards_and_records import _GuardsAndRecordsBase


class _ClosuresBase(_GuardsAndRecordsBase):
    """Closure parameter/body extraction, invocation, and callback combinator evaluation."""

    def _make_closure_hop(self, kind: str, node: Node, captured: list[str]) -> dict[str, Any]:
        abs_ln = self._abs_line(node)
        return {
            "kind": kind,
            "file": self.rel_path,
            "line": abs_ln,
            "enclosing_symbol": self.sym_name,
            "captured_vars": sorted(set(captured)),
            "snippet": _ex_attr("_line_snippet", _line_snippet)(
                self.file_lines, abs_ln, self.repo_root
            ),
        }

    def _register_local_closure(self, key: str, rhs: Node) -> bool:
        """Register *rhs* as a named local closure under *key* if applicable."""
        cspec = self._extract_closure_spec(rhs)
        if cspec is None:
            return False
        ckind, cparams, cbody = cspec
        captured = sorted(
            ident
            for ident in set(self._iter_identifiers(cbody))
            if ident in self.env and ident not in set(cparams)
        )
        self.local_closures[key] = (
            ckind,
            cparams,
            cbody,
            self._make_closure_hop(ckind, rhs, captured),
        )
        return True

    def _extract_closure_spec(self, node: Node) -> tuple[str, list[str], Node] | None:
        ntype = node.type
        if self.lang == "python":
            if ntype == "lambda":
                params_node = node.child_by_field_name("parameters")
                body = node.child_by_field_name("body")
                if body is not None:
                    return "py_lambda", self._iter_closure_params(params_node), body
            if ntype == "function_definition":
                params_node = node.child_by_field_name("parameters")
                body = node.child_by_field_name("body")
                if body is not None:
                    return "py_nested_def", self._iter_closure_params(params_node), body
        elif self.lang in {"javascript", "typescript"}:
            if ntype in {"arrow_function", "function_expression"}:
                params_node = node.child_by_field_name("parameters") or node.child_by_field_name(
                    "parameter"
                )
                body = node.child_by_field_name("body")
                if body is not None:
                    kind = "js_arrow" if ntype == "arrow_function" else "js_callback"
                    return kind, self._iter_closure_params(params_node), body
        elif self.lang in {"java", "kotlin"} and ntype == "lambda_expression":
            params_node = node.child_by_field_name("parameters")
            body = node.child_by_field_name("body")
            if body is not None:
                return "java_lambda", self._iter_closure_params(params_node), body
        elif self.lang == "go" and ntype == "func_literal":
            params_node = node.child_by_field_name("parameters")
            body = node.child_by_field_name("body")
            if body is not None:
                return "go_func_literal", self._iter_closure_params(params_node), body
        elif self.lang == "rust" and ntype == "closure_expression":
            params_node = node.child_by_field_name("parameters")
            body = node.child_by_field_name("body")
            if body is not None:
                return "rust_closure", self._iter_closure_params(params_node), body
        elif self.lang == "csharp" and ntype == "lambda_expression":
            params_node = node.child_by_field_name("parameters")
            body = node.child_by_field_name("body")
            if body is not None:
                return "csharp_lambda", self._iter_closure_params(params_node), body
        elif self.lang == "php" and ntype in {
            "anonymous_function_creation_expression",
            "arrow_function",
        }:
            params_node = node.child_by_field_name("parameters")
            body = node.child_by_field_name("body")
            if body is not None:
                return "php_closure", self._iter_closure_params(params_node), body
        return None

    def _iter_closure_params(self, params_node: Node | None) -> list[str]:
        if params_node is None:
            return []
        if params_node.type in {"identifier", "simple_identifier", "variable_name"}:
            return [_node_text(params_node).strip()]
        out: list[str] = []
        for child in params_node.named_children:
            if child.type in _COMMENT_TYPES:
                continue
            if self.lang == "php":
                m = re.search(r"\$[A-Za-z_]\w*", _node_text(child))
                if m:
                    out.append(m.group(0))
                continue
            if child.type in {"identifier", "simple_identifier"}:
                out.append(_node_text(child).strip())
                continue
            name_node = child.child_by_field_name("name") or child.child_by_field_name("pattern")
            if name_node is not None:
                txt = _node_text(name_node).strip().removeprefix("mut ").strip()
                if re.match(r"^[A-Za-z_$][\w$]*$", txt):
                    out.append(txt)
        return out

    def _invoke_closure(
        self,
        kind: str,
        node: Node,
        cparams: list[str],
        body: Node,
        arg_flows: list[_FlowValue],
        *,
        hop_override: dict[str, Any] | None = None,
        closure_name: str = "",
    ) -> _FlowValue:
        captured = sorted(
            ident
            for ident in set(self._iter_identifiers(body))
            if ident in self.env and ident not in set(cparams)
        )
        hop = hop_override or self._make_closure_hop(kind, node, captured)
        saved_env = self._clone_env()
        saved_clean = set(self.clean_fields)
        saved_targets_by_name = {k: list(v) for k, v in self._targets_by_name.items()}
        if kind == "py_nested_def":
            nested_name = closure_name
            if not nested_name:
                nested_name_node = node.child_by_field_name("name")
                if (
                    nested_name_node is None
                    and node.parent is not None
                    and node.parent.type == "function_definition"
                ):
                    nested_name_node = node.parent.child_by_field_name("name")
                nested_name = (
                    _node_text(nested_name_node).strip() if nested_name_node is not None else ""
                )
            if nested_name:
                for nt in saved_targets_by_name.get(nested_name, ()):
                    for sub_t in self.all_out_targets.get(nt.dst_id, ()):
                        sub_sym = self.symbols.get(sub_t.dst_id)
                        if sub_sym is not None and sub_t not in self._targets_by_name[sub_sym.name]:
                            self._targets_by_name[sub_sym.name].append(sub_t)
        for idx, pname in enumerate(cparams):
            if idx < len(arg_flows):
                self._assign(pname, arg_flows[idx])
            else:
                self._assign(pname, _FlowValue())
        self._active_closure_stack.append(hop)
        ret = _FlowValue()
        try:
            if body.type in {
                "block",
                "statement_block",
                "compound_statement",
                "function_body",
                "statements",
            }:
                self._closure_return_stack.append(_FlowValue())
                try:
                    self._walk_stmt(body)
                    if self.lang == "rust":
                        children = [c for c in body.named_children if c.type not in _COMMENT_TYPES]
                        if children and children[-1].type not in {
                            "expression_statement",
                            "let_declaration",
                            "return_statement",
                            "if_expression",
                            "match_expression",
                            "unsafe_block",
                        }:
                            self._closure_return_stack[-1] = self._closure_return_stack[-1].merge(
                                self._eval_expr(children[-1])
                            )
                finally:
                    ret = self._closure_return_stack.pop()
            else:
                ret = self._eval_expr(body)
        finally:
            self._active_closure_stack.pop()
            self.env = saved_env
            self.clean_fields = saved_clean
            self._targets_by_name = defaultdict(list, saved_targets_by_name)
        return ret

    def _eval_closure_or_callback_call(
        self,
        node: Node,
        receiver: Node | None,
        bare: str,
        args: list[Node],
        abs_line: int,
    ) -> _FlowValue | None:
        """Evaluate inline IIFEs, local closure calls, and promise/collection callbacks."""
        fn_node = node.child_by_field_name("function")
        if fn_node is not None and fn_node.type in {
            "lambda",
            "arrow_function",
            "function_expression",
            "func_literal",
            "lambda_expression",
            "closure_expression",
            "parenthesized_expression",
        }:
            inner_fn = (
                fn_node.named_children[0]
                if fn_node.type == "parenthesized_expression" and fn_node.named_children
                else fn_node
            )
            cspec = self._extract_closure_spec(inner_fn)
            if cspec is not None and inner_fn.id not in self._visited_closure_nodes:
                self._visited_closure_nodes.add(inner_fn.id)
                ckind, cparams, cbody = cspec
                arg_flows = [self._eval_expr(a) for a in args]
                return self._invoke_closure(ckind, inner_fn, cparams, cbody, arg_flows)

        if receiver is None and bare in self.local_closures and bare not in self._called_closures:
            self._called_closures.add(bare)
            ckind, cparams, cbody, c_hop = self.local_closures[bare]
            arg_flows = [self._eval_expr(a) for a in args]
            return self._invoke_closure(
                ckind,
                node,
                cparams,
                cbody,
                arg_flows,
                hop_override=c_hop,
                closure_name=bare,
            )

        if (
            receiver is not None
            and bare
            in {
                "then",
                "catch",
                "finally",
                "thenApply",
                "thenAccept",
                "thenCompose",
                "map",
                "flatMap",
                "forEach",
                "and_then",
                "map_err",
                "filter",
            }
            and args
        ):
            recv_flow = self._eval_expr(receiver)
            cb_handled = False
            cb_ret = _FlowValue()
            for a in args:
                cspec = self._extract_closure_spec(a)
                if cspec is not None and a.id not in self._visited_closure_nodes:
                    self._visited_closure_nodes.add(a.id)
                    ckind, cparams, cbody = cspec
                    if bare in {"then", "catch", "finally"}:
                        ckind = "promise_then"
                    res = self._invoke_closure(
                        ckind,
                        a,
                        cparams,
                        cbody,
                        [recv_flow] if cparams else [],
                    )
                    cb_ret = cb_ret.merge(res)
                    cb_handled = True
                elif bare in {"then", "thenApply", "thenAccept"} and a.type == "identifier":
                    cname = _node_text(a).strip()
                    if cname in self.local_closures and cname not in self._called_closures:
                        self._called_closures.add(cname)
                        ckind, cparams, cbody, c_hop = self.local_closures[cname]
                        cb_ret = cb_ret.merge(
                            self._invoke_closure(
                                "promise_then",
                                a,
                                cparams,
                                cbody,
                                [recv_flow] if cparams else [],
                                hop_override={**c_hop, "kind": "promise_then"},
                            )
                        )
                        cb_handled = True
                    else:
                        ctargets = self._match_callees(cname, abs_line)
                        if ctargets:
                            for tgt in ctargets:
                                self._record_callee_arg(abs_line, tgt.dst_id, 0, recv_flow)
                            cb_handled = True
            if cb_handled:
                return cb_ret if not cb_ret.is_empty() else recv_flow
        return None
