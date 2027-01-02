"""Call expression evaluation, sink dispatch, and inter-procedural argument propagation."""

from __future__ import annotations

from tree_sitter import Node

from ...interproc_dispatch import canonicalize_access_path
from ...sanitizer_semantics import assess_sanitizer
from ...taint_flow_multilang import (
    _NON_CONTAINING_PATH_SAN_LABELS,
    _SQL_METHOD_NAMES,
    _WEAK_TRANSFORM_CALL_NAMES,
    _call_target_and_args,
    _node_text,
    _normalize_var_key,
)
from ..models import _FlowValue
from . import _ex_attr
from .lang_calls import _LangCallsBase
from .params import _map_callee_return, _merge_entry_flows


class _CallEvalBase(_LangCallsBase):
    """Top-level call expression dispatcher across sanitizers, sinks, closures, and callees."""

    def _eval_interproc_call_edges(
        self,
        node: Node,
        callee: str,
        receiver: Node | None,
        args: list[Node],
        kw_args: dict[str, Node],
        abs_line: int,
    ) -> _FlowValue:
        merge_entry_fn = _ex_attr("_merge_entry_flows", _merge_entry_flows)
        map_ret_fn = _ex_attr("_map_callee_return", _map_callee_return)

        pos_entries = [self._eval_arg_entries(a) for a in args]
        pos_flows = [merge_entry_fn(entries) for entries in pos_entries]
        for a in args:
            cspec = self._extract_closure_spec(a)
            if cspec is not None and a.id not in self._visited_closure_nodes:
                self._visited_closure_nodes.add(a.id)
                ckind, cparams, cbody = cspec
                self._invoke_closure(ckind, a, cparams, cbody, [])
        kw_flows = {k: self._eval_expr(v) for k, v in kw_args.items()}
        recv_flow = (
            self._eval_expr(receiver)
            if receiver is not None
            and node.type not in {"object_creation_expression", "new_expression"}
            else _FlowValue()
        )
        targets = self._match_callees(callee, abs_line)
        if targets:
            ret_flow = _FlowValue()
            for target in targets:
                cmeta = self.all_metas.get(target.dst_id)
                cparams = cmeta.summary.param_names if cmeta else []
                for idx, entries in enumerate(pos_entries):
                    for dst_field, af, excluded in entries:
                        if af.is_empty():
                            continue
                        self._record_callee_arg(
                            abs_line,
                            target.dst_id,
                            idx,
                            af,
                            dst_field=dst_field,
                            excluded_fields=excluded,
                        )
                        if cmeta is not None:
                            ret_flow = ret_flow.merge(
                                map_ret_fn(cmeta, idx, dst_field, af, excluded)
                            )
                for k_idx, (kname, kf) in enumerate(kw_flows.items()):
                    if kf.is_empty():
                        continue
                    dst_idx = cparams.index(kname) if kname in cparams else (len(pos_flows) + k_idx)
                    self._record_callee_arg(abs_line, target.dst_id, dst_idx, kf)
                    if cmeta is not None:
                        ret_flow = ret_flow.merge(map_ret_fn(cmeta, dst_idx, "", kf, frozenset()))
                if not recv_flow.is_empty() and cmeta is None:
                    ret_flow = ret_flow.merge(recv_flow)
            if not ret_flow.is_empty() or any(t.dst_id in self.all_metas for t in targets):
                return ret_flow

        if receiver is not None:
            ap = canonicalize_access_path(node, self.lang)
            if ap and "." in ap:
                field_hit = self._lookup_field_access(ap)
                if field_hit is not None:
                    return field_hit

        combined = recv_flow
        for af in pos_flows:
            combined = combined.merge(af)
        for kf in kw_flows.values():
            combined = combined.merge(kf)
        return combined

    def _eval_call(self, node: Node) -> _FlowValue:
        if self._eval_depth >= 96:
            return _FlowValue()
        self._eval_depth += 1
        try:
            return self._eval_call_inner(node)
        finally:
            self._eval_depth -= 1

    def _eval_call_inner(self, node: Node) -> _FlowValue:
        callee, receiver, args, kw_args = _call_target_and_args(node, self.lang)
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        abs_line = self._abs_line(node)
        assess_fn = _ex_attr("assess_sanitizer", assess_sanitizer)

        if self.lang == "rust":
            rust_res = self._eval_rust_call(node, callee, bare, receiver, args, abs_line)
            if rust_res is not None:
                return rust_res

        san_label = self._match_sanitizer(callee, receiver)
        if san_label is not None:
            call_text = _node_text(node)
            arg_flow = _FlowValue()
            for a in args:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            if (
                receiver is not None
                and self.lang in {"javascript", "typescript", "java", "kotlin", "csharp"}
                and san_label in {"zod", "validator", "path_normalize"}
            ):
                arg_flow = arg_flow.merge(self._eval_expr(receiver))
            if san_label in _NON_CONTAINING_PATH_SAN_LABELS:
                return arg_flow
            eval_res = assess_fn(call_text, lang=self.lang)
            if eval_res.classification == "weak_bypassable":
                return arg_flow.with_weak(f"weak_bypassable:{eval_res.matched_pattern}")
            self._add_guard(san_label)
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
                    self._assign(
                        _normalize_var_key(out_name, self.lang),
                        arg_flow.with_strong(san_label),
                    )
            return arg_flow.with_strong(san_label)
        elif bare in _WEAK_TRANSFORM_CALL_NAMES:
            call_text = _node_text(node)
            eval_res = assess_fn(call_text, lang=self.lang)
            arg_flow = self._eval_expr(receiver) if receiver is not None else _FlowValue()
            for a in args:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            if eval_res.classification == "weak_bypassable":
                return arg_flow.with_weak(f"weak_bypassable:{eval_res.matched_pattern}")
            return arg_flow

        if bare in {"prepareStatement", "prepare"} and args:
            sql_flow = self._eval_expr(args[0])
            if not sql_flow.is_empty():
                self._record_sink(abs_line, "sql_exec", callee, sql_flow)
            else:
                self._add_guard("parameterized_sql")
            return _FlowValue()

        if self.lang in {"c", "cpp"}:
            c_res = self._eval_c_cpp_call(bare, args, abs_line)
            if c_res is not None:
                return c_res

        py_go_js_java_res = self._eval_python_go_js_java_call(
            node, callee, bare, args, kw_args, abs_line
        )
        if py_go_js_java_res is not None:
            return py_go_js_java_res

        if self.lang == "php":
            php_res = self._eval_php_call(callee, bare, receiver, args, abs_line)
            if php_res is not None:
                return php_res

        if (
            (
                bare in {"append", "push_str", "WriteString"}
                or (self.lang == "csharp" and bare in {"Append", "AppendLine", "AppendFormat"})
            )
            and receiver is not None
            and args
        ):
            recv_key = _normalize_var_key(receiver, self.lang)
            arg_flow = _FlowValue()
            for a in args:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            if recv_key and not arg_flow.is_empty():
                merged = self._lookup(recv_key).merge(arg_flow)
                self._assign(recv_key, merged)
                return merged
            return self._eval_expr(receiver).merge(arg_flow)

        if bare in _SQL_METHOD_NAMES or callee in {"mysqli_query", "mysql_query"}:
            return self._eval_sql_call(abs_line, callee or bare, receiver, args)

        sink_spec = self._lookup_sink_spec(callee, bare, receiver)
        if sink_spec is not None:
            sink_kind, arg_idxs = sink_spec
            chosen = args if arg_idxs is None else [args[i] for i in arg_idxs if i < len(args)]
            combined = _FlowValue()
            for a in chosen:
                combined = combined.merge(self._eval_expr(a))
            if not combined.is_empty():
                self._record_sink(abs_line, sink_kind, callee or bare, combined)
            return combined

        cb_res = self._eval_closure_or_callback_call(node, receiver, bare, args, abs_line)
        if cb_res is not None:
            return cb_res

        return self._eval_interproc_call_edges(node, callee, receiver, args, kw_args, abs_line)
