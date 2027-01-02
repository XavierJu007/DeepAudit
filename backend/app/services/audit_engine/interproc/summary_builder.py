"""Tarjan SCC ordering and per-function taint summary builder."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from tree_sitter import Node

from ..interproc_dispatch import canonicalize_access_path, extract_closure_hops, join_access_path
from ..sanitizer_semantics import assess_sanitizer
from ..taint_flow_multilang import (
    _COMMENT_TYPES,
    _find_body_node,
    _node_text,
    _normalize_var_key,
    _parse_fragment,
    analyze_function_taint,
)
from . import _it_attr
from .ast_extractors import (
    _build_callee_signature,
    _extract_param_names,
    _FunctionFlowWalker,
    _map_callee_return,
    _merge_entry_flows,
)
from .models import (
    _CALLABLE_KINDS,
    _NON_KILLING_SAN_LABELS,
    FunctionTaintSummary,
    _canonical_sink_kind,
    _EdgeTarget,
    _FlowValue,
    _FuncMeta,
    _scrub_snippet,
)

_CB_META_KEY = "__shadowlens_cb_meta__"

_DISPATCH_EDGE_KINDS = frozenset(
    {"di_injection", "di_binding", "virtual_dispatch", "polymorphic_impl"}
)

_EDGE_KIND_PRIORITY: dict[str, int] = {
    "di_injection": 6,
    "di_binding": 5,
    "virtual_dispatch": 4,
    "polymorphic_impl": 3,
    "closure": 2,
    "callback": 2,
    "async_task": 2,
    "direct": 1,
    "ambiguous_candidate": 0,
}

_KNOWN_HOF_NAMES = frozenset(
    {
        "submit",
        "to_thread",
        "create_task",
        "call_soon",
        "call_later",
        "apply_async",
        "delay",
        "Thread",
        "Process",
        "setTimeout",
        "setImmediate",
        "queueMicrotask",
        "nextTick",
        "runAsync",
        "supplyAsync",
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
)

_CB_CALL_METHODS = frozenset(
    {"call", "apply", "accept", "applyAs", "invoke", "run", "Run", "execute"}
)

_CLOSURE_EXPR_TYPES = frozenset(
    {
        "lambda",
        "arrow_function",
        "function_expression",
        "func_literal",
        "lambda_expression",
        "closure_expression",
        "anonymous_function_creation_expression",
    }
)

_IDENT_NODE_TYPES = frozenset({"identifier", "simple_identifier", "variable_name"})

_STUB_BODY_RE = re.compile(
    r"^(?:pass|\.\.\.|raise\s+NotImplementedError(?:\s*\([^)]*\))?|"
    r"throw\s+new\s+UnsupportedOperationException(?:\s*\([^)]*\))?|return\s*;?)$"
)

_VALID_IDENT_RE = re.compile(r"^[A-Za-z_$][\w$]*$")


def _normalize_edge_kind(edge_kind: str) -> str:
    if edge_kind == "di_binding":
        return "di_injection"
    if edge_kind == "polymorphic_impl":
        return "virtual_dispatch"
    return edge_kind


def _is_interface_or_stub(sym: Any, body: Node | None, raw_body: str) -> bool:
    if bool(getattr(sym, "is_entrypoint", False)):
        return False
    if bool(getattr(sym, "is_declaration", False)):
        return True
    if body is None:
        return True
    stripped = raw_body.strip()
    if stripped.endswith(";") and "{" not in stripped:
        return True
    body_txt = _node_text(body).strip()
    if body_txt.startswith("{") and body_txt.endswith("}"):
        body_txt = body_txt[1:-1].strip()
    if not body_txt:
        return True
    lines = [
        ln.strip()
        for ln in body_txt.splitlines()
        if ln.strip() and not ln.strip().startswith(("#", "//", "/*", "*"))
    ]
    if not lines:
        return True
    return bool(_STUB_BODY_RE.match(" ".join(lines)))


def _apply_forward_sanitizers(
    flow: _FlowValue,
    *,
    sanitized: bool,
    san_notes: tuple[str, ...] | list[str],
    weak_notes: tuple[str, ...] | list[str],
) -> _FlowValue:
    out = flow.copy()
    if sanitized and san_notes:
        for lbl in san_notes:
            out = out.with_strong(lbl)
    elif weak_notes:
        for wnote in weak_notes:
            out = out.with_weak(wnote)
    return out


class _DeepFlowWalker(_FunctionFlowWalker):
    """Flow walker extended with higher-order callback, returned-closure, and wrapper tracking."""

    def __init__(
        self,
        *,
        sym_id: str,
        sym_name: str,
        rel_path: str,
        lang: str,
        param_names: list[str],
        line_start: int,
        line_offset: int,
        file_lines: list[str],
        repo_root: Path,
        out_targets: list[_EdgeTarget],
        all_metas: dict[str, _FuncMeta],
        symbols: dict[str, Any],
        all_out_targets: dict[str, list[_EdgeTarget]] | None = None,
        enclosing_cb_params: dict[str, int] | None = None,
    ) -> None:
        super().__init__(
            sym_id=sym_id,
            sym_name=sym_name,
            rel_path=rel_path,
            lang=lang,
            param_names=param_names,
            line_start=line_start,
            line_offset=line_offset,
            file_lines=file_lines,
            repo_root=repo_root,
            out_targets=out_targets,
            all_metas=all_metas,
            symbols=symbols,
            all_out_targets=all_out_targets,
        )
        self._param_callback_vars: dict[str, int] = {
            pname: idx for idx, pname in enumerate(param_names)
        }
        self._enclosing_cb_vars: dict[str, int] = {
            k: v
            for k, v in (enclosing_cb_params or {}).items()
            if k not in self._param_callback_vars
        }
        self._local_symbol_vars: dict[str, str] = {}
        self._var_returned_closures: dict[str, tuple[str, dict[str, Any], dict[int, str]]] = {}
        self._call_returned_closure_results: dict[
            int, tuple[str, dict[str, Any], dict[int, str]]
        ] = {}
        self._cb_forwards: list[dict[str, Any]] = []
        self._cb_passthroughs: list[dict[str, Any]] = []
        self._cb_returns: list[dict[str, Any]] = []
        self._cb_call_deps: dict[int, list[dict[str, Any]]] = {}
        self._cb_ret_var_deps: dict[str, list[dict[str, Any]]] = {}
        self._direct_return_params: set[int] = set()
        self._cb_resolved_return_params: set[int] = set()
        self._call_bindings: list[dict[str, Any]] = []
        self._returned_closure_meta: dict[str, Any] | None = None
        self._enclosing_cb_forwards: list[tuple[int, int, int, str]] = []
        self._callable_by_name_cache: dict[str, list[str]] | None = None
        self._sym_resolve_cache: dict[tuple[str, str], str | None] = {}

    def _get_callable_by_name(self) -> dict[str, list[str]]:
        if self._callable_by_name_cache is None:
            by_name: dict[str, list[str]] = defaultdict(list)
            for sid, sym in self.symbols.items():
                if getattr(sym, "kind", "") in _CALLABLE_KINDS:
                    sname = str(getattr(sym, "name", "") or "")
                    if sname:
                        by_name[sname].append(sid)
            self._callable_by_name_cache = by_name
        return self._callable_by_name_cache

    def _iter_closure_params(self, params_node: Node | None) -> list[str]:
        if params_node is None or self.lang == "php" or params_node.type in _IDENT_NODE_TYPES:
            return super()._iter_closure_params(params_node)
        extracted: list[str] = []
        for child in params_node.named_children:
            if child.type in _COMMENT_TYPES:
                continue
            if child.type in {"identifier", "simple_identifier"}:
                txt = _node_text(child).strip()
                if txt and txt not in {"self", "cls", "this"}:
                    extracted.append(txt)
                continue
            name_node = child.child_by_field_name("name") or child.child_by_field_name("pattern")
            if name_node is None:
                for sub in child.named_children:
                    if sub.type in {"identifier", "simple_identifier"}:
                        name_node = sub
                        break
            if name_node is not None:
                txt = _node_text(name_node).strip().removeprefix("mut ").strip()
                if txt and txt not in {"self", "cls", "this"} and _VALID_IDENT_RE.match(txt):
                    extracted.append(txt)
        return extracted

    def _resolve_symbol_ref(self, node: Node | None) -> str | None:
        if node is None or node.type in _COMMENT_TYPES:
            return None
        if node.type in _CLOSURE_EXPR_TYPES:
            return None
        if node.type in {
            "call_expression",
            "call",
            "method_invocation",
            "invocation_expression",
            "function_call_expression",
            "member_call_expression",
            "scoped_call_expression",
        }:
            return None
        raw_txt = _node_text(node).strip()
        if not raw_txt:
            return None
        if raw_txt in self._local_symbol_vars:
            return self._local_symbol_vars[raw_txt]
        if raw_txt in self._param_callback_vars or raw_txt in self.local_closures:
            return None
        callable_by_name = self._get_callable_by_name()
        if raw_txt in self.env and raw_txt not in callable_by_name:
            return None

        cleaned = raw_txt.lstrip("&*").strip()
        for sep in (".", "::", "->"):
            if sep in cleaned:
                qual, bare = cleaned.rsplit(sep, 1)
                break
        else:
            qual, bare = "", cleaned
        bare = bare.strip()
        if not bare or not _VALID_IDENT_RE.match(bare):
            return None
        qual_leaf = qual.rsplit(".", 1)[-1].rsplit("::", 1)[-1].lstrip("$*&").strip()
        cache_key = (bare, qual_leaf)
        if cache_key in self._sym_resolve_cache:
            return self._sym_resolve_cache[cache_key]

        candidates: list[str] = [t.dst_id for t in self._targets_by_name.get(bare, ())]
        seen_cands = set(candidates)
        for sid in callable_by_name.get(bare, ()):
            if sid not in seen_cands:
                seen_cands.add(sid)
                candidates.append(sid)

        best_id: str | None = None
        best_score = -1
        for sid in candidates:
            sym = self.symbols.get(sid)
            if sym is None:
                continue
            sym_lang = str(getattr(sym, "language", "") or "")
            sym_file = str(getattr(sym, "file_path", "") or "").replace("\\", "/").lstrip("./")
            if sym_lang and sym_lang != self.lang and sym_file != self.rel_path:
                continue
            score = 0
            if sid != self.sym_id:
                score += 1
            if sym_file == self.rel_path:
                score += 4
            if sym_lang == self.lang:
                score += 2
            sym_parent = str(getattr(sym, "parent_name", "") or "")
            if qual_leaf:
                if qual_leaf in {"self", "this", "$this"} and sym_file == self.rel_path:
                    score += 3
                elif sym_parent and sym_parent.lower() == qual_leaf.lower():
                    score += 5
            if not bool(getattr(sym, "is_declaration", False)):
                score += 1
            if score > best_score:
                best_score = score
                best_id = sid

        self._sym_resolve_cache[cache_key] = best_id
        return best_id

    def _resolve_cb_arg_role(self, arg_node: Node) -> tuple[str, Any]:
        cspec = self._extract_closure_spec(arg_node)
        if cspec is not None:
            return ("inline_closure", cspec)
        if arg_node.type in _IDENT_NODE_TYPES:
            ident = _node_text(arg_node).strip()
            if ident in self.local_closures:
                return ("local_closure", (ident, *self.local_closures[ident]))
            if ident in self._param_callback_vars:
                return ("param_cb", self._param_callback_vars[ident])
        sym_id = self._resolve_symbol_ref(arg_node)
        if sym_id is not None:
            return ("symbol", sym_id)
        return ("none", None)

    def _analyze_returned_closure(
        self, ckind: str, cparams: list[str], cbody: Node
    ) -> dict[str, Any]:
        sub_walker = _DeepFlowWalker(
            sym_id=f"{self.sym_id}::<ret_closure:{ckind}>",
            sym_name=f"{self.sym_name}.<closure>",
            rel_path=self.rel_path,
            lang=self.lang,
            param_names=cparams,
            line_start=self.line_start,
            line_offset=self.line_offset,
            file_lines=self.file_lines,
            repo_root=self.repo_root,
            out_targets=self.out_targets,
            all_metas=self.all_metas,
            symbols=self.symbols,
            all_out_targets=self.all_out_targets,
            enclosing_cb_params=self._param_callback_vars,
        )
        if cbody.type in {
            "block",
            "statement_block",
            "compound_statement",
            "function_body",
            "statements",
        }:
            sub_walker.walk(cbody)
        else:
            sub_walker._record_return(sub_walker._eval_expr(cbody))
        return {
            "param_names": list(cparams),
            "param_to_return": sorted(sub_walker.param_to_return),
            "san_param_to_return": {
                k: sorted(v) for k, v in sub_walker.san_param_to_return.items()
            },
            "param_to_sinks": {
                k: [dict(e) for e in v] for k, v in sub_walker.param_to_sinks.items()
            },
            "param_to_callee_args": sorted(set(sub_walker.param_to_callee_args)),
            "cb_param_forwards": list(sub_walker._enclosing_cb_forwards),
        }

    def _extract_assign_pairs(self, node: Node) -> list[tuple[Node, Node]]:
        ntype = node.type
        if ntype in {"assignment", "assignment_expression"}:
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            return [(lhs, rhs)] if lhs is not None and rhs is not None else []
        if ntype in {"variable_declarator", "init_declarator"}:
            lhs = node.child_by_field_name("name") or node.child_by_field_name("declarator")
            rhs = node.child_by_field_name("value")
            if rhs is None and self.lang == "csharp" and lhs is not None:
                for child in node.named_children:
                    if child.id != lhs.id and child.type not in _COMMENT_TYPES:
                        rhs = child
                        break
            return [(lhs, rhs)] if lhs is not None and rhs is not None else []
        if ntype == "let_declaration":
            lhs = node.child_by_field_name("pattern")
            rhs = node.child_by_field_name("value")
            return [(lhs, rhs)] if lhs is not None and rhs is not None else []
        if ntype in {"short_var_declaration", "assignment_statement"}:
            lhs = node.child_by_field_name("left")
            rhs = node.child_by_field_name("right")
            if lhs is None or rhs is None:
                return []
            lefts = lhs.named_children if lhs.type == "expression_list" else [lhs]
            rights = rhs.named_children if rhs.type == "expression_list" else [rhs]
            pairs: list[tuple[Node, Node]] = []
            for idx, lnode in enumerate(lefts):
                rnode = rights[idx] if idx < len(rights) else rights[0] if rights else None
                if rnode is not None:
                    pairs.append((lnode, rnode))
            return pairs
        if ntype in {
            "lexical_declaration",
            "variable_declaration",
            "local_variable_declaration",
            "declaration",
        }:
            out: list[tuple[Node, Node]] = []
            for child in node.named_children:
                if child.type in {"variable_declarator", "init_declarator"}:
                    out.extend(self._extract_assign_pairs(child))
            return out
        return []

    def _walk_stmt(self, node: Node) -> None:
        if node.type in _COMMENT_TYPES:
            return
        ntype = node.type
        if ntype == "return_statement" and not self._closure_return_stack:
            for child in node.named_children:
                if child.type in _COMMENT_TYPES:
                    continue
                if child.type == "identifier":
                    cname = _node_text(child).strip()
                    if cname in self.local_closures and cname not in self._called_closures:
                        self._called_closures.add(cname)
                        ckind, cparams, cbody, c_hop = self.local_closures[cname]
                        ret = self._invoke_closure(
                            ckind, child, cparams, cbody, [], hop_override=c_hop
                        )
                        self._record_return(ret)
                        for p in ret.all_origins():
                            if p >= 0:
                                self._direct_return_params.add(p)
                        self._returned_closure_meta = self._analyze_returned_closure(
                            ckind, cparams, cbody
                        )
                        continue
                cspec = self._extract_closure_spec(child)
                if cspec is not None:
                    flow = self._eval_expr(child)
                    self._record_return(flow)
                    for p in flow.all_origins():
                        if p >= 0:
                            self._direct_return_params.add(p)
                    ckind, cparams, cbody = cspec
                    self._returned_closure_meta = self._analyze_returned_closure(
                        ckind, cparams, cbody
                    )
                    continue

                flow = self._eval_expr(child)
                if child.id in self._cb_call_deps:
                    for dep in self._cb_call_deps[child.id]:
                        self._cb_returns.append({**dep, "ret_field": ""})
                elif (
                    child.type in _IDENT_NODE_TYPES
                    and _node_text(child).strip() in self._cb_ret_var_deps
                ):
                    vname = _node_text(child).strip()
                    for dep in self._cb_ret_var_deps[vname]:
                        self._cb_returns.append({**dep, "ret_field": ""})
                else:
                    for p in flow.all_origins():
                        if p >= 0:
                            self._direct_return_params.add(p)
                self._record_return(flow)
            return

        assign_pairs = self._extract_assign_pairs(node)
        super()._walk_stmt(node)
        for lnode, rnode in assign_pairs:
            lkey = canonicalize_access_path(lnode, self.lang) or _normalize_var_key(
                lnode, self.lang
            )
            if not lkey:
                continue
            rtext = _node_text(rnode).strip()
            if rnode.type in _IDENT_NODE_TYPES and rtext in self._param_callback_vars:
                self._param_callback_vars[lkey] = self._param_callback_vars[rtext]
            else:
                self._param_callback_vars.pop(lkey, None)

            sym_id = self._resolve_symbol_ref(rnode)
            if sym_id is not None:
                self._local_symbol_vars[lkey] = sym_id
            else:
                self._local_symbol_vars.pop(lkey, None)

            if rnode.id in self._cb_call_deps:
                self._cb_ret_var_deps[lkey] = list(self._cb_call_deps[rnode.id])
            elif rnode.type in _IDENT_NODE_TYPES and rtext in self._cb_ret_var_deps:
                self._cb_ret_var_deps[lkey] = list(self._cb_ret_var_deps[rtext])
            else:
                self._cb_ret_var_deps.pop(lkey, None)

            if rnode.id in self._call_returned_closure_results:
                self._var_returned_closures[lkey] = self._call_returned_closure_results[rnode.id]
            elif rnode.type in _IDENT_NODE_TYPES and rtext in self._var_returned_closures:
                self._var_returned_closures[lkey] = self._var_returned_closures[rtext]
            else:
                self._var_returned_closures.pop(lkey, None)

    def _emit_cb_forward_records(
        self,
        *,
        cb_param_idx: int,
        cb_arg_idx: int,
        flow: _FlowValue,
        dst_field: str,
        excluded: frozenset[str],
        abs_line: int,
        active_closures: list[dict[str, Any]],
        out_records: list[dict[str, Any]],
        call_deps: list[dict[str, Any]] | None = None,
        via_passthrough: bool = False,
        is_enclosing: bool = False,
    ) -> None:
        """Flatten *flow* into callback-forwarding records (preserving raw vs sanitized fields)."""
        base = flow.flattened()
        excl_list = sorted(excluded)
        for is_san, field_map in (
            (False, base.raw_fields),
            (True, base.san_fields),
        ):
            for (p, sf), notes in sorted(field_map.items()):
                if is_san and not notes:
                    continue
                if is_enclosing:
                    self._enclosing_cb_forwards.append((cb_param_idx, p, cb_arg_idx, sf))
                    continue
                disp = flow.display_path or (
                    join_access_path(self.param_names[p], sf)
                    if 0 <= p < len(self.param_names) and sf
                    else None
                )
                rec: dict[str, Any] = {
                    "cb_param_idx": cb_param_idx,
                    "cb_arg_idx": cb_arg_idx,
                    "src_idx": p,
                    "src_field": sf,
                    "dst_field": dst_field,
                    "display_path": disp,
                    "excluded_fields": excl_list,
                    "sanitized": is_san,
                    "sanitizer_notes": sorted(notes) if is_san else [],
                    "weak_notes": [] if is_san else sorted(notes),
                    "call_line": abs_line,
                    "closure_hops": active_closures,
                }
                if via_passthrough:
                    rec["via_passthrough"] = True
                out_records.append(rec)
                if call_deps is not None:
                    call_deps.append(rec)

    def _record_cb_param_call(
        self,
        node: Node,
        cb_param_idx: int,
        cb_args: list[Node],
        abs_line: int,
        *,
        is_enclosing: bool,
    ) -> _FlowValue:
        merge_entry_fn = _it_attr("_merge_entry_flows", _merge_entry_flows)
        pos_entries = [self._eval_arg_entries(a) for a in cb_args]
        pos_flows = [merge_entry_fn(entries) for entries in pos_entries]
        active_closures = [dict(h) for h in self._active_closure_stack]
        call_deps: list[dict[str, Any]] = []

        for cb_arg_idx, entries in enumerate(pos_entries):
            for dst_field, af, excluded in entries:
                if af.is_empty():
                    continue
                self._emit_cb_forward_records(
                    cb_param_idx=cb_param_idx,
                    cb_arg_idx=cb_arg_idx,
                    flow=af,
                    dst_field=dst_field,
                    excluded=excluded,
                    abs_line=abs_line,
                    active_closures=active_closures,
                    out_records=self._cb_forwards,
                    call_deps=call_deps,
                    is_enclosing=is_enclosing,
                )

        if call_deps:
            self._cb_call_deps[node.id] = call_deps

        combined = _FlowValue()
        for af in pos_flows:
            combined = combined.merge(af)
        return combined

    def _invoke_returned_closure_var(
        self,
        callee: str,
        args: list[Node],
        abs_line: int,
    ) -> _FlowValue:
        merge_entry_fn = _it_attr("_merge_entry_flows", _merge_entry_flows)
        _wrapper_id, rc_meta, bound_cbs = self._var_returned_closures[callee]
        pos_entries = [self._eval_arg_entries(a) for a in args]
        pos_flows = [merge_entry_fn(entries) for entries in pos_entries]
        sinks_by_param: dict[int, list[dict[str, Any]]] = rc_meta.get("param_to_sinks") or {}
        san_ret_map: dict[Any, list[str]] = rc_meta.get("san_param_to_return") or {}
        ret_params: set[int] = set(rc_meta.get("param_to_return") or ())
        callee_args: list[tuple[int, str, int]] = rc_meta.get("param_to_callee_args") or []
        cb_forwards: list[tuple[int, int, int, str]] = rc_meta.get("cb_param_forwards") or []

        ret_flow = self._lookup(callee) if callee else _FlowValue()
        for idx, af in enumerate(pos_flows):
            if af.is_empty():
                continue
            for sink_entry in sinks_by_param.get(idx, ()):
                sink_notes = sink_entry.get("sanitizer_notes") or ()
                is_sink_san = bool(sink_entry.get("sanitized"))
                sink_flow = _apply_forward_sanitizers(
                    af,
                    sanitized=is_sink_san,
                    san_notes=sink_notes if is_sink_san else (),
                    weak_notes=() if is_sink_san else sink_notes,
                )
                self._record_sink(
                    abs_line,
                    str(sink_entry.get("sink_kind") or "cmd_exec"),
                    str(sink_entry.get("sink_label") or callee),
                    sink_flow,
                )
            for p_idx, dst_id, dst_idx in callee_args:
                if p_idx == idx:
                    self._record_callee_arg(abs_line, dst_id, dst_idx, af)
            for enc_cb_idx, inner_src_idx, cb_arg_idx, src_field in cb_forwards:
                if inner_src_idx == idx and enc_cb_idx in bound_cbs:
                    forwarded_flow = af.project_field(src_field) if src_field else af
                    self._record_callee_arg(
                        abs_line, bound_cbs[enc_cb_idx], cb_arg_idx, forwarded_flow
                    )
            if idx in ret_params:
                ret_flow = ret_flow.merge(af)
            san_labels = san_ret_map.get(idx) or san_ret_map.get(str(idx)) or ()
            if san_labels:
                sflow = af.copy()
                for lbl in san_labels:
                    sflow = sflow.with_strong(lbl)
                ret_flow = ret_flow.merge(sflow)
        return ret_flow

    def _eval_interproc_call_edges(
        self,
        node: Node,
        callee: str,
        receiver: Node | None,
        args: list[Node],
        kw_args: dict[str, Node],
        abs_line: int,
    ) -> _FlowValue:
        merge_entry_fn = _it_attr("_merge_entry_flows", _merge_entry_flows)
        map_ret_fn = _it_attr("_map_callee_return", _map_callee_return)
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]

        # 1) Direct or .call/.apply/.accept invocation of a formal callback parameter.
        cb_param_idx: int | None = None
        cb_args = args
        is_enclosing_cb = False
        if receiver is None and callee in self._param_callback_vars:
            cb_param_idx = self._param_callback_vars[callee]
        elif receiver is None and callee in self._enclosing_cb_vars:
            cb_param_idx = self._enclosing_cb_vars[callee]
            is_enclosing_cb = True
        elif receiver is not None and bare in _CB_CALL_METHODS:
            rkey = _normalize_var_key(receiver, self.lang)
            if rkey and rkey in self._param_callback_vars:
                cb_param_idx = self._param_callback_vars[rkey]
                if bare == "call" and self.lang in {"javascript", "typescript"} and args:
                    cb_args = args[1:]
                elif (
                    bare == "apply" and self.lang in {"javascript", "typescript"} and len(args) >= 2
                ):
                    cb_args = [args[1]]
            elif rkey and rkey in self._enclosing_cb_vars:
                cb_param_idx = self._enclosing_cb_vars[rkey]
                is_enclosing_cb = True
        if cb_param_idx is not None:
            return self._record_cb_param_call(
                node, cb_param_idx, cb_args, abs_line, is_enclosing=is_enclosing_cb
            )

        # 2) Invocation of a local variable (or direct call result) holding a returned closure.
        if receiver is None and callee in self._var_returned_closures:
            return self._invoke_returned_closure_var(callee, args, abs_line)
        fn_child = node.child_by_field_name("function")
        if (
            receiver is None
            and fn_child is not None
            and fn_child.type
            in {
                "call_expression",
                "call",
                "method_invocation",
                "invocation_expression",
                "function_call_expression",
                "member_call_expression",
                "scoped_call_expression",
            }
        ):
            fn_flow = self._eval_expr(fn_child)
            if fn_child.id in self._call_returned_closure_results:
                self._var_returned_closures["__chained__"] = self._call_returned_closure_results[
                    fn_child.id
                ]
                try:
                    chained_ret = self._invoke_returned_closure_var("__chained__", args, abs_line)
                finally:
                    self._var_returned_closures.pop("__chained__", None)
                return fn_flow.merge(chained_ret)
            if not fn_flow.is_empty():
                merged_res = fn_flow
                for a in args:
                    merged_res = merged_res.merge(self._eval_expr(a))
                return merged_res

        targets = self._match_callees(callee, abs_line)
        if targets:
            needs_cb_roles = any(
                (m := self.all_metas.get(t.dst_id)) is not None
                and _CB_META_KEY in m.edge_dispatch_meta
                for t in targets
            )
            if needs_cb_roles:
                arg_roles: list[tuple[str, Any]] = [self._resolve_cb_arg_role(a) for a in args]
                kw_roles: dict[str, tuple[str, Any]] = {
                    k: self._resolve_cb_arg_role(v) for k, v in kw_args.items()
                }
            else:
                arg_roles = [
                    ("inline_closure", cs)
                    if (cs := self._extract_closure_spec(a)) is not None
                    else ("none", None)
                    for a in args
                ]
                kw_roles = {
                    k: ("inline_closure", cs)
                    if (cs := self._extract_closure_spec(v)) is not None
                    else ("none", None)
                    for k, v in kw_args.items()
                }
            pos_entries = [
                [] if arg_roles[i][0] == "inline_closure" else self._eval_arg_entries(a)
                for i, a in enumerate(args)
            ]
            pos_flows = [merge_entry_fn(entries) for entries in pos_entries]
            kw_flows = {
                k: _FlowValue() if kw_roles[k][0] == "inline_closure" else self._eval_expr(v)
                for k, v in kw_args.items()
            }
            recv_flow = (
                self._eval_expr(receiver)
                if receiver is not None
                and node.type not in {"object_creation_expression", "new_expression"}
                else _FlowValue()
            )

            ret_flow = _FlowValue()
            for target in targets:
                cmeta = self.all_metas.get(target.dst_id)
                cparams = cmeta.summary.param_names if cmeta else []
                cb_meta = cmeta.edge_dispatch_meta.get(_CB_META_KEY) if cmeta else None
                cb_forwards: list[dict[str, Any]] = (
                    list(cb_meta.get("cb_forwards") or ()) if cb_meta else []
                )
                cb_returns: list[dict[str, Any]] = (
                    list(cb_meta.get("cb_returns") or ()) if cb_meta else []
                )
                direct_ret_params: set[int] = (
                    set(cb_meta.get("direct_return_params") or ()) if cb_meta else set()
                )
                if cb_meta and cb_meta.get("returned_closure"):
                    bound_cbs: dict[int, str] = {}
                    for r_idx, (rk, rv) in enumerate(arg_roles):
                        if rk == "symbol" and isinstance(rv, str):
                            bound_cbs[r_idx] = rv
                    for kname, (rk, rv) in kw_roles.items():
                        if rk == "symbol" and isinstance(rv, str) and kname in cparams:
                            bound_cbs[cparams.index(kname)] = rv
                    self._call_returned_closure_results[node.id] = (
                        target.dst_id,
                        dict(cb_meta["returned_closure"]),
                        bound_cbs,
                    )

                role_by_param: dict[int, tuple[str, Any, Node | None]] = {}
                for r_idx, (rk, rv) in enumerate(arg_roles):
                    role_by_param[r_idx] = (rk, rv, args[r_idx])
                for k_idx, (kname, (rk, rv)) in enumerate(kw_roles.items()):
                    p_idx = cparams.index(kname) if kname in cparams else (len(args) + k_idx)
                    role_by_param[p_idx] = (rk, rv, kw_args[kname])

                entries_by_param: dict[int, list[tuple[str, _FlowValue, frozenset[str]]]] = dict(
                    enumerate(pos_entries)
                )
                for k_idx, (kname, kf) in enumerate(kw_flows.items()):
                    p_idx = cparams.index(kname) if kname in cparams else (len(pos_flows) + k_idx)
                    if not kf.is_empty():
                        entries_by_param[p_idx] = [("", kf, frozenset())]

                # Evaluate callback-forward bindings on this call.
                forwards_by_cb_param: dict[int, list[dict[str, Any]]] = defaultdict(list)
                for fwd in cb_forwards:
                    forwards_by_cb_param[int(fwd["cb_param_idx"])].append(fwd)

                closure_ret_by_cb_param: dict[int, _FlowValue] = {}
                symbol_bindings_for_target: list[tuple[int, str]] = []
                cb_only_ret_params: set[int] = {
                    int(r["src_idx"])
                    for r in cb_returns
                    if int(r["src_idx"]) not in direct_ret_params
                }

                for cb_p_idx, fwds in forwards_by_cb_param.items():
                    role_entry = role_by_param.get(cb_p_idx)
                    if role_entry is None:
                        continue
                    rk, rv, cb_node = role_entry
                    if rk in {"inline_closure", "local_closure"}:
                        max_cb_arg = max(int(f["cb_arg_idx"]) for f in fwds)
                        cb_arg_flows = [_FlowValue() for _ in range(max_cb_arg + 1)]
                        for fwd in fwds:
                            s_idx = int(fwd["src_idx"])
                            c_arg_idx = int(fwd["cb_arg_idx"])
                            for _df, af, _excl in entries_by_param.get(s_idx, ()):
                                if af.is_empty():
                                    continue
                                adj = _apply_forward_sanitizers(
                                    af,
                                    sanitized=bool(fwd.get("sanitized")),
                                    san_notes=fwd.get("sanitizer_notes") or (),
                                    weak_notes=fwd.get("weak_notes") or (),
                                )
                                cb_arg_flows[c_arg_idx] = cb_arg_flows[c_arg_idx].merge(adj)
                        if rk == "inline_closure" and cb_node is not None:
                            ckind, cparams_cl, cbody = rv
                            if cb_node.id not in self._visited_closure_nodes:
                                self._visited_closure_nodes.add(cb_node.id)
                                closure_ret_by_cb_param[cb_p_idx] = self._invoke_closure(
                                    ckind, cb_node, cparams_cl, cbody, cb_arg_flows
                                )
                        elif rk == "local_closure" and cb_node is not None:
                            cname, ckind, cparams_cl, cbody, c_hop = rv
                            if cname not in self._called_closures:
                                self._called_closures.add(cname)
                                closure_ret_by_cb_param[cb_p_idx] = self._invoke_closure(
                                    ckind,
                                    cb_node,
                                    cparams_cl,
                                    cbody,
                                    cb_arg_flows,
                                    hop_override=c_hop,
                                    closure_name=cname,
                                )
                    elif rk == "symbol" and isinstance(rv, str):
                        symbol_bindings_for_target.append((cb_p_idx, rv))
                    elif rk == "param_cb" and isinstance(rv, int):
                        self._cb_passthroughs.append(
                            {
                                "src_cb_param_idx": rv,
                                "dst_id": target.dst_id,
                                "dst_cb_param_idx": cb_p_idx,
                                "call_line": abs_line,
                            }
                        )
                        active_closures = [dict(h) for h in self._active_closure_stack]
                        for fwd in fwds:
                            s_idx = int(fwd["src_idx"])
                            for dst_field, af, excluded in entries_by_param.get(s_idx, ()):
                                if af.is_empty():
                                    continue
                                adj = _apply_forward_sanitizers(
                                    af,
                                    sanitized=bool(fwd.get("sanitized")),
                                    san_notes=fwd.get("sanitizer_notes") or (),
                                    weak_notes=fwd.get("weak_notes") or (),
                                )
                                self._emit_cb_forward_records(
                                    cb_param_idx=rv,
                                    cb_arg_idx=int(fwd["cb_arg_idx"]),
                                    flow=adj,
                                    dst_field=dst_field,
                                    excluded=excluded,
                                    abs_line=abs_line,
                                    active_closures=active_closures,
                                    out_records=self._cb_forwards,
                                    via_passthrough=True,
                                )

                # Record argument taint edges and return values.
                for idx, entries in sorted(entries_by_param.items()):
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
                        if symbol_bindings_for_target:
                            relevant = [
                                (cb_p, cb_sym)
                                for (cb_p, cb_sym) in symbol_bindings_for_target
                                if any(
                                    int(f["src_idx"]) == idx
                                    for f in forwards_by_cb_param.get(cb_p, ())
                                )
                            ]
                            if relevant:
                                for origin_p in af.all_origins():
                                    self._call_bindings.append(
                                        {
                                            "src_idx": origin_p,
                                            "dst_id": target.dst_id,
                                            "dst_idx": idx,
                                            "call_line": abs_line,
                                            "bindings": sorted(set(relevant)),
                                        }
                                    )
                        if cmeta is None:
                            continue
                        if idx in cb_only_ret_params:
                            handled_cb = False
                            for rspec in cb_returns:
                                if int(rspec["src_idx"]) != idx:
                                    continue
                                r_cb_p = int(rspec["cb_param_idx"])
                                if r_cb_p in closure_ret_by_cb_param:
                                    ret_flow = ret_flow.merge(closure_ret_by_cb_param[r_cb_p])
                                    handled_cb = True
                                    continue
                                r_role = role_by_param.get(r_cb_p)
                                if r_role and r_role[0] == "symbol" and isinstance(r_role[1], str):
                                    cb_sym_meta = self.all_metas.get(r_role[1])
                                    if cb_sym_meta is not None:
                                        mapped = map_ret_fn(
                                            cb_sym_meta,
                                            int(rspec["cb_arg_idx"]),
                                            dst_field,
                                            _apply_forward_sanitizers(
                                                af,
                                                sanitized=bool(rspec.get("sanitized")),
                                                san_notes=rspec.get("sanitizer_notes") or (),
                                                weak_notes=rspec.get("weak_notes") or (),
                                            ),
                                            excluded,
                                        )
                                        if mapped.is_empty():
                                            self._cb_resolved_return_params.update(
                                                p for p in af.all_origins() if p >= 0
                                            )
                                        else:
                                            ret_flow = ret_flow.merge(mapped)
                                        handled_cb = True
                                elif (
                                    r_role
                                    and r_role[0] == "param_cb"
                                    and isinstance(r_role[1], int)
                                ):
                                    rv_cb_p = r_role[1]
                                    adj = _apply_forward_sanitizers(
                                        af,
                                        sanitized=bool(rspec.get("sanitized")),
                                        san_notes=rspec.get("sanitizer_notes") or (),
                                        weak_notes=rspec.get("weak_notes") or (),
                                    )
                                    call_deps = self._cb_call_deps.setdefault(node.id, [])
                                    self._emit_cb_forward_records(
                                        cb_param_idx=rv_cb_p,
                                        cb_arg_idx=int(rspec["cb_arg_idx"]),
                                        flow=adj,
                                        dst_field=dst_field,
                                        excluded=excluded,
                                        abs_line=abs_line,
                                        active_closures=[],
                                        out_records=call_deps,
                                    )
                                    ret_flow = ret_flow.merge(adj)
                                    handled_cb = True
                            if not handled_cb:
                                ret_flow = ret_flow.merge(
                                    map_ret_fn(cmeta, idx, dst_field, af, excluded)
                                )
                        else:
                            ret_flow = ret_flow.merge(
                                map_ret_fn(cmeta, idx, dst_field, af, excluded)
                            )

                if not recv_flow.is_empty() and cmeta is None:
                    ret_flow = ret_flow.merge(recv_flow)

            for a in args:
                cspec = self._extract_closure_spec(a)
                if cspec is not None and a.id not in self._visited_closure_nodes:
                    self._visited_closure_nodes.add(a.id)
                    ckind, cparams_cl, cbody = cspec
                    self._invoke_closure(ckind, a, cparams_cl, cbody, [])

            if not ret_flow.is_empty() or any(t.dst_id in self.all_metas for t in targets):
                return ret_flow

        # 4) Unresolved callee: handle inline callbacks alongside tainted args, known HOFs,
        # CallSupergraph callback edges, and local closure variable calls (`fn()`).
        u_arg_cspecs = [self._extract_closure_spec(a) for a in args]
        pos_entries = [
            [] if u_arg_cspecs[i] is not None else self._eval_arg_entries(a)
            for i, a in enumerate(args)
        ]
        pos_flows = [merge_entry_fn(entries) for entries in pos_entries]
        kw_flows = {k: self._eval_expr(v) for k, v in kw_args.items()}
        recv_flow = (
            self._eval_expr(receiver)
            if receiver is not None
            and node.type not in {"object_creation_expression", "new_expression"}
            else _FlowValue()
        )
        callee_var_flow = self._lookup(callee) if receiver is None else _FlowValue()

        closure_ret = _FlowValue()
        for idx, a in enumerate(args):
            cspec = u_arg_cspecs[idx]
            if cspec is not None and a.id not in self._visited_closure_nodes:
                self._visited_closure_nodes.add(a.id)
                ckind, cparams_cl, cbody = cspec
                sibling_flows = [
                    pf for j, pf in enumerate(pos_flows) if j != idx and not pf.is_empty()
                ]
                sibling_flows.extend(kf for kf in kw_flows.values() if not kf.is_empty())
                if not recv_flow.is_empty():
                    sibling_flows.append(recv_flow)
                if cparams_cl and len(sibling_flows) > 1 and len(cparams_cl) == 1:
                    merged_sib = _FlowValue()
                    for sib_flow in sibling_flows:
                        merged_sib = merged_sib.merge(sib_flow)
                    cb_arg_flows = [merged_sib]
                else:
                    cb_arg_flows = (
                        sibling_flows[: len(cparams_cl)] if cparams_cl and sibling_flows else []
                    )
                closure_ret = closure_ret.merge(
                    self._invoke_closure(ckind, a, cparams_cl, cbody, cb_arg_flows)
                )

        cb_targets_at_line = [
            t
            for t in self.out_targets
            if t.edge_kind in {"callback", "async_task"} and abs(t.line - abs_line) <= 1
        ]
        if bare in _KNOWN_HOF_NAMES or cb_targets_at_line:
            merged_taint = recv_flow.copy()
            for pf in pos_flows:
                merged_taint = merged_taint.merge(pf)
            for kf in kw_flows.values():
                merged_taint = merged_taint.merge(kf)
            if not merged_taint.is_empty():
                forwarded = False
                for a in args:
                    sym_id = self._resolve_symbol_ref(a)
                    if sym_id is not None and sym_id in self.symbols:
                        self._record_callee_arg(abs_line, sym_id, 0, merged_taint)
                        forwarded = True
                for ka in kw_args.values():
                    sym_id = self._resolve_symbol_ref(ka)
                    if sym_id is not None and sym_id in self.symbols:
                        self._record_callee_arg(abs_line, sym_id, 0, merged_taint)
                        forwarded = True
                if not forwarded:
                    for tgt in cb_targets_at_line:
                        self._record_callee_arg(abs_line, tgt.dst_id, 0, merged_taint)

        if receiver is not None:
            ap = canonicalize_access_path(node, self.lang)
            if ap and "." in ap:
                field_hit = self._lookup_field_access(ap)
                if field_hit is not None:
                    return field_hit

        combined = callee_var_flow.merge(recv_flow).merge(closure_ret)
        for af in pos_flows:
            combined = combined.merge(af)
        for kf in kw_flows.values():
            combined = combined.merge(kf)
        return combined


def _compute_reverse_topo_sccs(
    node_ids: set[str], out_adj: dict[str, list[str]]
) -> list[list[str]]:
    """Iterative Tarjan SCC over caller -> callee edges (emits callees before callers)."""
    index_counter = 0
    indices: dict[str, int] = {}
    lowlink: dict[str, int] = {}
    on_stack: set[str] = set()
    tarjan_stack: list[str] = []
    sccs: list[list[str]] = []

    for start in sorted(node_ids):
        if start in indices:
            continue
        call_stack: list[tuple[str, int]] = [(start, 0)]
        indices[start] = lowlink[start] = index_counter
        index_counter += 1
        tarjan_stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, next_idx = call_stack[-1]
            neighbors = out_adj.get(v, ())
            if next_idx < len(neighbors):
                call_stack[-1] = (v, next_idx + 1)
                w = neighbors[next_idx]
                if w not in indices:
                    indices[w] = lowlink[w] = index_counter
                    index_counter += 1
                    tarjan_stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack:
                    lowlink[v] = min(lowlink[v], indices[w])
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    lowlink[parent] = min(lowlink[parent], lowlink[v])
                if lowlink[v] == indices[v]:
                    comp: list[str] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    sccs.append(sorted(comp))
    return sccs


def _summarize_function(
    *,
    sym_id: str,
    sym: Any,
    rel_path: str,
    lang: str,
    file_lines: list[str],
    repo_root: Path,
    out_targets: list[_EdgeTarget],
    all_metas: dict[str, _FuncMeta],
    symbols: dict[str, Any],
    all_out_targets: dict[str, list[_EdgeTarget]] | None = None,
) -> _FuncMeta:
    _walker_cls = _it_attr("_FunctionFlowWalker", _FunctionFlowWalker)
    _build_sig_fn = _it_attr("_build_callee_signature", _build_callee_signature)
    _extract_params_fn = _it_attr("_extract_param_names", _extract_param_names)
    _canon_sink_fn = _it_attr("_canonical_sink_kind", _canonical_sink_kind)
    _scrub_fn = _it_attr("_scrub_snippet", _scrub_snippet)
    _summary_cls = _it_attr("FunctionTaintSummary", FunctionTaintSummary)
    _analyze_fn = _it_attr("analyze_function_taint", analyze_function_taint)
    _parse_frag_fn = _it_attr("_parse_fragment", _parse_fragment)
    _find_body_fn = _it_attr("_find_body_node", _find_body_node)
    line_start = max(1, int(getattr(sym, "line_start", 1) or 1))
    line_end = min(
        len(file_lines), max(line_start, int(getattr(sym, "line_end", line_start) or line_start))
    )
    raw_body = "\n".join(file_lines[line_start - 1 : line_end]) if file_lines else ""

    root: Node | None = None
    body: Node | None = None
    line_offset = 0
    if raw_body.strip():
        root, line_offset, wrapped_fn = _parse_frag_fn(lang, raw_body)
        body = _find_body_fn(root, wrapped_fn)

    param_names = _extract_params_fn(sym, lang, root)
    param_index = {p: i for i, p in enumerate(param_names)}

    if _walker_cls is _FunctionFlowWalker:
        walker: _FunctionFlowWalker = _DeepFlowWalker(
            sym_id=sym_id,
            sym_name=str(sym.name),
            rel_path=rel_path,
            lang=lang,
            param_names=param_names,
            line_start=line_start,
            line_offset=line_offset,
            file_lines=file_lines,
            repo_root=repo_root,
            out_targets=out_targets,
            all_metas=all_metas,
            symbols=symbols,
            all_out_targets=all_out_targets,
        )
    else:
        walker = _walker_cls(
            sym_id=sym_id,
            sym_name=str(sym.name),
            rel_path=rel_path,
            lang=lang,
            param_names=param_names,
            line_start=line_start,
            line_offset=line_offset,
            file_lines=file_lines,
            repo_root=repo_root,
            out_targets=out_targets,
            all_metas=all_metas,
            symbols=symbols,
            all_out_targets=all_out_targets,
        )
    if body is not None:
        walker.walk(body)

    # Interface / abstract method stub forwarding across DI / virtual dispatch targets.
    dispatch_targets = [t for t in out_targets if t.edge_kind in _DISPATCH_EDGE_KINDS]
    if (
        dispatch_targets
        and not walker.field_callee_edges
        and not walker.param_to_sinks
        and param_names
        and _is_interface_or_stub(sym, body, raw_body)
    ):
        for target in dispatch_targets:
            cmeta = all_metas.get(target.dst_id)
            for p_idx, pname in enumerate(param_names):
                if cmeta is not None and cmeta.summary.param_names:
                    if p_idx >= len(cmeta.summary.param_names):
                        continue
                walker._record_callee_arg(
                    line_start,
                    target.dst_id,
                    p_idx,
                    _FlowValue.from_origin(p_idx, "", display_path=pname),
                )
                if cmeta is not None:
                    if p_idx in cmeta.summary.param_to_return:
                        walker.param_to_return.add(p_idx)
                    if p_idx in cmeta.san_param_to_return:
                        walker.san_param_to_return[p_idx].update(cmeta.san_param_to_return[p_idx])
                    for (fp_idx, sf), rfields in cmeta.summary.field_param_to_return.items():
                        if fp_idx == p_idx:
                            walker.field_param_to_return[(p_idx, sf)].update(rfields)
                    for (fp_idx, sf), rf_map in cmeta.field_san_param_to_return.items():
                        if fp_idx == p_idx:
                            for rf, lbls in rf_map.items():
                                walker.field_san_param_to_return[(p_idx, sf)][rf].update(lbls)

    closure_captures: list[dict[str, Any]] = []
    if root is not None:
        raw_closures = extract_closure_hops(
            lang,
            root,
            rel_path=rel_path,
            line_start=line_start,
            line_offset=line_offset,
            enclosing_symbol=str(sym.name),
            param_names=param_names,
            file_lines=file_lines,
        )
        for ch in raw_closures:
            sc = dict(ch)
            sc["snippet"] = _scrub_fn(str(ch.get("snippet") or ""), repo_root)
            closure_captures.append(sc)

    cb_resolved_rets: set[int] = (
        walker._cb_resolved_return_params if isinstance(walker, _DeepFlowWalker) else set()
    )

    # Also invoke taint_flow_multilang with already-computed bottom-up callee summaries.
    callee_map: dict[str, Any] = {}
    for target in out_targets:
        cmeta = all_metas.get(target.dst_id)
        csym = symbols.get(target.dst_id)
        if cmeta is None or csym is None:
            continue
        c_cb_meta = cmeta.edge_dispatch_meta.get(_CB_META_KEY)
        c_direct_rets = (
            set(c_cb_meta.get("direct_return_params") or ())
            if c_cb_meta and c_cb_meta.get("cb_returns")
            else None
        )
        unsan_sink_params = sorted(
            {
                cmeta.summary.param_names[p]
                for p, entries in cmeta.summary.param_to_sinks.items()
                if p < len(cmeta.summary.param_names)
                and any(not e.get("sanitized") for e in entries)
            }
        )
        unsan_ret_params = sorted(
            {
                cmeta.summary.param_names[p]
                for p in cmeta.summary.param_to_return
                if p < len(cmeta.summary.param_names)
                and (c_direct_rets is None or p in c_direct_rets)
            }
        )
        entry = {
            "tainted_params_to_sink": unsan_sink_params,
            "tainted_params_to_return": unsan_ret_params,
            "signature": _build_sig_fn(csym, cmeta),
        }
        qname = str(getattr(csym, "qualified_name", "") or csym.name)
        callee_map.setdefault(f"{cmeta.summary.file_path}::{qname}", entry)
        callee_map.setdefault(qname, entry)
        callee_map.setdefault(csym.name, entry)

    callee_bare_names = {symbols[t.dst_id].name for t in out_targets if t.dst_id in symbols}
    if raw_body.strip():
        ml = _analyze_fn(
            lang,
            raw_body,
            param_names,
            callee_summaries=callee_map or None,
        )
        cb_only_ret_origins: set[int] = set()
        if isinstance(walker, _DeepFlowWalker):
            cb_only_ret_origins = {
                int(r["src_idx"])
                for r in walker._cb_returns
                if int(r["src_idx"]) not in walker._direct_return_params
            }
        for pname in ml.tainted_params_to_return:
            pidx = param_index.get(pname)
            if (
                pidx is not None
                and pidx not in walker.san_param_to_return
                and pidx not in cb_resolved_rets
                and pidx not in cb_only_ret_origins
            ):
                walker.param_to_return.add(pidx)
                if isinstance(walker, _DeepFlowWalker):
                    walker._direct_return_params.add(pidx)
        for pname, sink_refs in ml.tainted_params_to_sink.items():
            pidx = param_index.get(pname)
            if pidx is None:
                continue
            for ref in sink_refs:
                if ":" in ref:
                    raw_ln, sink_label = ref.split(":", 1)
                    try:
                        abs_ln = line_start + max(1, int(raw_ln)) - 1
                    except ValueError:
                        abs_ln = line_start
                else:
                    abs_ln = line_start
                    sink_label = ref
                bare_label = sink_label.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
                # Skip callee-summary echoes from taint_flow_multilang; inter-procedural
                # edges are traced hop-by-hop via param_to_callee_args instead.
                if sink_label in callee_map or bare_label in callee_bare_names:
                    continue
                sink_kind = _canon_sink_fn(sink_label, lang)
                if sink_kind is None:
                    continue
                # Do not override a sink already proven strongly sanitized or field-tracked on this exact line.
                already_san = (pidx, sink_kind, abs_ln, True) in walker._sink_seen
                already_unsan = (pidx, sink_kind, abs_ln, False) in walker._sink_seen
                already_field_line = any(
                    o == pidx and sk == sink_kind and ln == abs_ln
                    for (o, _sf, sk, ln, _s) in walker._field_sink_seen
                )
                if not already_san and not already_unsan and not already_field_line:
                    walker._record_sink(
                        abs_ln,
                        sink_kind,
                        sink_label,
                        _FlowValue.from_origin(pidx, "", display_path=pname),
                    )
        for san in ml.sanitizers:
            if san not in _NON_KILLING_SAN_LABELS:
                walker._add_guard(san)

    # Secondary safety check: if a callee is referenced via out_edges and none of the AST
    # calls matched a parameter (e.g., complex wrapper macro), keep text-level forwarding clean.
    if (
        out_targets
        and not walker.param_to_callee_args
        and param_names
        and raw_body
        and not _is_interface_or_stub(sym, body, raw_body)
    ):
        for target in out_targets:
            csym = symbols.get(target.dst_id)
            if csym is None:
                continue
            pat = re.compile(rf"\b{re.escape(csym.name)}\s*\(([^)\n]{{1,200}})\)")
            for m in pat.finditer(raw_body):
                args_txt = [a.strip() for a in m.group(1).split(",")]
                line_no = line_start + raw_body[: m.start()].count("\n")
                for dst_idx, arg_expr in enumerate(args_txt):
                    for src_idx, pname in enumerate(param_names):
                        if re.search(
                            rf"(?<![A-Za-z0-9_$]){re.escape(pname)}(?![A-Za-z0-9_$])", arg_expr
                        ):
                            key = (src_idx, target.dst_id, dst_idx)
                            if key not in walker._callee_edge_seen:
                                eval_res = assess_sanitizer(arg_expr, lang=lang)
                                flow = _FlowValue.from_origin(src_idx, "", display_path=pname)
                                if (
                                    eval_res.classification == "strong"
                                    and eval_res.matched_pattern != "constant_time_compare"
                                ):
                                    flow = flow.with_strong(eval_res.matched_pattern)
                                elif eval_res.classification == "weak_bypassable":
                                    flow = flow.with_weak(
                                        f"weak_bypassable:{eval_res.matched_pattern}"
                                    )
                                walker._record_callee_arg(line_no, target.dst_id, dst_idx, flow)

    dispatch_dicts = [dict(t.dispatch_meta) for t in out_targets if t.dispatch_meta is not None]
    summary = _summary_cls(
        symbol_id=sym_id,
        file_path=rel_path,
        name=str(sym.name),
        param_names=param_names,
        param_to_return=set(walker.param_to_return),
        param_to_sinks={
            p: list(entries) for p, entries in sorted(walker.param_to_sinks.items()) if entries
        },
        param_to_callee_args=sorted(set(walker.param_to_callee_args)),
        sanitized_params=set(walker.sanitized_params),
        strong_guards=list(walker.strong_guards),
        field_param_to_sinks={
            k: list(entries)
            for k, entries in sorted(walker.field_param_to_sinks.items())
            if entries
        },
        field_param_to_return={
            k: set(vals) for k, vals in sorted(walker.field_param_to_return.items()) if vals
        },
        closure_captures=closure_captures,
        dispatch_edges=dispatch_dicts,
    )

    edge_kinds: dict[str, str] = {}
    edge_confidences: dict[str, float] = {}
    edge_dispatch_meta: dict[str, dict[str, Any]] = {}
    best_kind_rank: dict[str, int] = {}
    for t in out_targets:
        norm_kind = _normalize_edge_kind(t.edge_kind)
        rank = _EDGE_KIND_PRIORITY.get(norm_kind, 1)
        prev_rank = best_kind_rank.get(t.dst_id, -1)
        conf = max(0.3, min(1.0, float(t.confidence)))
        if rank >= prev_rank:
            best_kind_rank[t.dst_id] = rank
            edge_kinds[t.dst_id] = norm_kind
        edge_confidences[t.dst_id] = max(edge_confidences.get(t.dst_id, 0.0), conf)
        if t.dispatch_meta is not None:
            edge_dispatch_meta[t.dst_id] = dict(t.dispatch_meta)

    if isinstance(walker, _DeepFlowWalker) and (
        walker._cb_forwards
        or walker._cb_passthroughs
        or walker._cb_returns
        or walker._call_bindings
        or walker._returned_closure_meta is not None
    ):
        edge_dispatch_meta[_CB_META_KEY] = {
            "cb_forwards": walker._cb_forwards,
            "cb_passthroughs": walker._cb_passthroughs,
            "cb_returns": walker._cb_returns,
            "direct_return_params": sorted(walker._direct_return_params),
            "call_bindings": walker._call_bindings,
            "returned_closure": walker._returned_closure_meta,
        }

    return _FuncMeta(
        summary=summary,
        language=lang,
        is_entrypoint=bool(getattr(sym, "is_entrypoint", False)),
        signature=str(getattr(sym, "signature", "") or ""),
        line_start=line_start,
        line_end=line_end,
        source_to_callee_args=list(walker.source_to_callee_args),
        source_to_sinks=list(walker.source_to_sinks),
        field_callee_edges=list(walker.field_callee_edges),
        edge_sanitizers={k: sorted(v) for k, v in walker.edge_sanitizers.items()},
        edge_weak_notes={k: sorted(v) for k, v in walker.edge_weak_notes.items()},
        field_edge_sanitizers={k: sorted(v) for k, v in walker.field_edge_sanitizers.items()},
        field_edge_weak_notes={k: sorted(v) for k, v in walker.field_edge_weak_notes.items()},
        edge_lines=dict(walker.edge_lines),
        edge_kinds=edge_kinds,
        edge_confidences=edge_confidences,
        edge_dispatch_meta=edge_dispatch_meta,
        san_param_to_return={k: sorted(v) for k, v in walker.san_param_to_return.items()},
        weak_param_to_return={k: sorted(v) for k, v in walker.weak_param_to_return.items()},
        field_san_param_to_return={
            k: {rf: sorted(lbls) for rf, lbls in rf_map.items()}
            for k, rf_map in walker.field_san_param_to_return.items()
        },
        closure_hops=closure_captures,
    )
