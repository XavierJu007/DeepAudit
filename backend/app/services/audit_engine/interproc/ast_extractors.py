"""AST parameter extractors, callee signature helpers, and intra-procedural flow walker."""

from __future__ import annotations

import re
from collections import defaultdict
from pathlib import Path
from typing import Any

from tree_sitter import Node

from ..interproc_dispatch import (
    canonicalize_access_path,
    extract_field_literals,
    field_paths_match,
    join_access_path,
)
from ..sanitizer_semantics import assess_sanitizer
from ..taint_flow_multilang import (
    _BOUNDS_CHECK_RE,
    _C_FORMAT_FUNCS,
    _C_SANITIZING_COPY,
    _C_UNSAFE_SINKS,
    _COMMENT_TYPES,
    _CS_REQUEST_SOURCE_RE,
    _CS_TRYPARSE_RE,
    _CSHARP_SINKS,
    _EARLY_EXIT_TYPES,
    _GO_SINKS,
    _IF_NODE_TYPES,
    _JS_SINKS,
    _JVM_SINKS,
    _NON_CONTAINING_PATH_SAN_LABELS,
    _PHP_INCLUDE_NODE_TYPES,
    _PHP_INT_CAST_TYPES,
    _PHP_NAMED_PLACEHOLDER_RE,
    _PHP_REQUEST_METHODS,
    _PHP_SINKS,
    _PHP_SQL_METHODS,
    _PHP_SUPERGLOBALS,
    _PY_REQUEST_ATTRS,
    _PY_SINKS,
    _RUST_ARRAY_ALLOWLIST_RE,
    _RUST_INLINE_FMT_VAR_RE,
    _RUST_SINKS,
    _SANITIZER_CALLS,
    _SANITIZER_METHOD_SUFFIXES,
    _SHELL_BINS,
    _SQL_METHOD_NAMES,
    _WEAK_TRANSFORM_CALL_NAMES,
    _call_target_and_args,
    _extract_params_from_sig,
    _extract_rust_command_chain,
    _extract_rust_sqlx_chain,
    _is_string_literal_node,
    _node_text,
    _normalize_var_key,
    _rust_parse_numeric_type,
    _string_literal_value,
)
from . import _it_attr
from .models import (
    _ALLOWLIST_COND_RE,
    _C_TYPES_RE,
    _CALL_NODE_TYPES,
    _EXTRA_CSHARP_SINKS,
    _EXTRA_GO_SINKS,
    _EXTRA_JVM_SINKS,
    _FUNC_DECL_TYPES,
    _IMPLICIT_SOURCE,
    _NON_KILLING_SAN_LABELS,
    _PATH_CONTAINMENT_COND_RE,
    _SEVERITY_BY_SINK,
    _SKIP_PARAM_NAMES,
    _EdgeTarget,
    _field_excluded,
    _FieldEdge,
    _FlowValue,
    _FuncMeta,
    _line_snippet,
    _sanitizer_applies_to_sink,
)


def _extract_params_from_ast(root: Node, lang: str) -> list[str]:
    stack: list[Node] = [root]
    while stack:
        cur = stack.pop(0)
        if cur.type in _FUNC_DECL_TYPES:
            params_node = cur.child_by_field_name("parameters")
            if params_node is None:
                return []
            params: list[str] = []
            for pnode in params_node.named_children:
                if pnode.type in _COMMENT_TYPES:
                    continue
                if lang == "php":
                    m = re.search(r"\$[A-Za-z_]\w*", _node_text(pnode))
                    if m:
                        params.append(m.group(0))
                    continue
                name_node = (
                    pnode.child_by_field_name("name")
                    or pnode.child_by_field_name("pattern")
                    or pnode.child_by_field_name("declarator")
                )
                if name_node is not None:
                    raw = _normalize_var_key(name_node, lang) or _node_text(name_node)
                else:
                    raw = _node_text(pnode)
                raw = _C_TYPES_RE.sub("", raw).strip()
                if lang == "rust":
                    m_ext = re.match(
                        r"^(?:[A-Za-z_]\w*::)*(?:Query|Path|Json|Form)\s*\((.*)\)\s*$",
                        raw,
                        re.S,
                    )
                    if m_ext:
                        inner = m_ext.group(1).strip().strip("()")
                        for tok in inner.split(","):
                            ident = tok.strip().removeprefix("mut ").strip()
                            if re.match(r"^[A-Za-z_]\w*$", ident):
                                params.append(ident)
                        continue
                    raw = re.split(r"(?<!:):(?!:)", raw, maxsplit=1)[0].strip()
                    raw = raw.removeprefix("mut ").strip()
                tokens = [t.strip("*&") for t in raw.split() if t.strip("*&")]
                cand = tokens[-1] if tokens else ""
                if cand and cand not in _SKIP_PARAM_NAMES and re.match(r"^[A-Za-z_$][\w$]*$", cand):
                    params.append(cand)
            return params
        stack.extend(cur.named_children)
    return []


def _extract_param_names(sym: Any, lang: str, root: Node | None) -> list[str]:
    _extract_ast_fn = _it_attr('_extract_params_from_ast', _extract_params_from_ast)
    sig = str(getattr(sym, "signature", "") or "")
    params = _extract_params_from_sig(sig) if sig else []
    if (not params or lang in {"c", "cpp"}) and root is not None:
        ast_params = _extract_ast_fn(root, lang)
        if ast_params and (not params or lang in {"c", "cpp"}):
            return ast_params
    return params


def _build_callee_signature(sym: Any, meta: _FuncMeta) -> str:
    sig = str(meta.signature or "")
    if sig:
        extracted = _extract_params_from_sig(sig)
        if len(extracted) == len(meta.summary.param_names):
            return sig
    joined = ", ".join(meta.summary.param_names)
    if meta.language == "php":
        return f"function {sym.name}({joined})"
    return f"def {sym.name}({joined})"


def _merge_entry_flows(entries: list[tuple[str, _FlowValue, frozenset[str]]]) -> _FlowValue:
    out = _FlowValue()
    for _dst_f, fv, _excl in entries:
        out = out.merge(fv)
    return out


def _map_callee_return(
    cmeta: _FuncMeta,
    param_idx: int,
    arg_field: str,
    arg_flow: _FlowValue,
    excluded: frozenset[str],
) -> _FlowValue:
    """Map an argument's field flow through a callee's field-sensitive return summary."""
    ret = _FlowValue()
    matched_field = False
    for (p, src_f), ret_fields in cmeta.summary.field_param_to_return.items():
        if p != param_idx:
            continue
        if src_f and _field_excluded(src_f, excluded):
            continue
        if not field_paths_match(arg_field, src_f):
            continue
        matched_field = True
        for rf in ret_fields:
            if not rf:
                ret = ret.merge(arg_flow)
            else:
                existing = ret.nested_fields.get(rf)
                ret.nested_fields[rf] = existing.merge(arg_flow) if existing else arg_flow.copy()
    for (p, src_f), rf_labels in cmeta.field_san_param_to_return.items():
        if p != param_idx:
            continue
        if src_f and _field_excluded(src_f, excluded):
            continue
        if not field_paths_match(arg_field, src_f):
            continue
        matched_field = True
        for rf, labels in rf_labels.items():
            sflow = arg_flow.copy()
            for lbl in labels:
                sflow = sflow.with_strong(lbl)
            if not rf:
                ret = ret.merge(sflow)
            else:
                existing = ret.nested_fields.get(rf)
                ret.nested_fields[rf] = existing.merge(sflow) if existing else sflow
    if not matched_field and not arg_field:
        if param_idx in cmeta.summary.param_to_return:
            ret = ret.merge(arg_flow)
        elif param_idx in cmeta.san_param_to_return:
            sflow = arg_flow.copy()
            for lbl in cmeta.san_param_to_return[param_idx]:
                sflow = sflow.with_strong(lbl)
            ret = ret.merge(sflow)
    return ret


class _FunctionFlowWalker:
    """AST def-use tracker producing field-sensitive callee edges, sinks, closures, and sanitizer metadata."""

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
    ):
        self.sym_id = sym_id
        self.sym_name = sym_name
        self.rel_path = rel_path
        self.lang = lang
        self.param_names = list(param_names)
        self.line_start = max(1, line_start)
        self.line_offset = line_offset
        self.file_lines = file_lines
        self.repo_root = repo_root
        self.out_targets = out_targets
        self.all_metas = all_metas
        self.symbols = symbols
        self.all_out_targets = all_out_targets or {}

        self.env: dict[str, _FlowValue] = {}
        self.clean_fields: set[str] = set()
        for idx, pname in enumerate(param_names):
            fv = _FlowValue.from_origin(idx, "", display_path=pname)
            self.env[pname] = fv
            if lang == "php":
                alt = pname[1:] if pname.startswith("$") else f"${pname}"
                self.env[alt] = fv.copy()

        self.prepared_vars: set[str] = set()
        self.php_bound_stmt_vars: set[str] = set()
        self.php_tainted_stmt_vars: set[str] = set()
        self.php_request_vars: set[str] = set()
        self.safe_context_markers: set[str] = set()
        self.xml_unsafe_resolver_vars: set[str] = set()
        self.binary_formatter_vars: set[str] = set()
        self.http_client_vars: set[str] = set()
        self.rust_cmd_vars: dict[str, tuple[str, bool]] = {}
        self.rust_canonicalized_vars: set[str] = set()
        self.in_unsafe = False

        self.param_to_return: set[int] = set()
        self.san_param_to_return: dict[int, set[str]] = defaultdict(set)
        self.weak_param_to_return: dict[int, set[str]] = defaultdict(set)
        self.field_param_to_return: dict[tuple[int, str], set[str]] = defaultdict(set)
        self.field_san_param_to_return: dict[tuple[int, str], dict[str, set[str]]] = defaultdict(
            lambda: defaultdict(set)
        )
        self.param_to_sinks: dict[int, list[dict[str, Any]]] = defaultdict(list)
        self.field_param_to_sinks: dict[tuple[int, str], list[dict[str, Any]]] = defaultdict(list)
        self.source_to_sinks: list[dict[str, Any]] = []
        self._sink_seen: set[tuple[int, str, int, bool]] = set()
        self._field_sink_seen: set[tuple[int, str, str, int, bool]] = set()
        self.param_to_callee_args: list[tuple[int, str, int]] = []
        self.source_to_callee_args: list[tuple[str, int]] = []
        self.field_callee_edges: list[_FieldEdge] = []
        self.edge_sanitizers: dict[tuple[int, str, int], set[str]] = defaultdict(set)
        self.edge_weak_notes: dict[tuple[int, str, int], set[str]] = defaultdict(set)
        self.field_edge_sanitizers: dict[tuple[Any, ...], set[str]] = defaultdict(set)
        self.field_edge_weak_notes: dict[tuple[Any, ...], set[str]] = defaultdict(set)
        self.edge_lines: dict[tuple[int, str, int], int] = {}
        self._callee_edge_seen: set[tuple[int, str, int]] = set()
        self._field_edge_seen: set[tuple[Any, ...]] = set()
        self.sanitized_params: set[int] = set()
        self.strong_guards: list[str] = []

        self.local_closures: dict[str, tuple[str, list[str], Node, dict[str, Any]]] = {}
        self._called_closures: set[str] = set()
        self._active_closure_stack: list[dict[str, Any]] = []
        self._closure_return_stack: list[_FlowValue] = []
        self._visited_closure_nodes: set[int] = set()

        self._targets_by_name: dict[str, list[_EdgeTarget]] = defaultdict(list)
        for t in out_targets:
            sym = symbols.get(t.dst_id)
            if sym is not None:
                self._targets_by_name[sym.name].append(t)

    def _abs_line(self, node: Node) -> int:
        rel = max(1, node.start_point.row + 1 - self.line_offset)
        return self.line_start + rel - 1

    def _add_guard(self, label: str) -> None:
        if label and label not in _NON_KILLING_SAN_LABELS and label not in self.strong_guards:
            self.strong_guards.append(label)

    def _clear_object_root(self, key: str) -> None:
        prefix = f"{key}."
        self.env.pop(key, None)
        for k in [x for x in self.env if x.startswith(prefix)]:
            self.env.pop(k, None)
        for c in [x for x in self.clean_fields if x == key or x.startswith(prefix)]:
            self.clean_fields.discard(c)

    def _is_field_cleaned(self, key: str) -> bool:
        if key in self.clean_fields:
            return True
        parts = key.split(".")
        for i in range(len(parts) - 1, 0, -1):
            if ".".join(parts[:i]) in self.clean_fields:
                return True
        return False

    def _assign(self, key: str | None, val: _FlowValue) -> None:
        if not key:
            return
        prefix = f"{key}."
        if val.nested_fields:
            self._clear_object_root(key)
            for fk, fv in val.nested_fields.items():
                self._assign(f"{key}.{fk}", fv)
            if val.raw_fields or val.san_fields:
                whole = _FlowValue(
                    raw_fields={k: set(v) for k, v in val.raw_fields.items()},
                    san_fields={k: set(v) for k, v in val.san_fields.items()},
                    display_path=val.display_path or key,
                )
                self.env[key] = whole
            return
        if val.is_empty():
            self.env.pop(key, None)
            for k in [x for x in self.env if x.startswith(prefix)]:
                self.env.pop(k, None)
            if "." in key:
                self.clean_fields.add(key)
            if self.lang == "php" and key.startswith("$"):
                bare = key[1:]
                self.env.pop(bare, None)
                if "." in bare:
                    self.clean_fields.add(bare)
            return
        self.env[key] = val.copy()
        self.clean_fields.discard(key)
        for c in [x for x in self.clean_fields if x.startswith(prefix)]:
            self.clean_fields.discard(c)
        if self.lang == "php" and key.startswith("$"):
            bare = key[1:]
            self.env[bare] = val.copy()
            self.clean_fields.discard(bare)

    def _assign_literal_fields(self, base_key: str, rhs: Node) -> bool:
        if rhs.type in {
            "dictionary",
            "object",
            "composite_literal",
            "struct_expression",
            "array_creation_expression",
        }:
            pairs = extract_field_literals(rhs, self.lang)
            if pairs or rhs.type in {"dictionary", "object"}:
                self._clear_object_root(base_key)
                for field_name, val_node in pairs:
                    child_key = f"{base_key}.{field_name}"
                    if not self._assign_literal_fields(child_key, val_node):
                        self._assign(child_key, self._eval_expr(val_node))
                return True
        return False

    def _eval_literal_flow(self, node: Node) -> _FlowValue | None:
        if node.type in {
            "dictionary",
            "object",
            "composite_literal",
            "struct_expression",
            "array_creation_expression",
        }:
            pairs = extract_field_literals(node, self.lang)
            if pairs:
                nested: dict[str, _FlowValue] = {}
                for field_name, val_node in pairs:
                    sub = self._eval_literal_flow(val_node)
                    if sub is None:
                        sub = self._eval_expr(val_node)
                    if not sub.is_empty():
                        nested[field_name] = sub
                return _FlowValue(nested_fields=nested)
        return None

    def _lookup_field_access(self, canon_key: str) -> _FlowValue | None:
        if canon_key in self.env:
            res = self.env[canon_key].copy()
            if not res.display_path:
                res.display_path = canon_key
            return res
        if self._is_field_cleaned(canon_key):
            return _FlowValue()
        parts = canon_key.split(".")
        for i in range(len(parts) - 1, 0, -1):
            parent = ".".join(parts[:i])
            if parent in self.env:
                rel_suffix = ".".join(parts[i:])
                return self.env[parent].project_field(rel_suffix, display_path=canon_key)
        prefix = f"{parts[0]}."
        if any(k.startswith(prefix) for k in self.env) or any(
            c.startswith(prefix) for c in self.clean_fields
        ):
            return _FlowValue()
        return None

    def _lookup(self, key: str) -> _FlowValue:
        if key in self.env:
            return self.env[key].copy()
        if "." in key:
            field_hit = self._lookup_field_access(key)
            if field_hit is not None:
                return field_hit
        else:
            prefix = f"{key}."
            nested: dict[str, _FlowValue] = {}
            for k, v in self.env.items():
                if k.startswith(prefix):
                    nested[k[len(prefix) :]] = v.copy()
            if nested:
                return _FlowValue(nested_fields=nested, display_path=key)
        if self.lang == "php":
            if key in _PHP_SUPERGLOBALS:
                return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=key)
            if not key.startswith("$"):
                if f"${key}" in self.env:
                    return self.env[f"${key}"].copy()
                if f"${key}" in _PHP_SUPERGLOBALS:
                    return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=f"${key}")
        return _FlowValue()

    def _collect_excluded_fields(self, var_name: str) -> frozenset[str]:
        prefix = f"{var_name}."
        return frozenset(c[len(prefix) :] for c in self.clean_fields if c.startswith(prefix))

    def _eval_arg_entries(self, arg: Node) -> list[tuple[str, _FlowValue, frozenset[str]]]:
        """Return ``[(dst_field, flow_value, excluded_fields)]`` for a call argument."""
        ap = canonicalize_access_path(arg, self.lang)
        if ap and "." not in ap and arg.type in {"identifier", "simple_identifier", "variable_name"}:
            excluded = self._collect_excluded_fields(ap)
            if ap in self.env:
                return [("", self.env[ap].copy(), excluded)]
            prefix = f"{ap}."
            entries: list[tuple[str, _FlowValue, frozenset[str]]] = []
            for k, fv in sorted(self.env.items()):
                if k.startswith(prefix) and not fv.is_empty():
                    rel_field = k[len(prefix) :]
                    fv_copy = fv.copy()
                    if not fv_copy.display_path:
                        fv_copy.display_path = k
                    entries.append((rel_field, fv_copy, excluded))
            return entries
        flow = self._eval_expr(arg)
        if flow.is_empty():
            return []
        if flow.nested_fields:
            entries = []
            for fk, fv in sorted(flow.nested_fields.items()):
                if not fv.is_empty():
                    entries.append((fk, fv, frozenset()))
            if flow.raw_fields or flow.san_fields:
                entries.append(
                    (
                        "",
                        _FlowValue(
                            raw_fields=dict(flow.raw_fields),
                            san_fields=dict(flow.san_fields),
                            display_path=flow.display_path,
                        ),
                        frozenset(),
                    )
                )
            return entries
        return [("", flow, frozenset())]

    def _clone_env(self) -> dict[str, _FlowValue]:
        return {k: v.copy() for k, v in self.env.items()}

    def _make_closure_hop(self, kind: str, node: Node, captured: list[str]) -> dict[str, Any]:
        abs_ln = self._abs_line(node)
        return {
            "kind": kind,
            "file": self.rel_path,
            "line": abs_ln,
            "enclosing_symbol": self.sym_name,
            "captured_vars": sorted(set(captured)),
            "snippet": _line_snippet(self.file_lines, abs_ln, self.repo_root),
        }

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
                params_node = node.child_by_field_name("parameters") or node.child_by_field_name("parameter")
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
        elif self.lang == "php" and ntype in {"anonymous_function_creation_expression", "arrow_function"}:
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

    def _active_closures(self) -> tuple[dict[str, Any], ...]:
        return tuple(dict(h) for h in self._active_closure_stack)

    def _record_sink(
        self,
        abs_line: int,
        sink_kind: str,
        sink_label: str,
        val: _FlowValue,
        *,
        forced_sanitizer: str | None = None,
    ) -> None:
        base_val = val.flattened()
        if base_val.is_empty():
            return
        severity = _SEVERITY_BY_SINK.get(sink_kind, "high")
        snippet = _line_snippet(self.file_lines, abs_line, self.repo_root)
        active_closures = self._active_closures()

        def emit_field(
            origin: int,
            src_field: str,
            sanitized: bool,
            notes: list[str],
            display_path: str | None,
        ) -> None:
            fdedup = (origin, src_field, sink_kind, abs_line, sanitized)
            if fdedup not in self._field_sink_seen:
                self._field_sink_seen.add(fdedup)
                ap = display_path or (
                    join_access_path(self.param_names[origin], src_field)
                    if 0 <= origin < len(self.param_names) and src_field
                    else None
                )
                fentry = {
                    "sink_kind": sink_kind,
                    "sink_label": sink_label,
                    "severity": severity,
                    "line": abs_line,
                    "snippet": snippet,
                    "sanitized": sanitized,
                    "sanitizer_notes": sorted(set(notes)),
                    "access_path": ap,
                    "field_path": src_field,
                    "closure_hops": [dict(c) for c in active_closures],
                }
                if origin == _IMPLICIT_SOURCE:
                    if not any(
                        e["sink_kind"] == sink_kind
                        and e["line"] == abs_line
                        and e["sanitized"] == sanitized
                        for e in self.source_to_sinks
                    ):
                        self.source_to_sinks.append(fentry)
                else:
                    self.field_param_to_sinks[(origin, src_field)].append(fentry)
            dedup = (origin, sink_kind, abs_line, sanitized)
            if dedup in self._sink_seen:
                return
            self._sink_seen.add(dedup)
            entry = {
                "sink_kind": sink_kind,
                "sink_label": sink_label,
                "severity": severity,
                "line": abs_line,
                "snippet": snippet,
                "sanitized": sanitized,
                "sanitizer_notes": sorted(set(notes)),
            }
            if origin != _IMPLICIT_SOURCE:
                self.param_to_sinks[origin].append(entry)
                if sanitized:
                    self.sanitized_params.add(origin)

        if forced_sanitizer is not None:
            self._add_guard(forced_sanitizer)
            for p, sf in sorted(base_val.all_field_origins()):
                emit_field(p, sf, True, [forced_sanitizer], base_val.display_path)
            return

        for (p, sf), wnotes in sorted(base_val.raw_fields.items()):
            emit_field(p, sf, False, list(wnotes), base_val.display_path)
        for (p, sf), labels in sorted(base_val.san_fields.items()):
            matching = sorted(lbl for lbl in labels if _sanitizer_applies_to_sink(lbl, sink_kind))
            if matching:
                emit_field(p, sf, True, matching, base_val.display_path)
            else:
                emit_field(p, sf, False, [], base_val.display_path)

    def _record_return(self, val: _FlowValue, ret_field: str = "") -> None:
        if val.nested_fields:
            for fk, fv in val.nested_fields.items():
                self._record_return(fv, join_access_path(ret_field, fk))
        for p, sf in val.raw_fields:
            if p >= 0:
                self.param_to_return.add(p)
                self.field_param_to_return[(p, sf)].add(ret_field)
                wnotes = val.raw_fields.get((p, sf))
                if wnotes:
                    self.weak_param_to_return[p].update(wnotes)
        for (p, sf), labels in val.san_fields.items():
            if p >= 0 and labels:
                self.san_param_to_return[p].update(labels)
                self.field_san_param_to_return[(p, sf)][ret_field].update(labels)
                self.sanitized_params.add(p)

    def _match_callees(self, callee: str, abs_line: int) -> list[_EdgeTarget]:
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        cands = self._targets_by_name.get(bare)
        if not cands:
            return []
        if len(cands) == 1:
            return list(cands)
        near = [t for t in cands if abs(t.line - abs_line) <= 1]
        if near:
            dispatched = [t for t in near if t.dispatch_meta is not None]
            return dispatched or near
        pool = list(cands)
        qual = (
            callee.rsplit(".", 1)[0]
            if "." in callee
            else callee.rsplit("::", 1)[0]
            if "::" in callee
            else callee.rsplit("->", 1)[0]
            if "->" in callee
            else ""
        )
        if qual and len(pool) > 1:
            qual_leaf = qual.rsplit(".", 1)[-1].rsplit("::", 1)[-1].lstrip("$")
            matched_parent = [
                t
                for t in pool
                if (getattr(self.symbols.get(t.dst_id), "parent_name", None) or "").lower()
                == qual_leaf.lower()
            ]
            if matched_parent:
                return matched_parent
        dispatched = [t for t in pool if t.dispatch_meta is not None]
        return dispatched or pool

    def _match_sanitizer(self, callee: str, receiver: Node | None) -> str | None:
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        if callee in _SANITIZER_CALLS:
            return _SANITIZER_CALLS[callee][1]
        if bare in _SANITIZER_CALLS and bare not in {"escape", "parse"}:
            return _SANITIZER_CALLS[bare][1]
        if self.lang in {"javascript", "typescript"} and bare in _SANITIZER_METHOD_SUFFIXES:
            recv_txt = _node_text(receiver).lower()
            if bare in {"parse", "safeParse"}:
                return "zod" if any(tok in recv_txt for tok in ("z.", "zod", "schema")) else None
            if bare == "normalize":
                return None
            return _SANITIZER_METHOD_SUFFIXES[bare]
        if self.lang in {"java", "kotlin"} and bare == "normalize":
            recv_txt = _node_text(receiver)
            if "path" in recv_txt.lower() or ".resolve(" in recv_txt:
                return "path_normalize"
        if self.lang == "python" and bare in {"quote", "split"} and "shlex" in callee:
            return f"shlex.{bare}"
        if self.lang == "python" and bare == "escape" and ("html" in callee or "markupsafe" in callee):
            return "html_escape"
        if self.lang == "go" and bare == "Clean" and "filepath" in callee:
            return "filepath.Clean"
        if self.lang == "go" and bare == "Atoi" and "strconv" in callee:
            return "strconv.Atoi()"
        if self.lang == "csharp":
            if bare == "GetFileName" and "path" in callee.lower():
                return "Path.GetFileName"
            if bare == "Encode" and receiver is not None and "htmlencoder" in _node_text(receiver).lower():
                return "HtmlEncoder"
            if bare == "HtmlEncode" and "HttpUtility" in callee:
                return "HttpUtility.HtmlEncode"
            if bare == "TryParse" and receiver is not None:
                recv_txt = _node_text(receiver).strip()
                if recv_txt in {"int", "Int32", "System.Int32"}:
                    return "int.TryParse"
                if recv_txt in {"Guid", "System.Guid"}:
                    return "Guid.TryParse"
        return None

    def _iter_identifiers(self, node: Node) -> list[str]:
        out: list[str] = []
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type in _COMMENT_TYPES:
                continue
            if cur.type == "pair_pattern":
                val = cur.child_by_field_name("value")
                if val is not None:
                    stack.append(val)
                continue
            if cur.type in {
                "identifier",
                "simple_identifier",
                "variable_name",
                "shorthand_property_identifier_pattern",
            }:
                out.append(_node_text(cur).strip())
            else:
                stack.extend(cur.named_children)
        return out

    def _has_early_exit(self, block: Node | None) -> bool:
        if block is None:
            return False
        stack = [block]
        while stack:
            cur = stack.pop()
            if cur.type in _EARLY_EXIT_TYPES:
                return True
            if cur.type == "call_expression":
                if re.search(r"\b(?:abort|exit|panic!|Err)\s*\(", _node_text(cur)):
                    return True
            if cur.type not in _IF_NODE_TYPES:
                stack.extend(cur.named_children)
        return False

    def _is_negative_guard(self, cond_text: str) -> bool:
        norm = cond_text.strip()
        while norm.startswith("(") and norm.endswith(")"):
            norm = norm[1:-1].strip()
        return bool(
            re.search(
                r"(?:^\s*(?:not\b|!)|\bnot\s+in\b|!=|>=|>|==\s*(?:NULL|null|None))",
                norm,
            )
        )

    def _check_guard_condition(
        self, cond_text: str, cond_node: Node | None
    ) -> tuple[list[str], list[str], set[str]]:
        strong_labels: list[str] = []
        weak_labels: list[str] = []
        checked_vars: set[str] = set()
        semantic = assess_sanitizer(cond_text, lang=self.lang)
        if semantic.classification == "weak_bypassable":
            weak_labels.append(f"weak_bypassable:{semantic.matched_pattern}")
        else:
            if _PATH_CONTAINMENT_COND_RE.search(cond_text):
                strong_labels.append("commonpath/is_relative_to")
            elif semantic.classification == "strong":
                if semantic.matched_pattern != "constant_time_compare":
                    strong_labels.append(semantic.matched_pattern)
            if _ALLOWLIST_COND_RE.search(cond_text) or (
                self.lang == "python" and re.search(r"\b(?:in|not\s+in)\s*[\(\[\{]", cond_text)
            ):
                strong_labels.append("allowlist")
            if self.lang == "python" and re.search(r"\bisinstance\s*\(", cond_text):
                strong_labels.append("isinstance")
            if self.lang in {"c", "cpp"} and _BOUNDS_CHECK_RE.search(cond_text) and re.search(r"[<>]=?", cond_text):
                strong_labels.append("bounds_check")
            if self.lang == "csharp" and _CS_TRYPARSE_RE.search(cond_text):
                strong_labels.append("Guid.TryParse" if "Guid.TryParse" in cond_text else "int.TryParse")
            if self.lang == "rust":
                if "starts_with(" in cond_text and (
                    ".canonicalize(" in cond_text
                    or (
                        cond_node is not None
                        and any(v in self.rust_canonicalized_vars for v in self._iter_identifiers(cond_node))
                    )
                ):
                    strong_labels.append("canonicalize")
                if _RUST_ARRAY_ALLOWLIST_RE.search(cond_text):
                    strong_labels.append("allowlist")
        if (strong_labels or weak_labels) and cond_node is not None:
            for ident in self._iter_identifiers(cond_node):
                if ident in self.env or (self.lang == "php" and f"${ident}" in self.env):
                    checked_vars.add(ident)
        return list(dict.fromkeys(strong_labels)), list(dict.fromkeys(weak_labels)), checked_vars

    def _apply_guard_to_vars(self, var_names: set[str], strong_labels: list[str], weak_labels: list[str]) -> None:
        for v in var_names:
            cur = self._lookup(v)
            if cur.is_empty():
                continue
            if strong_labels:
                label = strong_labels[0]
                self._add_guard(label)
                nxt = cur.with_strong(label)
                for extra in strong_labels[1:]:
                    self._add_guard(extra)
                    for p in nxt.san:
                        nxt.san[p].add(extra)
                self._assign(v, nxt)
            elif weak_labels:
                nxt = cur
                for wnote in weak_labels:
                    nxt = nxt.with_weak(wnote)
                self._assign(v, nxt)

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
        if not is_prepared and bare in {"execute", "executeQuery"} and receiver is not None and receiver.type in _CALL_NODE_TYPES:
            rcallee, _, rargs, _ = _call_target_and_args(receiver, self.lang)
            rbare = rcallee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
            if rbare in {"prepare", "prepareStatement"} and rargs and self._eval_expr(rargs[0]).is_empty():
                is_prepared = True
        if is_prepared:
            combined = _FlowValue()
            for a in extra_args:
                combined = combined.merge(self._eval_expr(a))
            if not combined.is_empty():
                self._record_sink(abs_line, "sql_exec", callee or bare, combined, forced_sanitizer="parameterized_sql")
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
                self._record_sink(abs_line, "sql_exec", callee or bare, combined, forced_sanitizer="parameterized_sql")
            else:
                self._add_guard("parameterized_sql")
            return _FlowValue()
        sql_flow = self._eval_expr(sql_arg)
        if not sql_flow.is_empty():
            self._record_sink(abs_line, "sql_exec", callee or bare, sql_flow)
        return sql_flow

    def _record_callee_arg(
        self,
        abs_line: int,
        target_id: str,
        dst_idx: int,
        arg_flow: _FlowValue,
        *,
        dst_field: str = "",
        excluded_fields: frozenset[str] = frozenset(),
    ) -> None:
        active_closures = self._active_closures()

        def _push_field_edge(
            p: int,
            sf: str,
            notes: set[str],
            *,
            is_san: bool,
        ) -> None:
            san_key = tuple(sorted(notes)) if is_san else ()
            fkey = (p, sf, target_id, dst_idx, dst_field, is_san, san_key)
            disp = arg_flow.display_path or (
                join_access_path(self.param_names[p], sf)
                if 0 <= p < len(self.param_names) and sf
                else None
            )
            if fkey not in self._field_edge_seen:
                self._field_edge_seen.add(fkey)
                self.field_callee_edges.append(
                    _FieldEdge(
                        src_idx=p,
                        src_field=sf,
                        dst_id=target_id,
                        dst_idx=dst_idx,
                        dst_field=dst_field,
                        display_path=disp,
                        excluded_fields=excluded_fields,
                        closure_hops=active_closures,
                        sanitized=is_san,
                        sanitizer_notes=san_key,
                        call_line=abs_line,
                    )
                )
            if notes:
                if is_san:
                    self.field_edge_sanitizers[fkey].update(notes)
                else:
                    self.field_edge_weak_notes[fkey].update(notes)

            if p == _IMPLICIT_SOURCE:
                pair = (target_id, dst_idx)
                if pair not in self.source_to_callee_args:
                    self.source_to_callee_args.append(pair)
                if is_san and notes:
                    self.edge_sanitizers[(_IMPLICIT_SOURCE, target_id, dst_idx)].update(notes)
            else:
                key = (p, target_id, dst_idx)
                if key not in self._callee_edge_seen:
                    self._callee_edge_seen.add(key)
                    self.param_to_callee_args.append(key)
                self.edge_lines.setdefault(key, abs_line)
                if notes:
                    if is_san:
                        self.edge_sanitizers[key].update(notes)
                        self.sanitized_params.add(p)
                    else:
                        self.edge_weak_notes[key].update(notes)

        base = arg_flow.flattened()
        for (p, sf), wnotes in sorted(base.raw_fields.items()):
            _push_field_edge(p, sf, wnotes, is_san=False)
        for (p, sf), labels in sorted(base.san_fields.items()):
            if not labels:
                continue
            _push_field_edge(p, sf, labels, is_san=True)

    def _lookup_sink_spec(self, callee: str, bare: str, receiver: Node | None) -> tuple[str, tuple[int, ...] | None] | None:
        spec: tuple[str, tuple[int, ...] | None] | None = None
        if self.lang == "python":
            spec = _PY_SINKS.get(callee) or _PY_SINKS.get(bare)
        elif self.lang in {"javascript", "typescript"}:
            spec = _JS_SINKS.get(callee) or _JS_SINKS.get(bare)
            if spec and bare in {"exec", "execSync"} and receiver is not None:
                recv_low = _node_text(receiver).lower()
                if "re" in recv_low or "regex" in recv_low:
                    spec = None
        elif self.lang in {"java", "kotlin"}:
            spec = _JVM_SINKS.get(callee) or _EXTRA_JVM_SINKS.get(callee) or _JVM_SINKS.get(bare)
            if spec is None and bare == "exec" and "Runtime" in callee:
                spec = ("cmd_exec", (0,))
            elif spec is None and bare == "lookup" and receiver is not None:
                if any(tok in _node_text(receiver).lower() for tok in ("context", "jndi", "ctx")):
                    spec = ("jndi", (0,))
            elif spec is None and bare == "evaluate" and receiver is not None:
                if any(tok in _node_text(receiver).lower() for tok in ("groovy", "engine", "velocity", "mvel", "spel", "shell")):
                    spec = ("code_eval", (0,))
            elif spec is None and bare == "eval" and receiver is not None:
                if any(tok in _node_text(receiver).lower() for tok in ("engine", "mvel", "script")):
                    spec = ("code_eval", (0,))
            elif bare == "load" and receiver is not None and "yaml" in _node_text(receiver).lower():
                if "SafeConstructor" in self.safe_context_markers:
                    self._add_guard("SafeConstructor")
                    return None
                spec = ("deser", (0,))
        elif self.lang == "go":
            spec = _GO_SINKS.get(callee) or _EXTRA_GO_SINKS.get(callee)
        elif self.lang == "php":
            spec = _PHP_SINKS.get(callee) or _PHP_SINKS.get(bare)
        elif self.lang == "csharp":
            spec = _CSHARP_SINKS.get(callee) or _EXTRA_CSHARP_SINKS.get(callee) or _CSHARP_SINKS.get(bare)
            if spec is not None and bare == "GetAsync" and receiver is not None:
                recv_key = _normalize_var_key(receiver, self.lang)
                recv_low = _node_text(receiver).lower()
                if not ((recv_key and recv_key in self.http_client_vars) or "http" in recv_low or "client" in recv_low):
                    spec = None
        elif self.lang == "rust":
            spec = _RUST_SINKS.get(callee)
            if spec is None and bare == "open" and "File::" in callee:
                spec = ("path_io", (0,))
            elif spec is None and bare == "get" and receiver is not None:
                recv_key = _normalize_var_key(receiver, "rust")
                recv_low = _node_text(receiver).lower()
                if (recv_key and recv_key in self.http_client_vars) or "reqwest" in recv_low or "http_client" in recv_low or recv_low == "client":
                    spec = ("ssrf", (0,))
        return spec

    def _eval_call(self, node: Node) -> _FlowValue:
        callee, receiver, args, kw_args = _call_target_and_args(node, self.lang)
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        abs_line = self._abs_line(node)

        # Rust specialized constructs
        if self.lang == "rust":
            if bare in {"execute", "load", "fetch_all", "fetch_one", "fetch_optional", "fetch"} and receiver is not None and receiver.type == "call_expression":
                has_bind, query_node = _extract_rust_sqlx_chain(receiver)
                if query_node is not None:
                    q_callee, _, q_args, _ = _call_target_and_args(query_node, "rust")
                    q_flow = self._eval_expr(q_args[0]) if q_args else _FlowValue()
                    if not q_flow.is_empty():
                        self._record_sink(self._abs_line(query_node), "sql_exec", q_callee or "sqlx::query", q_flow)
                    elif has_bind:
                        bound = self._eval_rust_bind_args(receiver)
                        if not bound.is_empty():
                            self._record_sink(self._abs_line(query_node), "sql_exec", q_callee or "sqlx::query", bound, forced_sanitizer="parameterized_sql")
                        else:
                            self._add_guard("parameterized_sql")
                    return _FlowValue()
            has_bind, query_node = _extract_rust_sqlx_chain(node)
            if query_node is not None:
                q_callee, _, q_args, _ = _call_target_and_args(query_node, "rust")
                q_flow = self._eval_expr(q_args[0]) if q_args else _FlowValue()
                if not q_flow.is_empty():
                    self._record_sink(self._abs_line(query_node), "sql_exec", q_callee or "sqlx::query", q_flow)
                elif has_bind:
                    bound = self._eval_rust_bind_args(node)
                    if not bound.is_empty():
                        self._record_sink(self._abs_line(query_node), "sql_exec", q_callee or "sqlx::query", bound, forced_sanitizer="parameterized_sql")
                    else:
                        self._add_guard("parameterized_sql")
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
                if cmd_bin == "__dynamic__" or cmd_bin in _SHELL_BINS:
                    if not arg_flow.is_empty() and (cmd_bin == "__dynamic__" or has_dash_c):
                        self._record_sink(abs_line, "cmd_exec", "Command::new", arg_flow)
                    return arg_flow
                if not arg_flow.is_empty():
                    self._record_sink(abs_line, "cmd_exec", "Command::new", arg_flow, forced_sanitizer="constant_argv")
                else:
                    self._add_guard("constant_argv")
                return _FlowValue()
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
                    if var_bin == "__dynamic__" or var_bin in _SHELL_BINS:
                        if not arg_flow.is_empty() and (var_bin == "__dynamic__" or var_dash_c):
                            self._record_sink(abs_line, "cmd_exec", "Command::new", arg_flow)
                        return arg_flow
                    if not arg_flow.is_empty():
                        self._record_sink(abs_line, "cmd_exec", "Command::new", arg_flow, forced_sanitizer="constant_argv")
                    else:
                        self._add_guard("constant_argv")
                    return _FlowValue()

        # Sanitizer call handling
        san_label = self._match_sanitizer(callee, receiver)
        if san_label is not None:
            call_text = _node_text(node)
            arg_flow = _FlowValue()
            for a in args:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            if receiver is not None and self.lang in {"javascript", "typescript", "java", "kotlin", "csharp"}:
                if san_label in {"zod", "validator", "path_normalize"}:
                    arg_flow = arg_flow.merge(self._eval_expr(receiver))
            if san_label in _NON_CONTAINING_PATH_SAN_LABELS:
                return arg_flow
            eval_res = assess_sanitizer(call_text, lang=self.lang)
            if eval_res.classification == "weak_bypassable":
                return arg_flow.with_weak(f"weak_bypassable:{eval_res.matched_pattern}")
            self._add_guard(san_label)
            if self.lang == "csharp" and san_label in {"int.TryParse", "Guid.TryParse"} and len(args) >= 2:
                out_name = args[1].child_by_field_name("name") if args[1].type == "declaration_expression" else args[1]
                if out_name is not None:
                    self._assign(_normalize_var_key(out_name, self.lang), arg_flow.with_strong(san_label))
            return arg_flow.with_strong(san_label)
        elif bare in _WEAK_TRANSFORM_CALL_NAMES:
            call_text = _node_text(node)
            eval_res = assess_sanitizer(call_text, lang=self.lang)
            arg_flow = self._eval_expr(receiver) if receiver is not None else _FlowValue()
            for a in args:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            if eval_res.classification == "weak_bypassable":
                return arg_flow.with_weak(f"weak_bypassable:{eval_res.matched_pattern}")
            return arg_flow

        # Prepared statements
        if bare in {"prepareStatement", "prepare"} and args:
            sql_flow = self._eval_expr(args[0])
            if not sql_flow.is_empty():
                self._record_sink(abs_line, "sql_exec", callee, sql_flow)
            else:
                self._add_guard("parameterized_sql")
            return _FlowValue()

        # C / C++ specialized handling
        if self.lang in {"c", "cpp"}:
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
                sink_kind = "cmd_exec" if bare in {"system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve"} else "unsafe_mem"
                chosen = args if arg_idxs is None else [args[i] for i in arg_idxs if i < len(args)]
                combined = _FlowValue()
                for a in chosen:
                    combined = combined.merge(self._eval_expr(a))
                if not combined.is_empty():
                    if bare in {"strcpy", "strcat", "memcpy", "memmove", "sprintf", "vsprintf"} and args:
                        self._assign(_normalize_var_key(args[0], self.lang), combined)
                    self._record_sink(abs_line, sink_kind, bare, combined)
                return combined

        # Python subprocess / yaml.load
        if self.lang == "python":
            if callee.startswith("subprocess.") and bare in {"Popen", "run", "call", "check_output", "check_call"}:
                shell_kw = kw_args.get("shell")
                shell_txt = _node_text(shell_kw).strip() if shell_kw is not None else ""
                arg_flow = self._eval_expr(args[0]) if args else _FlowValue()
                if shell_txt == "False":
                    if not arg_flow.is_empty():
                        self._record_sink(abs_line, "cmd_exec", callee, arg_flow, forced_sanitizer="shell=False")
                    else:
                        self._add_guard("shell=False")
                    return _FlowValue()
                if args and (shell_txt == "True" or args[0].type != "list"):
                    if not arg_flow.is_empty():
                        self._record_sink(abs_line, "cmd_exec", callee, arg_flow)
                    return arg_flow
                return _FlowValue()
            if callee == "yaml.load" and kw_args.get("Loader") and "SafeLoader" in _node_text(kw_args["Loader"]):
                arg_flow = self._eval_expr(args[0]) if args else _FlowValue()
                if not arg_flow.is_empty():
                    self._record_sink(abs_line, "deser", callee, arg_flow, forced_sanitizer="SafeLoader")
                else:
                    self._add_guard("SafeLoader")
                return _FlowValue()

        # Go exec.Command / exec.CommandContext
        if self.lang == "go" and callee in {"exec.Command", "exec.CommandContext"} and args:
            offset = 1 if callee == "exec.CommandContext" else 0
            if len(args) > offset:
                cmd0 = _string_literal_value(args[offset], "go")
                if cmd0 in _SHELL_BINS and len(args) >= offset + 3 and _string_literal_value(args[offset + 1], "go") == "-c":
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
                    self._record_sink(abs_line, "cmd_exec", callee, arg_flow, forced_sanitizer="constant_argv")
                else:
                    self._add_guard("constant_argv")
                return _FlowValue()

        # Node child_process spawn / execFile
        if self.lang in {"javascript", "typescript"} and bare in {"spawn", "spawnSync", "execFile", "execFileSync"} and args:
            cmd0 = _string_literal_value(args[0], self.lang)
            opts_text = _node_text(args[2]) if len(args) >= 3 else ""
            shell_true = bool(re.search(r"\bshell\s*:\s*true\b", opts_text))
            arg_flow = _FlowValue()
            for a in args[:2]:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            if cmd0 is not None and cmd0 not in _SHELL_BINS and not shell_true:
                if not arg_flow.is_empty():
                    self._record_sink(abs_line, "cmd_exec", callee or bare, arg_flow, forced_sanitizer="constant_argv")
                else:
                    self._add_guard("constant_argv")
                return _FlowValue()
            if not arg_flow.is_empty():
                self._record_sink(abs_line, "cmd_exec", callee or bare, arg_flow)
            return arg_flow

        # Java / Kotlin safe markers & PreparedStatement set*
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
            if bare in {"parseExpression", "getValue"} and "SimpleEvaluationContext" in self.safe_context_markers:
                self._add_guard("SimpleEvaluationContext")
                return _FlowValue()
            if bare in {"setString", "setInt", "setLong", "setObject"}:
                arg_flow = _FlowValue()
                for a in args[1:]:
                    arg_flow = arg_flow.merge(self._eval_expr(a))
                if not arg_flow.is_empty():
                    self._record_sink(abs_line, "sql_exec", callee or bare, arg_flow, forced_sanitizer="parameterized_sql")
                else:
                    self._add_guard("parameterized_sql")
                return _FlowValue()

        # PHP specialized handling
        if self.lang == "php":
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
                    self._record_sink(abs_line, "sql_exec", callee or bare, arg_flow, forced_sanitizer="parameterized_sql")
                return _FlowValue()
            if bare == "curl_setopt" and len(args) >= 3 and "CURLOPT_URL" in _node_text(args[1]):
                ch_key = _normalize_var_key(args[0], "php")
                url_flow = self._eval_expr(args[2])
                if ch_key and not url_flow.is_empty():
                    self._assign(ch_key, self._lookup(ch_key).merge(url_flow))
                return url_flow
            if bare == "unserialize" and len(args) >= 2 and re.search(r"allowed_classes['\"]?\s*=>\s*false", _node_text(args[1]), re.I):
                arg_flow = self._eval_expr(args[0])
                if not arg_flow.is_empty():
                    self._record_sink(abs_line, "deser", callee or bare, arg_flow, forced_sanitizer="allowed_classes=false")
                else:
                    self._add_guard("allowed_classes=false")
                return _FlowValue()
            if receiver is None and bare == "input":
                return _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=callee or bare)
            if receiver is not None and bare in _PHP_REQUEST_METHODS:
                recv_key = _normalize_var_key(receiver, "php")
                recv_low = (recv_key or _node_text(receiver)).strip().lower()
                if recv_key in self.php_request_vars or recv_low in {"$request", "$req", "request", "req"}:
                    existing = self._lookup(recv_key) if recv_key else _FlowValue()
                    return (
                        existing
                        if not existing.is_empty()
                        else _FlowValue.from_origin(_IMPLICIT_SOURCE, "", display_path=callee or bare)
                    )
            if bare in _PHP_SQL_METHODS and ("DB::" in callee or "Db::" in callee or bare in {"whereRaw", "selectRaw", "orderByRaw", "havingRaw"}):
                return self._eval_sql_call(abs_line, callee or bare, receiver, args)

        # Mutation helpers (StringBuilder.append / String::push_str)
        if (bare in {"append", "push_str", "WriteString"} or (self.lang == "csharp" and bare in {"Append", "AppendLine", "AppendFormat"})) and receiver is not None and args:
            recv_key = _normalize_var_key(receiver, self.lang)
            arg_flow = _FlowValue()
            for a in args:
                arg_flow = arg_flow.merge(self._eval_expr(a))
            if recv_key and not arg_flow.is_empty():
                merged = self._lookup(recv_key).merge(arg_flow)
                self._assign(recv_key, merged)
                return merged
            return self._eval_expr(receiver).merge(arg_flow)

        # SQL execution calls
        if bare in _SQL_METHOD_NAMES or callee in {"mysqli_query", "mysql_query"}:
            return self._eval_sql_call(abs_line, callee or bare, receiver, args)

        # Direct language sink tables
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

        # Local closure variable invocation (e.g. f = lambda x: os.system(x); f(cmd))
        # or inline IIFE (e.g. func(c string) { run(c) }(cmd)).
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

        # Callback/Promise/async combinators: .then(cb), .map(cb), .forEach(cb), .and_then(cb), etc.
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

        # Inter-procedural call edges (matched to supergraph.out_edges)
        pos_entries = [self._eval_arg_entries(a) for a in args]
        pos_flows = [
            _merge_entry_flows(entries) for entries in pos_entries
        ]
        # Walk any inline closure argument passed to async/thread spawners (e.g. runAsync, spawn, setTimeout).
        for a in args:
            cspec = self._extract_closure_spec(a)
            if cspec is not None and a.id not in self._visited_closure_nodes:
                self._visited_closure_nodes.add(a.id)
                ckind, cparams, cbody = cspec
                self._invoke_closure(ckind, a, cparams, cbody, [])
        kw_flows = {k: self._eval_expr(v) for k, v in kw_args.items()}
        recv_flow = (
            self._eval_expr(receiver)
            if receiver is not None and node.type not in {"object_creation_expression", "new_expression"}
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
                                _map_callee_return(cmeta, idx, dst_field, af, excluded)
                            )
                for k_idx, (kname, kf) in enumerate(kw_flows.items()):
                    if kf.is_empty():
                        continue
                    dst_idx = cparams.index(kname) if kname in cparams else (len(pos_flows) + k_idx)
                    self._record_callee_arg(abs_line, target.dst_id, dst_idx, kf)
                    if cmeta is not None:
                        ret_flow = ret_flow.merge(
                            _map_callee_return(cmeta, dst_idx, "", kf, frozenset())
                        )
                if not recv_flow.is_empty() and cmeta is None:
                    ret_flow = ret_flow.merge(recv_flow)
            if not ret_flow.is_empty() or any(t.dst_id in self.all_metas for t in targets):
                return ret_flow

        # Field-sensitive getter/key lookup (e.g. dto.get("safe"), user.getName()).
        if receiver is not None:
            ap = canonicalize_access_path(node, self.lang)
            if ap and "." in ap:
                field_hit = self._lookup_field_access(ap)
                if field_hit is not None:
                    return field_hit

        # Conservative propagation for unsummarized / stdlib helpers
        combined = recv_flow
        for af in pos_flows:
            combined = combined.merge(af)
        for kf in kw_flows.values():
            combined = combined.merge(kf)
        return combined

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

    def _eval_expr(self, node: Node | None) -> _FlowValue:
        if node is None or node.type in _COMMENT_TYPES:
            return _FlowValue()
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
                inner = node.child_by_field_name("value") or (node.named_children[-1] if node.named_children else None)
                return self._eval_expr(inner).with_strong(label)

        if self.lang == "php" and ntype in _PHP_INCLUDE_NODE_TYPES:
            combined = _FlowValue()
            for child in node.named_children:
                combined = combined.merge(self._eval_expr(child))
            if not combined.is_empty():
                self._record_sink(self._abs_line(node), "path_io", ntype.removesuffix("_expression"), combined)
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
                        cspec = self._extract_closure_spec(rnode)
                        if cspec is not None:
                            ckind, cparams, cbody = cspec
                            captured = sorted(
                                ident
                                for ident in set(self._iter_identifiers(cbody))
                                if ident in self.env and ident not in set(cparams)
                            )
                            self.local_closures[l_ap] = (
                                ckind,
                                cparams,
                                cbody,
                                self._make_closure_hop(ckind, rnode, captured),
                            )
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
            if lhs_txt.endswith((".innerHTML", ".outerHTML")) or lhs_txt in {"innerHTML", "outerHTML"}:
                rhs_flow = self._eval_expr(rhs)
                if not rhs_flow.is_empty():
                    self._record_sink(self._abs_line(lhs), "xss", lhs_txt.rsplit(".", 1)[-1], rhs_flow)
                return

        if rhs.type in {"call_expression", "method_invocation", "member_call_expression"}:
            rcallee, _, rargs, _ = _call_target_and_args(rhs, self.lang)
            rbare = rcallee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
            if rbare in {"prepare", "prepareStatement", "mysqli_prepare"} and rargs:
                sql_idx = 1 if (self.lang == "php" and rbare == "mysqli_prepare" and len(rargs) >= 2) else 0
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

        if lhs.type in {"object_pattern", "array_pattern", "tuple_pattern", "list_pattern", "pattern_list"}:
            rhs_flow = self._eval_expr(rhs)
            for name in self._iter_identifiers(lhs):
                self._assign(name, rhs_flow)
            return

        lkey = canonicalize_access_path(lhs, self.lang) or _normalize_var_key(lhs, self.lang)
        if lkey and not is_aug:
            cspec = self._extract_closure_spec(rhs)
            if cspec is not None:
                ckind, cparams, cbody = cspec
                captured = sorted(
                    ident
                    for ident in set(self._iter_identifiers(cbody))
                    if ident in self.env and ident not in set(cparams)
                )
                self.local_closures[lkey] = (
                    ckind,
                    cparams,
                    cbody,
                    self._make_closure_hop(ckind, rhs, captured),
                )
                return
            if self._assign_literal_fields(lkey, rhs):
                return
        if self.lang == "rust" and lkey:
            rhs_txt = _node_text(rhs)
            if "Client::new" in rhs_txt or "Client::builder" in rhs_txt or "reqwest::Client" in rhs_txt:
                self.http_client_vars.add(lkey)
            if ".canonicalize(" in rhs_txt:
                self.rust_canonicalized_vars.add(lkey)
            if rhs.type == "call_expression":
                cmd_bin, var_dash_c, _ = _extract_rust_command_chain(rhs)
                if cmd_bin is not None:
                    self.rust_cmd_vars[lkey] = (cmd_bin, var_dash_c)
            if ntype == "let_declaration":
                decl_type = _node_text(node.child_by_field_name("type")).strip()
                if decl_type and ".parse(" in rhs_txt and decl_type in {
                    "i8", "i16", "i32", "i64", "i128", "isize",
                    "u8", "u16", "u32", "u64", "u128", "usize",
                    "f32", "f64", "bool",
                }:
                    label = f"parse::<{decl_type}>()"
                    self._add_guard(label)
                    recv_node = rhs.child_by_field_name("function")
                    if recv_node is not None:
                        recv_obj = recv_node.child_by_field_name("value") or (recv_node.named_children[0] if recv_node.named_children else None)
                        self._assign(lkey, self._eval_expr(recv_obj).with_strong(label))
                    return

        rhs_flow = self._eval_expr(rhs)
        if is_aug and lkey:
            rhs_flow = self._lookup(lkey).merge(rhs_flow)
        self._assign(lkey, rhs_flow)

    def _walk_stmt(self, node: Node) -> None:
        if node.type in _COMMENT_TYPES:
            return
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
            cond_txt = _node_text(cond)
            strong_labels, weak_labels, checked_vars = self._check_guard_condition(cond_txt, cond)
            is_neg = self._is_negative_guard(cond_txt)
            if (strong_labels or weak_labels) and checked_vars:
                if is_neg and self._has_early_exit(conseq):
                    saved = self._clone_env()
                    if conseq is not None:
                        self._walk_stmt(conseq)
                    self.env = saved
                    if alt is not None:
                        self._apply_guard_to_vars(checked_vars, strong_labels, weak_labels)
                        self._walk_stmt(alt)
                        self.env = saved
                    self._apply_guard_to_vars(checked_vars, strong_labels, weak_labels)
                    return
                if not is_neg:
                    saved = self._clone_env()
                    self._apply_guard_to_vars(checked_vars, strong_labels, weak_labels)
                    if conseq is not None:
                        self._walk_stmt(conseq)
                    after_conseq = self._clone_env()
                    self.env = saved
                    if alt is not None:
                        self._walk_stmt(alt)
                        if self._has_early_exit(alt):
                            self.env = after_conseq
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
                if v_recv is not None and v_callee.rsplit(".", 1)[-1] in {"as_str", "as_ref", "to_string", "trim"}:
                    val_node = v_recv
            val_key = _normalize_var_key(val_node, "rust") if val_node else None
            body_txt = _node_text(body)
            if val_key and '"' in body_txt and re.search(r"_\s*=>\s*(?:return|panic!|Err)", body_txt):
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
        # Walk any local closure/nested def that captured outer tainted vars but wasn't called directly.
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
