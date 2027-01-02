"""Base state, field-sensitive variable environment, and AST identifier helpers."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from tree_sitter import Node

from ...interproc_dispatch import canonicalize_access_path, extract_field_literals
from ...taint_flow_multilang import _COMMENT_TYPES, _PHP_SUPERGLOBALS, _node_text
from ..models import (
    _IMPLICIT_SOURCE,
    _NON_KILLING_SAN_LABELS,
    _EdgeTarget,
    _FieldEdge,
    _FlowValue,
    _FuncMeta,
)


class _FlowWalkerState:
    """Shared state and field-sensitive environment primitives for `_FunctionFlowWalker`."""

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
        self._eval_depth: int = 0
        self._stmt_depth: int = 0

        self._targets_by_name: dict[str, list[_EdgeTarget]] = defaultdict(list)
        for t in out_targets:
            sym = symbols.get(t.dst_id)
            if sym is not None:
                self._targets_by_name[sym.name].append(t)

    def _eval_expr(self, node: Node | None) -> _FlowValue:
        raise NotImplementedError

    def _walk_stmt(self, node: Node) -> None:
        raise NotImplementedError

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
        if (
            ap
            and "." not in ap
            and arg.type in {"identifier", "simple_identifier", "variable_name"}
        ):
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

    def _merge_envs(
        self,
        a_env: dict[str, _FlowValue],
        a_clean: set[str],
        b_env: dict[str, _FlowValue],
        b_clean: set[str],
    ) -> None:
        merged = {
            k: a_env.get(k, _FlowValue()).merge(b_env.get(k, _FlowValue()))
            for k in a_env.keys() | b_env.keys()
        }
        self.env = {k: v for k, v in merged.items() if not v.is_empty()}
        self.clean_fields = a_clean & b_clean

    def _active_closures(self) -> tuple[dict[str, Any], ...]:
        return tuple(dict(h) for h in self._active_closure_stack)

    def _iter_identifiers(self, node: Node) -> list[str]:
        out: list[str] = []
        stack = [node]
        steps = 0
        while stack and steps < 4096:
            steps += 1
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
