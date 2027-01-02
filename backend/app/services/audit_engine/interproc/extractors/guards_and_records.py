"""Guard evaluation, sink/callee/sanitizer matching, and flow output recording."""

from __future__ import annotations

import re

from tree_sitter import Node

from ...interproc_dispatch import join_access_path
from ...sanitizer_semantics import assess_sanitizer
from ...taint_flow_multilang import (
    _BOUNDS_CHECK_RE,
    _CS_TRYPARSE_RE,
    _CSHARP_SINKS,
    _EARLY_EXIT_TYPES,
    _GO_SINKS,
    _IF_NODE_TYPES,
    _JS_SINKS,
    _JVM_SINKS,
    _PHP_SINKS,
    _PY_SINKS,
    _RUST_ARRAY_ALLOWLIST_RE,
    _RUST_SINKS,
    _SANITIZER_CALLS,
    _SANITIZER_METHOD_SUFFIXES,
    _node_text,
    _normalize_var_key,
)
from ...taint_multilang.models import _c_bounds_is_neg, _is_neg_guard
from ..models import (
    _ALLOWLIST_COND_RE,
    _EXTRA_CSHARP_SINKS,
    _EXTRA_GO_SINKS,
    _EXTRA_JVM_SINKS,
    _IMPLICIT_SOURCE,
    _PATH_CONTAINMENT_COND_RE,
    _SEVERITY_BY_SINK,
    _EdgeTarget,
    _FieldEdge,
    _FlowValue,
    _line_snippet,
    _sanitizer_applies_to_sink,
)
from . import _ex_attr
from .flow_state import _FlowWalkerState


class _GuardsAndRecordsBase(_FlowWalkerState):
    """Guard condition evaluation, target/sanitizer matching, and summary recording."""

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
        snippet = _ex_attr("_line_snippet", _line_snippet)(
            self.file_lines, abs_line, self.repo_root
        )
        active_closures = self._active_closures()
        san_applies_fn = _ex_attr("_sanitizer_applies_to_sink", _sanitizer_applies_to_sink)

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
            matching = sorted(lbl for lbl in labels if san_applies_fn(lbl, sink_kind))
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
        if (
            self.lang == "python"
            and bare == "escape"
            and ("html" in callee or "markupsafe" in callee)
        ):
            return "html_escape"
        if self.lang == "go" and bare == "Clean" and "filepath" in callee:
            return "filepath.Clean"
        if self.lang == "go" and bare == "Atoi" and "strconv" in callee:
            return "strconv.Atoi()"
        if self.lang == "csharp":
            if bare == "GetFileName" and "path" in callee.lower():
                return "Path.GetFileName"
            if (
                bare == "Encode"
                and receiver is not None
                and "htmlencoder" in _node_text(receiver).lower()
            ):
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

    def _has_early_exit(self, block: Node | None) -> bool:
        if block is None:
            return False
        stack = [block]
        steps = 0
        while stack and steps < 4096:
            steps += 1
            cur = stack.pop()
            if cur.type in _EARLY_EXIT_TYPES:
                return True
            if cur.type == "call_expression":
                if re.search(r"\b(?:abort|exit|panic!|Err)\s*\(", _node_text(cur)[:256]):
                    return True
            if cur.type not in _IF_NODE_TYPES:
                stack.extend(cur.named_children)
        return False

    def _is_negative_guard(self, cond_text: str) -> bool:
        return _is_neg_guard(cond_text)

    def _analyze_atomic_guard_node(
        self, node: Node
    ) -> tuple[
        list[tuple[set[str], list[str]]],
        list[tuple[set[str], list[str]]],
        list[tuple[set[str], list[str]]],
        list[tuple[set[str], list[str]]],
    ]:
        if node.end_byte - node.start_byte > 4096:
            return [], [], [], []
        cond_text = _node_text(node)
        strong_labels, weak_labels, checked_vars = self._check_guard_condition(cond_text, node)
        if not checked_vars:
            return [], [], [], []
        if self.lang in {"c", "cpp"} and _BOUNDS_CHECK_RE.search(cond_text):
            c_neg = _c_bounds_is_neg(node, cond_text)
            is_neg = c_neg if c_neg is not None else self._is_negative_guard(cond_text)
        else:
            is_neg = self._is_negative_guard(cond_text)
        pos_s = [(checked_vars, strong_labels)] if (strong_labels and not is_neg) else []
        neg_s = [(checked_vars, strong_labels)] if (strong_labels and is_neg) else []
        pos_w = [(checked_vars, weak_labels)] if (weak_labels and not is_neg) else []
        neg_w = [(checked_vars, weak_labels)] if (weak_labels and is_neg) else []
        return pos_s, neg_s, pos_w, neg_w

    def _analyze_guard_expr(
        self, cond_node: Node | None, depth: int = 0
    ) -> tuple[
        list[tuple[set[str], list[str]]],
        list[tuple[set[str], list[str]]],
        list[tuple[set[str], list[str]]],
        list[tuple[set[str], list[str]]],
    ]:
        if cond_node is None or depth >= 64:
            return [], [], [], []
        nt = cond_node.type
        if nt in {"parenthesized_expression", "condition_clause"} and cond_node.named_children:
            return self._analyze_guard_expr(cond_node.named_children[0], depth + 1)
        is_unary_bang = (
            nt in {"unary_expression", "prefix_unary_expression", "unary", "unary_op_expression"}
            and bool(cond_node.children)
            and _node_text(cond_node.children[0]).strip() in {"!", "not"}
        )
        if nt == "not_operator" or is_unary_bang:
            arg = (
                cond_node.child_by_field_name("argument")
                or cond_node.child_by_field_name("operand")
                or (cond_node.named_children[0] if cond_node.named_children else None)
            )
            if arg is not None:
                ps, ns, pw, nw = self._analyze_guard_expr(arg, depth + 1)
                return ns, ps, nw, pw
        if nt in {"boolean_operator", "binary_expression", "logical_expression", "binary"}:
            op_node = cond_node.child_by_field_name("operator")
            op = _node_text(op_node).strip() if op_node is not None else ""
            if op in {"and", "&&", "or", "||"}:
                ln = cond_node.child_by_field_name("left")
                rn = cond_node.child_by_field_name("right")
                if ln is not None and rn is not None:
                    lps, lns, lpw, lnw = self._analyze_guard_expr(ln, depth + 1)
                    rps, rns, rpw, rnw = self._analyze_guard_expr(rn, depth + 1)
                    if op in {"and", "&&"}:
                        return lps + rps, [], lpw + rpw, []
                    same_ps = (
                        lps
                        and rps
                        and {v for vs, _ in lps for v in vs} == {v for vs, _ in rps for v in vs}
                    )
                    return (lps + rps if same_ps else []), lns + rns, [], lnw + rnw
        return self._analyze_atomic_guard_node(cond_node)

    def _apply_guard_pairs(
        self,
        strong_pairs: list[tuple[set[str], list[str]]],
        weak_pairs: list[tuple[set[str], list[str]]],
    ) -> None:
        for var_names, labels in strong_pairs:
            self._apply_guard_to_vars(var_names, labels, [])
        for var_names, wlabels in weak_pairs:
            self._apply_guard_to_vars(var_names, [], wlabels)

    def _check_guard_condition(
        self, cond_text: str, cond_node: Node | None
    ) -> tuple[list[str], list[str], set[str]]:
        strong_labels: list[str] = []
        weak_labels: list[str] = []
        checked_vars: set[str] = set()
        semantic = _ex_attr("assess_sanitizer", assess_sanitizer)(cond_text, lang=self.lang)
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
            if (
                self.lang in {"c", "cpp"}
                and _BOUNDS_CHECK_RE.search(cond_text)
                and re.search(r"[<>]=?", cond_text)
            ):
                strong_labels.append("bounds_check")
            if self.lang == "csharp" and _CS_TRYPARSE_RE.search(cond_text):
                strong_labels.append(
                    "Guid.TryParse" if "Guid.TryParse" in cond_text else "int.TryParse"
                )
            if self.lang == "rust":
                if "starts_with(" in cond_text and (
                    ".canonicalize(" in cond_text
                    or (
                        cond_node is not None
                        and any(
                            v in self.rust_canonicalized_vars
                            for v in self._iter_identifiers(cond_node)
                        )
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

    def _apply_guard_to_vars(
        self, var_names: set[str], strong_labels: list[str], weak_labels: list[str]
    ) -> None:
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
                    for label_set in nxt.san_fields.values():
                        label_set.add(extra)
                self._assign(v, nxt)
            elif weak_labels:
                nxt = cur
                for wnote in weak_labels:
                    nxt = nxt.with_weak(wnote)
                self._assign(v, nxt)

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

    def _lookup_sink_spec(
        self, callee: str, bare: str, receiver: Node | None
    ) -> tuple[str, tuple[int, ...] | None] | None:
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
                if any(
                    tok in _node_text(receiver).lower()
                    for tok in ("groovy", "engine", "velocity", "mvel", "spel", "shell")
                ):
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
            spec = (
                _CSHARP_SINKS.get(callee)
                or _EXTRA_CSHARP_SINKS.get(callee)
                or _CSHARP_SINKS.get(bare)
            )
            if spec is not None and bare == "GetAsync" and receiver is not None:
                recv_key = _normalize_var_key(receiver, self.lang)
                recv_low = _node_text(receiver).lower()
                if not (
                    (recv_key and recv_key in self.http_client_vars)
                    or "http" in recv_low
                    or "client" in recv_low
                ):
                    spec = None
        elif self.lang == "rust":
            spec = _RUST_SINKS.get(callee)
            if spec is None and bare == "open" and "File::" in callee:
                spec = ("path_io", (0,))
            elif spec is None and bare == "get" and receiver is not None:
                recv_key = _normalize_var_key(receiver, "rust")
                recv_low = _node_text(receiver).lower()
                if (
                    (recv_key and recv_key in self.http_client_vars)
                    or "reqwest" in recv_low
                    or "http_client" in recv_low
                    or recv_low == "client"
                ):
                    spec = ("ssrf", (0,))
        return spec
