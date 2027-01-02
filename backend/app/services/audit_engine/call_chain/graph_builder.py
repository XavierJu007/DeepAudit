"""CallSupergraph core storage, CodeIndex loader, and mixin assembly."""

from __future__ import annotations

import posixpath
from collections import defaultdict
from pathlib import Path
from typing import Any

from ..intelligence._detection import TEST_PATH
from ..intelligence._resolution import family
from . import _cc_attr
from .bridge_resolver import _BridgeResolverMixin
from .models import (
    _GO_RECV_RE,
    GENERIC_UTILITY_NAMES,
    EdgeKind,
    SupergraphEdge,
    _normalize_rel,
    _SymbolNode,
)
from .path_finder import _PathFinderMixin


class CallSupergraph(_BridgeResolverMixin, _PathFinderMixin):
    """In-memory multi-hop call supergraph built from a read-only CodeIndex snapshot."""

    def __init__(self, repo_root: Path):
        self.repo_root = repo_root
        self.symbols: dict[str, _SymbolNode] = {}
        self.by_file: dict[str, list[str]] = defaultdict(list)
        self.by_name: dict[str, list[str]] = defaultdict(list)
        self.classes_by_name: dict[str, list[str]] = defaultdict(list)
        self.methods_by_class: dict[str, dict[str, list[str]]] = defaultdict(
            lambda: defaultdict(list)
        )
        self.class_impls: dict[str, list[str]] = defaultdict(list)
        self.imports_by_file: dict[
            str, list[tuple[str | None, str | None, str | None, str | None]]
        ] = defaultdict(list)
        self.out_edges: dict[str, list[SupergraphEdge]] = defaultdict(list)
        self.in_edges: dict[str, list[SupergraphEdge]] = defaultdict(list)
        self._edge_keys: set[tuple[str, str, str]] = set()
        self._file_lines: dict[str, list[str]] = {}
        self._di_field_types: dict[tuple[str, str], list[str]] = defaultdict(list)
        self._route_middleware: dict[str, list[str]] = defaultdict(list)
        self._bridge_guards: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self._bridge_metadata: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self._max_impls_per_interface: int = 8
        self._c_fnptr_targets: dict[str, list[str]] = defaultdict(list)
        self._c_fnptr_var_targets: dict[tuple[str, str], list[str]] = defaultdict(list)
        self._cs_namespaces: dict[str, str] = {}

    @property
    def entrypoints(self) -> list[str]:
        return [sid for sid, sym in self.symbols.items() if sym.is_entrypoint]

    def add_bridge_edge(
        self,
        src_id: str,
        dst_id: str,
        edge_kind: EdgeKind,
        line: int,
        *,
        confidence: float = 0.85,
        detail: str = "",
        evidence: str = "",
        approximate: bool = False,
        upgrade_direct: bool = False,
        record_middleware: bool | None = None,
    ) -> bool:
        if src_id == dst_id or src_id not in self.symbols or dst_id not in self.symbols:
            return False
        if detail and evidence and evidence not in detail:
            text = f"{detail} ({evidence})"
        else:
            text = detail or evidence
        if approximate and "approximate" not in text.lower():
            text = f"{text} [approximate]" if text else "approximate"
        if upgrade_direct:
            added = self._upgrade_or_add_edge(
                src_id,
                dst_id,
                edge_kind,
                line,
                confidence=confidence,
                detail=text,
            )
        else:
            added = self._add_edge(
                SupergraphEdge(
                    src_id=src_id,
                    dst_id=dst_id,
                    edge_kind=edge_kind,
                    line=line,
                    confidence=confidence,
                    detail=text,
                )
            )
        should_record_mw = (
            (edge_kind == "middleware") if record_middleware is None else record_middleware
        )
        if should_record_mw and dst_id not in self._route_middleware[src_id]:
            self._route_middleware[src_id].append(dst_id)
        return added

    def add_bridge_guard(
        self,
        symbol_id: str,
        *,
        kind: str,
        file_path: str,
        line: int,
        symbol: str = "",
        detail: str = "",
    ) -> None:
        if symbol_id not in self.symbols:
            return
        sym = self.symbols[symbol_id]
        entry = {
            "file_path": file_path or sym.file_path,
            "line": int(line or sym.line_start),
            "symbol": symbol or sym.qualified_name,
            "kind": kind,
            "detail": detail[:160],
        }
        existing = self._bridge_guards[symbol_id]
        if not any(
            g["kind"] == entry["kind"]
            and g["line"] == entry["line"]
            and g["detail"] == entry["detail"]
            for g in existing
        ):
            existing.append(entry)

    def _add_edge(self, edge: SupergraphEdge) -> bool:
        if edge.src_id == edge.dst_id:
            return False
        if edge.src_id not in self.symbols or edge.dst_id not in self.symbols:
            return False
        key = (edge.src_id, edge.dst_id, edge.edge_kind)
        if key in self._edge_keys:
            return False
        self._edge_keys.add(key)
        self.out_edges[edge.src_id].append(edge)
        self.in_edges[edge.dst_id].append(edge)
        return True

    def _upgrade_or_add_edge(
        self,
        src_id: str,
        dst_id: str,
        edge_kind: EdgeKind,
        line: int,
        confidence: float = 0.88,
        detail: str = "",
    ) -> bool:
        if src_id == dst_id or src_id not in self.symbols or dst_id not in self.symbols:
            return False
        upgraded = False
        for edge in self.out_edges.get(src_id, ()):
            if edge.dst_id == dst_id and edge.edge_kind == "direct":
                edge.edge_kind = edge_kind
                if detail:
                    edge.detail = detail
                edge.confidence = max(edge.confidence, confidence)
                upgraded = True
        if upgraded:
            for edge in self.in_edges.get(dst_id, ()):
                if edge.src_id == src_id and edge.edge_kind == "direct":
                    edge.edge_kind = edge_kind
                    if detail:
                        edge.detail = detail
                    edge.confidence = max(edge.confidence, confidence)
            self._edge_keys.add((src_id, dst_id, edge_kind))
            return True
        return self._add_edge(
            SupergraphEdge(
                src_id=src_id,
                dst_id=dst_id,
                edge_kind=edge_kind,
                line=line,
                confidence=confidence,
                detail=detail,
            )
        )

    def _read_lines(self, rel_path: str) -> list[str]:
        if rel_path in self._file_lines:
            return self._file_lines[rel_path]
        target = self.repo_root / rel_path
        lines: list[str] = []
        try:
            resolved = target.resolve(strict=False)
            if resolved.is_relative_to(self.repo_root) and resolved.is_file():
                text = resolved.read_text(encoding="utf-8", errors="replace")
                lines = text.splitlines()
        except OSError:
            lines = []
        self._file_lines[rel_path] = lines
        return lines

    def _symbol_source(
        self, node: _SymbolNode, *, max_lines: int | None = None
    ) -> tuple[str, int, int]:
        lines = self._read_lines(node.file_path)
        if not lines:
            return "", node.line_start, node.line_end
        start = max(1, node.line_start)
        end = min(len(lines), max(start, node.line_end))
        if max_lines is not None and end - start + 1 > max_lines:
            end = start + max_lines - 1
        numbered = "\n".join(f"{ln}: {lines[ln - 1]}" for ln in range(start, end + 1))
        return numbered, start, end

    def _enclosing_symbol(self, file_path: str, line: int) -> _SymbolNode | None:
        norm = _normalize_rel(file_path)
        best: _SymbolNode | None = None
        for sid in self.by_file.get(norm, ()):
            sym = self.symbols[sid]
            if sym.kind in {"class", "interface", "struct", "module"}:
                continue
            if sym.line_start <= line <= sym.line_end:
                if best is None or (sym.line_end - sym.line_start) <= (
                    best.line_end - best.line_start
                ):
                    best = sym
        if best is not None:
            return best
        for sid in self.by_file.get(norm, ()):
            sym = self.symbols[sid]
            if sym.line_start <= line <= sym.line_end:
                if best is None or (sym.line_end - sym.line_start) <= (
                    best.line_end - best.line_start
                ):
                    best = sym
        return best

    @classmethod
    def from_code_index(
        cls,
        code_index: Any,
        *,
        max_impls_per_interface: int = 8,
        max_files: int = 1500,
    ) -> CallSupergraph:
        _test_path_re = _cc_attr('TEST_PATH', TEST_PATH)
        _generic_names = _cc_attr('GENERIC_UTILITY_NAMES', GENERIC_UTILITY_NAMES)
        _edge_cls = _cc_attr('SupergraphEdge', SupergraphEdge)
        _norm_rel_fn = _cc_attr('_normalize_rel', _normalize_rel)
        import json

        graph = cls(Path(code_index.repo_root).resolve(strict=False))
        db = code_index._db
        own_txn = not db.in_transaction
        if own_txn:
            db.execute("BEGIN")
        try:
            file_rows = db.execute(
                """
                SELECT file_path, language, is_test FROM files
                WHERE language IS NOT NULL
                ORDER BY is_test ASC, risk_score DESC, file_path ASC
                LIMIT ?
                """,
                (max(1, max_files),),
            ).fetchall()
            file_lang: dict[str, str] = {}
            for row in file_rows:
                rel = _norm_rel_fn(row["file_path"])
                if not rel or row["is_test"] or _test_path_re.search(rel):
                    continue
                file_lang[rel] = str(row["language"])
            if not file_lang:
                return graph

            # Load symbols for admitted files.
            for row in db.execute(
                """
                SELECT symbol_id, file_path, name, qualified_name, kind, parent_name,
                       signature, line_start, line_end, decorators, family,
                       is_declaration, is_entrypoint
                FROM symbols
                ORDER BY file_path, line_start
                """
            ):
                rel = _norm_rel_fn(row["file_path"])
                if rel not in file_lang:
                    continue
                try:
                    decorators = json.loads(row["decorators"] or "[]")
                except ValueError:
                    decorators = []
                node = _SymbolNode(
                    symbol_id=str(row["symbol_id"]),
                    file_path=rel,
                    name=str(row["name"]),
                    qualified_name=str(row["qualified_name"]),
                    kind=str(row["kind"]),
                    parent_name=str(row["parent_name"]) if row["parent_name"] else None,
                    signature=str(row["signature"] or ""),
                    line_start=int(row["line_start"] or 1),
                    line_end=int(row["line_end"] or row["line_start"] or 1),
                    decorators=decorators if isinstance(decorators, list) else [],
                    language=file_lang[rel],
                    family=str(row["family"] or family(file_lang[rel])),
                    is_declaration=bool(row["is_declaration"]),
                    is_entrypoint=bool(row["is_entrypoint"]),
                )
                graph.symbols[node.symbol_id] = node
                graph.by_file[rel].append(node.symbol_id)
                graph.by_name[node.name].append(node.symbol_id)
                if node.kind in {"class", "interface", "struct"}:
                    graph.classes_by_name[node.name].append(node.symbol_id)

            # Load imports before method association so cross-file impl/receiver resolution can use them.
            for row in db.execute(
                """
                SELECT file_path, imported_module, imported_name, alias, resolved_file_path
                FROM imports
                """
            ):
                rel = _norm_rel_fn(row["file_path"])
                if rel in file_lang:
                    resolved = (
                        _norm_rel_fn(row["resolved_file_path"])
                        if row["resolved_file_path"]
                        else None
                    )
                    graph.imports_by_file[rel].append(
                        (
                            row["imported_module"],
                            row["imported_name"],
                            row["alias"],
                            resolved,
                        )
                    )

            # Associate methods with owning classes/interfaces/structs (including cross-file Go/Rust).
            for _rel, sids in graph.by_file.items():
                local_classes: dict[str, str] = {}
                for sid in sids:
                    sym = graph.symbols[sid]
                    if sym.kind in {"class", "interface", "struct"}:
                        local_classes[sym.name] = sid
                imported_files = {
                    res for _, _, _, res in graph.imports_by_file.get(_rel, ()) if res
                }
                rel_dir = posixpath.dirname(_rel)
                for sid in sids:
                    sym = graph.symbols[sid]
                    if sym.kind not in {"method", "function"}:
                        continue
                    owner_name = sym.parent_name
                    if not owner_name and sym.language == "go":
                        if m := _GO_RECV_RE.search(sym.signature):
                            owner_name = m.group(1)
                    if not owner_name:
                        continue
                    if owner_name in local_classes:
                        graph.methods_by_class[local_classes[owner_name]][sym.name].append(sid)
                        continue
                    lang_cands = [
                        cid
                        for cid in graph.classes_by_name.get(owner_name, ())
                        if graph.symbols[cid].language == sym.language
                    ] or [
                        cid
                        for cid in graph.classes_by_name.get(owner_name, ())
                        if graph.symbols[cid].family == sym.family
                    ]
                    if not lang_cands:
                        continue
                    same_dir = [
                        cid
                        for cid in lang_cands
                        if posixpath.dirname(graph.symbols[cid].file_path) == rel_dir
                    ]
                    imported = [
                        cid
                        for cid in lang_cands
                        if graph.symbols[cid].file_path in imported_files
                    ]
                    chosen = same_dir or imported or (lang_cands if sym.language != "go" else [])
                    for cid in chosen[:4]:
                        graph.methods_by_class[cid][sym.name].append(sid)

            # Load call edges (direct + unresolved list for DI / ambiguous augmentation).
            unresolved_edges: list[tuple[str, str, str, str | None, int]] = []
            resolved_qualified_edges: list[tuple[str, str, str, str, int]] = []
            for row in db.execute(
                """
                SELECT caller_symbol_id, caller_file, callee_name, callee_qualifier,
                       resolved_callee_id, resolved_callee_file, line, confidence
                FROM call_edges
                """
            ):
                caller_id = str(row["caller_symbol_id"])
                caller_file = _norm_rel_fn(row["caller_file"])
                if caller_id not in graph.symbols or caller_file not in file_lang:
                    continue
                callee_name = str(row["callee_name"] or "")
                if not callee_name or callee_name in _generic_names:
                    continue
                qualifier = str(row["callee_qualifier"]) if row["callee_qualifier"] else None
                line = int(row["line"] or 1)
                resolved_id = str(row["resolved_callee_id"]) if row["resolved_callee_id"] else None
                if resolved_id and resolved_id in graph.symbols:
                    if resolved_id == caller_id and qualifier and qualifier not in {
                        "self",
                        "this",
                        "super",
                    }:
                        unresolved_edges.append(
                            (caller_id, caller_file, callee_name, qualifier, line)
                        )
                        continue
                    graph._add_edge(
                        _edge_cls(
                            src_id=caller_id,
                            dst_id=resolved_id,
                            edge_kind="direct",
                            line=line,
                            confidence=float(row["confidence"] or 0.9),
                        )
                    )
                    if qualifier and (
                        qualifier.startswith(("self.", "this.", "$this->", "this->"))
                        or ("." not in qualifier and "->" not in qualifier)
                    ):
                        resolved_qualified_edges.append(
                            (caller_id, caller_file, resolved_id, qualifier, line)
                        )
                else:
                    unresolved_edges.append((caller_id, caller_file, callee_name, qualifier, line))
        finally:
            if own_txn:
                db.rollback()

        graph._build_polymorphic_edges(max_impls_per_interface=max_impls_per_interface)
        graph._build_di_middleware_and_events(
            file_lang,
            unresolved_edges,
            max_impls_per_interface=max_impls_per_interface,
            resolved_qualified_edges=resolved_qualified_edges,
        )
        graph._build_ambiguous_edges(
            unresolved_edges, max_impls_per_interface=max_impls_per_interface
        )
        return graph
