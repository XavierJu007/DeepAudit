"""Repository symbol index, cross-file context lookup, and diff caller expansion."""

from __future__ import annotations

import os
import re
from collections import defaultdict
from pathlib import Path, PurePosixPath

from ..ast_context import AstEnrichment, enrich_cross_file_context
from .common import (
    _EXCLUDED_DIRS,
    _GENERIC_SYMBOLS,
    _IDENT_RE,
    _MAX_FILE_BYTES,
    _SUPPORTED_SUFFIXES,
    _is_comment_line,
    _is_test_or_dead_path,
    _normalize_rel_path,
    _resolve_safe_path,
    _split_lines,
)
from .context_extract import (
    _DEFENSE_MODULE_PATH_RE,
    _ENTRYPOINT_LINE_RE,
    _NEXT_ROUTE_FILE_RE,
    CallerRef,
    CrossFileContext,
    DefenseRef,
    _extract_defenses,
    _extract_imports,
    _extract_symbols,
    _IndexedFile,
    _line_is_entrypoint,
)


class RepoSymbolIndex:
    """Repository-wide cached index of symbols, cross-file references, imports, and defenses."""

    def __init__(
        self,
        project_root: Path | None = None,
        *,
        max_file_bytes: int = _MAX_FILE_BYTES,
        max_refs_per_token: int = 40,
    ):
        self.project_root: Path | None = (
            Path(project_root).resolve(strict=False) if project_root is not None else None
        )
        self.max_file_bytes = max_file_bytes
        self.max_refs_per_token = max_refs_per_token
        self.files: dict[str, _IndexedFile] = {}
        self.symbol_to_files: dict[str, list[str]] = defaultdict(list)
        self.token_refs: dict[str, list[tuple[str, int]]] = defaultdict(list)
        self.defenses: list[DefenseRef] = []
        self._built = False
        self._by_stem: dict[str, list[str]] = defaultdict(list)

    def _defined_symbols(self) -> set[str]:
        return {
            sym
            for sym in self.symbol_to_files
            if len(sym) >= 3 and sym.lower() not in _GENERIC_SYMBOLS
        }

    def _index_source(self, rel: str, text: str) -> bool:
        norm_rel = _normalize_rel_path(rel)
        if not norm_rel or norm_rel in self.files:
            return False
        suffix = PurePosixPath(norm_rel).suffix.lower()
        if suffix not in _SUPPORTED_SUFFIXES:
            return False
        if "\x00" in text[:8192]:
            return False
        if len(text) > self.max_file_bytes or len(text.encode("utf-8")) > self.max_file_bytes:
            return False
        lines = _split_lines(text)
        symbols, symbol_lines = _extract_symbols(lines, suffix)
        imports = _extract_imports(lines, suffix)
        file_defenses = _extract_defenses(norm_rel, lines, suffix)
        is_test = _is_test_or_dead_path(norm_rel)
        has_ep = bool(_NEXT_ROUTE_FILE_RE.search(norm_rel)) or any(
            _ENTRYPOINT_LINE_RE.search(line) for line in lines if not _is_comment_line(line, suffix)
        )
        indexed = _IndexedFile(
            rel_path=norm_rel,
            suffix=suffix,
            lines=lines,
            symbols=symbols,
            symbol_lines=symbol_lines,
            imports=imports,
            defenses=file_defenses,
            is_test=is_test,
            has_entrypoint_marker=has_ep,
        )
        self.files[norm_rel] = indexed
        self._by_stem[PurePosixPath(norm_rel).stem].append(norm_rel)
        self.defenses.extend(file_defenses)
        for sym in symbols:
            self.symbol_to_files[sym].append(norm_rel)
        return True

    def _index_file_tokens(self, rel: str, indexed: _IndexedFile, target_symbols: set[str]) -> None:
        if not target_symbols:
            return
        for line_no, line in enumerate(indexed.lines, start=1):
            if _is_comment_line(line, indexed.suffix):
                continue
            seen_on_line: set[str] = set()
            for token in _IDENT_RE.findall(line):
                if token in seen_on_line or token not in target_symbols:
                    continue
                seen_on_line.add(token)
                bucket = self.token_refs[token]
                if len(bucket) < self.max_refs_per_token:
                    bucket.append((rel, line_no))

    def _rebuild_token_refs(self) -> None:
        self.token_refs = defaultdict(list)
        defined_symbols = self._defined_symbols()
        if not defined_symbols:
            return
        for rel, indexed in self.files.items():
            self._index_file_tokens(rel, indexed, defined_symbols)

    @classmethod
    def from_file_map(
        cls,
        files: dict[str, str],
        *,
        max_file_bytes: int = _MAX_FILE_BYTES,
        max_refs_per_token: int = 40,
    ) -> RepoSymbolIndex:
        """Build an in-memory symbol index directly from a mapping of relative paths to source text."""
        index = cls(None, max_file_bytes=max_file_bytes, max_refs_per_token=max_refs_per_token)
        index._built = True
        for path in sorted(files):
            index._index_source(path, files[path])
        index._rebuild_token_refs()
        return index

    def add_file(self, rel_path: str, source_text: str) -> None:
        """Incrementally add one source file and refresh token references without full rescan."""
        self._built = True
        norm_rel = _normalize_rel_path(rel_path)
        if not norm_rel or norm_rel in self.files:
            return
        prev_defined = self._defined_symbols()
        if not self._index_source(norm_rel, source_text):
            return
        added = self.files[norm_rel]
        all_defined = self._defined_symbols()
        new_symbols = all_defined - prev_defined
        self._index_file_tokens(norm_rel, added, all_defined)
        if new_symbols:
            for other_rel, other_indexed in self.files.items():
                if other_rel != norm_rel:
                    self._index_file_tokens(other_rel, other_indexed, new_symbols)

    def build(self) -> RepoSymbolIndex:
        if self._built:
            return self
        self._built = True
        if self.project_root is None or not self.project_root.is_dir():
            return self
        for dirpath, dirnames, filenames in os.walk(self.project_root):
            dirnames[:] = sorted(d for d in dirnames if d not in _EXCLUDED_DIRS)
            base = Path(dirpath)
            for name in sorted(filenames):
                path = base / name
                suffix = path.suffix.lower()
                if suffix not in _SUPPORTED_SUFFIXES:
                    continue
                try:
                    if path.is_symlink():
                        resolved = path.resolve(strict=False)
                        if not resolved.is_relative_to(self.project_root) or not resolved.is_file():
                            continue
                    stat = path.stat()
                    if stat.st_size > self.max_file_bytes:
                        continue
                    raw = path.read_bytes()
                except OSError:
                    continue
                if b"\x00" in raw[:8192]:
                    continue
                rel = path.relative_to(self.project_root).as_posix()
                text = raw.decode("utf-8-sig", errors="replace")
                self._index_source(rel, text)
        self._rebuild_token_refs()
        return self

    def resolve_local_import(self, importer_rel: str, spec: str) -> list[str]:
        self.build()
        importer_dir = PurePosixPath(importer_rel).parent
        cleaned = spec.strip().replace("\\", "/")
        candidates: list[str] = []
        if cleaned.startswith("."):
            if "/" in cleaned:
                joined = os.path.normpath(str(importer_dir / cleaned)).replace("\\", "/")
                candidates.append(joined)
            else:
                # Python relative import like ".auth" or "..core.security".
                dots = len(cleaned) - len(cleaned.lstrip("."))
                remainder = cleaned[dots:].replace(".", "/")
                base = importer_dir
                for _ in range(max(0, dots - 1)):
                    base = base.parent
                if remainder:
                    candidates.append(str(base / remainder) if str(base) != "." else remainder)
        else:
            candidates.append(cleaned.replace(".", "/") if "/" not in cleaned else cleaned)

        matches: list[str] = []
        for cand in candidates:
            norm = cand.lstrip("./")
            if norm in self.files:
                matches.append(norm)
                continue
            for ext in (
                ".py",
                ".ts",
                ".tsx",
                ".js",
                ".jsx",
                ".mjs",
                ".go",
                ".java",
                ".php",
                ".rb",
                ".cs",
                ".h",
                ".hpp",
            ):
                with_ext = norm + ext
                if with_ext in self.files:
                    matches.append(with_ext)
            for idx_name in ("/__init__.py", "/index.ts", "/index.js", "/index.tsx", "/index.jsx"):
                with_idx = norm + idx_name
                if with_idx in self.files:
                    matches.append(with_idx)
        if not matches:
            tail = re.split(r"[./\\]", cleaned.rstrip("/"))[-1]
            if tail and tail in self._by_stem:
                for rel in self._by_stem[tail]:
                    if rel != importer_rel:
                        matches.append(rel)
        return list(dict.fromkeys(m for m in matches if m != importer_rel))

    def _build_bounded_file_map(
        self,
        norm_rel: str,
        source_text: str | None,
        target_lines: list[str],
        imports: list[str],
        *,
        max_hops: int = 3,
        max_files: int = 80,
    ) -> dict[str, str]:
        """Build a bounded neighborhood file_map for AST caller/callee enrichment."""
        file_map: dict[str, str] = {}
        if source_text is not None:
            file_map[norm_rel] = source_text
        elif norm_rel in self.files:
            file_map[norm_rel] = "\n".join(self.files[norm_rel].lines)
        else:
            return file_map

        def _add(rel: str) -> bool:
            if len(file_map) >= max_files or rel in file_map:
                return False
            fobj = self.files.get(rel)
            if fobj is None:
                return False
            file_map[rel] = "\n".join(fobj.lines)
            return True

        # Local imports and 1-hop downward callees referenced in target lines.
        for spec in imports:
            for mod_rel in self.resolve_local_import(norm_rel, spec):
                _add(mod_rel)
        defined = self._defined_symbols()
        for line in target_lines:
            for tok in _IDENT_RE.findall(line):
                if tok in defined:
                    for def_rel in self.symbol_to_files.get(tok, ()):
                        _add(def_rel)
                        if len(file_map) >= max_files:
                            return file_map

        # Upward caller neighborhood up to max_hops.
        frontier: list[str] = [norm_rel]
        seen_nodes: set[str] = {norm_rel}
        for _ in range(max(0, max_hops)):
            next_frontier: list[str] = []
            for cur_rel in frontier:
                cur_file = self.files.get(cur_rel)
                if cur_file is None:
                    continue
                for sym in cur_file.symbols:
                    if len(sym) < 3 or sym.lower() in _GENERIC_SYMBOLS:
                        continue
                    for ref_file, _ref_line in self.token_refs.get(sym, ()):
                        if ref_file in seen_nodes:
                            continue
                        seen_nodes.add(ref_file)
                        if _add(ref_file):
                            next_frontier.append(ref_file)
                        if len(file_map) >= max_files:
                            return file_map
            frontier = next_frontier
            if not frontier:
                break
        return file_map

    def lookup_file_context(
        self,
        rel_path: str,
        source_text: str | None = None,
        *,
        max_callers: int = 6,
        max_defenses: int = 6,
        line_start: int | None = None,
        line_end: int | None = None,
    ) -> CrossFileContext:
        self.build()
        norm_rel = _normalize_rel_path(rel_path)
        indexed = self.files.get(norm_rel)
        suffix = PurePosixPath(norm_rel).suffix.lower()
        if source_text is not None:
            lines = _split_lines(source_text)
            symbols, _ = _extract_symbols(lines, suffix)
            local_defenses = _extract_defenses(norm_rel, lines, suffix)
            imports = _extract_imports(lines, suffix)
        elif indexed is not None:
            lines = indexed.lines
            symbols = list(indexed.symbols)
            local_defenses = list(indexed.defenses)
            imports = list(indexed.imports)
        else:
            lines, symbols, local_defenses, imports = [], [], [], []

        is_test_file = _is_test_or_dead_path(norm_rel)
        query_symbols = [s for s in symbols if len(s) >= 3 and s.lower() not in _GENERIC_SYMBOLS]
        # Also handle files not yet in the index by falling back to a direct scan if token_refs has none.
        raw_hits: dict[tuple[str, int], CallerRef] = {}
        for sym in query_symbols:
            refs = self.token_refs.get(sym)
            if refs is None and indexed is None:
                continue
            for ref_file, ref_line in refs or ():
                if ref_file == norm_rel:
                    continue
                target_file = self.files.get(ref_file)
                if target_file is None:
                    continue
                # Skip the definition line of an unrelated symbol with the same name only when it's not an import/call.
                line_text = (
                    target_file.lines[ref_line - 1].strip()[:200]
                    if 0 < ref_line <= len(target_file.lines)
                    else ""
                )
                is_ep = _line_is_entrypoint(target_file, ref_line)
                key = (ref_file, ref_line)
                if key not in raw_hits:
                    raw_hits[key] = CallerRef(
                        file_path=ref_file,
                        line=ref_line,
                        snippet=line_text,
                        is_entrypoint=is_ep,
                        is_test=target_file.is_test,
                    )

        sorted_callers = sorted(
            raw_hits.values(),
            key=lambda c: (not c.is_entrypoint, c.is_test, c.file_path, c.line),
        )
        # Check if any non-test caller is an entrypoint across ALL found callers before capping.
        has_ep_caller = any(c.is_entrypoint and not c.is_test for c in sorted_callers)
        callers = sorted_callers[: max(0, max_callers)]

        ast_enrichment: AstEnrichment | None = None
        ast_counter_evidence: list[str] = []
        ast_defenses: list[DefenseRef] = []
        if max_defenses > 0 or line_start is not None:
            file_map = self._build_bounded_file_map(norm_rel, source_text, lines, imports)
            ast_enrichment = enrich_cross_file_context(
                norm_rel,
                line_start,
                line_end,
                file_map,
                symbol_index_callers=sorted_callers or None,
                max_hops=3,
                max_chars=2400,
            )
            if any(
                ep.file_path != norm_rel and not _is_test_or_dead_path(ep.file_path)
                for ep in ast_enrichment.entrypoints
            ):
                has_ep_caller = True
            for guard in ast_enrichment.guards:
                ast_defenses.append(
                    DefenseRef(guard.file_path, guard.line, guard.kind, guard.detail[:200])
                )
                ast_counter_evidence.append(guard.format_evidence())

        # Gather defenses: file-local first, then imported modules, then AST call-chain guards,
        # then callers, then repo-wide fallback.
        ordered_defenses: list[DefenseRef] = []
        seen_def: set[tuple[str, int, str]] = set()

        def _add_defs(items: list[DefenseRef]) -> None:
            for item in items:
                key = (item.file_path, item.line, item.kind)
                if key in seen_def:
                    continue
                seen_def.add(key)
                ordered_defenses.append(item)
                if len(ordered_defenses) >= max(0, max_defenses):
                    return

        if max_defenses > 0:
            _add_defs(local_defenses)
            if len(ordered_defenses) < max_defenses:
                for spec in imports:
                    for mod_rel in self.resolve_local_import(norm_rel, spec):
                        mod = self.files.get(mod_rel)
                        if mod:
                            _add_defs(mod.defenses)
                            if len(ordered_defenses) >= max_defenses:
                                break
                    if len(ordered_defenses) >= max_defenses:
                        break
            if len(ordered_defenses) < max_defenses and ast_defenses:
                _add_defs(ast_defenses)
            if len(ordered_defenses) < max_defenses:
                for caller in callers:
                    caller_file = self.files.get(caller.file_path)
                    if caller_file:
                        _add_defs(caller_file.defenses)
                        if len(ordered_defenses) >= max_defenses:
                            break
            if len(ordered_defenses) < max_defenses:
                _add_defs(self.defenses)

        return CrossFileContext(
            file_path=norm_rel,
            defined_symbols=symbols,
            callers=callers,
            defenses=ordered_defenses[: max(0, max_defenses)],
            is_test_or_dead_file=is_test_file,
            has_external_entrypoint_caller=has_ep_caller,
            counter_evidence=ast_counter_evidence[:12],
            sink_safety=list(ast_enrichment.sink_safety) if ast_enrichment else [],
            ast_summary_lines=list(ast_enrichment.summary_lines) if ast_enrichment else [],
            ast_enrichment=ast_enrichment,
        )


def build_cross_file_context_in_memory(
    file_path: str,
    source_text: str,
    *,
    index: RepoSymbolIndex,
    max_callers: int = 6,
    max_defenses: int = 6,
    line_start: int | None = None,
    line_end: int | None = None,
) -> CrossFileContext:
    """Build cross-file caller and defense context from an in-memory RepoSymbolIndex."""
    return index.lookup_file_context(
        file_path,
        source_text,
        max_callers=max_callers,
        max_defenses=max_defenses,
        line_start=line_start,
        line_end=line_end,
    )


def build_cross_file_context(
    project_root: Path,
    file_path: str,
    source_text: str,
    *,
    index: RepoSymbolIndex | None = None,
    max_callers: int = 6,
    max_defenses: int = 6,
    line_start: int | None = None,
    line_end: int | None = None,
) -> CrossFileContext:
    """Build cross-file caller and defense context for a file, optionally reusing RepoSymbolIndex."""
    resolved, rel, err = _resolve_safe_path(project_root, file_path)
    norm_rel = rel if rel is not None and err is None else _normalize_rel_path(file_path)
    active_index = index if index is not None else RepoSymbolIndex(project_root)
    active_index.build()
    if err == "path_outside_root" or resolved is None and err == "invalid_project_root":
        return CrossFileContext(
            file_path=file_path,
            is_test_or_dead_file=_is_test_or_dead_path(norm_rel),
        )
    return active_index.lookup_file_context(
        norm_rel,
        source_text,
        max_callers=max_callers,
        max_defenses=max_defenses,
        line_start=line_start,
        line_end=line_end,
    )


def expand_diff_with_callers(
    project_root: Path,
    changed_files: list[str],
    *,
    max_extra_files: int = 20,
) -> list[str]:
    """Expand changed files with 1-hop cross-file callers and imported defense modules."""
    normalized_changed: list[str] = []
    seen: set[str] = set()
    for path in changed_files:
        _, rel, err = _resolve_safe_path(project_root, path)
        if err or rel is None or rel in seen:
            continue
        seen.add(rel)
        normalized_changed.append(rel)

    if max_extra_files <= 0 or not normalized_changed:
        return normalized_changed

    index = RepoSymbolIndex(project_root).build()
    extras: list[str] = []
    extra_seen: set[str] = set(seen)

    def _add_extra(rel_path: str) -> None:
        if len(extras) >= max_extra_files or rel_path in extra_seen:
            return
        if rel_path not in index.files:
            return
        extra_seen.add(rel_path)
        extras.append(rel_path)

    for rel in normalized_changed:
        indexed = index.files.get(rel)
        if indexed is None:
            continue
        ctx = index.lookup_file_context(rel, max_callers=max_extra_files, max_defenses=0)
        for caller in ctx.callers:
            _add_extra(caller.file_path)
            if len(extras) >= max_extra_files:
                break
        if len(extras) >= max_extra_files:
            break
        for spec in indexed.imports:
            for mod_rel in index.resolve_local_import(rel, spec):
                mod = index.files.get(mod_rel)
                if mod and (mod.defenses or _DEFENSE_MODULE_PATH_RE.search(mod_rel)):
                    _add_extra(mod_rel)
                    if len(extras) >= max_extra_files:
                        break
            if len(extras) >= max_extra_files:
                break

    return [*normalized_changed, *extras]
