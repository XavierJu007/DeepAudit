"""Route indexing, constant-write filtering, supergraph tracing, and bridge linking."""

from __future__ import annotations

import hashlib
import os
import re
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, cast

from . import _so_attr
from .ast_detectors import (
    _build_model_index,
    _symbol_at_line,
)
from .models import (
    _CONFIDENCE_RANK,
    _CONTROLLER_FILE_RE,
    _GENERIC_CALLER_NAMES,
    _INTERNAL_WRITER_RE,
    _MAX_CALL_HOPS,
    _MAX_CHAINS,
    _MAX_FILE_BYTES,
    _MAX_SCAN_FILES,
    _ROUTE_ANNOT_RE,
    _SENSITIVE_COL_RE,
    _SENSITIVE_KEY_RE,
    _SKIP_DIRS,
    _TEST_FILE_RE,
    SecondOrderChain,
    SecondOrderReport,
    ServerOnlyStorageFact,
    StorageReadSink,
    StorageWriteSite,
    _iter_safe_files,
    _normalize_rel_path,
    _RawWrite,
    _RouteIndex,
    _short_symbol,
    _split_top_level_args,
    _SymbolSpan,
)
from .storage_and_mq import _extract_writes_and_reads, _spans_for_file

_EXTRA_SOURCE_SUFFIXES = frozenset({".cs", ".cshtml", ".rb", ".erb"})

_EXTRA_TEST_FILE_RE = re.compile(r"(?:Tests?\.cs|_test\.rb|_spec\.rb)$", re.IGNORECASE)

_EXTRA_CONTROLLER_FILE_RE = re.compile(r"(?:Controller\.cs|_controller\.rb)$", re.IGNORECASE)


def _iter_extra_source_files(
    repo_root: Path, existing_rels: set[str], max_extra: int
) -> tuple[list[tuple[str, str]], list[str]]:
    """Safely enumerate C# and Ruby source files with strict symlink containment."""
    notes: list[str] = []
    if max_extra <= 0 or not repo_root.exists() or not repo_root.is_dir():
        return [], notes
    root = repo_root.resolve()
    skip_dirs = _so_attr("_SKIP_DIRS", _SKIP_DIRS)
    test_re = _so_attr("_TEST_FILE_RE", _TEST_FILE_RE)
    max_bytes = _so_attr("_MAX_FILE_BYTES", _MAX_FILE_BYTES)
    files: list[tuple[str, str]] = []
    skipped_symlinks = 0
    skipped_large = 0
    capped = False

    for dirpath, dirnames, filenames in _so_attr("os", os).walk(root, followlinks=False):
        cur_dir = _so_attr("Path", Path)(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in skip_dirs and not (cur_dir / d).is_symlink()
        ]
        for fname in sorted(filenames):
            if len(files) >= max_extra:
                capped = True
                break
            if test_re.match(fname) or _EXTRA_TEST_FILE_RE.search(fname):
                continue
            suffix = _so_attr("Path", Path)(fname).suffix.lower()
            if suffix not in _EXTRA_SOURCE_SUFFIXES:
                continue
            path = cur_dir / fname
            if path.is_symlink():
                skipped_symlinks += 1
                continue
            try:
                resolved = path.resolve(strict=True)
            except OSError:
                continue
            if not resolved.is_relative_to(root) or not resolved.is_file():
                skipped_symlinks += 1
                continue
            rel = resolved.relative_to(root).as_posix()
            if rel in existing_rels:
                continue
            try:
                with resolved.open("rb") as fh:
                    raw = fh.read(max_bytes + 1)
            except OSError:
                continue
            if len(raw) > max_bytes:
                skipped_large += 1
                continue
            if b"\x00" in raw:
                continue
            files.append((rel, raw.decode("utf-8", errors="ignore")))
        if capped:
            break

    if skipped_symlinks:
        notes.append(f"Skipped {skipped_symlinks} extra symlink or out-of-root path(s).")
    if skipped_large:
        notes.append(f"Skipped {skipped_large} extra file(s) exceeding {max_bytes} bytes.")
    if capped:
        notes.append(f"Extra file scan capped at {max_extra} files.")
    return files, notes


_READ_LOOKUP_METHOD_RE = re.compile(r"^(?:select|find|load|query|fetch|read)\w*$", re.IGNORECASE)

_SAFE_GET_RECV_RE = re.compile(
    r"(?:service|dao|repo|repository|mapper|store|session|manager|db|em|entitymanager)$",
    re.IGNORECASE,
)

_SAFE_GET_METHOD_RE = re.compile(
    r"^get(?:by|one|first|session|entity|record|item|online)?[A-Z]\w*$|^get$",
    re.IGNORECASE,
)

_UNSAFE_READ_METHOD_RE = re.compile(
    r"(?:param|header|attr|cookie|body|json|input|req|request|bean|env|config|prop)",
    re.IGNORECASE,
)

_UNSAFE_READ_RECV_RE = re.compile(
    r"(?:req|request|servlet|http|ctx|context|input|body|json|objectmapper|convert|bean|map|params|headers|cookies)",
    re.IGNORECASE,
)

_CONST_LITERAL_RE = re.compile(
    r"""^(?:null|None|nil|undefined|true|false|True|False|-?\d+(?:\.\d+)?[lLfFdD]?|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")$"""
)

_ENUM_CONST_RE = re.compile(r"^[A-Z][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*$")

_SAFE_UTIL_CALL_RE = re.compile(
    r"\b(?:isNull|nonNull|isNotNull|isEmpty|isNotEmpty|assertNotNull|requireNonNull)\s*\("
)

_LOCAL_VAR_DECL_RE = re.compile(
    r"(?:^|[;{}])[ \t]*(?:(?:final|var|val|let|const)[ \t]+)?"
    r"(?:[A-Za-z_][\w<>\[\],.?]{0,48}(?:[ \t]+[\w<>\[\],.?]{1,32}){0,2}[ \t]+)?([A-Za-z_]\w*)[ \t]*(?::=|=)(?!=)"
)

_GO_DIRECT_READ_RE = re.compile(
    r"\b(?:db|tx|conn|gormDB|g|r\.db|s\.db)\s*\.\s*(?:First|Find|Take|Last)\s*\(\s*&\s*([a-z_][A-Za-z0-9_]*)\b"
)


def _build_route_index(route_matrix: Any) -> _RouteIndex:
    idx = _so_attr("_RouteIndex", _RouteIndex)()
    if route_matrix is None:
        return idx
    raw_routes: Any = None
    if isinstance(route_matrix, dict):
        raw_routes = route_matrix.get("routes")
    elif isinstance(route_matrix, (list, tuple)):
        raw_routes = route_matrix
    elif hasattr(route_matrix, "routes"):
        raw_routes = route_matrix.routes
    if not isinstance(raw_routes, (list, tuple)):
        return idx

    for item in raw_routes:
        if not isinstance(item, dict):
            continue
        rel = _so_attr("_normalize_rel_path", _normalize_rel_path)(item.get("file_path"))
        if not rel:
            continue
        method = str(item.get("method") or "ANY").upper()
        path = str(item.get("path") or "/")
        handler = str(item.get("handler") or "").strip()
        line = int(item.get("line") or 0)
        label = f"{method} {path}"
        idx.has_routes = True
        idx.routes_by_file[rel].append({"label": label, "handler": handler, "line": line})
        if handler:
            keys = {handler, _so_attr("_short_symbol", _short_symbol)(handler)}
            if "#" in handler:
                keys.add(handler.rsplit("#", 1)[-1])
            for key_sym in keys:
                if label not in idx.routes_by_file_handler[(rel, key_sym)]:
                    idx.routes_by_file_handler[(rel, key_sym)].append(label)
    return idx


def _match_routes_direct(
    file_path: str, symbol: str, line_start: int, route_idx: _RouteIndex
) -> list[str]:
    if not route_idx.has_routes:
        return []
    matched: list[str] = []
    short = _so_attr("_short_symbol", _short_symbol)(symbol)
    for key_sym in (symbol, short):
        for lbl in route_idx.routes_by_file_handler.get((file_path, key_sym), ()):
            if lbl not in matched:
                matched.append(lbl)
    if matched:
        return sorted(matched)
    # Fallback line proximity only when route handler is empty/anonymous.
    for entry in route_idx.routes_by_file.get(file_path, ()):
        if not entry["handler"] and entry["line"] > 0 and 0 <= line_start - entry["line"] <= 60:
            lbl = entry["label"]
            if lbl not in matched:
                matched.append(lbl)
    return sorted(matched)


def _strip_comments_and_strings(line: str, suffix: str) -> str:
    out: list[str] = []
    in_quote: str | None = None
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if escaped:
            escaped = False
            if in_quote:
                out.append(" ")
            i += 1
            continue
        if in_quote:
            if ch == "\\":
                escaped = True
                out.append(" ")
            elif ch == in_quote:
                in_quote = None
                out.append(ch)
            else:
                out.append(" ")
            i += 1
            continue
        if suffix in {".py", ".rb"} and ch == "#":
            break
        if suffix not in {".py", ".rb"} and ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch in {"'", '"', "`"}:
            in_quote = ch
            out.append(ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _extract_param_names(rel: str, lines: list[str], sp: _SymbolSpan) -> set[str]:
    suffix = _so_attr("Path", Path)(rel).suffix.lower()
    chunk = " ".join(lines[sp.line_start - 1 : min(len(lines), sp.line_start + 5)])
    open_idx = chunk.find("(")
    if open_idx < 0:
        return set()
    # For Go receiver methods `func (r *Repo) Revoke(id string)`, skip receiver parens.
    if suffix == ".go" and chunk.lstrip().startswith("func ("):
        depth = 0
        recv_end = -1
        for i in range(open_idx, len(chunk)):
            if chunk[i] == "(":
                depth += 1
            elif chunk[i] == ")":
                depth -= 1
                if depth == 0:
                    recv_end = i
                    break
        if recv_end >= 0:
            open_idx = chunk.find("(", recv_end + 1)
            if open_idx < 0:
                return set()
    args = _so_attr("_split_top_level_args", _split_top_level_args)(chunk[open_idx + 1 :])
    params: set[str] = set()
    for raw in args:
        token = raw.split("=", 1)[0].strip()
        if not token or token in {"self", "cls", "*args", "**kwargs"}:
            continue
        if suffix == ".go":
            m = _so_attr("re", re).match(r"^([A-Za-z_]\w*)\b", token)
        else:
            token = _so_attr("re", re).sub(r"@[A-Za-z_]\w*(?:\([^)]*\))?\s*", "", token)
            token = token.split(":", 1)[0].strip()
            m = _so_attr("re", re).search(r"([A-Za-z_]\w*)\s*$", token)
        if m:
            params.add(m.group(1))
    return params


def _is_constant_expr(rhs: str, known_vars: set[str]) -> bool:
    expr = rhs.strip()
    if _so_attr("_CONST_LITERAL_RE", _CONST_LITERAL_RE).match(expr):
        return True
    if _so_attr("_ENUM_CONST_RE", _ENUM_CONST_RE).match(expr):
        owner = expr.split(".", 1)[0]
        return owner not in known_vars
    return False


def _is_db_lookup_rhs(rhs: str, suffix: str) -> bool:
    expr = rhs.strip()
    if suffix == ".py" and _so_attr("re", re).match(
        r"^(?:await\s+)?(?:(?:session|db\.session|db)\s*\.\s*query\s*\(|[A-Z][A-Za-z0-9_]*\s*\.\s*objects\s*\.)",
        expr,
    ):
        return True
    # Require a single direct lookup call with optional `.orElse(...)` tail (no arbitrary chaining).
    if _so_attr("re", re).search(r"\)\s*\.\s*(?!orElse(?:Throw|Get)?\s*\()", expr):
        return False
    cm = _so_attr("re", re).match(
        r"^(?:await\s+)?(?:\([A-Za-z_][\w.<>, ]*\)\s*)?(?:this\.)?"
        r"(?:([A-Za-z_]\w*)\s*\.\s*)?([A-Za-z_]\w*)\s*\(",
        expr,
    )
    if not cm:
        return False
    recv = cm.group(1) or ""
    method = cm.group(2)
    if _so_attr("_UNSAFE_READ_METHOD_RE", _UNSAFE_READ_METHOD_RE).search(method) or (
        recv and _so_attr("_UNSAFE_READ_RECV_RE", _UNSAFE_READ_RECV_RE).search(recv)
    ):
        return False
    if _so_attr("_READ_LOOKUP_METHOD_RE", _READ_LOOKUP_METHOD_RE).match(method):
        return True
    return bool(
        recv
        and _so_attr("_SAFE_GET_METHOD_RE", _SAFE_GET_METHOD_RE).match(method)
        and _so_attr("_SAFE_GET_RECV_RE", _SAFE_GET_RECV_RE).search(recv)
    )


def _call_args_from_paren(text: str, open_paren_idx: int) -> tuple[str, int] | None:
    if open_paren_idx >= len(text) or text[open_paren_idx] != "(":
        return None
    depth = 0
    in_quote: str | None = None
    escaped = False
    for idx in range(open_paren_idx, len(text)):
        ch = text[idx]
        if escaped:
            escaped = False
            continue
        if in_quote:
            if ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : idx], idx
    return None


_SpanCache = dict[tuple[str, int, int], tuple[list[str], set[str], dict[str, list[int]]]]


def _span_cache_entry(
    rel: str,
    lines: list[str],
    sp: _SymbolSpan,
    suffix: str,
    span_cache: _SpanCache | None,
) -> tuple[list[str], set[str], dict[str, list[int]]]:
    key = (rel, sp.line_start, sp.line_end)
    if span_cache is not None and key in span_cache:
        return span_cache[key]
    strip_fn = _so_attr("_strip_comments_and_strings", _strip_comments_and_strings)
    decl_re = _so_attr("_LOCAL_VAR_DECL_RE", _LOCAL_VAR_DECL_RE)
    re_mod = _so_attr("re", re)
    ident_re = re_mod.compile(r"\b[A-Za-z_]\w*\b")
    body_lines = lines[sp.line_start - 1 : sp.line_end]
    masked_lines: list[str] = []
    decl_vars: set[str] = set()
    var_lines: dict[str, list[int]] = {}
    for off, raw_line in enumerate(body_lines):
        masked = strip_fn(raw_line, suffix)
        masked_lines.append(masked)
        for lm in decl_re.finditer(masked):
            decl_vars.add(lm.group(1))
        for tok in set(ident_re.findall(masked)):
            var_lines.setdefault(tok, []).append(off)
    entry = (masked_lines, decl_vars, var_lines)
    if span_cache is not None:
        span_cache[key] = entry
    return entry


def _is_constant_only_entity_save_call(
    rel: str,
    lines: list[str],
    sp: _SymbolSpan,
    call_line: int,
    open_paren_col: int,
    span_cache: _SpanCache | None = None,
) -> bool:
    """Return True only when ``callee(entity)`` persists a DB-loaded entity with constant mutations.

    Conservative by design: any parameter-bound entity, non-DB initialization, reassignment,
    non-constant setter/field write, chained getter call, or escaping argument returns False.
    """
    if call_line < 1 or call_line > len(lines):
        return False
    parsed = _so_attr("_call_args_from_paren", _call_args_from_paren)(
        lines[call_line - 1], open_paren_col
    )
    if parsed is None:
        return False
    args_text, close_paren_col = parsed
    args = _so_attr("_split_top_level_args", _split_top_level_args)(args_text)
    if len(args) != 1:
        return False
    arg_var = args[0].strip().lstrip("&").strip()
    if not _so_attr("re", re).match(r"^[a-z_][A-Za-z0-9_]*$", arg_var):
        return False

    params = _so_attr("_extract_param_names", _extract_param_names)(rel, lines, sp)
    if arg_var in params:
        return False

    suffix = _so_attr("Path", Path)(rel).suffix.lower()
    masked_lines, decl_vars, var_lines = _span_cache_entry(rel, lines, sp, suffix, span_cache)
    known_vars = set(params) | decl_vars
    rel_offsets = var_lines.get(arg_var, ())
    re_mod = _so_attr("re", re)
    esc_arg = re_mod.escape(arg_var)
    for_c_re = re_mod.compile(rf"\bfor\s*\([^;]*\b{esc_arg}\s*[:;]")
    for_py_re = re_mod.compile(rf"\bfor\b[^:\n]*\b{esc_arg}\b[^:\n]*\b(?:in|range)\b")
    catch_re = re_mod.compile(rf"\bcatch\s*\([^)]*\b{esc_arg}\b")
    for off in rel_offsets:
        stripped_line = masked_lines[off]
        if (
            for_c_re.search(stripped_line)
            or for_py_re.search(stripped_line)
            or catch_re.search(stripped_line)
        ):
            return False

    # 1. Verify every assignment/initialization of arg_var comes strictly from a DB read lookup.
    assign_re = re_mod.compile(
        rf"(?:^|[;{{])[ \t]*(?:(?:final|var|val|let|const)[ \t]+)?"
        rf"(?:[A-Za-z_][\w<>\[\],.?]{{0,48}}(?:[ \t]+[\w<>\[\],.?]{{1,32}}){{0,2}}[ \t]+)?"
        rf"{esc_arg}[ \t]*(?::=|=)(?!=)[ \t]*([^;]+)"
    )
    go_var_decl_re = re_mod.compile(rf"^\s*var\s+{esc_arg}\s+\*?[A-Z][A-Za-z0-9_]*\s*$")
    init_spans: set[tuple[int, int, int]] = set()
    init_seen = False
    for offset in rel_offsets:
        abs_line = sp.line_start + offset
        raw_line = lines[abs_line - 1]
        masked = masked_lines[offset]
        if suffix == ".go" and go_var_decl_re.match(masked):
            init_spans.add((abs_line, 0, len(raw_line)))
            continue
        if suffix == ".go":
            gm = _so_attr("_GO_DIRECT_READ_RE", _GO_DIRECT_READ_RE).search(raw_line)
            if gm and gm.group(1) == arg_var:
                init_seen = True
                init_spans.add((abs_line, gm.start(1), gm.end(1)))
                continue
        for am in assign_re.finditer(masked):
            raw_rhs = raw_line[am.start(1) : am.end(1)].strip()
            if not _so_attr("_is_db_lookup_rhs", _is_db_lookup_rhs)(raw_rhs, suffix):
                return False
            init_seen = True
            var_start = masked.find(arg_var, am.start())
            if var_start >= 0:
                init_spans.add((abs_line, var_start, var_start + len(arg_var)))
    if not init_seen:
        return False

    # 2. Verify every usage of arg_var in the function body is either a constant write or read-only.
    var_re = re_mod.compile(rf"\b{esc_arg}\b")
    for offset in rel_offsets:
        abs_line = sp.line_start + offset
        raw_line = lines[abs_line - 1]
        masked = masked_lines[offset]
        for vm in var_re.finditer(masked):
            start, end = vm.start(), vm.end()
            # Skip the target save call's argument itself.
            if abs_line == call_line and open_paren_col < start < close_paren_col:
                continue
            # Skip the LHS variable token of a verified DB lookup assignment.
            if any(ln == abs_line and s <= start and end <= e for ln, s, e in init_spans):
                continue
            tail = masked[end:]
            raw_tail = raw_line[end:]
            # Case A: member setter call `entity.setFoo(<const>)`
            setter_m = _so_attr("re", re).match(r"\s*\.\s*set[A-Z]\w*\s*\(", tail)
            if setter_m:
                paren_pos = end + setter_m.end() - 1
                s_parsed = _so_attr("_call_args_from_paren", _call_args_from_paren)(
                    raw_line, paren_pos
                )
                if s_parsed is None:
                    return False
                s_args = _so_attr("_split_top_level_args", _split_top_level_args)(s_parsed[0])
                if len(s_args) != 1 or not _so_attr("_is_constant_expr", _is_constant_expr)(
                    s_args[0], known_vars
                ):
                    return False
                continue
            # Case B: direct field assignment `entity.field = <const>`
            field_m = _so_attr("re", re).match(r"\s*\.\s*[A-Za-z_]\w*\s*=(?!=)\s*([^;]+)", raw_tail)
            if field_m:
                if not _so_attr("_is_constant_expr", _is_constant_expr)(
                    field_m.group(1), known_vars
                ):
                    return False
                continue
            # Case C: simple read-only getter / property access (no chained mutation after `()`)
            getter_m = _so_attr("re", re).match(
                r"\s*\.\s*(?:get[A-Z]\w*|is[A-Z]\w*|has[A-Z]\w*)\s*\(\s*\)", tail
            )
            if getter_m:
                if _so_attr("re", re).match(r"\s*\.", tail[getter_m.end() :]):
                    return False
                continue
            if suffix in {".py", ".go", ".js", ".ts", ".jsx", ".tsx"} and _so_attr("re", re).match(
                r"\s*\.\s*[A-Za-z_]\w*\b(?!\s*\()", tail
            ):
                continue
            # Case D: null / truthy checks (`entity == null`, `if not entity`, `isNull(entity)`)
            before = masked[:start]
            if _so_attr("re", re).match(r"\s*(?:==|!=|\bis\b)", tail) or _so_attr("re", re).search(
                r"(?:==|!=|\bnot\b)\s*$", before
            ):
                continue
            if _so_attr("re", re).search(r"\b(?:if|elif|while)\s*\(\s*!?\s*$", before) and _so_attr(
                "re", re
            ).match(r"\s*\)", tail):
                continue
            if _so_attr("_SAFE_UTIL_CALL_RE", _SAFE_UTIL_CALL_RE).search(before[-32:]):
                continue
            # Any other usage (unknown helper call, BeanUtils.copyProperties, mutator method, etc.)
            return False
    return True


def _is_constant_only_caller_edge(
    rel: str,
    text: str,
    spans: list[_SymbolSpan],
    src_line: int,
    src_end: int,
    src_name: str,
    callee_short: str,
) -> bool:
    """Return True when every call to ``callee_short`` in the caller span is constant-only."""
    if not text or not callee_short:
        return False
    lines = text.splitlines()
    sp = _so_attr("_symbol_at_line", _symbol_at_line)(spans, src_line) if src_line > 0 else None
    if sp is None and src_name:
        short = _so_attr("_short_symbol", _short_symbol)(src_name)
        sp = next((cand for cand in spans if cand.short_name == short), None)
    if sp is None:
        if src_line < 1 or src_end < src_line:
            return False
        sp = _so_attr("_SymbolSpan", _SymbolSpan)(
            name=src_name or _so_attr("Path", Path)(rel).stem,
            short_name=_so_attr("_short_symbol", _short_symbol)(src_name),
            line_start=src_line,
            line_end=min(len(lines), src_end),
        )
    call_pat = _so_attr("re", re).compile(rf"\b{_so_attr('re', re).escape(callee_short)}\s*\(")
    found = 0
    for abs_line in range(max(1, sp.line_start), min(len(lines), sp.line_end) + 1):
        masked = _so_attr("_strip_comments_and_strings", _strip_comments_and_strings)(
            lines[abs_line - 1], _so_attr("Path", Path)(rel).suffix.lower()
        )
        for cm in call_pat.finditer(masked):
            found += 1
            if not _so_attr(
                "_is_constant_only_entity_save_call", _is_constant_only_entity_save_call
            )(rel, lines, sp, abs_line, cm.end() - 1):
                return False
    return found > 0


def _is_constant_only_direct_write(
    rw: _RawWrite,
    file_texts: dict[str, str],
    spans_by_file: dict[str, list[_SymbolSpan]],
    span_cache: _SpanCache | None = None,
) -> bool:
    if rw.is_xml_mapper:
        return False
    text = file_texts.get(rw.file_path)
    if not text:
        return False
    lines = text.splitlines()
    if rw.line_start < 1 or rw.line_start > len(lines):
        return False
    sp = _so_attr("_symbol_at_line", _symbol_at_line)(
        spans_by_file.get(rw.file_path, []), rw.line_start
    )
    if sp is None:
        return False
    masked = _so_attr("_strip_comments_and_strings", _strip_comments_and_strings)(
        lines[rw.line_start - 1], _so_attr("Path", Path)(rw.file_path).suffix.lower()
    )
    for cm in _so_attr("re", re).finditer(r"\b[A-Za-z_]\w*\s*\(", masked):
        if _so_attr("_is_constant_only_entity_save_call", _is_constant_only_entity_save_call)(
            rw.file_path, lines, sp, rw.line_start, cm.end() - 1, span_cache=span_cache
        ):
            return True
    return False


def _bfs_supergraph_routes(
    start_ids: list[str],
    default_short: str,
    route_idx: _RouteIndex,
    symbols: dict[str, Any],
    in_edges: dict[str, Any],
    file_texts: dict[str, str] | None = None,
    spans_by_file: dict[str, list[_SymbolSpan]] | None = None,
) -> list[str]:
    texts = file_texts or {}
    spans_map = spans_by_file or {}
    found_routes: set[str] = set()
    visited: dict[str, int] = {}
    queue: deque[tuple[str, int]] = _so_attr("deque", deque)((sid, 0) for sid in start_ids)
    for sid in start_ids:
        visited[sid] = 0

    while queue:
        cur_id, depth = queue.popleft()
        node = symbols.get(cur_id)
        cur_short = default_short
        if node is not None:
            n_kind = str(getattr(node, "kind", "") or "")
            n_file = _so_attr("_normalize_rel_path", _normalize_rel_path)(
                getattr(node, "file_path", "")
            )
            n_name = str(getattr(node, "name", "") or "")
            n_qname = str(getattr(node, "qualified_name", "") or "")
            n_line = int(getattr(node, "line_start", 0) or 0)
            cur_short = _so_attr("_short_symbol", _short_symbol)(n_qname or n_name) or default_short
            if n_kind not in {"class", "interface", "struct", "module"}:
                matched = _so_attr("_match_routes_direct", _match_routes_direct)(
                    n_file, n_qname or n_name, n_line, route_idx
                )
                if not matched and n_name and n_name != n_qname:
                    matched = _so_attr("_match_routes_direct", _match_routes_direct)(
                        n_file, n_name, n_line, route_idx
                    )
                if matched:
                    found_routes.update(matched)
                elif getattr(node, "is_entrypoint", False):
                    if not _so_attr("_INTERNAL_WRITER_RE", _INTERNAL_WRITER_RE).search(
                        n_file
                    ) and not _so_attr("_INTERNAL_WRITER_RE", _INTERNAL_WRITER_RE).search(
                        n_qname or n_name
                    ):
                        found_routes.add(f"ENTRYPOINT {n_qname or n_name}")

        if depth >= _so_attr("_MAX_CALL_HOPS", _MAX_CALL_HOPS):
            continue
        for edge in in_edges.get(cur_id, ()):
            src_id = getattr(edge, "src_id", None)
            if not isinstance(src_id, str) or src_id not in symbols:
                continue
            src_node = symbols[src_id]
            src_file = _so_attr("_normalize_rel_path", _normalize_rel_path)(
                getattr(src_node, "file_path", "")
            )
            if src_file in texts and _so_attr(
                "_is_constant_only_caller_edge", _is_constant_only_caller_edge
            )(
                src_file,
                texts[src_file],
                spans_map.get(src_file, []),
                int(getattr(src_node, "line_start", 0) or 0),
                int(getattr(src_node, "line_end", 0) or 0),
                str(getattr(src_node, "name", "") or getattr(src_node, "qualified_name", "") or ""),
                cur_short,
            ):
                continue
            next_depth = depth + 1
            if src_id not in visited or next_depth < visited[src_id]:
                visited[src_id] = next_depth
                queue.append((src_id, next_depth))

    return sorted(found_routes)


def _trace_supergraph_routes(
    file_path: str,
    symbol: str,
    line_start: int,
    route_idx: _RouteIndex,
    call_supergraph: Any,
    file_texts: dict[str, str] | None = None,
    spans_by_file: dict[str, list[_SymbolSpan]] | None = None,
) -> list[str]:
    if call_supergraph is None:
        return []
    symbols = getattr(call_supergraph, "symbols", None)
    by_file = getattr(call_supergraph, "by_file", None)
    in_edges = getattr(call_supergraph, "in_edges", None)
    if not isinstance(symbols, dict) or not isinstance(in_edges, dict):
        return []

    short = _so_attr("_short_symbol", _short_symbol)(symbol)
    start_ids: list[str] = []
    candidate_ids = by_file.get(file_path, ()) if isinstance(by_file, dict) else symbols.keys()
    for sid in candidate_ids:
        node = symbols.get(sid)
        if node is None:
            continue
        if str(getattr(node, "kind", "") or "") in {"class", "interface", "struct", "module"}:
            continue
        node_file = _so_attr("_normalize_rel_path", _normalize_rel_path)(
            getattr(node, "file_path", "")
        )
        if node_file != file_path:
            continue
        node_name = str(getattr(node, "name", "") or "")
        node_qname = str(getattr(node, "qualified_name", "") or "")
        n_start = int(getattr(node, "line_start", 0) or 0)
        n_end = int(getattr(node, "line_end", 0) or 0)
        if (
            node_name in {symbol, short}
            or node_qname in {symbol, short}
            or _so_attr("_short_symbol", _short_symbol)(node_qname) == short
            or (n_start > 0 and n_end >= n_start and n_start <= line_start <= n_end)
        ):
            start_ids.append(sid)

    if not start_ids:
        return []
    return _so_attr("_bfs_supergraph_routes", _bfs_supergraph_routes)(
        start_ids, short, route_idx, symbols, in_edges, file_texts, spans_by_file
    )


def _trace_supergraph_mapper_routes(
    ns_short: str,
    stmt_id: str,
    route_idx: _RouteIndex,
    call_supergraph: Any,
    file_texts: dict[str, str] | None = None,
    spans_by_file: dict[str, list[_SymbolSpan]] | None = None,
) -> tuple[bool, list[str]]:
    """Trace MyBatis mapper statement callers in ``call_supergraph``.

    Returns ``(resolved, routes)``. ``resolved`` is False when no mapper symbol
    matches or matched symbols have no incoming edges, allowing fallback to
    lightweight caller matching.
    """
    if call_supergraph is None:
        return False, []
    symbols = getattr(call_supergraph, "symbols", None)
    in_edges = getattr(call_supergraph, "in_edges", None)
    if not isinstance(symbols, dict) or not isinstance(in_edges, dict):
        return False, []

    full_short = f"{ns_short}.{stmt_id}"
    start_ids: list[str] = []
    for sid, node in symbols.items():
        if node is None:
            continue
        node_file = _so_attr("_normalize_rel_path", _normalize_rel_path)(
            getattr(node, "file_path", "")
        )
        node_name = str(getattr(node, "name", "") or "")
        node_qname = str(getattr(node, "qualified_name", "") or "")
        if (
            node_qname == full_short
            or node_qname.endswith(f".{full_short}")
            or node_name == full_short
            or (node_name == stmt_id and _so_attr("Path", Path)(node_file).stem == ns_short)
        ):
            start_ids.append(sid)

    if not start_ids:
        return False, []

    sg_routes = _so_attr("_bfs_supergraph_routes", _bfs_supergraph_routes)(
        start_ids, stmt_id, route_idx, symbols, in_edges, file_texts, spans_by_file
    )
    if sg_routes:
        return True, sg_routes
    if any(in_edges.get(sid) for sid in start_ids):
        return True, []
    return False, []


def _build_lightweight_callers(
    files: list[tuple[str, str]],
    spans_by_file: dict[str, list[_SymbolSpan]] | None = None,
    span_cache: _SpanCache | None = None,
) -> dict[str, list[tuple[str, str, int, bool]]]:
    """Build lightweight symbol -> [(file, caller_symbol, line, has_route_annot)] map.

    Used only when ``call_supergraph`` is None to resolve controller -> service/mapper calls.
    """
    callers: dict[str, list[tuple[str, str, int, bool]]] = _so_attr("defaultdict", defaultdict)(
        list
    )
    call_re = _so_attr("re", re).compile(r"\b([A-Za-z_]\w*)\s*\(")
    cache = span_cache if span_cache is not None else {}
    for rel, text in files:
        if _so_attr("Path", Path)(rel).suffix.lower() in {".xml", ".prisma"}:
            continue
        spans = (
            spans_by_file[rel]
            if spans_by_file is not None and rel in spans_by_file
            else _spans_for_file(rel, text)
        )
        file_is_internal = bool(_so_attr("_INTERNAL_WRITER_RE", _INTERNAL_WRITER_RE).search(rel))
        if file_is_internal:
            continue
        lines = text.splitlines()
        for ln_idx, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            if stripped.startswith(("#", "//", "/*", "*", "def ", "func ", "function ")):
                continue
            sp = _so_attr("_symbol_at_line", _symbol_at_line)(spans, ln_idx)
            if sp is None:
                continue
            if _so_attr("_INTERNAL_WRITER_RE", _INTERNAL_WRITER_RE).search(sp.name):
                continue
            has_annot = bool(_so_attr("_ROUTE_ANNOT_RE", _ROUTE_ANNOT_RE).search(sp.decorators))
            for cm in call_re.finditer(line):
                callee = cm.group(1)
                if len(callee) < 5 or callee.lower() in _so_attr(
                    "_GENERIC_CALLER_NAMES", _GENERIC_CALLER_NAMES
                ):
                    continue
                if callee == sp.short_name:
                    continue
                if _so_attr(
                    "_is_constant_only_entity_save_call", _is_constant_only_entity_save_call
                )(rel, lines, sp, ln_idx, cm.end() - 1, span_cache=cache):
                    continue
                callers[callee].append((rel, sp.name, ln_idx, has_annot))
    return callers


def _classify_writes(
    raw_writes: list[_RawWrite],
    files: list[tuple[str, str]],
    route_idx: _RouteIndex,
    call_supergraph: Any,
) -> list[StorageWriteSite]:
    file_texts = {
        rel: text
        for rel, text in files
        if _so_attr("Path", Path)(rel).suffix.lower() not in {".xml", ".prisma"}
    }
    spans_by_file = {rel: _spans_for_file(rel, text) for rel, text in file_texts.items()}
    span_cache: _SpanCache = {}
    lightweight_callers: dict[str, list[tuple[str, str, int, bool]]] | None = (
        _so_attr("_build_lightweight_callers", _build_lightweight_callers)(
            files, spans_by_file, span_cache=span_cache
        )
        if call_supergraph is None
        else None
    )

    # First classify non-XML writes so XML mapper statements can inherit caller reachability.
    results: list[StorageWriteSite] = []
    xml_mapper_routes: dict[tuple[str, str], tuple[bool, list[str]]] = {}

    def _resolve_writer(rw: _RawWrite) -> tuple[bool, list[str]]:
        if _so_attr("_is_constant_only_direct_write", _is_constant_only_direct_write)(
            rw, file_texts, spans_by_file, span_cache=span_cache
        ):
            return False, []
        # Explicit internal background/session/logging code stays internal unless a route directly invokes it.
        direct_routes = _so_attr("_match_routes_direct", _match_routes_direct)(
            rw.file_path, rw.symbol, rw.line_start, route_idx
        )
        if direct_routes:
            return True, direct_routes

        if call_supergraph is not None:
            sg_routes = _so_attr("_trace_supergraph_routes", _trace_supergraph_routes)(
                rw.file_path,
                rw.symbol,
                rw.line_start,
                route_idx,
                call_supergraph,
                file_texts=file_texts,
                spans_by_file=spans_by_file,
            )
            if rw.explicit_internal:
                sg_routes = [r for r in sg_routes if not r.startswith("ENTRYPOINT ")]
            if sg_routes:
                return True, sg_routes
            if rw.explicit_internal:
                return False, []
            return False, []

        # Fallback heuristic when call_supergraph is None
        if rw.explicit_internal:
            return False, []
        if rw.has_route_annot or (
            (
                _so_attr("_CONTROLLER_FILE_RE", _CONTROLLER_FILE_RE).search(rw.file_path)
                or _EXTRA_CONTROLLER_FILE_RE.search(rw.file_path)
            )
            and not _so_attr("_INTERNAL_WRITER_RE", _INTERNAL_WRITER_RE).search(rw.symbol)
        ):
            return True, direct_routes

        # Check up to 2 hops via lightweight text callers (controller/route -> service/mapper)
        short = _so_attr("_short_symbol", _short_symbol)(rw.symbol)
        if (
            short
            and len(short) >= 5
            and short.lower() not in _so_attr("_GENERIC_CALLER_NAMES", _GENERIC_CALLER_NAMES)
        ):
            visited = {short}
            frontier = [(short, 0)]
            found_routes: set[str] = set()
            heuristic_hit = False
            while frontier:
                cur_sym, depth = frontier.pop(0)
                if depth >= 2:
                    continue
                if lightweight_callers is not None:
                    for c_file, c_sym, c_line, c_annot in lightweight_callers.get(cur_sym, ()):
                        matched = _so_attr("_match_routes_direct", _match_routes_direct)(
                            c_file, c_sym, c_line, route_idx
                        )
                        if matched:
                            found_routes.update(matched)
                        elif (
                            c_annot
                            or _so_attr("_CONTROLLER_FILE_RE", _CONTROLLER_FILE_RE).search(c_file)
                            or _EXTRA_CONTROLLER_FILE_RE.search(c_file)
                        ):
                            heuristic_hit = True
                        c_short = _so_attr("_short_symbol", _short_symbol)(c_sym)
                        if (
                            c_short
                            and c_short not in visited
                            and c_short.lower()
                            not in _so_attr("_GENERIC_CALLER_NAMES", _GENERIC_CALLER_NAMES)
                        ):
                            visited.add(c_short)
                            frontier.append((c_short, depth + 1))
            if found_routes:
                return True, sorted(found_routes)
            if heuristic_hit:
                return True, []
        return False, []

    non_xml_writes = [rw for rw in raw_writes if not rw.is_xml_mapper]
    xml_writes = [rw for rw in raw_writes if rw.is_xml_mapper]

    for rw in non_xml_writes:
        ext, routes = _resolve_writer(rw)
        results.append(
            _so_attr("StorageWriteSite", StorageWriteSite)(
                storage_kind=rw.storage_kind,
                target_name=rw.target_name,
                columns=rw.columns,
                file_path=rw.file_path,
                line_start=rw.line_start,
                symbol=rw.symbol,
                external_writable=ext,
                writer_routes=routes,
                snippet=rw.snippet,
            )
        )

    # For MyBatis XML write statements, check direct Java callers matching stmt_id.
    for rw in xml_writes:
        if rw.mapper_key is not None:
            ns_short, stmt_id = rw.mapper_key
            if rw.mapper_key not in xml_mapper_routes:
                ext = False
                xml_routes: set[str] = set()
                sg_resolved = False
                if call_supergraph is not None:
                    sg_resolved, sg_routes = _so_attr(
                        "_trace_supergraph_mapper_routes", _trace_supergraph_mapper_routes
                    )(
                        ns_short,
                        stmt_id,
                        route_idx,
                        call_supergraph,
                        file_texts=file_texts,
                        spans_by_file=spans_by_file,
                    )
                    if sg_resolved:
                        ext = bool(sg_routes)
                        xml_routes.update(sg_routes)
                if not sg_resolved:
                    if lightweight_callers is None:
                        lightweight_callers = _so_attr(
                            "_build_lightweight_callers", _build_lightweight_callers
                        )(files, spans_by_file)
                    for c_file, c_sym, c_line, c_annot in lightweight_callers.get(stmt_id, ()):
                        matched = _so_attr("_match_routes_direct", _match_routes_direct)(
                            c_file, c_sym, c_line, route_idx
                        )
                        if matched:
                            ext = True
                            xml_routes.update(matched)
                        elif (
                            c_annot
                            or _so_attr("_CONTROLLER_FILE_RE", _CONTROLLER_FILE_RE).search(c_file)
                            or _EXTRA_CONTROLLER_FILE_RE.search(c_file)
                        ):
                            ext = True
                xml_mapper_routes[rw.mapper_key] = (ext, sorted(xml_routes))
            ext, routes_list = xml_mapper_routes[rw.mapper_key]
            # Avoid duplicating the XML statement when a non-XML Java write on the same table
            # is already attributed to the exact same route set.
            already_covered = bool(routes_list) and any(
                w.storage_kind == "sql"
                and w.target_name == rw.target_name
                and w.external_writable == ext
                and set(w.writer_routes) == set(routes_list)
                and not w.file_path.endswith(".xml")
                for w in results
            )
            if already_covered:
                continue
            results.append(
                _so_attr("StorageWriteSite", StorageWriteSite)(
                    storage_kind=rw.storage_kind,
                    target_name=rw.target_name,
                    columns=rw.columns,
                    file_path=rw.file_path,
                    line_start=rw.line_start,
                    symbol=f"{ns_short}.{stmt_id}",
                    external_writable=ext,
                    writer_routes=routes_list,
                    snippet=rw.snippet,
                )
            )

    results.sort(
        key=lambda w: (
            w.storage_kind,
            w.target_name,
            not w.external_writable,
            w.file_path,
            w.line_start,
        )
    )
    return results


def _chain_id(write: StorageWriteSite, read: StorageReadSink) -> str:
    payload = "|".join(
        [
            write.storage_kind,
            write.target_name,
            write.file_path,
            str(write.line_start),
            read.file_path,
            str(read.line_start),
            read.sink_kind,
        ]
    )
    return cast(str, _so_attr("hashlib", hashlib).sha256(payload.encode("utf-8")).hexdigest()[:12])


def _link_chains_and_facts(
    writes: list[StorageWriteSite],
    read_sinks: list[StorageReadSink],
) -> tuple[list[SecondOrderChain], list[ServerOnlyStorageFact]]:
    writes_by_target: dict[tuple[str, str], list[StorageWriteSite]] = _so_attr(
        "defaultdict", defaultdict
    )(list)
    reads_by_target: dict[tuple[str, str], list[StorageReadSink]] = _so_attr(
        "defaultdict", defaultdict
    )(list)

    for w in writes:
        writes_by_target[(w.storage_kind, w.target_name)].append(w)
    for r in read_sinks:
        reads_by_target[(r.storage_kind, r.target_name)].append(r)

    chains: list[SecondOrderChain] = []
    seen_chains: set[str] = set()
    facts: list[ServerOnlyStorageFact] = []
    seen_facts: set[tuple[str, str]] = set()

    all_targets = sorted(set(writes_by_target) | set(reads_by_target))
    for storage_kind, target_name in all_targets:
        t_writes = writes_by_target.get((storage_kind, target_name), [])
        t_reads = reads_by_target.get((storage_kind, target_name), [])
        ext_writes = [w for w in t_writes if w.external_writable]
        int_writes = [w for w in t_writes if not w.external_writable]

        if ext_writes and t_reads:
            for w in ext_writes:
                for r in t_reads:
                    if w.file_path == r.file_path and w.line_start == r.line_start:
                        continue
                    cid = _so_attr("_chain_id", _chain_id)(w, r)
                    if cid in seen_chains:
                        continue
                    seen_chains.add(cid)
                    w_cols = set(w.columns)
                    r_cols = set(r.columns)
                    col_overlap = bool(w_cols and r_cols and (w_cols & r_cols))
                    # Disjoint explicit static hash fields on the same Redis key must not cross-match.
                    if storage_kind == "redis" and w_cols and r_cols and not col_overlap:
                        continue
                    high_sink = r.sink_kind in {
                        "sql_injection",
                        "deserialization",
                        "command_injection",
                        "ssti",
                        "code_eval",
                        "reflection_invoke",
                        "path_traversal",
                        "ssrf",
                        "unsafe_file_read",
                    }
                    if (
                        w.writer_routes
                        and high_sink
                        and (
                            col_overlap
                            or storage_kind in {"redis", "file", "mq", "s3"}
                            or not (w_cols and r_cols)
                        )
                    ):
                        confidence = "high"
                    elif (
                        w.writer_routes
                        or col_overlap
                        or storage_kind in {"redis", "file", "mq", "s3"}
                    ) and high_sink:
                        confidence = "medium"
                    else:
                        confidence = "low"
                    route_desc = ", ".join(w.writer_routes[:2]) if w.writer_routes else w.symbol
                    title = f"2nd-order {r.sink_kind} ({r.cwe_id}) via {storage_kind}:{target_name}"
                    summary = (
                        f"External write at {w.file_path}:{w.line_start} ({route_desc}) "
                        f"persists data to {storage_kind}:{target_name}, which is read at "
                        f"{r.file_path}:{r.line_start} ({r.symbol}) feeding {r.sink_kind} "
                        f"({r.cwe_id})."
                    )
                    chains.append(
                        _so_attr("SecondOrderChain", SecondOrderChain)(
                            chain_id=cid,
                            storage_kind=storage_kind,
                            target_name=target_name,
                            write_site=w,
                            read_sink=r,
                            confidence=confidence,
                            title=title,
                            summary=summary,
                        )
                    )
        elif not ext_writes and int_writes:
            all_cols = sorted(
                {c for w in int_writes for c in w.columns} | {c for r in t_reads for c in r.columns}
            )
            has_sensitive_col = any(
                _so_attr("_SENSITIVE_COL_RE", _SENSITIVE_COL_RE).search(c) for c in all_cols
            )
            has_sensitive_key = storage_kind in {"redis", "file", "mq", "s3"} and bool(
                _so_attr("_SENSITIVE_KEY_RE", _SENSITIVE_KEY_RE).search(target_name)
            )
            if t_reads or has_sensitive_col or has_sensitive_key:
                key = (storage_kind, target_name)
                if key in seen_facts:
                    continue
                seen_facts.add(key)
                writer_files = sorted({w.file_path for w in int_writes})
                col_desc = f" (columns: {', '.join(all_cols[:8])})" if all_cols else ""
                sink_desc = ""
                if t_reads:
                    sinks = sorted({f"{r.sink_kind}/{r.cwe_id}" for r in t_reads})
                    sink_desc = f" is read at sensitive sink(s) [{', '.join(sinks[:4])}], but"
                reason = (
                    f"Storage {storage_kind}:{target_name}{col_desc}{sink_desc} has zero "
                    f"externally writable route writers; all {len(int_writes)} discovered writer(s) "
                    f"are server-internal ({', '.join(writer_files[:5])}). Reject 2nd-order "
                    "external-taint claims unless an external write path is proven."
                )
                facts.append(
                    _so_attr("ServerOnlyStorageFact", ServerOnlyStorageFact)(
                        storage_kind=storage_kind,
                        target_name=target_name,
                        columns=all_cols,
                        writer_files=writer_files,
                        reason=reason,
                    )
                )

    chains.sort(
        key=lambda c: (
            -_so_attr("_CONFIDENCE_RANK", _CONFIDENCE_RANK).get(c.confidence, 0),
            c.storage_kind,
            c.target_name,
            c.write_site.file_path,
            c.write_site.line_start,
            c.read_sink.file_path,
            c.read_sink.line_start,
        )
    )
    return chains[: _so_attr("_MAX_CHAINS", _MAX_CHAINS)], facts


def build_second_order_bridges(
    repo_root: Path,
    route_matrix: Any = None,
    call_supergraph: Any = None,
) -> SecondOrderReport:
    """Analyze a repository for storage-mediated 2nd-order flows and server-only storage facts."""
    root = _so_attr("Path", Path)(repo_root)
    iter_fn = _so_attr("_iter_safe_files", _iter_safe_files)
    files, notes = iter_fn(root)
    if iter_fn is _iter_safe_files:
        max_files = _so_attr("_MAX_SCAN_FILES", _MAX_SCAN_FILES)
        if len(files) < max_files:
            extra_files, extra_notes = _iter_extra_source_files(
                root, {rel for rel, _ in files}, max_files - len(files)
            )
            if extra_files:
                files = [*files, *extra_files]
            if extra_notes:
                notes = [*notes, *extra_notes]
    if not files:
        return _so_attr("SecondOrderReport", SecondOrderReport)(notes=notes)

    model_idx = _so_attr("_build_model_index", _build_model_index)(files)
    raw_writes, read_sinks = _so_attr("_extract_writes_and_reads", _extract_writes_and_reads)(
        files, model_idx
    )
    route_idx = _so_attr("_build_route_index", _build_route_index)(route_matrix)
    writes = _so_attr("_classify_writes", _classify_writes)(
        raw_writes, files, route_idx, call_supergraph
    )
    read_sinks.sort(
        key=lambda r: (r.storage_kind, r.target_name, r.file_path, r.line_start, r.sink_kind)
    )
    chains, facts = _so_attr("_link_chains_and_facts", _link_chains_and_facts)(writes, read_sinks)

    return _so_attr("SecondOrderReport", SecondOrderReport)(
        writes=writes,
        read_sinks=read_sinks,
        second_order_chains=chains,
        server_only_storage_facts=facts,
        notes=notes,
    )
