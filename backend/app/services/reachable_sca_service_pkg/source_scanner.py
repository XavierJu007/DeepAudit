"""Source file scanner and multi-language import/call fact extractors."""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path

from app.services.audit_engine.reachable_sca import _SKIP_DIRS, _is_test_path

from . import _rss_attr
from .constants_and_models import (
    _GO_IMPORT_BLOCK_START_RE,
    _GO_IMPORT_ENTRY_RE,
    _GO_IMPORT_SINGLE_RE,
    _JAVA_EXTS,
    _JAVA_IMPORT_RE,
    _JS_EXTS,
    _JS_IMPORT_FROM_RE,
    _JS_REQUIRE_ASSIGN_RE,
    _JS_REQUIRE_BARE_RE,
    _JS_SIDE_EFFECT_IMPORT_RE,
    _MAX_SOURCE_BYTES,
    _PY_EXTS,
    _SOURCE_EXTS,
    _FileImportRecord,
    _trim_snippet,
)


def _resolve_python_call_root(
    node: ast.expr,
    module_aliases: dict[str, str],
    symbol_aliases: dict[str, tuple[str, str]],
    instance_aliases: dict[str, str],
) -> tuple[str | None, str | None]:
    """Resolve an expression root to (module, optional_symbol) without guessing unrelated objects."""
    cur: ast.expr = node
    while True:
        if isinstance(cur, ast.Attribute):
            cur = cur.value
            continue
        if isinstance(cur, ast.Call):
            cur = cur.func
            continue
        break
    if isinstance(cur, ast.Name):
        if cur.id in module_aliases:
            return module_aliases[cur.id], None
        if cur.id in symbol_aliases:
            return symbol_aliases[cur.id]
        if cur.id in instance_aliases:
            return instance_aliases[cur.id], None
    return None, None


def _extract_python_facts(rel_posix: str, text: str) -> _FileImportRecord | None:
    try:
        tree = ast.parse(text, filename=rel_posix)
    except (SyntaxError, ValueError):
        return None

    lines = text.splitlines()
    trim_fn = _rss_attr("_trim_snippet", _trim_snippet)
    resolve_root_fn = _rss_attr("_resolve_python_call_root", _resolve_python_call_root)

    def line_snippet(lineno: int) -> str:
        if 0 < lineno <= len(lines):
            snippet: str = trim_fn(lines[lineno - 1])
            return snippet
        return ""

    imports: list[tuple[str, int, str]] = []
    module_aliases: dict[str, str] = {}
    symbol_aliases: dict[str, tuple[str, str]] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                root_mod = mod.split(".", 1)[0]
                local = alias.asname or root_mod
                module_aliases[local] = mod
                if alias.asname is None:
                    module_aliases[mod] = mod
                imports.append((mod, node.lineno, line_snippet(node.lineno)))
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            mod = node.module
            imports.append((mod, node.lineno, line_snippet(node.lineno)))
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                symbol_aliases[local] = (mod, alias.name)
                module_aliases.setdefault(local, f"{mod}.{alias.name}")

    if not imports:
        return None

    # Track 1-hop instance bindings like `s = requests.Session()` or `client = SSHClient()`.
    instance_aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        target_name: str | None = None
        value_expr: ast.expr | None = None
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
        ):
            target_name = node.targets[0].id
            value_expr = node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.value is not None
        ):
            target_name = node.target.id
            value_expr = node.value
        if target_name and isinstance(value_expr, ast.Call):
            resolved: tuple[str | None, str | None] = resolve_root_fn(
                value_expr.func, module_aliases, symbol_aliases, instance_aliases
            )
            resolved_mod, _ = resolved
            if resolved_mod:
                instance_aliases[target_name] = resolved_mod

    invoked: dict[str, list[tuple[str, int, str]]] = {}

    def record_call(mod: str, sym: str, lineno: int) -> None:
        # Attribute imports recorded as `mod.sym` should also credit the parent module entry.
        invoked.setdefault(mod, []).append((sym, lineno, line_snippet(lineno)))
        for imp_mod, _, _ in imports:
            if imp_mod != mod and (mod.startswith(f"{imp_mod}.") or imp_mod.startswith(f"{mod}.")):
                invoked.setdefault(imp_mod, []).append((sym, lineno, line_snippet(lineno)))

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            if func.id in symbol_aliases:
                mod, orig_sym = symbol_aliases[func.id]
                record_call(mod, orig_sym, node.lineno)
        elif isinstance(func, ast.Attribute):
            resolved_call: tuple[str | None, str | None] = resolve_root_fn(
                func.value, module_aliases, symbol_aliases, instance_aliases
            )
            resolved_mod, root_sym = resolved_call
            if resolved_mod:
                if root_sym:
                    record_call(resolved_mod, root_sym, node.lineno)
                record_call(resolved_mod, func.attr, node.lineno)

    record_cls = _rss_attr("_FileImportRecord", _FileImportRecord)
    record: _FileImportRecord = record_cls(
        lang="python",
        file_path=rel_posix,
        imports=imports,
        invoked_symbols=invoked,
    )
    return record


def _extract_js_facts(rel_posix: str, text: str) -> _FileImportRecord | None:
    lines = text.splitlines()
    trim_fn = _rss_attr("_trim_snippet", _trim_snippet)
    import_from_re = _rss_attr("_JS_IMPORT_FROM_RE", _JS_IMPORT_FROM_RE)
    side_effect_re = _rss_attr("_JS_SIDE_EFFECT_IMPORT_RE", _JS_SIDE_EFFECT_IMPORT_RE)
    require_assign_re = _rss_attr("_JS_REQUIRE_ASSIGN_RE", _JS_REQUIRE_ASSIGN_RE)
    require_bare_re = _rss_attr("_JS_REQUIRE_BARE_RE", _JS_REQUIRE_BARE_RE)

    imports: list[tuple[str, int, str]] = []
    aliases: list[tuple[str, str]] = []  # (local_name, module)
    named_imports: list[tuple[str, str, str]] = []  # (local_name, orig_sym, module)
    inline_require_calls: list[tuple[str, int, str]] = []

    def bind_specifier(spec: str, mod: str) -> None:
        cleaned = spec.strip()
        if not cleaned:
            return
        if cleaned.startswith("* as "):
            aliases.append((cleaned[5:].strip(), mod))
            return
        if cleaned.startswith("{") and cleaned.endswith("}"):
            for part in cleaned[1:-1].split(","):
                item = part.strip()
                if not item:
                    continue
                if " as " in item:
                    orig, local = (p.strip() for p in item.split(" as ", 1))
                elif ":" in item:
                    orig, local = (p.strip() for p in item.split(":", 1))
                else:
                    orig = local = item
                if orig and local:
                    named_imports.append((local, orig, mod))
            return
        if "," in cleaned:
            first, rest = cleaned.split(",", 1)
            bind_specifier(first, mod)
            bind_specifier(rest, mod)
            return
        aliases.append((cleaned, mod))

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        matched = False
        if "from" in raw_line:
            m_from = import_from_re.match(raw_line)
            if m_from:
                imports.append((m_from.group(2), lineno, str(trim_fn(raw_line))))
                bind_specifier(m_from.group(1), m_from.group(2))
                matched = True
        if not matched:
            m_side = side_effect_re.match(raw_line)
            if m_side:
                imports.append((m_side.group(1), lineno, str(trim_fn(raw_line))))
                matched = True
        if "require(" in raw_line:
            for m_req in require_assign_re.finditer(raw_line):
                mod = m_req.group(2)
                imports.append((mod, lineno, str(trim_fn(raw_line))))
                bind_specifier(m_req.group(1), mod)
                if raw_line[m_req.end() :].lstrip().startswith("("):
                    inline_require_calls.append((mod, lineno, str(trim_fn(raw_line))))
                matched = True
            if not matched:
                for m_bare in require_bare_re.finditer(raw_line):
                    mod = m_bare.group(1)
                    imports.append((mod, lineno, str(trim_fn(raw_line))))
                    if raw_line[m_bare.end() :].lstrip().startswith("("):
                        inline_require_calls.append((mod, lineno, str(trim_fn(raw_line))))

    if not imports:
        return None

    # Track 1-hop instance assignments like `const vm = new VM()` or `const app = express()`.
    alias_lookup = dict(aliases)
    alias_lookup.update({local: mod for local, _, mod in named_imports})
    instance_re = re.compile(
        r"""(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:new\s+)?([A-Za-z_$][\w$]*)(?:\s*\.\s*[A-Za-z_$][\w$]*)?\s*\("""
    )
    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        for m_inst in instance_re.finditer(raw_line):
            var_name, ctor_name = m_inst.group(1), m_inst.group(2)
            if ctor_name in alias_lookup:
                alias_lookup.setdefault(var_name, alias_lookup[ctor_name])

    invoked: dict[str, list[tuple[str, int, str]]] = {}
    for mod, lineno, snippet in inline_require_calls:
        pkg_sym = mod.split("/", 1)[0]
        invoked.setdefault(mod, []).append((pkg_sym, lineno, snippet))

    import_lines = {ln for _, ln, _ in imports}
    alias_re_pairs = [
        (mod, re.compile(rf"\b{re.escape(local)}\s*\("), local)
        for local, mod in aliases
        if local.isidentifier() or "$" in local
    ]
    member_re_pairs = [
        (mod, re.compile(rf"\b{re.escape(local)}\s*\.\s*([A-Za-z_$][\w$]*)\s*\("))
        for local, mod in alias_lookup.items()
        if local.isidentifier() or "$" in local
    ]
    named_re_pairs = [
        (mod, orig, re.compile(rf"\b{re.escape(local)}\s*\("))
        for local, orig, mod in named_imports
        if local.isidentifier() or "$" in local
    ]

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        if lineno in import_lines and not re.search(
            r"""require\(\s*['"][^'"]+['"]\s*\)\s*\(""", raw_line
        ):
            continue
        snippet = str(trim_fn(raw_line))
        for mod, rx, local in alias_re_pairs:
            if rx.search(raw_line):
                invoked.setdefault(mod, []).append((local, lineno, snippet))
        for mod, rx in member_re_pairs:
            for m in rx.finditer(raw_line):
                invoked.setdefault(mod, []).append((m.group(1), lineno, snippet))
        for mod, orig, rx in named_re_pairs:
            if rx.search(raw_line):
                invoked.setdefault(mod, []).append((orig, lineno, snippet))

    record_cls = _rss_attr("_FileImportRecord", _FileImportRecord)
    record: _FileImportRecord = record_cls(
        lang="javascript",
        file_path=rel_posix,
        imports=imports,
        invoked_symbols=invoked,
    )
    return record


def _extract_java_facts(rel_posix: str, text: str) -> _FileImportRecord | None:
    lines = text.splitlines()
    trim_fn = _rss_attr("_trim_snippet", _trim_snippet)
    java_import_re = _rss_attr("_JAVA_IMPORT_RE", _JAVA_IMPORT_RE)
    imports: list[tuple[str, int, str]] = []
    import_lines: set[int] = set()
    for lineno, raw_line in enumerate(lines, start=1):
        m = java_import_re.match(raw_line)
        if m:
            imports.append((m.group(1), lineno, str(trim_fn(raw_line))))
            import_lines.add(lineno)
    if not imports:
        return None

    invoked: dict[str, list[tuple[str, int, str]]] = {}
    call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
    imported_mods = [mod for mod, _, _ in imports]
    for lineno, raw_line in enumerate(lines, start=1):
        if lineno in import_lines:
            continue
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        snippet = str(trim_fn(raw_line))
        for m in call_re.finditer(raw_line):
            sym = m.group(1)
            if sym in {"if", "for", "while", "switch", "catch", "return"}:
                continue
            for mod in imported_mods:
                invoked.setdefault(mod, []).append((sym, lineno, snippet))

    record_cls = _rss_attr("_FileImportRecord", _FileImportRecord)
    record: _FileImportRecord = record_cls(
        lang="java",
        file_path=rel_posix,
        imports=imports,
        invoked_symbols=invoked,
    )
    return record


def _default_go_alias(import_path: str) -> str:
    last = import_path.rstrip("/").rsplit("/", 1)[-1]
    if last.endswith("-go"):
        last = last[:-3]
    if re.match(r"^v\d+$", last):
        parts = import_path.rstrip("/").split("/")
        if len(parts) >= 2:
            last = parts[-2]
    if ".v" in last:
        last = last.split(".v", 1)[0]
    return last


def _extract_go_facts(rel_posix: str, text: str) -> _FileImportRecord | None:
    lines = text.splitlines()
    trim_fn = _rss_attr("_trim_snippet", _trim_snippet)
    go_single_re = _rss_attr("_GO_IMPORT_SINGLE_RE", _GO_IMPORT_SINGLE_RE)
    go_block_start_re = _rss_attr("_GO_IMPORT_BLOCK_START_RE", _GO_IMPORT_BLOCK_START_RE)
    go_entry_re = _rss_attr("_GO_IMPORT_ENTRY_RE", _GO_IMPORT_ENTRY_RE)
    default_alias_fn = _rss_attr("_default_go_alias", _default_go_alias)

    imports: list[tuple[str, int, str]] = []
    aliases: list[tuple[str, str]] = []
    import_lines: set[int] = set()
    in_block = False

    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if in_block:
            import_lines.add(lineno)
            if stripped == ")":
                in_block = False
                continue
            if not stripped or stripped.startswith("//"):
                continue
            m_entry = go_entry_re.match(raw_line)
            if m_entry:
                alias, path = m_entry.group(1) or "", m_entry.group(2)
                imports.append((path, lineno, str(trim_fn(raw_line))))
                if alias != "_":
                    aliases.append((alias or str(default_alias_fn(path)), path))
            continue

        if go_block_start_re.match(raw_line):
            in_block = True
            import_lines.add(lineno)
            continue

        m_single = go_single_re.match(raw_line)
        if m_single:
            import_lines.add(lineno)
            alias, path = m_single.group(1) or "", m_single.group(2)
            imports.append((path, lineno, str(trim_fn(raw_line))))
            if alias != "_":
                aliases.append((alias or str(default_alias_fn(path)), path))

    if not imports:
        return None

    invoked: dict[str, list[tuple[str, int, str]]] = {}
    alias_pairs = [
        (path, re.compile(rf"\b{re.escape(alias)}\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\("))
        for alias, path in aliases
        if alias and alias != "."
    ]
    dot_paths = [path for alias, path in aliases if alias == "."]
    call_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")

    for lineno, raw_line in enumerate(lines, start=1):
        if lineno in import_lines:
            continue
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "/*", "*")):
            continue
        snippet = str(trim_fn(raw_line))
        for path, rx in alias_pairs:
            for m in rx.finditer(raw_line):
                invoked.setdefault(path, []).append((m.group(1), lineno, snippet))
        if dot_paths:
            for m in call_re.finditer(raw_line):
                for path in dot_paths:
                    invoked.setdefault(path, []).append((m.group(1), lineno, snippet))

    record_cls = _rss_attr("_FileImportRecord", _FileImportRecord)
    record: _FileImportRecord = record_cls(
        lang="go",
        file_path=rel_posix,
        imports=imports,
        invoked_symbols=invoked,
    )
    return record


def _scan_source_imports(root: Path) -> tuple[list[_FileImportRecord], int]:
    skip_dirs = _rss_attr("_SKIP_DIRS", _SKIP_DIRS)
    is_test_path_fn = _rss_attr("_is_test_path", _is_test_path)
    source_exts = _rss_attr("_SOURCE_EXTS", _SOURCE_EXTS)
    max_bytes = int(_rss_attr("_MAX_SOURCE_BYTES", _MAX_SOURCE_BYTES))
    py_exts = _rss_attr("_PY_EXTS", _PY_EXTS)
    js_exts = _rss_attr("_JS_EXTS", _JS_EXTS)
    java_exts = _rss_attr("_JAVA_EXTS", _JAVA_EXTS)
    extract_py_fn = _rss_attr("_extract_python_facts", _extract_python_facts)
    extract_js_fn = _rss_attr("_extract_js_facts", _extract_js_facts)
    extract_java_fn = _rss_attr("_extract_java_facts", _extract_java_facts)
    extract_go_fn = _rss_attr("_extract_go_facts", _extract_go_facts)

    records: list[_FileImportRecord] = []
    scanned_count = 0

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in skip_dirs and not (current / d).is_symlink()
        ]
        for filename in sorted(filenames):
            fpath = current / filename
            if fpath.is_symlink() or not fpath.is_file():
                continue
            rel_posix = fpath.relative_to(root).as_posix()
            if is_test_path_fn(rel_posix):
                continue
            ext = fpath.suffix.lower()
            if ext not in source_exts:
                continue
            try:
                if fpath.stat().st_size > max_bytes:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            scanned_count += 1
            rec: _FileImportRecord | None
            if ext in py_exts:
                rec = extract_py_fn(rel_posix, text)
            elif ext in js_exts:
                rec = extract_js_fn(rel_posix, text)
            elif ext in java_exts:
                rec = extract_java_fn(rel_posix, text)
            else:
                rec = extract_go_fn(rel_posix, text)
            if rec is not None:
                records.append(rec)

    return records, scanned_count
