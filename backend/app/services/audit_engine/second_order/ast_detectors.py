"""Language symbol span extractors and ORM/MyBatis model indexers."""

from __future__ import annotations

import ast
import heapq
import re
from pathlib import Path

from . import _so_attr
from .models import (
    _SQL_NOISE_TABLES,
    _camel_to_snake,
    _clip_snippet,
    _MyBatisStmt,
    _normalize_column,
    _normalize_table_name,
    _RepoModelIndex,
    _SymbolSpan,
)

_JAVA_METHOD_SIG_RE = re.compile(
    r"^[ \t]*(?:(?:public|protected|private|static|final|synchronized|default|abstract)[ \t]+)*"
    r"[A-Za-z_][\w<>\[\]., ?]{0,80}[ \t]+([A-Za-z_]\w*)[ \t]*\("
)

_GO_FUNC_SIG_RE = re.compile(
    r"^\s*func\s+(?:\(\s*\w+\s+\*?([A-Za-z_]\w*)\s*\)\s+)?([A-Za-z_]\w*)\s*\("
)

_JS_FUNC_SIG_RE = re.compile(
    r"^[ \t]*(?:export[ \t]+)?(?:default[ \t]+)?(?:async[ \t]+)?function[ \t]+([A-Za-z_]\w*)[ \t]*\(|"
    r"^[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+([A-Za-z_]\w*)[ \t]*=[ \t]*(?:async[ \t]*)?(?:\([^)\n]{0,200}\)|[A-Za-z_]\w*)[ \t]*=>|"
    r"^[ \t]*(?:public[ \t]+|private[ \t]+|protected[ \t]+)?(?:async[ \t]+)?([A-Za-z_]\w*)[ \t]*\([^;\n]{0,200}\)(?:[ \t]*:[ \t]*[\w<>|&\[\]]{1,60}(?:[ \t]*[\w<>|&\[\]]{1,40}){0,3})?[ \t]*\{"
)

_JS_RESERVED_NAMES = frozenset(
    {"if", "for", "while", "switch", "catch", "function", "return", "else", "do", "try"}
)

_JAVA_RESERVED_NAMES = frozenset(
    {"if", "for", "while", "switch", "catch", "new", "return", "synchronized", "super", "this"}
)

_JAVA_TABLE_ANN_RE = re.compile(
    r"@Table\s*\([^)]{0,200}\bname\s*=\s*\"([^\"]{1,120})\"", re.IGNORECASE | re.DOTALL
)

_JAVA_ENTITY_ANN_RE = re.compile(r"@Entity(?:\s*\(([^)]{0,200})\))?", re.DOTALL)

_JAVA_ENTITY_NAME_RE = re.compile(r"\bname\s*=\s*\"([^\"]{1,120})\"")

_JAVA_CLASS_DECL_RE = re.compile(r"(?<![A-Za-z0-9_.])class\s+([A-Za-z_]\w*)")

_JAVA_FIELD_DECL_RE = re.compile(
    r"^[ \t]*(?:private|protected)[ \t]+(?:final[ \t]+)?"
    r"[A-Za-z_][\w<>\[\],.?]{0,48}(?:[ \t]+[\w<>\[\],.?]{1,32}){0,2}[ \t]+([A-Za-z_]\w*)[ \t]*[;=]",
    re.MULTILINE,
)

_JAVA_COLUMN_ANN_RE = re.compile(
    r"@Column\s*\([^)]{0,200}\bname\s*=\s*\"([^\"]{1,120})\"", re.DOTALL
)

_GO_TABLE_NAME_RE = re.compile(
    r"func\s*\(\s*(?:\w+\s+)?\*?([A-Za-z_]\w*)\s*\)\s*TableName\s*\(\s*\)\s*string\s*\{[^}]{0,300}"
    r"return\s+[\"']([^\"']{1,120})[\"']",
    re.DOTALL,
)

_GO_STRUCT_RE = re.compile(r"\btype\s+([A-Za-z_]\w*)\s+struct\s*\{")

_PRISMA_MODEL_RE = re.compile(r"\bmodel\s+([A-Za-z_]\w*)\s*\{([^}]{0,8000})\}", re.DOTALL)

_PRISMA_MAP_RE = re.compile(r'@@map\s*\(\s*"([^"]{1,120})"\s*\)')

_TYPEORM_ENTITY_RE = re.compile(
    r"@Entity\s*\(\s*(?:[\"']([^\"']{1,120})[\"']|\{[^}]{0,200}\bname\s*:\s*[\"']([^\"']{1,120})[\"'][^}]{0,200}\})?\s*\)"
    r"\s*(?:export\s+)?class\s+([A-Za-z_]\w*)",
    re.DOTALL,
)

_SEQUELIZE_DEFINE_RE = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*\w+\.define\s*\(\s*[\"']([^\"']{1,120})[\"']"
)

_SEQUELIZE_TABLE_NAME_RE = re.compile(r"\btableName\s*:\s*[\"']([A-Za-z_]\w*)[\"']")

_MYBATIS_NAMESPACE_RE = re.compile(
    r"<mapper\b[^>]{0,200}\bnamespace\s*=\s*[\"']([^\"']{1,200})[\"']", re.I
)

_MYBATIS_SQL_FRAG_RE = re.compile(
    r"<sql\b[^>]{0,200}\bid\s*=\s*[\"']([^\"']{1,120})[\"'][^>]{0,200}>((?:[^<]|<(?!/?sql\b))*?)</sql>",
    re.IGNORECASE | re.DOTALL,
)

_MYBATIS_INCLUDE_RE = re.compile(
    r"<include\b[^>]{0,200}\brefid\s*=\s*[\"']([^\"']{1,120})[\"'][^>]{0,200}(?:/>|>\s*.{0,300}?</include>)",
    re.IGNORECASE | re.DOTALL,
)

_MYBATIS_STMT_RE = re.compile(
    r"<(insert|update|select|delete)\b[^>]{0,200}\bid\s*=\s*[\"']([^\"']{1,120})[\"'][^>]{0,200}>"
    r"((?:[^<]|<(?!/?\1\b))*?)</\1>",
    re.IGNORECASE | re.DOTALL,
)

_MYBATIS_RESULT_PROP_RE = re.compile(r"\bcolumn\s*=\s*[\"']([A-Za-z_]\w*)[\"']", re.IGNORECASE)

_MYBATIS_PARAM_RE = re.compile(r"[#$]\{\s*([A-Za-z_]\w*)")

_MYBATIS_INTERP_RE = re.compile(r"\$\{[^}]+\}")

_SQL_INSERT_RE = re.compile(
    r"\b(?:INSERT\s+(?:(?:LOW_PRIORITY|DELAYED|HIGH_PRIORITY|IGNORE)\s+)?"
    r"(?:OR\s+\w+\s+)?INTO|REPLACE\s+(?:(?:LOW_PRIORITY|DELAYED)\s+)?INTO)"
    r"\s+[`\"'\[]?(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)[`\"'\]]?"
    r"(?:\s*\(([^)]{1,400})\))?",
    re.IGNORECASE,
)

_SQL_UPDATE_RE = re.compile(
    r"\bUPDATE\s+(?:(?:LOW_PRIORITY|IGNORE)\s+)?[`\"'\[]?(?:[A-Za-z_]\w*\.)?"
    r"([A-Za-z_]\w*)[`\"'\]]?\s+SET\s+([^;\n]{1,500})",
    re.IGNORECASE,
)

_SQL_SELECT_RE = re.compile(
    r"\bSELECT\s+(.{1,300}?)\s+FROM\s+[`\"'\[]?(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)[`\"'\]]?",
    re.IGNORECASE | re.DOTALL,
)

_MYBATIS_SELECT_RE = re.compile(
    r"\bSELECT\s+(.{1,1200}?)\s+FROM\s+[`\"'\[]?(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)[`\"'\]]?",
    re.IGNORECASE | re.DOTALL,
)

_SQL_SET_COL_RE = re.compile(r"(?:^|,)\s*[`\"'\[]?(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)[`\"'\]]?\s*=")

_SQL_COL_TOKEN_RE = re.compile(r"^[`\"'\[]?(?:[A-Za-z_]\w*\.)?([A-Za-z_]\w*)[`\"'\]]?$")

_JAVA_STR_CONCAT_RE = re.compile(r'"\s*\+\s*"')

_JAVA_REPO_VAR_RE = re.compile(r"\b([A-Za-z_]\w*?)(?:Repository|Repo|Dao|DAO|Mapper)\b")

_STR_CONST_RE = re.compile(
    r"^[ \t]*(?:(?:public|private|protected|static|final|const|let|var|val)[ \t]+)*"
    r"(?:String[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?::=?|=)[ \t]*"
    r"(?:Path\s*\(\s*)?[fFrRbB]?[\"']([^\"'\n]{2,120})[\"']",
    re.MULTILINE,
)


def _count_braces_outside_strings(line: str) -> tuple[int, int]:
    opens = 0
    closes = 0
    in_quote: str | None = None
    escaped = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if escaped:
            escaped = False
            i += 1
            continue
        if in_quote:
            if ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch in {"'", '"', "`"}:
            in_quote = ch
        elif ch == "{":
            opens += 1
        elif ch == "}":
            closes += 1
        i += 1
    return opens, closes


def _extract_symbol_spans(rel_path: str, text: str) -> list[_SymbolSpan]:
    suffix = _so_attr("Path", Path)(rel_path).suffix.lower()
    if (
        suffix == ".py"
        and (spans := _so_attr("_extract_python_spans", _extract_python_spans)(text)) is not None
    ):
        return spans
    if suffix == ".go":
        return _so_attr("_extract_go_spans", _extract_go_spans)(text)
    if suffix == ".java" or suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        is_j = suffix == ".java"
        sig = _so_attr(
            "_JAVA_METHOD_SIG_RE" if is_j else "_JS_FUNC_SIG_RE",
            _JAVA_METHOD_SIG_RE if is_j else _JS_FUNC_SIG_RE,
        )
        res = _so_attr(
            "_JAVA_RESERVED_NAMES" if is_j else "_JS_RESERVED_NAMES",
            _JAVA_RESERVED_NAMES if is_j else _JS_RESERVED_NAMES,
        )
        return _so_attr("_extract_brace_spans", _extract_brace_spans)(text, sig, res, is_java=is_j)
    return []


def _extract_python_spans(text: str) -> list[_SymbolSpan] | None:
    ast_mod = _so_attr("ast", ast)
    try:
        tree = ast_mod.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None
    lines = text.splitlines()
    spans: list[_SymbolSpan] = []
    sym_cls = _so_attr("_SymbolSpan", _SymbolSpan)
    func_types = (ast_mod.FunctionDef, ast_mod.AsyncFunctionDef)
    stack: list[tuple[ast.AST, str | None]] = [(tree, None)]
    while stack:
        node, cls_name = stack.pop()
        if isinstance(node, ast_mod.ClassDef):
            stack.extend((stmt, node.name) for stmt in reversed(node.body))
            continue
        if isinstance(node, func_types):
            start = node.lineno
            end = getattr(node, "end_lineno", start) or start
            deco_start = min((d.lineno for d in node.decorator_list), default=start)
            decos = "\n".join(lines[deco_start - 1 : max(start - 1, deco_start - 1)])
            name = f"{cls_name}.{node.name}" if cls_name else node.name
            spans.append(sym_cls(name, node.name, start, end, decos))
            stack.extend((stmt, cls_name) for stmt in reversed(node.body))
            continue
        children = list(ast_mod.iter_child_nodes(node))
        stack.extend((child, cls_name) for child in reversed(children))
    spans.sort(key=lambda s: (s.line_start, s.line_end))
    return spans


def _extract_go_spans(text: str) -> list[_SymbolSpan]:
    lines = text.splitlines()
    spans: list[_SymbolSpan] = []
    sig_re = _so_attr("_GO_FUNC_SIG_RE", _GO_FUNC_SIG_RE)
    count_braces = _so_attr("_count_braces_outside_strings", _count_braces_outside_strings)
    sym_cls = _so_attr("_SymbolSpan", _SymbolSpan)
    i = 0
    while i < len(lines):
        m = sig_re.match(lines[i])
        if m:
            recv, fn = m.group(1), m.group(2)
            full_name = f"{recv}.{fn}" if recv else fn
            start = i + 1
            depth = 0
            seen_open = False
            end = len(lines)
            for j in range(i, len(lines)):
                op, cl = count_braces(lines[j])
                if op > 0:
                    seen_open = True
                depth += op - cl
                if seen_open and depth <= 0:
                    end = j + 1
                    break
            spans.append(sym_cls(name=full_name, short_name=fn, line_start=start, line_end=end))
            i = max(i + 1, end)
            continue
        i += 1
    return spans


def _extract_brace_spans(
    text: str,
    sig_re: re.Pattern[str],
    reserved: frozenset[str],
    *,
    is_java: bool,
) -> list[_SymbolSpan]:
    lines = text.splitlines()
    spans: list[_SymbolSpan] = []
    class_name: str | None = None
    if is_java:
        cm = _so_attr("_JAVA_CLASS_DECL_RE", _JAVA_CLASS_DECL_RE).search(text)
        if cm:
            class_name = cm.group(1)
    count_braces = _so_attr("_count_braces_outside_strings", _count_braces_outside_strings)
    sym_cls = _so_attr("_SymbolSpan", _SymbolSpan)
    braces = [count_braces(ln) for ln in lines]
    pref = [0]
    for op, cl in braces:
        pref.append(pref[-1] + op - cl)
    # Track open methods in a max-heap by -target_pref so inner closes before outer in O(N log N).
    open_heap: list[tuple[int, int]] = []
    close_at_k: dict[int, list[int]] = {}
    pending_decos: list[str] = []
    n_lines = len(lines)
    i = 0
    while i < n_lines:
        cur_after = pref[i + 1]
        while open_heap and -open_heap[0][0] >= cur_after:
            _, s_idx = heapq.heappop(open_heap)
            sp = spans[s_idx]
            spans[s_idx] = sym_cls(sp.name, sp.short_name, sp.line_start, i + 1, sp.decorators)
        for s_idx in close_at_k.pop(i, ()):
            heapq.heappush(open_heap, (-pref[i], s_idx))
        stripped = lines[i].strip()
        if is_java and stripped.startswith("@"):
            pending_decos.append(stripped)
            i += 1
            continue
        m = sig_re.match(lines[i])
        if m:
            fn = next((g for g in m.groups() if g), "")
            if fn and fn not in reserved and not stripped.endswith(";"):
                full_name = f"{class_name}.{fn}" if class_name else fn
                start = i + 1
                end = min(n_lines, start + 120)
                first_open = next(
                    (k for k in range(i, min(n_lines, i + 8)) if braces[k][0] > 0), -1
                )
                if first_open < 0 and n_lines - i > 7:
                    end = i + 8
                elif first_open >= 0 and pref[first_open + 1] <= pref[i]:
                    end = first_open + 1
                sp_idx = len(spans)
                spans.append(sym_cls(full_name, fn, start, end, "\n".join(pending_decos)))
                if first_open >= 0 and pref[first_open + 1] > pref[i]:
                    if first_open == i:
                        heapq.heappush(open_heap, (-pref[i], sp_idx))
                    else:
                        close_at_k.setdefault(first_open, []).append(sp_idx)
                pending_decos = []
                i += 1
                continue
        if stripped and not stripped.startswith(("*", "/*", "//")):
            pending_decos = []
        i += 1
    return spans


def _symbol_at_line(spans: list[_SymbolSpan], line_no: int) -> _SymbolSpan | None:
    best: _SymbolSpan | None = None
    for sp in spans:
        if sp.line_start <= line_no <= sp.line_end:
            if best is None or (sp.line_end - sp.line_start) <= (best.line_end - best.line_start):
                best = sp
    return best


def _extract_string_constants(text: str) -> dict[str, str]:
    constants: dict[str, str] = {}
    for m in _so_attr("_STR_CONST_RE", _STR_CONST_RE).finditer(text):
        name, val = m.group(1), m.group(2)
        if name and val:
            constants[name] = val
    return constants


def _build_model_index(files: list[tuple[str, str]]) -> _RepoModelIndex:
    idx = _so_attr("_RepoModelIndex", _RepoModelIndex)()
    path_cls = _so_attr("Path", Path)
    ns_re = _so_attr("_MYBATIS_NAMESPACE_RE", _MYBATIS_NAMESPACE_RE)
    frag_re = _so_attr("_MYBATIS_SQL_FRAG_RE", _MYBATIS_SQL_FRAG_RE)
    mybatis_frags: dict[tuple[str, str], str] = {}
    for rel, text in files:
        if path_cls(rel).suffix.lower() != ".xml":
            continue
        ns_match = ns_re.search(text)
        if not ns_match:
            continue
        ns_full = ns_match.group(1).strip()
        ns_short = ns_full.rsplit(".", 1)[-1]
        for fm in frag_re.finditer(text):
            frag_id = fm.group(1).strip()
            if frag_id:
                mybatis_frags[(ns_full, frag_id)] = fm.group(2)
                mybatis_frags.setdefault((ns_short, frag_id), fm.group(2))
    handlers = {
        ".java": _so_attr("_index_java_entity", _index_java_entity),
        ".py": _so_attr("_index_python_models", _index_python_models),
        ".go": _so_attr("_index_go_models", _index_go_models),
        ".prisma": _so_attr("_index_prisma_models", _index_prisma_models),
    }
    node_idx = _so_attr("_index_node_models", _index_node_models)
    xml_idx = _so_attr("_index_mybatis_xml", _index_mybatis_xml)
    for rel, text in files:
        suffix = path_cls(rel).suffix.lower()
        if suffix == ".xml":
            xml_idx(rel, text, idx, mybatis_frags)
        elif suffix in handlers:
            handlers[suffix](text, idx)
        elif suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
            node_idx(text, idx)
    return idx


def _expand_mybatis_includes(
    body: str,
    ns_full: str,
    ns_short: str,
    frags: dict[tuple[str, str], str],
    *,
    depth: int = 0,
) -> str:
    if depth >= 3 or "<include" not in body.lower() or not frags:
        return body
    expand_fn = _so_attr("_expand_mybatis_includes", _expand_mybatis_includes)

    def _replace(match: re.Match[str]) -> str:
        refid = match.group(1).strip()
        frag = frags.get((ns_full, refid)) or frags.get((ns_short, refid))
        if frag is None and "." in refid:
            ref_ns, ref_id = refid.rsplit(".", 1)
            frag = frags.get((ref_ns, ref_id)) or frags.get((ref_ns.rsplit(".", 1)[-1], ref_id))
        if frag is None:
            return match.group(0)
        return expand_fn(frag, ns_full, ns_short, frags, depth=depth + 1)

    return _so_attr("_MYBATIS_INCLUDE_RE", _MYBATIS_INCLUDE_RE).sub(_replace, body)


def _index_mybatis_xml(
    rel: str,
    text: str,
    idx: _RepoModelIndex,
    mybatis_frags: dict[tuple[str, str], str] | None = None,
) -> None:
    ns_match = _so_attr("_MYBATIS_NAMESPACE_RE", _MYBATIS_NAMESPACE_RE).search(text)
    if not ns_match:
        return
    ns_full = ns_match.group(1).strip()
    ns_short = ns_full.rsplit(".", 1)[-1]
    norm_col = _so_attr("_normalize_column", _normalize_column)
    expand_fn = _so_attr("_expand_mybatis_includes", _expand_mybatis_includes)
    param_re = _so_attr("_MYBATIS_PARAM_RE", _MYBATIS_PARAM_RE)
    result_cols = {
        c
        for raw in _so_attr("_MYBATIS_RESULT_PROP_RE", _MYBATIS_RESULT_PROP_RE).findall(text)
        if (c := norm_col(raw))
    }
    frags = mybatis_frags or {}
    for m in _so_attr("_MYBATIS_STMT_RE", _MYBATIS_STMT_RE).finditer(text):
        kind, stmt_id = m.group(1).lower(), m.group(2).strip()
        body = expand_fn(m.group(3), ns_full, ns_short, frags)
        line_no = text.count("\n", 0, m.start()) + 1
        table = ""
        cols: list[str] = []
        if kind in {"insert", "update"}:
            table, cols = _so_attr(
                "_extract_sql_write_table_and_cols", _extract_sql_write_table_and_cols
            )(body)
        elif kind == "select" and (
            sm := _so_attr("_MYBATIS_SELECT_RE", _MYBATIS_SELECT_RE).search(body)
        ):
            table = _so_attr("_normalize_table_name", _normalize_table_name)(sm.group(2))
            cols = _so_attr("_extract_select_columns", _extract_select_columns)(sm.group(1))
        if not cols and kind in {"insert", "update"}:
            cols = sorted({c for raw in param_re.findall(body) if (c := norm_col(raw))})
        elif not cols and kind == "select" and result_cols:
            cols = sorted(result_cols)
        if table:
            idx.table_columns[table].update(cols)
        stmt = _so_attr("_MyBatisStmt", _MyBatisStmt)(
            kind,
            ns_short,
            stmt_id,
            table,
            cols,
            rel,
            line_no,
            bool(_so_attr("_MYBATIS_INTERP_RE", _MYBATIS_INTERP_RE).search(body)),
            _so_attr("_clip_snippet", _clip_snippet)(f'<{kind} id="{stmt_id}"> {body}'),
        )
        idx.mybatis_stmts[(ns_short, stmt_id)] = stmt
        idx.mybatis_by_id[stmt_id].append(stmt)


def _index_java_entity(text: str, idx: _RepoModelIndex) -> None:
    if "@Table" not in text and "@Entity" not in text:
        return
    cls_m = _so_attr("_JAVA_CLASS_DECL_RE", _JAVA_CLASS_DECL_RE).search(text)
    if not cls_m:
        return
    cls_name = cls_m.group(1)
    norm_tbl = _so_attr("_normalize_table_name", _normalize_table_name)
    norm_col = _so_attr("_normalize_column", _normalize_column)
    table = ""
    if tm := _so_attr("_JAVA_TABLE_ANN_RE", _JAVA_TABLE_ANN_RE).search(text):
        table = norm_tbl(tm.group(1))
    elif em := _so_attr("_JAVA_ENTITY_ANN_RE", _JAVA_ENTITY_ANN_RE).search(text):
        if em.group(1) and (
            nm := _so_attr("_JAVA_ENTITY_NAME_RE", _JAVA_ENTITY_NAME_RE).search(em.group(1))
        ):
            table = norm_tbl(nm.group(1))
        if not table:
            table = norm_tbl(_so_attr("_camel_to_snake", _camel_to_snake)(cls_name))
    if not table:
        return
    idx.model_to_table[cls_name] = table
    col_matches = _so_attr("_JAVA_COLUMN_ANN_RE", _JAVA_COLUMN_ANN_RE).findall(text)
    fld_matches = _so_attr("_JAVA_FIELD_DECL_RE", _JAVA_FIELD_DECL_RE).findall(text)
    cols = {norm_col(raw) for raw in [*col_matches, *fld_matches]}
    cols.discard("")
    idx.table_columns[table].update(cols)


def _index_python_models(text: str, idx: _RepoModelIndex) -> None:
    ast_mod = _so_attr("ast", ast)
    try:
        tree = ast_mod.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return
    norm_tbl = _so_attr("_normalize_table_name", _normalize_table_name)
    norm_col = _so_attr("_normalize_column", _normalize_column)
    c2s = _so_attr("_camel_to_snake", _camel_to_snake)
    for node in ast_mod.walk(tree):
        if not isinstance(node, ast_mod.ClassDef):
            continue
        table, cols = "", set()
        for stmt in node.body:
            if isinstance(stmt, ast_mod.Assign):
                for tgt in stmt.targets:
                    if not isinstance(tgt, ast_mod.Name):
                        continue
                    if (
                        tgt.id == "__tablename__"
                        and isinstance(stmt.value, ast_mod.Constant)
                        and isinstance(stmt.value.value, str)
                    ):
                        table = norm_tbl(stmt.value.value)
                    elif isinstance(stmt.value, ast_mod.Call):
                        callee = (
                            ast_mod.unparse(stmt.value.func) if hasattr(ast_mod, "unparse") else ""
                        )
                        if any(tok in callee for tok in ("Column", "mapped_column", "Field")):
                            cols.add(norm_col(tgt.id))
            elif isinstance(stmt, ast_mod.AnnAssign) and isinstance(stmt.target, ast_mod.Name):
                cols.add(norm_col(stmt.target.id))
            elif isinstance(stmt, ast_mod.ClassDef) and stmt.name == "Meta":
                for ms in stmt.body:
                    if (
                        isinstance(ms, ast_mod.Assign)
                        and isinstance(ms.value, ast_mod.Constant)
                        and isinstance(ms.value.value, str)
                        and any(
                            isinstance(t, ast_mod.Name) and t.id == "db_table" for t in ms.targets
                        )
                    ):
                        table = norm_tbl(ms.value.value)
        if not table:
            bnames = {
                b.id if isinstance(b, ast_mod.Name) else getattr(b, "attr", "") for b in node.bases
            }
            if bnames & {"Model", "Base", "DeclarativeBase"}:
                table = norm_tbl(c2s(node.name))
        if table:
            idx.model_to_table[node.name] = table
            cols.discard("")
            idx.table_columns[table].update(cols)


def _index_go_models(text: str, idx: _RepoModelIndex) -> None:
    norm_tbl = _so_attr("_normalize_table_name", _normalize_table_name)
    c2s = _so_attr("_camel_to_snake", _camel_to_snake)
    for m in _so_attr("_GO_TABLE_NAME_RE", _GO_TABLE_NAME_RE).finditer(text):
        if table := norm_tbl(m.group(2)):
            idx.model_to_table[m.group(1)] = table
    for m in _so_attr("_GO_STRUCT_RE", _GO_STRUCT_RE).finditer(text):
        struct_name = m.group(1)
        if struct_name not in idx.model_to_table and (cand := norm_tbl(c2s(struct_name))):
            idx.model_to_table[struct_name] = cand


def _index_prisma_models(text: str, idx: _RepoModelIndex) -> None:
    norm_tbl = _so_attr("_normalize_table_name", _normalize_table_name)
    norm_col = _so_attr("_normalize_column", _normalize_column)
    c2s = _so_attr("_camel_to_snake", _camel_to_snake)
    map_re = _so_attr("_PRISMA_MAP_RE", _PRISMA_MAP_RE)
    re_mod = _so_attr("re", re)
    for m in _so_attr("_PRISMA_MODEL_RE", _PRISMA_MODEL_RE).finditer(text):
        model_name, body = m.group(1), m.group(2)
        mm = map_re.search(body)
        table = norm_tbl(mm.group(1) if mm else c2s(model_name))
        if not table:
            continue
        idx.model_to_table[model_name] = table
        idx.model_to_table[model_name[0].lower() + model_name[1:]] = table
        cols = {
            col
            for line in body.splitlines()
            if (st := line.strip())
            and not st.startswith(("//", "@@"))
            and (fm := re_mod.match(r"^([A-Za-z_]\w*)\s+", st))
            and (col := norm_col(fm.group(1)))
        }
        idx.table_columns[table].update(cols)


def _index_node_models(text: str, idx: _RepoModelIndex) -> None:
    norm_tbl = _so_attr("_normalize_table_name", _normalize_table_name)
    c2s = _so_attr("_camel_to_snake", _camel_to_snake)
    for m in _so_attr("_TYPEORM_ENTITY_RE", _TYPEORM_ENTITY_RE).finditer(text):
        cls_name = m.group(3)
        if table := norm_tbl(m.group(1) or m.group(2) or c2s(cls_name)):
            idx.model_to_table[cls_name] = table
            idx.model_to_table[cls_name[0].lower() + cls_name[1:]] = table
    for m in _so_attr("_SEQUELIZE_DEFINE_RE", _SEQUELIZE_DEFINE_RE).finditer(text):
        if table := norm_tbl(m.group(2)):
            idx.model_to_table[m.group(1)] = table
    if "Model.init" in text or ".init(" in text:
        tm = _so_attr("_SEQUELIZE_TABLE_NAME_RE", _SEQUELIZE_TABLE_NAME_RE).search(text)
        cm = _so_attr("re", re).search(r"\bclass\s+([A-Za-z_]\w*)\s+extends\s+Model\b", text)
        if tm and cm and (table := norm_tbl(tm.group(1))):
            idx.model_to_table[cm.group(1)] = table


def _extract_sql_write_table_and_cols(snippet: str) -> tuple[str, list[str]]:
    norm = _so_attr("_JAVA_STR_CONCAT_RE", _JAVA_STR_CONCAT_RE).sub("", snippet)
    norm_tbl = _so_attr("_normalize_table_name", _normalize_table_name)
    norm_col = _so_attr("_normalize_column", _normalize_column)
    if im := _so_attr("_SQL_INSERT_RE", _SQL_INSERT_RE).search(norm):
        table = norm_tbl(im.group(1))
        cols = [c for p in (im.group(2) or "").split(",") if (c := norm_col(p))]
        return table, sorted(set(cols))
    if um := _so_attr("_SQL_UPDATE_RE", _SQL_UPDATE_RE).search(norm):
        re_mod = _so_attr("re", re)
        table = norm_tbl(um.group(1))
        set_clause = re_mod.split(r"\bWHERE\b", um.group(2), maxsplit=1, flags=re_mod.IGNORECASE)[0]
        set_re = _so_attr("_SQL_SET_COL_RE", _SQL_SET_COL_RE)
        cols = sorted({c for raw in set_re.findall(set_clause) if (c := norm_col(raw))})
        return table, cols
    return "", []


def _extract_select_columns(select_clause: str) -> list[str]:
    cleaned = select_clause.strip()
    if cleaned == "*" or not cleaned:
        return []
    re_mod = _so_attr("re", re)
    tok_re = _so_attr("_SQL_COL_TOKEN_RE", _SQL_COL_TOKEN_RE)
    norm_col = _so_attr("_normalize_column", _normalize_column)
    noise = _so_attr("_SQL_NOISE_TABLES", _SQL_NOISE_TABLES)
    cols: set[str] = set()
    for part in cleaned.split(","):
        if not (token := part.strip()):
            continue
        token = re_mod.split(r"\s+AS\s+", token, maxsplit=1, flags=re_mod.IGNORECASE)[0].strip()
        if cm := tok_re.match(token):
            if (col := norm_col(cm.group(1))) and col not in noise:
                cols.add(col)
    return sorted(cols)


def _resolve_model_table(raw_name: str, model_idx: _RepoModelIndex) -> str:
    if not raw_name:
        return ""
    if raw_name in model_idx.model_to_table:
        return model_idx.model_to_table[raw_name]
    lower_first = raw_name[0].lower() + raw_name[1:]
    if lower_first in model_idx.model_to_table:
        return model_idx.model_to_table[lower_first]
    norm_tbl = _so_attr("_normalize_table_name", _normalize_table_name)
    c2s = _so_attr("_camel_to_snake", _camel_to_snake)
    if rm := _so_attr("_JAVA_REPO_VAR_RE", _JAVA_REPO_VAR_RE).match(raw_name):
        stem = rm.group(1)
        for cand in (stem, stem[0].upper() + stem[1:], stem.lower()):
            if cand in model_idx.model_to_table:
                return model_idx.model_to_table[cand]
        return norm_tbl(c2s(stem))
    return norm_tbl(c2s(raw_name))


def _resolve_cols_for_target(
    explicit_cols: list[str], table: str, model_idx: _RepoModelIndex
) -> list[str]:
    if explicit_cols:
        return sorted(set(explicit_cols))
    return sorted(model_idx.table_columns.get(table, ()))


def _pick_matching_mybatis_stmt(recv: str, stmts: list[_MyBatisStmt]) -> _MyBatisStmt | None:
    re_mod = _so_attr("re", re)
    recv_low = recv.lower()
    for stmt in stmts:
        ns_low = stmt.namespace_short.lower()
        ns_stem = re_mod.sub(r"(?:mapper|dao|repository|repo)$", "", ns_low)
        if ns_stem and ns_stem in recv_low:
            return stmt
        if len(stmts) == 1 and (
            ns_low in recv_low
            or recv_low in ns_low
            or any(t in recv_low for t in ("mapper", "dao"))
        ):
            return stmt
    return None
