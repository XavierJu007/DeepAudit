"""Language symbol span extractors and ORM/MyBatis model indexers."""

from __future__ import annotations

import ast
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
    r"^\s*(?:public|protected|private|static|final|synchronized|default|abstract|\s)+"
    r"[\w<>\[\], ?]+\s+([A-Za-z_]\w*)\s*\("
)

_GO_FUNC_SIG_RE = re.compile(
    r"^\s*func\s+(?:\(\s*\w+\s+\*?([A-Za-z_]\w*)\s*\)\s+)?([A-Za-z_]\w*)\s*\("
)

_JS_FUNC_SIG_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\(|"
    r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_]\w*)\s*=>|"
    r"^\s*(?:public\s+|private\s+|protected\s+)?(?:async\s+)?([A-Za-z_]\w*)\s*\([^;]*\)\s*(?::\s*[\w<>|&\[\]\s]+)?\s*\{"
)

_JS_RESERVED_NAMES = frozenset(
    {"if", "for", "while", "switch", "catch", "function", "return", "else", "do", "try"}
)

_JAVA_RESERVED_NAMES = frozenset(
    {"if", "for", "while", "switch", "catch", "new", "return", "synchronized", "super", "this"}
)

_JAVA_TABLE_ANN_RE = re.compile(
    r"@Table\s*\([^)]*\bname\s*=\s*\"([^\"]+)\"", re.IGNORECASE | re.DOTALL
)

_JAVA_ENTITY_ANN_RE = re.compile(r"@Entity(?:\s*\(([^)]*)\))?", re.DOTALL)

_JAVA_ENTITY_NAME_RE = re.compile(r"\bname\s*=\s*\"([^\"]+)\"")

_JAVA_CLASS_DECL_RE = re.compile(r"\b(?:public\s+|abstract\s+|final\s+)*class\s+([A-Za-z_]\w*)")

_JAVA_FIELD_DECL_RE = re.compile(
    r"^\s*(?:private|protected)\s+(?:final\s+)?[\w<>\[\], ?]+\s+([A-Za-z_]\w*)\s*[;=]",
    re.MULTILINE,
)

_JAVA_COLUMN_ANN_RE = re.compile(r"@Column\s*\([^)]*\bname\s*=\s*\"([^\"]+)\"", re.DOTALL)

_GO_TABLE_NAME_RE = re.compile(
    r"func\s*\(\s*(?:\w+\s+)?\*?([A-Za-z_]\w*)\s*\)\s*TableName\s*\(\s*\)\s*string\s*\{[^}]*"
    r"return\s+[\"']([^\"']+)[\"']",
    re.DOTALL,
)

_GO_STRUCT_RE = re.compile(r"\btype\s+([A-Za-z_]\w*)\s+struct\s*\{")

_PRISMA_MODEL_RE = re.compile(r"\bmodel\s+([A-Za-z_]\w*)\s*\{([^}]*)\}", re.DOTALL)

_PRISMA_MAP_RE = re.compile(r'@@map\s*\(\s*"([^"]+)"\s*\)')

_TYPEORM_ENTITY_RE = re.compile(
    r"@Entity\s*\(\s*(?:[\"']([^\"']+)[\"']|\{[^}]*\bname\s*:\s*[\"']([^\"']+)[\"'][^}]*\})?\s*\)"
    r"\s*(?:export\s+)?class\s+([A-Za-z_]\w*)",
    re.DOTALL,
)

_SEQUELIZE_DEFINE_RE = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*\w+\.define\s*\(\s*[\"']([^\"']+)[\"']"
)

_SEQUELIZE_TABLE_NAME_RE = re.compile(r"\btableName\s*:\s*[\"']([A-Za-z_]\w*)[\"']")

_MYBATIS_NAMESPACE_RE = re.compile(r"<mapper\b[^>]*\bnamespace\s*=\s*[\"']([^\"']+)[\"']", re.I)

_MYBATIS_SQL_FRAG_RE = re.compile(
    r"<sql\b[^>]*\bid\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</sql>",
    re.IGNORECASE | re.DOTALL,
)

_MYBATIS_INCLUDE_RE = re.compile(
    r"<include\b[^>]*\brefid\s*=\s*[\"']([^\"']+)[\"'][^>]*?(?:/>|>\s*.*?</include>)",
    re.IGNORECASE | re.DOTALL,
)

_MYBATIS_STMT_RE = re.compile(
    r"<(insert|update|select|delete)\b[^>]*\bid\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</\1>",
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
    r"^\s*(?:(?:public|private|protected|static|final|const|let|var|val)\s+)*"
    r"(?:String\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::=?|=)\s*"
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
    if suffix == ".py":
        spans = _so_attr("_extract_python_spans", _extract_python_spans)(text)
        if spans is not None:
            return spans
    if suffix == ".java":
        return _so_attr("_extract_brace_spans", _extract_brace_spans)(text, _so_attr("_JAVA_METHOD_SIG_RE", _JAVA_METHOD_SIG_RE), _so_attr("_JAVA_RESERVED_NAMES", _JAVA_RESERVED_NAMES), is_java=True)
    if suffix == ".go":
        return _so_attr("_extract_go_spans", _extract_go_spans)(text)
    if suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        return _so_attr("_extract_brace_spans", _extract_brace_spans)(text, _so_attr("_JS_FUNC_SIG_RE", _JS_FUNC_SIG_RE), _so_attr("_JS_RESERVED_NAMES", _JS_RESERVED_NAMES), is_java=False)
    return []

def _extract_python_spans(text: str) -> list[_SymbolSpan] | None:
    try:
        tree = _so_attr("ast", ast).parse(text)
    except SyntaxError:
        return None
    lines = text.splitlines()
    spans: list[_SymbolSpan] = []

    def _visit(node: ast.AST, cls_name: str | None = None) -> None:
        if isinstance(node, _so_attr("ast", ast).ClassDef):
            for stmt in node.body:
                _visit(stmt, node.name)
            return
        if isinstance(node, (_so_attr("ast", ast).FunctionDef, _so_attr("ast", ast).AsyncFunctionDef)):
            start = node.lineno
            end = getattr(node, "end_lineno", start) or start
            deco_start = min((d.lineno for d in node.decorator_list), default=start)
            decos = "\n".join(lines[deco_start - 1 : max(start - 1, deco_start - 1)])
            name = f"{cls_name}.{node.name}" if cls_name else node.name
            spans.append(
                _so_attr("_SymbolSpan", _SymbolSpan)(
                    name=name,
                    short_name=node.name,
                    line_start=start,
                    line_end=end,
                    decorators=decos,
                )
            )
            for stmt in node.body:
                _visit(stmt, cls_name)
            return
        for child in _so_attr("ast", ast).iter_child_nodes(node):
            _visit(child, cls_name)

    _visit(tree)
    spans.sort(key=lambda s: (s.line_start, s.line_end))
    return spans

def _extract_go_spans(text: str) -> list[_SymbolSpan]:
    lines = text.splitlines()
    spans: list[_SymbolSpan] = []
    i = 0
    while i < len(lines):
        m = _so_attr("_GO_FUNC_SIG_RE", _GO_FUNC_SIG_RE).match(lines[i])
        if m:
            recv, fn = m.group(1), m.group(2)
            full_name = f"{recv}.{fn}" if recv else fn
            start = i + 1
            depth = 0
            seen_open = False
            end = len(lines)
            for j in range(i, len(lines)):
                op, cl = _so_attr("_count_braces_outside_strings", _count_braces_outside_strings)(lines[j])
                if op > 0:
                    seen_open = True
                depth += op - cl
                if seen_open and depth <= 0:
                    end = j + 1
                    break
            spans.append(_so_attr("_SymbolSpan", _SymbolSpan)(name=full_name, short_name=fn, line_start=start, line_end=end))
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
    pending_decos: list[str] = []
    i = 0
    while i < len(lines):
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
                depth = 0
                seen_open = False
                end = min(len(lines), start + 120)
                for j in range(i, len(lines)):
                    op, cl = _so_attr("_count_braces_outside_strings", _count_braces_outside_strings)(lines[j])
                    if op > 0:
                        seen_open = True
                    depth += op - cl
                    if seen_open and depth <= 0:
                        end = j + 1
                        break
                    if not seen_open and j - i > 6:
                        end = j + 1
                        break
                spans.append(
                    _so_attr("_SymbolSpan", _SymbolSpan)(
                        name=full_name,
                        short_name=fn,
                        line_start=start,
                        line_end=end,
                        decorators="\n".join(pending_decos),
                    )
                )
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
    mybatis_frags: dict[tuple[str, str], str] = {}
    for rel, text in files:
        if _so_attr("Path", Path)(rel).suffix.lower() != ".xml":
            continue
        ns_match = _so_attr("_MYBATIS_NAMESPACE_RE", _MYBATIS_NAMESPACE_RE).search(text)
        if not ns_match:
            continue
        ns_full = ns_match.group(1).strip()
        ns_short = ns_full.rsplit(".", 1)[-1]
        for fm in _so_attr("_MYBATIS_SQL_FRAG_RE", _MYBATIS_SQL_FRAG_RE).finditer(text):
            frag_id = fm.group(1).strip()
            frag_body = fm.group(2)
            if frag_id:
                mybatis_frags[(ns_full, frag_id)] = frag_body
                mybatis_frags.setdefault((ns_short, frag_id), frag_body)
    for rel, text in files:
        suffix = _so_attr("Path", Path)(rel).suffix.lower()
        if suffix == ".xml":
            _so_attr("_index_mybatis_xml", _index_mybatis_xml)(rel, text, idx, mybatis_frags)
        elif suffix == ".java":
            _so_attr("_index_java_entity", _index_java_entity)(text, idx)
        elif suffix == ".py":
            _so_attr("_index_python_models", _index_python_models)(text, idx)
        elif suffix == ".go":
            _so_attr("_index_go_models", _index_go_models)(text, idx)
        elif suffix == ".prisma":
            _so_attr("_index_prisma_models", _index_prisma_models)(text, idx)
        elif suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
            _so_attr("_index_node_models", _index_node_models)(text, idx)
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

    def _replace(match: re.Match[str]) -> str:
        refid = match.group(1).strip()
        frag = frags.get((ns_full, refid)) or frags.get((ns_short, refid))
        if frag is None and "." in refid:
            ref_ns, ref_id = refid.rsplit(".", 1)
            frag = frags.get((ref_ns, ref_id)) or frags.get((ref_ns.rsplit(".", 1)[-1], ref_id))
        if frag is None:
            return match.group(0)
        return _so_attr("_expand_mybatis_includes", _expand_mybatis_includes)(frag, ns_full, ns_short, frags, depth=depth + 1)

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
    result_cols = {
        c for raw in _so_attr("_MYBATIS_RESULT_PROP_RE", _MYBATIS_RESULT_PROP_RE).findall(text) if (c := _so_attr("_normalize_column", _normalize_column)(raw))
    }
    frags = mybatis_frags or {}
    for m in _so_attr("_MYBATIS_STMT_RE", _MYBATIS_STMT_RE).finditer(text):
        kind = m.group(1).lower()
        stmt_id = m.group(2).strip()
        body = _so_attr("_expand_mybatis_includes", _expand_mybatis_includes)(m.group(3), ns_full, ns_short, frags)
        line_no = text.count("\n", 0, m.start()) + 1
        table = ""
        cols: list[str] = []
        if kind in {"insert", "update"}:
            table, cols = _so_attr("_extract_sql_write_table_and_cols", _extract_sql_write_table_and_cols)(body)
        elif kind == "select":
            sm = _so_attr("_MYBATIS_SELECT_RE", _MYBATIS_SELECT_RE).search(body)
            if sm:
                table = _so_attr("_normalize_table_name", _normalize_table_name)(sm.group(2))
                cols = _so_attr("_extract_select_columns", _extract_select_columns)(sm.group(1))
        if not cols and kind in {"insert", "update"}:
            cols = sorted(
                {c for raw in _so_attr("_MYBATIS_PARAM_RE", _MYBATIS_PARAM_RE).findall(body) if (c := _so_attr("_normalize_column", _normalize_column)(raw))}
            )
        if not cols and kind == "select" and result_cols:
            cols = sorted(result_cols)
        if table:
            idx.table_columns[table].update(cols)
        stmt = _so_attr("_MyBatisStmt", _MyBatisStmt)(
            kind=kind,
            namespace_short=ns_short,
            stmt_id=stmt_id,
            table=table,
            columns=cols,
            file_path=rel,
            line_start=line_no,
            has_interp=bool(_so_attr("_MYBATIS_INTERP_RE", _MYBATIS_INTERP_RE).search(body)),
            snippet=_so_attr("_clip_snippet", _clip_snippet)(f'<{kind} id="{stmt_id}"> {body}'),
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
    table = ""
    tm = _so_attr("_JAVA_TABLE_ANN_RE", _JAVA_TABLE_ANN_RE).search(text)
    if tm:
        table = _so_attr("_normalize_table_name", _normalize_table_name)(tm.group(1))
    else:
        em = _so_attr("_JAVA_ENTITY_ANN_RE", _JAVA_ENTITY_ANN_RE).search(text)
        if em:
            if em.group(1):
                nm = _so_attr("_JAVA_ENTITY_NAME_RE", _JAVA_ENTITY_NAME_RE).search(em.group(1))
                if nm:
                    table = _so_attr("_normalize_table_name", _normalize_table_name)(nm.group(1))
            if not table:
                table = _so_attr("_normalize_table_name", _normalize_table_name)(_so_attr("_camel_to_snake", _camel_to_snake)(cls_name))
    if not table:
        return
    idx.model_to_table[cls_name] = table
    cols = {_so_attr("_normalize_column", _normalize_column)(c) for c in _so_attr("_JAVA_COLUMN_ANN_RE", _JAVA_COLUMN_ANN_RE).findall(text)}
    cols.update(_so_attr("_normalize_column", _normalize_column)(f) for f in _so_attr("_JAVA_FIELD_DECL_RE", _JAVA_FIELD_DECL_RE).findall(text))
    cols.discard("")
    idx.table_columns[table].update(cols)

def _index_python_models(text: str, idx: _RepoModelIndex) -> None:
    try:
        tree = _so_attr("ast", ast).parse(text)
    except SyntaxError:
        return
    for node in _so_attr("ast", ast).walk(tree):
        if not isinstance(node, _so_attr("ast", ast).ClassDef):
            continue
        table = ""
        cols: set[str] = set()
        for stmt in node.body:
            if isinstance(stmt, _so_attr("ast", ast).Assign):
                for tgt in stmt.targets:
                    if isinstance(tgt, _so_attr("ast", ast).Name):
                        if (
                            tgt.id == "__tablename__"
                            and isinstance(stmt.value, _so_attr("ast", ast).Constant)
                            and isinstance(stmt.value.value, str)
                        ):
                            table = _so_attr("_normalize_table_name", _normalize_table_name)(stmt.value.value)
                        elif isinstance(stmt.value, _so_attr("ast", ast).Call):
                            callee = _so_attr("ast", ast).unparse(stmt.value.func) if hasattr(_so_attr("ast", ast), "unparse") else ""
                            if any(tok in callee for tok in ("Column", "mapped_column", "Field")):
                                cols.add(_so_attr("_normalize_column", _normalize_column)(tgt.id))
            elif isinstance(stmt, _so_attr("ast", ast).AnnAssign) and isinstance(stmt.target, _so_attr("ast", ast).Name):
                cols.add(_so_attr("_normalize_column", _normalize_column)(stmt.target.id))
            elif isinstance(stmt, _so_attr("ast", ast).ClassDef) and stmt.name == "Meta":
                for meta_stmt in stmt.body:
                    if isinstance(meta_stmt, _so_attr("ast", ast).Assign):
                        for tgt in meta_stmt.targets:
                            if (
                                isinstance(tgt, _so_attr("ast", ast).Name)
                                and tgt.id == "db_table"
                                and isinstance(meta_stmt.value, _so_attr("ast", ast).Constant)
                                and isinstance(meta_stmt.value.value, str)
                            ):
                                table = _so_attr("_normalize_table_name", _normalize_table_name)(meta_stmt.value.value)
        if not table:
            base_names = {
                b.id
                if isinstance(b, _so_attr("ast", ast).Name)
                else (b.attr if isinstance(b, _so_attr("ast", ast).Attribute) else "")
                for b in node.bases
            }
            if base_names & {"Model", "Base", "DeclarativeBase"}:
                table = _so_attr("_normalize_table_name", _normalize_table_name)(_so_attr("_camel_to_snake", _camel_to_snake)(node.name))
        if table:
            idx.model_to_table[node.name] = table
            cols.discard("")
            idx.table_columns[table].update(cols)

def _index_go_models(text: str, idx: _RepoModelIndex) -> None:
    for m in _so_attr("_GO_TABLE_NAME_RE", _GO_TABLE_NAME_RE).finditer(text):
        struct_name = m.group(1)
        table = _so_attr("_normalize_table_name", _normalize_table_name)(m.group(2))
        if table:
            idx.model_to_table[struct_name] = table
    for m in _so_attr("_GO_STRUCT_RE", _GO_STRUCT_RE).finditer(text):
        struct_name = m.group(1)
        if struct_name not in idx.model_to_table:
            candidate = _so_attr("_normalize_table_name", _normalize_table_name)(_so_attr("_camel_to_snake", _camel_to_snake)(struct_name))
            if candidate:
                idx.model_to_table[struct_name] = candidate

def _index_prisma_models(text: str, idx: _RepoModelIndex) -> None:
    for m in _so_attr("_PRISMA_MODEL_RE", _PRISMA_MODEL_RE).finditer(text):
        model_name = m.group(1)
        body = m.group(2)
        mm = _so_attr("_PRISMA_MAP_RE", _PRISMA_MAP_RE).search(body)
        table = _so_attr("_normalize_table_name", _normalize_table_name)(mm.group(1) if mm else _so_attr("_camel_to_snake", _camel_to_snake)(model_name))
        if not table:
            continue
        idx.model_to_table[model_name] = table
        idx.model_to_table[model_name[0].lower() + model_name[1:]] = table
        cols: set[str] = set()
        for line in body.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "@@")):
                continue
            fm = _so_attr("re", re).match(r"^([A-Za-z_]\w*)\s+", stripped)
            if fm:
                col = _so_attr("_normalize_column", _normalize_column)(fm.group(1))
                if col:
                    cols.add(col)
        idx.table_columns[table].update(cols)

def _index_node_models(text: str, idx: _RepoModelIndex) -> None:
    for m in _so_attr("_TYPEORM_ENTITY_RE", _TYPEORM_ENTITY_RE).finditer(text):
        raw_table = m.group(1) or m.group(2)
        cls_name = m.group(3)
        table = _so_attr("_normalize_table_name", _normalize_table_name)(raw_table or _so_attr("_camel_to_snake", _camel_to_snake)(cls_name))
        if table:
            idx.model_to_table[cls_name] = table
            idx.model_to_table[cls_name[0].lower() + cls_name[1:]] = table
    for m in _so_attr("_SEQUELIZE_DEFINE_RE", _SEQUELIZE_DEFINE_RE).finditer(text):
        var_name = m.group(1)
        table = _so_attr("_normalize_table_name", _normalize_table_name)(m.group(2))
        if table:
            idx.model_to_table[var_name] = table
    if "Model.init" in text or ".init(" in text:
        tm = _so_attr("_SEQUELIZE_TABLE_NAME_RE", _SEQUELIZE_TABLE_NAME_RE).search(text)
        cm = _so_attr("re", re).search(r"\bclass\s+([A-Za-z_]\w*)\s+extends\s+Model\b", text)
        if tm and cm:
            table = _so_attr("_normalize_table_name", _normalize_table_name)(tm.group(1))
            if table:
                idx.model_to_table[cm.group(1)] = table

def _extract_sql_write_table_and_cols(snippet: str) -> tuple[str, list[str]]:
    norm = _so_attr("_JAVA_STR_CONCAT_RE", _JAVA_STR_CONCAT_RE).sub("", snippet)
    im = _so_attr("_SQL_INSERT_RE", _SQL_INSERT_RE).search(norm)
    if im:
        table = _so_attr("_normalize_table_name", _normalize_table_name)(im.group(1))
        cols: list[str] = []
        if im.group(2):
            for part in im.group(2).split(","):
                col = _so_attr("_normalize_column", _normalize_column)(part)
                if col:
                    cols.append(col)
        return table, sorted(set(cols))
    um = _so_attr("_SQL_UPDATE_RE", _SQL_UPDATE_RE).search(norm)
    if um:
        table = _so_attr("_normalize_table_name", _normalize_table_name)(um.group(1))
        set_clause = _so_attr("re", re).split(r"\bWHERE\b", um.group(2), maxsplit=1, flags=_so_attr("re", re).IGNORECASE)[0]
        cols = sorted(
            {c for raw in _so_attr("_SQL_SET_COL_RE", _SQL_SET_COL_RE).findall(set_clause) if (c := _so_attr("_normalize_column", _normalize_column)(raw))}
        )
        return table, cols
    return "", []

def _extract_select_columns(select_clause: str) -> list[str]:
    cleaned = select_clause.strip()
    if cleaned == "*" or not cleaned:
        return []
    cols: set[str] = set()
    for part in cleaned.split(","):
        token = part.strip()
        if not token:
            continue
        # Handle `col AS alias`
        token = _so_attr("re", re).split(r"\s+AS\s+", token, maxsplit=1, flags=_so_attr("re", re).IGNORECASE)[0].strip()
        cm = _so_attr("_SQL_COL_TOKEN_RE", _SQL_COL_TOKEN_RE).match(token)
        if cm:
            col = _so_attr("_normalize_column", _normalize_column)(cm.group(1))
            if col and col not in _so_attr("_SQL_NOISE_TABLES", _SQL_NOISE_TABLES):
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
    # Try stripping Repository/Repo/Dao/Mapper suffix.
    rm = _so_attr("_JAVA_REPO_VAR_RE", _JAVA_REPO_VAR_RE).match(raw_name)
    if rm:
        stem = rm.group(1)
        for cand in (stem, stem[0].upper() + stem[1:], stem.lower()):
            if cand in model_idx.model_to_table:
                return model_idx.model_to_table[cand]
        return _so_attr("_normalize_table_name", _normalize_table_name)(_so_attr("_camel_to_snake", _camel_to_snake)(stem))
    return _so_attr("_normalize_table_name", _normalize_table_name)(_so_attr("_camel_to_snake", _camel_to_snake)(raw_name))

def _resolve_cols_for_target(
    explicit_cols: list[str], table: str, model_idx: _RepoModelIndex
) -> list[str]:
    if explicit_cols:
        return sorted(set(explicit_cols))
    return sorted(model_idx.table_columns.get(table, ()))

def _pick_matching_mybatis_stmt(recv: str, stmts: list[_MyBatisStmt]) -> _MyBatisStmt | None:
    if len(stmts) == 1:
        recv_low = recv.lower()
        ns_low = stmts[0].namespace_short.lower()
        ns_stem = _so_attr("re", re).sub(r"(?:mapper|dao|repository|repo)$", "", ns_low)
        if (
            ns_low in recv_low
            or recv_low in ns_low
            or (ns_stem and ns_stem in recv_low)
            or any(tok in recv_low for tok in ("mapper", "dao"))
        ):
            return stmts[0]
        return None
    recv_low = recv.lower()
    for stmt in stmts:
        ns_stem = _so_attr("re", re).sub(r"(?:mapper|dao|repository|repo)$", "", stmt.namespace_short.lower())
        if ns_stem and ns_stem in recv_low:
            return stmt
    return None
