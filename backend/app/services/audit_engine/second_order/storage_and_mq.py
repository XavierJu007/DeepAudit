"""Storage write/read sink extractors for SQL, ORMs, MyBatis, Redis, and local files."""

from __future__ import annotations

import re
from pathlib import Path

from . import _so_attr
from .ast_detectors import (
    _JAVA_REPO_VAR_RE,
    _JAVA_STR_CONCAT_RE,
    _MYBATIS_NAMESPACE_RE,
    _MYBATIS_STMT_RE,
    _SQL_INSERT_RE,
    _SQL_SELECT_RE,
    _SQL_UPDATE_RE,
    _extract_select_columns,
    _extract_sql_write_table_and_cols,
    _extract_string_constants,
    _extract_symbol_spans,
    _pick_matching_mybatis_stmt,
    _resolve_cols_for_target,
    _resolve_model_table,
    _symbol_at_line,
)
from .models import (
    _DANGEROUS_SINKS,
    _INTERNAL_ANNOT_RE,
    _INTERNAL_WRITER_RE,
    _ROUTE_ANNOT_RE,
    StorageReadSink,
    _clip_snippet,
    _normalize_column,
    _normalize_file_target,
    _normalize_redis_key,
    _normalize_table_name,
    _RawWrite,
    _redis_key_and_field_args,
    _RepoModelIndex,
    _SymbolSpan,
)

_JAVA_FIELD_TYPE_RE = re.compile(
    r"\b(?:private|protected|public)\s+(?:final\s+)?([A-Z][A-Za-z0-9_]*)\s+([A-Za-z_]\w*)\s*[;=]"
)

_JAVA_JPA_SAVE_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*\.\s*(save|saveAll|saveAndFlush|persist|merge)\s*\(([^)]*)\)"
)

_JAVA_MAPPER_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(")

_PY_SA_SESSION_WRITE_RE = re.compile(
    r"\b(?:session|db\.session|db)\s*\.\s*(?:add|add_all|merge)\s*\(\s*\[?\s*([A-Z][A-Za-z0-9_]*)\s*\(([^)]*)\)"
)

_PY_SA_CORE_WRITE_RE = re.compile(
    r"\b(insert|update)\s*\(\s*([A-Z][A-Za-z0-9_]*)\s*\)(?:[^\n]{0,120}\.values\s*\(([^)]*)\))?"
)

_PY_DJANGO_WRITE_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9_]*)\s*\.\s*objects\s*\.(?:[a-z_]+\([^)]*\)\s*\.)?"
    r"(create|get_or_create|update_or_create|update|bulk_create|bulk_update)\s*\(([^)]*)\)"
)

_PY_MODEL_ASSIGN_RE = re.compile(r"\b([a-z_]\w*)\s*=\s*([A-Z][A-Za-z0-9_]*)\s*\(([^)]*)\)")

_PY_INSTANCE_SAVE_RE = re.compile(r"\b([a-z_]\w*)\s*\.\s*save\s*\(")

_PY_ORM_READ_RE = re.compile(
    r"\b(?:(?:session|db\.session|db)\s*\.\s*query\s*\(\s*([A-Z][A-Za-z0-9_]*)\b"
    r"|\bselect\s*\(\s*([A-Z][A-Za-z0-9_]*)\b"
    r"|\b([A-Z][A-Za-z0-9_]*)\s*\.\s*objects\s*\.\s*(?:filter|get|all|first|raw|extra|values|values_list)\s*\()"
)

_GO_GORM_TABLE_WRITE_RE = re.compile(
    r"\.\s*Table\s*\(\s*[\"']([^\"']+)[\"']\s*\)\s*(?:\.\s*Where\s*\([^)]*\)\s*)?"
    r"\.\s*(Create|Save|Updates|Update|UpdateColumn|UpdateColumns)\s*\(([^)]*)\)"
)

_GO_GORM_MODEL_WRITE_RE = re.compile(
    r"\.\s*Model\s*\(\s*&?\s*([A-Z][A-Za-z0-9_]*)\s*(?:\{[^}]*\}|\([^)]*\))?\s*\)"
    r"(?:\s*\.\s*Where\s*\([^)]*\))?\s*\.\s*(Create|Save|Updates|Update|UpdateColumn)\s*\(([^)]*)\)"
)

_GO_GORM_DIRECT_WRITE_RE = re.compile(
    r"\b(?:db|tx|conn|gormDB|g|r\.db|s\.db)\s*\.\s*(Create|Save)\s*\(\s*&?\s*([A-Za-z_]\w*)"
)

_GO_GORM_READ_RE = re.compile(
    r"(?:\.\s*Table\s*\(\s*[\"']([^\"']+)[\"']\s*\)[^;\n]{0,120}\.\s*(?:Find|First|Take|Last|Scan|Pluck)\s*\("
    r"|\.\s*Model\s*\(\s*&?\s*([A-Z][A-Za-z0-9_]*)\s*\{?[^;\n]{0,120}\.\s*(?:Find|First|Take|Last|Scan|Pluck)\s*\("
    r"|\b(?:db|tx|conn|gormDB|r\.db|s\.db)\s*\.\s*(?:Find|First|Take|Last)\s*\(\s*&?\s*([A-Za-z_]\w*))"
)

_GO_STRUCT_VAR_RE = re.compile(
    r"\b([a-z_]\w*)\s*(?::=|=)\s*&?\s*([A-Z][A-Za-z0-9_]*)\s*\{|\bvar\s+([a-z_]\w*)\s+\[\]?([A-Z][A-Za-z0-9_]*)\b"
)

_NODE_PRISMA_WRITE_RE = re.compile(
    r"\b(?:this\.)?(?:prisma|db)\s*\.\s*([a-z][A-Za-z0-9_]*)\s*\.\s*"
    r"(create|createMany|update|updateMany|upsert)\s*\(([^;\n]{1,400})",
)

_NODE_PRISMA_READ_RE = re.compile(
    r"\b(?:this\.)?(?:prisma|db)\s*\.\s*([a-z][A-Za-z0-9_]*)\s*\.\s*"
    r"(findMany|findFirst|findUnique|findFirstOrThrow|findUniqueOrThrow)\s*\("
)

_NODE_KNEX_WRITE_RE = re.compile(
    r"\b(?:knex|trx|db)\s*\(\s*[\"']([A-Za-z_][A-Za-z0-9_.]*)[\"']\s*\)"
    r"(?:\s*\.\s*where\s*\([^)]*\))?\s*\.\s*(insert|update|merge)\s*\(([^)]{0,400})",
    re.DOTALL,
)

_NODE_KNEX_READ_RE = re.compile(
    r"\b(?:knex|trx|db)\s*\(\s*[\"']([A-Za-z_][A-Za-z0-9_.]*)[\"']\s*\)"
    r"[^;\n]{0,160}\.\s*(?:select|first|where)\s*\("
)

_NODE_TYPEORM_QB_WRITE_RE = re.compile(
    r"\.\s*(?:insert\s*\(\s*\)\s*\.\s*into|update)\s*\(\s*"
    r"(?:[\"']([A-Za-z_][A-Za-z0-9_.]*)[\"']|([A-Z][A-Za-z0-9_]*))\s*\)"
    r"[^;\n]{0,120}\.\s*(?:values|set)\s*\(([^)]{0,400})",
    re.DOTALL,
)

_NODE_REPO_WRITE_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*\.\s*(save|insert|update|upsert|create|bulkCreate)\s*\(([^)]{0,300})"
)

_NODE_REPO_READ_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*\.\s*(find|findOne|findOneBy|findBy|findAll|findAndCount)\s*\("
)

_NODE_DATA_KEY_RE = re.compile(r"\b([a-z_][A-Za-z0-9_]*)\s*:")

_PY_KWARG_RE = re.compile(r"\b([a-z_][a-z0-9_]*)\s*=")

_REDIS_IMPORT_RE = re.compile(
    r"(?:import\s+redis|from\s+redis|ioredis|go-redis|redigo|jedis|lettuce|"
    r"RedisTemplate|StringRedisTemplate|Redisson|redisCache)",
    re.IGNORECASE,
)

_REDIS_RECEIVER_RE = re.compile(
    r"(?:redis|rdb|jedis|lettuce|redisson|opsforvalue|opsforhash|opsforlist|cache|kv)",
    re.IGNORECASE,
)

_REDIS_WRITE_RE = re.compile(
    r"\b([A-Za-z_][\w.]*(?:\(\))?)\s*\.\s*"
    r"(set|Set|setex|SetEx|SetEX|setnx|SetNX|psetex|hset|hSet|HSet|hmset|hMSet|HMSet|"
    r"put|putIfAbsent|lpush|lPush|LPush|rpush|rPush|RPush|leftPush|rightPush|"
    r"sadd|sAdd|SAdd|zadd|zAdd|ZAdd|append|setCacheObject|setCacheList|setCacheMap)"
    r"\s*\(\s*([^;\n]{1,220})"
)

_REDIS_DO_WRITE_RE = re.compile(
    r"\.Do\s*\(\s*(?:ctx\s*,\s*)?[\"'](SET|SETEX|SETNX|HSET|HMSET|LPUSH|RPUSH)[\"']\s*,\s*([^)]+)",
    re.IGNORECASE,
)

_REDIS_READ_RE = re.compile(
    r"\b([A-Za-z_][\w.]*(?:\(\))?)\s*\.\s*"
    r"(get|Get|mget|mGet|MGet|hget|hGet|HGet|hgetall|hGetAll|HGetAll|hmget|hMGet|HMGet|"
    r"lpop|lPop|LPop|rpop|rPop|RPop|blpop|blPop|BLPop|brpop|brPop|BRPop|"
    r"lrange|lRange|LRange|getCacheObject|getCacheList|getCacheMap)"
    r"\s*\(\s*([^;\n]{1,220})"
)

_REDIS_DO_READ_RE = re.compile(
    r"\.Do\s*\(\s*(?:ctx\s*,\s*)?[\"'](GET|MGET|HGET|HGETALL|LPOP|RPOP|LRANGE)[\"']\s*,\s*([^)]+)",
    re.IGNORECASE,
)

_REDIS_VAR_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?::=?|=)\s*(?:new\s+|await\s+)?"
    r"(?:redis\.(?:Redis|StrictRedis|NewClient|from_url)|aioredis\.from_url|"
    r"createClient|Redis|IORedis|Jedis|Redisson\.create)\s*\("
)

_FILE_WRITE_RE = re.compile(
    r"(?:\b([A-Za-z_][\w.]*)\s*\.\s*(transferTo|save|write_text|write_bytes)\s*\(([^;\n]{1,220})"
    r"|\b(Files\.(?:write|writeString|copy)|FileUtils\.(?:writeByteArrayToFile|writeStringToFile|copyFile)|"
    r"new\s+FileOutputStream|os\.WriteFile|ioutil\.WriteFile|os\.Create|"
    r"c\.SaveUploadedFile|ctx\.SaveUploadedFile|default_storage\.save|"
    r"fs\.(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream)|"
    r"fsp\.writeFile|fs\.promises\.writeFile|shutil\.copy(?:2|file)?)\s*\(([^;\n]{1,220})"
    r"|\bopen\s*\(([^;\n]{1,220}))"
)

_FILE_READ_RE = re.compile(
    r"(?:\b([A-Za-z_][\w.]*)\s*\.\s*(read_text|read_bytes)\s*\(([^;\n]{0,180})"
    r"|\b(Files\.(?:readAllBytes|readString|readAllLines|newInputStream|newBufferedReader)|"
    r"FileUtils\.(?:readFileToByteArray|readFileToString)|"
    r"new\s+FileInputStream|new\s+FileReader|os\.ReadFile|ioutil\.ReadFile|os\.Open|"
    r"fs\.(?:readFile|readFileSync|createReadStream)|fsp\.readFile|fs\.promises\.readFile|"
    r"send_file|sendFile|http\.ServeFile)\s*\(([^;\n]{1,220})"
    r"|\bopen\s*\(([^;\n]{1,220}))"
)

_FILE_WRITE_MODE_RE = re.compile(r"[\"'][wax][+bt]*[\"']|O_WRONLY|O_CREATE|O_RDWR|O_APPEND")

_FILE_UPLOAD_HINT_RE = re.compile(
    r"(?:upload|uploads|attachment|attachments|avatar|media|storage|artifact|static|files|report|export|tmp)",
    re.IGNORECASE,
)

def _extract_writes_and_reads(
    files: list[tuple[str, str]], model_idx: _RepoModelIndex
) -> tuple[list[_RawWrite], list[StorageReadSink]]:
    raw_writes: list[_RawWrite] = []
    read_sinks: list[StorageReadSink] = []

    for rel, text in files:
        suffix = _so_attr("Path", Path)(rel).suffix.lower()
        if suffix == ".prisma":
            continue
        if suffix == ".xml":
            _so_attr("_extract_mybatis_xml_sites", _extract_mybatis_xml_sites)(rel, text, model_idx, raw_writes, read_sinks)
            continue

        spans = _so_attr("_extract_symbol_spans", _extract_symbol_spans)(rel, text)
        constants = _so_attr("_extract_string_constants", _extract_string_constants)(text)
        lines = text.splitlines()
        file_is_internal = bool(_so_attr("_INTERNAL_WRITER_RE", _INTERNAL_WRITER_RE).search(rel))

        # 1. Raw SQL writes (all languages)
        _so_attr("_extract_raw_sql_writes", _extract_raw_sql_writes)(rel, text, lines, spans, file_is_internal, raw_writes)

        # 2. Language-specific ORM writes
        if suffix == ".java":
            _so_attr("_extract_java_writes", _extract_java_writes)(rel, text, lines, spans, model_idx, file_is_internal, raw_writes)
        elif suffix == ".py":
            _so_attr("_extract_python_writes", _extract_python_writes)(rel, text, lines, spans, model_idx, file_is_internal, raw_writes)
        elif suffix == ".go":
            _so_attr("_extract_go_writes", _extract_go_writes)(rel, text, lines, spans, model_idx, file_is_internal, raw_writes)
        elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
            _so_attr("_extract_node_writes", _extract_node_writes)(rel, text, lines, spans, model_idx, file_is_internal, raw_writes)

        # 3. Redis writes
        has_redis = bool(_so_attr("_REDIS_IMPORT_RE", _REDIS_IMPORT_RE).search(text))
        redis_vars = set(_so_attr("_REDIS_VAR_ASSIGN_RE", _REDIS_VAR_ASSIGN_RE).findall(text)) if has_redis else set()
        _so_attr("_extract_redis_writes", _extract_redis_writes)(
            rel, text, lines, spans, constants, has_redis, redis_vars, file_is_internal, raw_writes
        )

        # 4. File / upload storage writes
        _so_attr("_extract_file_writes", _extract_file_writes)(rel, text, lines, spans, constants, file_is_internal, raw_writes)

        # 5. Dangerous read sinks (SQL, Redis, File)
        _so_attr("_extract_read_sinks", _extract_read_sinks)(
            rel, text, lines, spans, constants, has_redis, redis_vars, model_idx, read_sinks
        )

    return raw_writes, read_sinks

def _write_meta(
    rel: str, spans: list[_SymbolSpan], line_no: int, file_is_internal: bool
) -> tuple[str, bool, bool]:
    sp = _so_attr("_symbol_at_line", _symbol_at_line)(spans, line_no)
    symbol = sp.name if sp else _so_attr("Path", Path)(rel).stem
    decos = sp.decorators if sp else ""
    has_route_annot = bool(_so_attr("_ROUTE_ANNOT_RE", _ROUTE_ANNOT_RE).search(decos))
    explicit_internal = (
        file_is_internal
        or bool(_so_attr("_INTERNAL_WRITER_RE", _INTERNAL_WRITER_RE).search(symbol))
        or (bool(_so_attr("_INTERNAL_ANNOT_RE", _INTERNAL_ANNOT_RE).search(decos)) and not has_route_annot)
    )
    return symbol, explicit_internal, has_route_annot

def _extract_mybatis_xml_sites(
    rel: str,
    text: str,
    model_idx: _RepoModelIndex,
    raw_writes: list[_RawWrite],
    read_sinks: list[StorageReadSink],
) -> None:
    ns_m = _so_attr("_MYBATIS_NAMESPACE_RE", _MYBATIS_NAMESPACE_RE).search(text)
    if not ns_m:
        return
    ns_short = ns_m.group(1).strip().rsplit(".", 1)[-1]
    for m in _so_attr("_MYBATIS_STMT_RE", _MYBATIS_STMT_RE).finditer(text):
        stmt_id = m.group(2).strip()
        stmt = model_idx.mybatis_stmts.get((ns_short, stmt_id))
        if not stmt or not stmt.table:
            continue
        if stmt.kind in {"insert", "update"}:
            raw_writes.append(
                _so_attr("_RawWrite", _RawWrite)(
                    storage_kind="sql",
                    target_name=stmt.table,
                    columns=stmt.columns,
                    file_path=rel,
                    line_start=stmt.line_start,
                    symbol=f"{ns_short}.{stmt_id}",
                    snippet=stmt.snippet,
                    is_xml_mapper=True,
                    mapper_key=(ns_short, stmt_id),
                )
            )
        elif stmt.kind == "select" and stmt.has_interp:
            read_sinks.append(
                _so_attr("StorageReadSink", StorageReadSink)(
                    storage_kind="sql",
                    target_name=stmt.table,
                    columns=stmt.columns,
                    sink_kind="sql_injection",
                    cwe_id="CWE-89",
                    file_path=rel,
                    line_start=stmt.line_start,
                    symbol=f"{ns_short}.{stmt_id}",
                    snippet=stmt.snippet,
                )
            )

def _extract_raw_sql_writes(
    rel: str,
    text: str,
    lines: list[str],
    spans: list[_SymbolSpan],
    file_is_internal: bool,
    raw_writes: list[_RawWrite],
) -> None:
    seen: set[tuple[int, str]] = set()
    # Normalize Java string concatenation while preserving line counts (only same-line `" + "`).
    norm_text = _so_attr("_JAVA_STR_CONCAT_RE", _JAVA_STR_CONCAT_RE).sub("", text)
    for pattern in (_so_attr("_SQL_INSERT_RE", _SQL_INSERT_RE), _so_attr("_SQL_UPDATE_RE", _SQL_UPDATE_RE)):
        for m in pattern.finditer(norm_text):
            line_no = norm_text.count("\n", 0, m.start()) + 1
            table, cols = _so_attr("_extract_sql_write_table_and_cols", _extract_sql_write_table_and_cols)(m.group(0))
            if not table or (line_no, table) in seen:
                continue
            # Ignore pure prose comments mentioning "update X set Y"
            line_txt = lines[line_no - 1].lstrip() if line_no <= len(lines) else ""
            if line_txt.startswith(("#", "//", "*", "/*")):
                continue
            seen.add((line_no, table))
            symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
                rel, spans, line_no, file_is_internal
            )
            raw_writes.append(
                _so_attr("_RawWrite", _RawWrite)(
                    storage_kind="sql",
                    target_name=table,
                    columns=cols,
                    file_path=rel,
                    line_start=line_no,
                    symbol=symbol,
                    snippet=_so_attr("_clip_snippet", _clip_snippet)(m.group(0)),
                    explicit_internal=explicit_internal,
                    has_route_annot=has_route_annot,
                )
            )

def _extract_java_writes(
    rel: str,
    text: str,
    lines: list[str],
    spans: list[_SymbolSpan],
    model_idx: _RepoModelIndex,
    file_is_internal: bool,
    raw_writes: list[_RawWrite],
) -> None:
    seen: set[tuple[int, str]] = set()
    field_types = {name: ftype for ftype, name in _so_attr("_JAVA_FIELD_TYPE_RE", _JAVA_FIELD_TYPE_RE).findall(text)}
    # JPA / Spring Data / EntityManager saves
    for m in _so_attr("_JAVA_JPA_SAVE_RE", _JAVA_JPA_SAVE_RE).finditer(text):
        recv = m.group(1)
        args = m.group(3)
        line_no = text.count("\n", 0, m.start()) + 1
        table = ""
        if recv.lower() == "entitymanager":
            # Infer type from local variable declaration or constructor call `new Foo(...)`
            nm = _so_attr("re", re).search(r"new\s+([A-Z][A-Za-z0-9_]*)", args)
            if nm:
                table = _so_attr("_resolve_model_table", _resolve_model_table)(nm.group(1), model_idx)
            else:
                arg_var = args.strip().split(",", 1)[0].strip()
                decl = _so_attr("re", re).search(rf"\b([A-Z][A-Za-z0-9_]*)\s+{_so_attr('re', re).escape(arg_var)}\b", text)
                if decl:
                    table = _so_attr("_resolve_model_table", _resolve_model_table)(decl.group(1), model_idx)
        elif recv in field_types and _so_attr("_JAVA_REPO_VAR_RE", _JAVA_REPO_VAR_RE).search(field_types[recv]):
            table = _so_attr("_resolve_model_table", _resolve_model_table)(field_types[recv], model_idx)
        elif _so_attr("_JAVA_REPO_VAR_RE", _JAVA_REPO_VAR_RE).search(recv):
            table = _so_attr("_resolve_model_table", _resolve_model_table)(recv, model_idx)
        if not table or (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _so_attr("_resolve_cols_for_target", _resolve_cols_for_target)([], table, model_idx)
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind="sql",
                target_name=table,
                columns=cols,
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    # MyBatis Mapper calls (resolve e.g. `onlineMapper.saveOnline(online)` -> `sys_user_online`)
    if model_idx.mybatis_by_id:
        for m in _so_attr("_JAVA_MAPPER_CALL_RE", _JAVA_MAPPER_CALL_RE).finditer(text):
            recv, method_name = m.group(1), m.group(2)
            stmts = model_idx.mybatis_by_id.get(method_name)
            if not stmts:
                continue
            write_stmts = [s for s in stmts if s.kind in {"insert", "update"} and s.table]
            if not write_stmts:
                continue
            matched = _so_attr("_pick_matching_mybatis_stmt", _pick_matching_mybatis_stmt)(recv, write_stmts)
            if not matched:
                continue
            line_no = text.count("\n", 0, m.start()) + 1
            if (line_no, matched.table) in seen:
                continue
            seen.add((line_no, matched.table))
            symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
                rel, spans, line_no, file_is_internal
            )
            raw_writes.append(
                _so_attr("_RawWrite", _RawWrite)(
                    storage_kind="sql",
                    target_name=matched.table,
                    columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(matched.columns, matched.table, model_idx),
                    file_path=rel,
                    line_start=line_no,
                    symbol=symbol,
                    snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                    explicit_internal=explicit_internal,
                    has_route_annot=has_route_annot,
                )
            )

def _extract_python_writes(
    rel: str,
    text: str,
    lines: list[str],
    spans: list[_SymbolSpan],
    model_idx: _RepoModelIndex,
    file_is_internal: bool,
    raw_writes: list[_RawWrite],
) -> None:
    seen: set[tuple[int, str]] = set()
    var_models: dict[str, tuple[str, list[str]]] = {}
    for am in _so_attr("_PY_MODEL_ASSIGN_RE", _PY_MODEL_ASSIGN_RE).finditer(text):
        var_name, cls_name, kwargs = am.group(1), am.group(2), am.group(3)
        if cls_name in model_idx.model_to_table:
            cols = sorted(set(_so_attr("_PY_KWARG_RE", _PY_KWARG_RE).findall(kwargs)))
            var_models[var_name] = (model_idx.model_to_table[cls_name], cols)

    for pattern, mode in (
        (_so_attr("_PY_SA_SESSION_WRITE_RE", _PY_SA_SESSION_WRITE_RE), "sa_session"),
        (_so_attr("_PY_SA_CORE_WRITE_RE", _PY_SA_CORE_WRITE_RE), "sa_core"),
        (_so_attr("_PY_DJANGO_WRITE_RE", _PY_DJANGO_WRITE_RE), "django"),
    ):
        for m in pattern.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            if mode == "sa_session":
                model_name, kwargs = m.group(1), m.group(2)
            elif mode == "sa_core":
                model_name, kwargs = m.group(2), m.group(3) or ""
            else:
                model_name, kwargs = m.group(1), m.group(3)
            table = _so_attr("_resolve_model_table", _resolve_model_table)(model_name, model_idx)
            if not table or (line_no, table) in seen:
                continue
            if mode == "sa_core" and model_name not in model_idx.model_to_table:
                continue
            seen.add((line_no, table))
            explicit_cols = [_so_attr("_normalize_column", _normalize_column)(c) for c in _so_attr("_PY_KWARG_RE", _PY_KWARG_RE).findall(kwargs)]
            cols = _so_attr("_resolve_cols_for_target", _resolve_cols_for_target)([c for c in explicit_cols if c], table, model_idx)
            symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
                rel, spans, line_no, file_is_internal
            )
            raw_writes.append(
                _so_attr("_RawWrite", _RawWrite)(
                    storage_kind="sql",
                    target_name=table,
                    columns=cols,
                    file_path=rel,
                    line_start=line_no,
                    symbol=symbol,
                    snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                    explicit_internal=explicit_internal,
                    has_route_annot=has_route_annot,
                )
            )

    # Instance `obj.save()` for Django models instantiated in the same file
    for sm in _so_attr("_PY_INSTANCE_SAVE_RE", _PY_INSTANCE_SAVE_RE).finditer(text):
        var_name = sm.group(1)
        if var_name not in var_models:
            continue
        table, raw_cols = var_models[var_name]
        line_no = text.count("\n", 0, sm.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(
            [_so_attr("_normalize_column", _normalize_column)(c) for c in raw_cols if _so_attr("_normalize_column", _normalize_column)(c)], table, model_idx
        )
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind="sql",
                target_name=table,
                columns=cols,
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

def _extract_go_writes(
    rel: str,
    text: str,
    lines: list[str],
    spans: list[_SymbolSpan],
    model_idx: _RepoModelIndex,
    file_is_internal: bool,
    raw_writes: list[_RawWrite],
) -> None:
    seen: set[tuple[int, str]] = set()
    var_types: dict[str, str] = {}
    for vm in _so_attr("_GO_STRUCT_VAR_RE", _GO_STRUCT_VAR_RE).finditer(text):
        vname = vm.group(1) or vm.group(3)
        sname = vm.group(2) or vm.group(4)
        if vname and sname:
            var_types[vname] = sname

    for m in _so_attr("_GO_GORM_TABLE_WRITE_RE", _GO_GORM_TABLE_WRITE_RE).finditer(text):
        table = _so_attr("_normalize_table_name", _normalize_table_name)(m.group(1))
        op, args = m.group(2), m.group(3)
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _so_attr("_extract_go_gorm_cols", _extract_go_gorm_cols)(op, args)
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind="sql",
                target_name=table,
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(cols, table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for m in _so_attr("_GO_GORM_MODEL_WRITE_RE", _GO_GORM_MODEL_WRITE_RE).finditer(text):
        table = _so_attr("_resolve_model_table", _resolve_model_table)(m.group(1), model_idx)
        op, args = m.group(2), m.group(3)
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _so_attr("_extract_go_gorm_cols", _extract_go_gorm_cols)(op, args)
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind="sql",
                target_name=table,
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(cols, table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for m in _so_attr("_GO_GORM_DIRECT_WRITE_RE", _GO_GORM_DIRECT_WRITE_RE).finditer(text):
        target = m.group(2)
        struct_name = var_types.get(target, target)
        table = _so_attr("_resolve_model_table", _resolve_model_table)(struct_name, model_idx)
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind="sql",
                target_name=table,
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)([], table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

def _extract_go_gorm_cols(op: str, args: str) -> list[str]:
    if op.lower().startswith("update") and "updates" not in op.lower():
        km = _so_attr("re", re).match(r"\s*[\"']([A-Za-z_]\w*)[\"']", args)
        if km:
            col = _so_attr("_normalize_column", _normalize_column)(km.group(1))
            return [col] if col else []
    map_keys = _so_attr("re", re).findall(r"[\"']([A-Za-z_]\w*)[\"']\s*:", args)
    struct_keys = _so_attr("re", re).findall(r"\b([A-Z][A-Za-z0-9_]*)\s*:", args)
    cols = {_so_attr("_normalize_column", _normalize_column)(k) for k in (*map_keys, *struct_keys)}
    cols.discard("")
    return sorted(cols)

def _extract_node_writes(
    rel: str,
    text: str,
    lines: list[str],
    spans: list[_SymbolSpan],
    model_idx: _RepoModelIndex,
    file_is_internal: bool,
    raw_writes: list[_RawWrite],
) -> None:
    seen: set[tuple[int, str]] = set()
    # Map local `repo = dataSource.getRepository(Entity)`
    local_repos: dict[str, str] = {}
    for rm in _so_attr("re", re).finditer(
        r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=[^;\n]{0,80}getRepository\s*\(\s*([A-Z][A-Za-z0-9_]*)\s*\)",
        text,
    ):
        local_repos[rm.group(1)] = rm.group(2)

    for m in _so_attr("_NODE_PRISMA_WRITE_RE", _NODE_PRISMA_WRITE_RE).finditer(text):
        model_name, body = m.group(1), m.group(3)
        table = _so_attr("_resolve_model_table", _resolve_model_table)(model_name, model_idx)
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _so_attr("_extract_node_data_cols", _extract_node_data_cols)(body)
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind="sql",
                target_name=table,
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(cols, table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for m in _so_attr("_NODE_KNEX_WRITE_RE", _NODE_KNEX_WRITE_RE).finditer(text):
        table = _so_attr("_normalize_table_name", _normalize_table_name)(m.group(1))
        body = m.group(3)
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _so_attr("_extract_node_data_cols", _extract_node_data_cols)(body)
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind="sql",
                target_name=table,
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(cols, table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for m in _so_attr("_NODE_TYPEORM_QB_WRITE_RE", _NODE_TYPEORM_QB_WRITE_RE).finditer(text):
        raw_tbl, entity_cls, body = m.group(1), m.group(2), m.group(3)
        table = (
            _so_attr("_normalize_table_name", _normalize_table_name)(raw_tbl)
            if raw_tbl
            else _so_attr("_resolve_model_table", _resolve_model_table)(entity_cls, model_idx)
        )
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _so_attr("_extract_node_data_cols", _extract_node_data_cols)(body)
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind="sql",
                target_name=table,
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(cols, table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for m in _so_attr("_NODE_REPO_WRITE_RE", _NODE_REPO_WRITE_RE).finditer(text):
        recv, op, body = m.group(1), m.group(2), m.group(3)
        if recv in {"prisma", "db"} and op in {"create", "update", "upsert"}:
            continue
        resolved = local_repos.get(recv)
        if resolved:
            table = _so_attr("_resolve_model_table", _resolve_model_table)(resolved, model_idx)
        elif recv in model_idx.model_to_table:
            table = model_idx.model_to_table[recv]
        elif _so_attr("re", re).search(r"(?:Repo|Repository)$", recv):
            table = _so_attr("_resolve_model_table", _resolve_model_table)(recv, model_idx)
        else:
            continue
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _so_attr("_extract_node_data_cols", _extract_node_data_cols)(body)
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind="sql",
                target_name=table,
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(cols, table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

def _extract_node_data_cols(body: str) -> list[str]:
    cols: set[str] = set()
    data_m = _so_attr("re", re).search(r"\bdata\s*:\s*\{([^}]*)\}", body, _so_attr("re", re).DOTALL)
    segment = data_m.group(1) if data_m else body
    for key in _so_attr("_NODE_DATA_KEY_RE", _NODE_DATA_KEY_RE).findall(segment):
        if key in {"data", "where", "create", "update", "select", "include"}:
            continue
        col = _so_attr("_normalize_column", _normalize_column)(key)
        if col:
            cols.add(col)
    return sorted(cols)

def _extract_redis_writes(
    rel: str,
    text: str,
    lines: list[str],
    spans: list[_SymbolSpan],
    constants: dict[str, str],
    has_redis: bool,
    redis_vars: set[str],
    file_is_internal: bool,
    raw_writes: list[_RawWrite],
) -> None:
    seen: set[tuple[int, str]] = set()
    unambiguous_ops = frozenset(
        {
            "setex",
            "setnx",
            "psetex",
            "hset",
            "hmset",
            "lpush",
            "rpush",
            "leftpush",
            "rightpush",
            "sadd",
            "zadd",
            "setcacheobject",
            "setcachelist",
            "setcachemap",
        }
    )
    for m in _so_attr("_REDIS_WRITE_RE", _REDIS_WRITE_RE).finditer(text):
        recv, op, args = m.group(1), m.group(2), m.group(3)
        op_low = op.lower()
        recv_base = recv.split(".", 1)[0]
        recv_matches = bool(_so_attr("_REDIS_RECEIVER_RE", _REDIS_RECEIVER_RE).search(recv)) or recv_base in redis_vars
        if not recv_matches and not (op_low in unambiguous_ops and (has_redis or op_low != "sadd")):
            continue
        # Reject generic `map.put` / `obj.set` / `list.append` unless receiver is Redis-like.
        if op_low in {"put", "putifabsent", "set", "append"} and not recv_matches:
            continue
        key = _so_attr("_normalize_redis_key", _normalize_redis_key)(args, constants)
        if not key:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, key) in seen:
            continue
        seen.add((line_no, key))
        cols: list[str] = []
        if op_low in {"hset", "put", "putifabsent"}:
            _, field_arg = _so_attr("_redis_key_and_field_args", _redis_key_and_field_args)(args)
            fm = _so_attr("re", re).search(r"[\"']([A-Za-z_][A-Za-z0-9_.-]*)[\"']", field_arg)
            if fm:
                col = _so_attr("_normalize_column", _normalize_column)(fm.group(1))
                if col:
                    cols = [col]
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind="redis",
                target_name=key,
                columns=cols,
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for m in _so_attr("_REDIS_DO_WRITE_RE", _REDIS_DO_WRITE_RE).finditer(text):
        cmd, args = m.group(1).upper(), m.group(2)
        key = _so_attr("_normalize_redis_key", _normalize_redis_key)(args, constants)
        if not key:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, key) in seen:
            continue
        seen.add((line_no, key))
        cols = []
        if cmd == "HSET":
            parts = args.split(",")
            if len(parts) >= 2:
                fm = _so_attr("re", re).search(r"[\"']([A-Za-z_][A-Za-z0-9_.-]*)[\"']", parts[1])
                if fm and (c := _so_attr("_normalize_column", _normalize_column)(fm.group(1))):
                    cols = [c]
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind="redis",
                target_name=key,
                columns=cols,
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

def _extract_file_writes(
    rel: str,
    text: str,
    lines: list[str],
    spans: list[_SymbolSpan],
    constants: dict[str, str],
    file_is_internal: bool,
    raw_writes: list[_RawWrite],
) -> None:
    seen: set[tuple[int, str]] = set()
    for m in _so_attr("_FILE_WRITE_RE", _FILE_WRITE_RE).finditer(text):
        line_no = text.count("\n", 0, m.start()) + 1
        if m.group(2):  # receiver.transferTo / save / write_text / write_bytes
            recv, op, args = m.group(1), m.group(2), m.group(3)
            # Filter out ORM `repo.save(...)` or `model.save()` calls.
            if op == "save" and not _so_attr("re", re).search(
                r"(?:file|upload|avatar|attachment|img|image|doc|media|storage|part)",
                recv + " " + args,
                _so_attr("re", re).IGNORECASE,
            ):
                continue
            target_expr = recv if op in {"write_text", "write_bytes"} else args
        elif m.group(4):  # Files.write / os.WriteFile / fs.writeFile / etc.
            op, args = m.group(4), m.group(5)
            # `c.SaveUploadedFile(fileHeader, dst)` -> target is 2nd arg
            if "SaveUploadedFile" in op:
                parts = args.split(",", 1)
                target_expr = parts[1] if len(parts) > 1 else parts[0]
            elif op == "shutil.copy" or op.startswith("shutil.copy"):
                parts = args.split(",", 1)
                target_expr = parts[1] if len(parts) > 1 else parts[0]
            elif "FileUtils.write" in op:
                target_expr = args
            else:
                target_expr = args
        else:  # open(...)
            args = m.group(6)
            if not _so_attr("_FILE_WRITE_MODE_RE", _FILE_WRITE_MODE_RE).search(args):
                continue
            target_expr = args

        target = _so_attr("_normalize_file_target", _normalize_file_target)(target_expr, constants)
        if not target or (line_no, target) in seen:
            continue
        seen.add((line_no, target))
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind="file",
                target_name=target,
                columns=[],
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

def _find_dangerous_sink_in_window(
    lines: list[str], start_line: int, end_line: int
) -> tuple[str, str, int] | None:
    lo = max(1, start_line)
    hi = min(len(lines), end_line)
    for ln in range(lo, hi + 1):
        line_txt = lines[ln - 1]
        stripped = line_txt.lstrip()
        if stripped.startswith(("#", "//", "/*", "*")):
            continue
        for sink_kind, cwe_id, pattern in _so_attr("_DANGEROUS_SINKS", _DANGEROUS_SINKS):
            if pattern.search(line_txt):
                return sink_kind, cwe_id, ln
    return None

def _extract_read_sinks(
    rel: str,
    text: str,
    lines: list[str],
    spans: list[_SymbolSpan],
    constants: dict[str, str],
    has_redis: bool,
    redis_vars: set[str],
    model_idx: _RepoModelIndex,
    read_sinks: list[StorageReadSink],
) -> None:
    seen: set[tuple[str, str, int, str]] = set()
    norm_text = _so_attr("_JAVA_STR_CONCAT_RE", _JAVA_STR_CONCAT_RE).sub("", text)

    def _window_for(line_no: int) -> tuple[int, int, str]:
        sp = _so_attr("_symbol_at_line", _symbol_at_line)(spans, line_no)
        if sp:
            return line_no, min(sp.line_end, line_no + 30), sp.name
        return line_no, min(len(lines), line_no + 20), _so_attr("Path", Path)(rel).stem

    # A1. Raw SQL SELECT reads paired with a dangerous sink in the same scope
    for m in _so_attr("_SQL_SELECT_RE", _SQL_SELECT_RE).finditer(norm_text):
        table = _so_attr("_normalize_table_name", _normalize_table_name)(m.group(2))
        if not table:
            continue
        line_no = norm_text.count("\n", 0, m.start()) + 1
        line_txt = lines[line_no - 1].lstrip() if line_no <= len(lines) else ""
        if line_txt.startswith(("#", "//", "*", "/*")):
            continue
        w_start, w_end, symbol = _window_for(line_no)
        sink = _so_attr("_find_dangerous_sink_in_window", _find_dangerous_sink_in_window)(lines, w_start, w_end)
        if not sink:
            continue
        sink_kind, cwe_id, sink_ln = sink
        key = ("sql", table, sink_ln, sink_kind)
        if key in seen:
            continue
        seen.add(key)
        cols = _so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(_so_attr("_extract_select_columns", _extract_select_columns)(m.group(1)), table, model_idx)
        read_sinks.append(
            _so_attr("StorageReadSink", StorageReadSink)(
                storage_kind="sql",
                target_name=table,
                columns=cols,
                sink_kind=sink_kind,
                cwe_id=cwe_id,
                file_path=rel,
                line_start=sink_ln,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[sink_ln - 1]),
            )
        )

    # A2. ORM SQL reads paired with a dangerous sink in the same scope
    orm_reads: list[tuple[int, str, list[str]]] = []
    suffix = _so_attr("Path", Path)(rel).suffix.lower()
    if suffix == ".py":
        for m in _so_attr("_PY_ORM_READ_RE", _PY_ORM_READ_RE).finditer(text):
            model_name = m.group(1) or m.group(2) or m.group(3)
            table = _so_attr("_resolve_model_table", _resolve_model_table)(model_name, model_idx)
            if table:
                orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
    elif suffix == ".go":
        var_types = {
            (vm.group(1) or vm.group(3)): (vm.group(2) or vm.group(4))
            for vm in _so_attr("_GO_STRUCT_VAR_RE", _GO_STRUCT_VAR_RE).finditer(text)
        }
        for m in _so_attr("_GO_GORM_READ_RE", _GO_GORM_READ_RE).finditer(text):
            if m.group(1):
                table = _so_attr("_normalize_table_name", _normalize_table_name)(m.group(1))
            elif m.group(2):
                table = _so_attr("_resolve_model_table", _resolve_model_table)(m.group(2), model_idx)
            else:
                table = _so_attr("_resolve_model_table", _resolve_model_table)(var_types.get(m.group(3), m.group(3)), model_idx)
            if table:
                orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
    elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        for m in _so_attr("_NODE_PRISMA_READ_RE", _NODE_PRISMA_READ_RE).finditer(text):
            table = _so_attr("_resolve_model_table", _resolve_model_table)(m.group(1), model_idx)
            if table:
                orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
        for m in _so_attr("_NODE_KNEX_READ_RE", _NODE_KNEX_READ_RE).finditer(text):
            table = _so_attr("_normalize_table_name", _normalize_table_name)(m.group(1))
            if table:
                orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
        for m in _so_attr("_NODE_REPO_READ_RE", _NODE_REPO_READ_RE).finditer(text):
            recv = m.group(1)
            if recv in model_idx.model_to_table or _so_attr("re", re).search(r"(?:Repo|Repository)$", recv):
                table = _so_attr("_resolve_model_table", _resolve_model_table)(recv, model_idx)
                if table:
                    orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
    elif suffix == ".java":
        for m in _so_attr("_JAVA_MAPPER_CALL_RE", _JAVA_MAPPER_CALL_RE).finditer(text):
            recv, method_name = m.group(1), m.group(2)
            # JPA repository reads (`findById`, `findAll`, `getOne`)
            if method_name.startswith(("find", "get")) and _so_attr("_JAVA_REPO_VAR_RE", _JAVA_REPO_VAR_RE).search(recv):
                table = _so_attr("_resolve_model_table", _resolve_model_table)(recv, model_idx)
                if table:
                    orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
            # MyBatis XML `<select>` reads
            stmts = [
                s
                for s in model_idx.mybatis_by_id.get(method_name, ())
                if s.kind == "select" and s.table
            ]
            if stmts:
                matched = _so_attr("_pick_matching_mybatis_stmt", _pick_matching_mybatis_stmt)(recv, stmts)
                if matched:
                    orm_reads.append(
                        (text.count("\n", 0, m.start()) + 1, matched.table, matched.columns)
                    )

    for line_no, table, raw_cols in orm_reads:
        w_start, w_end, symbol = _window_for(line_no)
        sink = _so_attr("_find_dangerous_sink_in_window", _find_dangerous_sink_in_window)(lines, w_start, w_end)
        if not sink:
            continue
        sink_kind, cwe_id, sink_ln = sink
        key = ("sql", table, sink_ln, sink_kind)
        if key in seen:
            continue
        seen.add(key)
        cols = _so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(raw_cols, table, model_idx)
        read_sinks.append(
            _so_attr("StorageReadSink", StorageReadSink)(
                storage_kind="sql",
                target_name=table,
                columns=cols,
                sink_kind=sink_kind,
                cwe_id=cwe_id,
                file_path=rel,
                line_start=sink_ln,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[sink_ln - 1]),
            )
        )

    # B. Redis reads paired with a dangerous sink in the same scope
    unambiguous_r_ops = frozenset(
        {
            "mget",
            "hget",
            "hgetall",
            "hmget",
            "lpop",
            "rpop",
            "blpop",
            "brpop",
            "lrange",
            "getcacheobject",
        }
    )
    for m in _so_attr("_REDIS_READ_RE", _REDIS_READ_RE).finditer(text):
        recv, op, args = m.group(1), m.group(2), m.group(3)
        op_low = op.lower()
        recv_base = recv.split(".", 1)[0]
        recv_matches = bool(_so_attr("_REDIS_RECEIVER_RE", _REDIS_RECEIVER_RE).search(recv)) or recv_base in redis_vars
        if not recv_matches and not (op_low in unambiguous_r_ops and has_redis):
            continue
        if op_low == "get" and not recv_matches:
            continue
        rkey = _so_attr("_normalize_redis_key", _normalize_redis_key)(args, constants)
        if not rkey:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        w_start, w_end, symbol = _window_for(line_no)
        sink = _so_attr("_find_dangerous_sink_in_window", _find_dangerous_sink_in_window)(lines, w_start, w_end)
        if not sink:
            continue
        sink_kind, cwe_id, sink_ln = sink
        key = ("redis", rkey, sink_ln, sink_kind)
        if key in seen:
            continue
        seen.add(key)
        cols = []
        if op_low == "hget":
            _, field_arg = _so_attr("_redis_key_and_field_args", _redis_key_and_field_args)(args)
            fm = _so_attr("re", re).search(r"[\"']([A-Za-z_][A-Za-z0-9_.-]*)[\"']", field_arg)
            if fm and (c := _so_attr("_normalize_column", _normalize_column)(fm.group(1))):
                cols = [c]
        read_sinks.append(
            _so_attr("StorageReadSink", StorageReadSink)(
                storage_kind="redis",
                target_name=rkey,
                columns=cols,
                sink_kind=sink_kind,
                cwe_id=cwe_id,
                file_path=rel,
                line_start=sink_ln,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[sink_ln - 1]),
            )
        )

    for m in _so_attr("_REDIS_DO_READ_RE", _REDIS_DO_READ_RE).finditer(text):
        args = m.group(2)
        rkey = _so_attr("_normalize_redis_key", _normalize_redis_key)(args, constants)
        if not rkey:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        w_start, w_end, symbol = _window_for(line_no)
        sink = _so_attr("_find_dangerous_sink_in_window", _find_dangerous_sink_in_window)(lines, w_start, w_end)
        if not sink:
            continue
        sink_kind, cwe_id, sink_ln = sink
        key = ("redis", rkey, sink_ln, sink_kind)
        if key in seen:
            continue
        seen.add(key)
        read_sinks.append(
            _so_attr("StorageReadSink", StorageReadSink)(
                storage_kind="redis",
                target_name=rkey,
                columns=[],
                sink_kind=sink_kind,
                cwe_id=cwe_id,
                file_path=rel,
                line_start=sink_ln,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[sink_ln - 1]),
            )
        )

    # C. File / upload storage reads
    for m in _so_attr("_FILE_READ_RE", _FILE_READ_RE).finditer(text):
        if m.group(2):
            target_expr = m.group(1)
        elif m.group(4):
            target_expr = m.group(5)
        else:
            args = m.group(6)
            if _so_attr("_FILE_WRITE_MODE_RE", _FILE_WRITE_MODE_RE).search(args):
                continue
            target_expr = args
        target = _so_attr("_normalize_file_target", _normalize_file_target)(target_expr, constants)
        if not target:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        w_start, w_end, symbol = _window_for(line_no)
        sink = _so_attr("_find_dangerous_sink_in_window", _find_dangerous_sink_in_window)(lines, w_start, w_end)
        if sink:
            sink_kind, cwe_id, sink_ln = sink
        elif _so_attr("_FILE_UPLOAD_HINT_RE", _FILE_UPLOAD_HINT_RE).search(target) or _so_attr("re", re).search(
            r"(?:FileInputStream|send_file|sendFile|ServeFile|readFile|readAllBytes|ReadFile|open\s*\()",
            lines[line_no - 1],
        ):
            sink_kind, cwe_id, sink_ln = "unsafe_file_read", "CWE-22", line_no
        else:
            continue
        key = ("file", target, sink_ln, sink_kind)
        if key in seen:
            continue
        seen.add(key)
        read_sinks.append(
            _so_attr("StorageReadSink", StorageReadSink)(
                storage_kind="file",
                target_name=target,
                columns=[],
                sink_kind=sink_kind,
                cwe_id=cwe_id,
                file_path=rel,
                line_start=sink_ln,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[sink_ln - 1]),
            )
        )
