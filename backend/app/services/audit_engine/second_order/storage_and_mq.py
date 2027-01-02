"""Storage write/read sink extractors for SQL, ORMs, MyBatis, Redis, and local files."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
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
    _GO_CTX_ARG_RE,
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
    _RepoModelIndex,
    _split_top_level_args,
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
    r"(?<![\w.])([A-Za-z_]\w*(?:\(\))?(?:\.[A-Za-z_]\w*(?:\(\))?)*)\s*\.\s*"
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
    r"(?<![\w.])([A-Za-z_]\w*(?:\(\))?(?:\.[A-Za-z_]\w*(?:\(\))?)*)\s*\.\s*"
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
    r"(?:(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*(transferTo|save|write_text|write_bytes)\s*\(([^;\n]{1,220})"
    r"|\b(Files\.(?:write|writeString|copy)|FileUtils\.(?:writeByteArrayToFile|writeStringToFile|copyFile)|"
    r"new\s+FileOutputStream|os\.WriteFile|ioutil\.WriteFile|os\.Create|"
    r"c\.SaveUploadedFile|ctx\.SaveUploadedFile|default_storage\.save|"
    r"fs\.(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream)|"
    r"fsp\.writeFile|fs\.promises\.writeFile|shutil\.copy(?:2|file)?)\s*\(([^;\n]{1,220})"
    r"|\bopen\s*\(([^;\n]{1,220}))"
)

_FILE_READ_RE = re.compile(
    r"(?:(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*(read_text|read_bytes)\s*\(([^;\n]{0,180})"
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

# ---------------------------------------------------------------------------
# Wave 14 expansions: C# (EF Core / Dapper / Razor), Ruby (AR / Redis /
# Sidekiq), S3/object storage, and enhanced Redis hash/list extraction.
# All patterns are bounded / alternation-safe for linear-time matching.
# ---------------------------------------------------------------------------

_EXTRA_ROUTE_ANNOT_RE = re.compile(
    r"\[(?:Http(?:Get|Post|Put|Delete|Patch)|Route)\b", re.IGNORECASE
)

_EXTRA_DANGEROUS_SINKS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "stored_xss",
        "CWE-79",
        re.compile(r"\bHtml\.Raw\s*\(|\.html_safe\b|<%=\s*raw\s*\("),
    ),
    (
        "deserialization",
        "CWE-502",
        re.compile(r"\bMarshal\.(?:load|restore)\s*\(|\bYAML\.(?:load|unsafe_load)\s*\("),
    ),
    (
        "sql_injection",
        "CWE-89",
        re.compile(
            r"\b(?:FromSqlRaw|ExecuteSqlRaw(?:Async)?)\s*\(\s*"
            r"(?:\$[\"']|[Ss]tring\.Format\s*\(|[\"'][^\"'\n]{0,200}[\"']\s*\+\s*[A-Za-z_@])"
            r"|\b(?:Query|QueryAsync|QueryFirst|QueryFirstOrDefault|QueryFirstAsync|"
            r"QueryFirstOrDefaultAsync|QuerySingle|QuerySingleAsync|Execute|ExecuteAsync)"
            r"\s*(?:<[^>\n]{1,64}>)?\s*\(\s*"
            r"(?:\$[\"']|[Ss]tring\.Format\s*\(|[\"'][^\"'\n]{0,200}[\"']\s*\+\s*[A-Za-z_@])"
            r"|\b(?:find_by_sql|where|order)\s*\(\s*"
            r"(?:\[?\s*\"[^\"\n]{0,200}#\{|[\"'][^\"'\n]{0,200}[\"']\s*\+\s*[A-Za-z_@])"
        ),
    ),
    (
        "ssrf",
        "CWE-918",
        re.compile(
            r"\b(?:Net::HTTP\.(?:get|post|start|get_response)|URI\.open|"
            r"(?:HTTParty|Faraday|RestClient)\.(?:get|post|put)|"
            r"(?:httpClient|_httpClient|client)\.(?:GetAsync|PostAsync|SendAsync|"
            r"getForObject|exchange)|HttpClient\.send)\s*\("
            r"|\.\s*(?:openConnection|getForObject|getForEntity|postForObject)\s*\("
        ),
    ),
)

_EXTRA_UNSAFE_SQL_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*"
    r"(?:\$[\"']|[Ss]tring\.Format\s*\(|\"[^\"\n]{0,200}#\{|"
    r"[\"'][^\"'\n]{0,200}[\"']\s*\+\s*[A-Za-z_@])"
)

_EXTRA_UNSAFE_SQL_CALL_RE = re.compile(
    r"\b(?:FromSqlRaw|ExecuteSqlRaw(?:Async)?|Query|QueryAsync|QueryFirst|"
    r"QueryFirstOrDefault|QueryFirstAsync|QueryFirstOrDefaultAsync|QuerySingle|"
    r"QuerySingleAsync|Execute|ExecuteAsync|find_by_sql|where|order)"
    r"\s*(?:<[^>\n]{1,64}>)?\s*\(\s*\[?\s*([A-Za-z_]\w*)\s*[,)\]]"
)

_EXTRA_REDIS_IMPORT_RE = re.compile(
    r"(?:require\s*\(?\s*[\"']redis[\"']|from\s+[\"']redis[\"']|\$redis\b|"
    r"\bRedis\.(?:new|current)\b|\bopsFor(?:Value|Hash|List)\b|go-redis/redis)",
    re.IGNORECASE,
)

_EXTRA_REDIS_VAR_ASSIGN_RE = re.compile(
    r"(?<![A-Za-z0-9_])\$?([A-Za-z_][A-Za-z0-9_]*)\s*(?::=?|=)\s*(?:new\s+|await\s+)?Redis\.new\b"
)

_EXTRA_REDIS_READ_RE = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*(?:\(\))?(?:\.[A-Za-z_]\w*(?:\(\))?)*)\s*\.\s*"
    r"(leftPop|rightPop|getAndDelete|entries)"
    r"\s*\(\s*([^;\n]{1,220})"
)

_REDIS_HASH_KEY_VAL_RE = re.compile(
    r"(?:[\"']([A-Za-z_][A-Za-z0-9_.-]*)[\"']|(?<![:\w])([A-Za-z_][A-Za-z0-9_]*))"
    r"\s*(?::|=>)\s*"
)

_REDIS_HASH_BRACED_RE = re.compile(r"\{([^{}]{1,300})\}")

_REDIS_HASH_FIELD_LITERAL_RE = re.compile(r"[\"']([A-Za-z_][A-Za-z0-9_.-]*)[\"']")

_REDIS_HASH_NOISE_KEYS = frozenset({"mapping", "key", "value", "field"})

_CS_CLASS_DECL_RE = re.compile(r"\bclass\s+([A-Za-z_]\w*)")

_CS_METHOD_SIG_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|static|async|virtual|override|sealed|new)\s+){1,6}"
    r"[\w<>.?\[\]]+(?:,\s*[\w<>.?\[\]]{1,40}){0,4}\s+([A-Za-z_]\w*)\s*\("
)

_CS_RESERVED_NAMES = frozenset(
    {"if", "for", "foreach", "while", "switch", "catch", "using", "lock", "return", "new", "class"}
)

_CS_TABLE_ATTR_RE = re.compile(
    r"\[Table\s*\(\s*\"([^\"]+)\"[^]]*\)\]\s*(?:public\s+|internal\s+|sealed\s+|abstract\s+)*"
    r"class\s+([A-Za-z_]\w*)",
    re.IGNORECASE,
)

_CS_DBSET_DECL_RE = re.compile(r"\bDbSet\s*<\s*([A-Za-z_]\w*)\s*>\s+([A-Za-z_]\w*)\s*\{")

_CS_TOTABLE_RE = re.compile(
    r"\.Entity\s*<\s*([A-Za-z_]\w*)\s*>\s*\(\s*[^)]{0,80}\)\s*\.ToTable\s*\(\s*\"([^\"]+)\""
)

_CS_DB_CONTEXT_RE = re.compile(
    r"(?:^|\.)_?(?:db|context|dbcontext|ctx|uow|unitofwork|datacontext|appdb)\b",
    re.IGNORECASE,
)

_CS_NON_DBSET_PROPS = frozenset(
    {
        "headers",
        "cookies",
        "items",
        "errors",
        "services",
        "claims",
        "routes",
        "filters",
        "options",
        "parameters",
        "params",
        "messages",
        "tags",
        "keys",
        "values",
        "files",
        "args",
        "logs",
        "cache",
        "metadata",
    }
)

_CS_DBSET_WRITE_RE = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*([A-Za-z_]\w*)\s*\.\s*"
    r"(Add|AddAsync|AddRange|AddRangeAsync|Update|UpdateRange|Attach)\s*\("
)

_CS_SET_GENERIC_WRITE_RE = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*Set\s*<\s*([A-Za-z_]\w*)\s*>\s*\(\s*\)\s*\.\s*"
    r"(Add|AddAsync|AddRange|Update|UpdateRange)\s*\("
)

_CS_DIRECT_CTX_WRITE_RE = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*(Add|AddAsync|Update)\s*\("
)

_CS_SAVE_CHANGES_RE = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*SaveChanges(?:Async)?\s*\("
)

_CS_DBSET_READ_RE = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*([A-Za-z_]\w*)\s*\.\s*"
    r"(FromSqlRaw|FromSqlInterpolated|ToList|ToListAsync|FirstOrDefault|FirstOrDefaultAsync|"
    r"First|FirstAsync|Single|SingleAsync|SingleOrDefault|SingleOrDefaultAsync|Find|FindAsync|"
    r"Where|AsNoTracking|AsQueryable)\s*\("
)

_CS_SET_GENERIC_READ_RE = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*Set\s*<\s*([A-Za-z_]\w*)\s*>\s*\(\s*\)\s*\.\s*"
    r"(FromSqlRaw|ToList|ToListAsync|FirstOrDefault|FirstOrDefaultAsync|Find|FindAsync|Where)\s*\("
)

_CS_DAPPER_READ_RE = re.compile(
    r"(?<![\w.])[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*\.\s*"
    r"(Query|QueryAsync|QueryFirst|QueryFirstOrDefault|QueryFirstAsync|"
    r"QueryFirstOrDefaultAsync|QuerySingle|QuerySingleAsync)"
    r"\s*<\s*([A-Za-z_]\w*)\s*>\s*\("
)

_CS_VAR_NEW_RE = re.compile(r"\b(?:var|([A-Za-z_]\w*))\s+([a-z_]\w*)\s*=\s*new\s+([A-Za-z_]\w*)\b")

_CS_VAR_TRACKED_READ_RE = re.compile(
    r"(?<![\w<>,.?\[\]])(?:var|[A-Za-z_][\w<>,.?\[\]]{0,64})\s+([a-z_]\w*)\s*=\s*(?:await\s+)?"
    r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*([A-Za-z_]\w*)\s*\.\s*"
    r"(?:FirstOrDefault|FirstOrDefaultAsync|First|FirstAsync|Single|SingleAsync|"
    r"SingleOrDefault|SingleOrDefaultAsync|Find|FindAsync)\s*\("
)

_CS_VAR_FIELD_ASSIGN_RE = re.compile(
    r"\b([a-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*=(?!=)\s*([^;\n]{1,120})"
)

_CS_INIT_PROP_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]*)\s*=(?!=)")

_CS_CONST_RHS_RE = re.compile(
    r"""^(?:null|true|false|-?\d+(?:\.\d+)?[lLfFdDmM]?|"(?:\\.|[^"\\])*")$"""
)

_CSHTML_MODEL_RE = re.compile(
    r"@model\s+(?:(?<![\w.])[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*<\s*)?(?:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\.)?([A-Z][A-Za-z0-9_]*)"
)

_RB_CLASS_RE = re.compile(
    r"^\s*class\s+([A-Z][A-Za-z0-9_]*(?:::[A-Z][A-Za-z0-9_]*)*)"
    r"(?:\s*<\s*([A-Z][A-Za-z0-9_]*(?:::[A-Za-z0-9_]+)*))?"
)

_RB_MODULE_RE = re.compile(r"^\s*module\s+([A-Z][A-Za-z0-9_]*(?:::[A-Z][A-Za-z0-9_]*)*)")

_RB_DEF_RE = re.compile(r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[!?=]?)")

_RB_BLOCK_OPEN_RE = re.compile(r"^\s*(?:class|module|def|if|unless|case|begin|while|until|for)\b")

_RB_DO_OPEN_RE = re.compile(r"\bdo\s*(?:\|[^|\n]{0,80}\|)?\s*$")

_RB_END_RE = re.compile(r"^\s*end\b")

_RB_TABLE_NAME_RE = re.compile(r"\bself\.table_name\s*=\s*[\"']([A-Za-z_][A-Za-z0-9_.]*)[\"']")

_RB_NON_MODEL_CLASSES = frozenset(
    {
        "File",
        "Dir",
        "IO",
        "URI",
        "JSON",
        "YAML",
        "Redis",
        "Sidekiq",
        "Logger",
        "Rails",
        "Env",
        "ENV",
        "Time",
        "Date",
        "DateTime",
        "Array",
        "Hash",
        "String",
        "Regexp",
        "Marshal",
        "Net",
        "HTTP",
        "HTTParty",
        "Faraday",
        "RestClient",
        "Open3",
        "Kernel",
        "Object",
        "Class",
        "Module",
        "Struct",
        "OpenStruct",
        "Base64",
        "Digest",
        "SecureRandom",
        "ActiveRecord",
    }
)

_RB_AR_CLASS_WRITE_RE = re.compile(
    r"(?<![A-Za-z0-9_:])([A-Z][A-Za-z0-9_]*(?:::[A-Z][A-Za-z0-9_]*)*)\s*\.\s*"
    r"(create!?|update!?|update_all|insert|insert_all|upsert|find_or_create_by!?)\s*\(([^;\n]{0,260})"
)

_RB_AR_VAR_ASSIGN_RE = re.compile(
    r"\b([a-z_]\w*)\s*=\s*([A-Z][A-Za-z0-9_]*(?:::[A-Za-z0-9_]+)*)\s*\.\s*"
    r"(?:new|find|find_by!?|where|first|last|create!?)\b([^;\n]{0,220})"
)

_RB_AR_VAR_WRITE_RE = re.compile(
    r"\b([a-z_]\w*)\s*\.\s*(save!?|update!?|update_attribute|update_attributes!?)\b([^;\n]{0,220})"
)

_RB_AR_READ_RE = re.compile(
    r"(?<![A-Za-z0-9_:])([A-Z][A-Za-z0-9_]*(?:::[A-Za-z0-9_]+)*)\s*\.\s*"
    r"(find_by_sql|where|find_by!?|find|all|first|last|pluck|order)\b"
)

_RB_KWARG_RE = re.compile(r"(?<!:)\b([a-z_][a-z0-9_]*)\s*:(?!:)")

_RB_HASHROCKET_RE = re.compile(r":([a-z_][a-z0-9_]*)\s*=>")

_RB_SIDEKIQ_IMPORT_RE = re.compile(r"\bSidekiq::(?:Worker|Job)\b|\bsidekiq_options\b")

_RB_SIDEKIQ_ENQUEUE_RE = re.compile(
    r"(?<![A-Za-z0-9_:])([A-Z][A-Za-z0-9_]*(?:::[A-Z][A-Za-z0-9_]*)*)"
    r"(?:\s*\.\s*set\s*\([^)]{0,120}\))?\s*\.\s*"
    r"(perform_async|perform_in|perform_at|perform_bulk)\s*\("
)

_S3_IMPORT_RE = re.compile(
    r"(?:boto3|botocore|aws-sdk|@aws-sdk/client-s3|software\.amazon\.awssdk\.services\.s3|"
    r"com\.amazonaws\.services\.s3|aws-sdk-go(?:-v2)?/service/s3|minio|"
    r"PutObject(?:Request|Command|Input)|GetObject(?:Request|Command|Input))"
)

_S3_RECEIVER_RE = re.compile(
    r"(?:s3|minio|oss|cos|obs|objectstorage|blobstorage|bucket|storageclient)",
    re.IGNORECASE,
)

_S3_CALL_RE = re.compile(
    r"(?<![\w.])([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*"
    r"(put_object|get_object|PutObject|PutObjectWithContext|GetObject|GetObjectWithContext|"
    r"putObject|getObject|getObjectAsBytes)\s*\("
)

_S3_JS_CMD_RE = re.compile(r"\bnew\s+(PutObjectCommand|GetObjectCommand)\s*\(")

_S3_JAVA_REQ_DECL_RE = re.compile(r"\b((?:Put|Get)ObjectRequest)\s+([A-Za-z_]\w*)\s*=\s*")

_S3_GO_INPUT_DECL_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?::=|=)\s*&?\s*(?:s3\.)?((?:Put|Get)ObjectInput)\s*\{"
)

_S3_NAMED_BUCKET_RE = re.compile(
    r"\bBucket\s*[:=]\s*((?:aws\.String|String\.valueOf)\s*\([^)\n]{1,140}\)|[^,}\n)]{1,160})"
)

_S3_NAMED_KEY_RE = re.compile(
    r"\bKey\s*[:=]\s*((?:aws\.String|String\.valueOf)\s*\([^)\n]{1,140}\)|[^,}\n)]{1,160})"
)

_S3_BUILDER_BUCKET_RE = re.compile(r"\.bucket\s*\(\s*([^)\n]{1,160})\)")

_S3_BUILDER_KEY_RE = re.compile(r"\.key\s*\(\s*([^)\n]{1,160})\)")

_S3_NEW_REQ_RE = re.compile(r"\bnew\s+(?:Put|Get)ObjectRequest\s*\(")

_S3_WRITE_OPS = frozenset({"put_object", "putobject", "putobjectwithcontext", "putobjectcommand"})

_S3_BUCKET_WRAP_RE = re.compile(r"^(?:aws\.String|String\.valueOf)\s*\(([^)\n]{1,140})\)\s*$")

_S3_ENV_BUCKET_RE = re.compile(
    r"^(?:os\.getenv|os\.environ\.get|os\.Getenv|System\.getenv)\s*\(\s*[\"']([A-Za-z_][A-Za-z0-9_]*)[\"']"
)

_S3_CONFIG_BUCKET_RE = re.compile(
    r"^(?:(?:settings|config|cfg|env|process\.env)\.[A-Za-z_][A-Za-z0-9_]*|[A-Z][A-Z0-9_]{2,})$"
)


@dataclass
class _ExtraModelIndex:
    cs_model_to_table: dict[str, str] = field(default_factory=dict)
    cs_dbsets: set[str] = field(default_factory=set)
    rb_model_to_table: dict[str, str] = field(default_factory=dict)


def _pluralize_snake(name: str) -> str:
    if not name:
        return ""
    if name.endswith(("ch", "sh", "x", "z", "ss")):
        return name + "es"
    if name.endswith("s"):
        return name
    if len(name) > 1 and name.endswith("y") and name[-2] not in "aeiou":
        return name[:-1] + "ies"
    return name + "s"


def _camel_to_snake_local(name: str) -> str:
    s1 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def _normalize_mq_target(raw_cls: str) -> str:
    parts = [p.strip() for p in raw_cls.split("::") if p.strip()]
    if not parts:
        return ""
    return ":".join(_camel_to_snake_local(p) for p in parts)[:80]


def _extract_balanced_call_body(text: str, open_paren_idx: int, max_chars: int = 500) -> str:
    if open_paren_idx >= len(text):
        return ""
    open_ch = text[open_paren_idx]
    close_ch = ")" if open_ch == "(" else "}"
    limit = min(len(text), open_paren_idx + max_chars)
    depth = 0
    in_quote: str | None = None
    escaped = False
    for idx in range(open_paren_idx, limit):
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
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_paren_idx + 1 : idx]
    return text[open_paren_idx + 1 : limit]


def _extract_csharp_spans(text: str) -> list[_SymbolSpan]:
    import heapq

    lines = text.splitlines()
    spans: list[_SymbolSpan] = []
    class_name: str | None = None
    cm = _CS_CLASS_DECL_RE.search(text)
    if cm:
        class_name = cm.group(1)
    sym_cls = _so_attr("_SymbolSpan", _SymbolSpan)
    op_cl = [(ln.count("{"), ln.count("}")) for ln in lines]
    pref = [0]
    for op, cl in op_cl:
        pref.append(pref[-1] + op - cl)
    # Track unclosed methods on a max-heap by -target_pref so inner closes before outer in O(N log N).
    open_heap: list[tuple[int, int]] = []
    close_at_k: dict[int, list[int]] = {}
    pending_decos: list[str] = []
    i = 0
    n_lines = len(lines)
    while i < n_lines:
        cur_after = pref[i + 1]
        while open_heap and -open_heap[0][0] >= cur_after:
            _, s_idx = heapq.heappop(open_heap)
            sp = spans[s_idx]
            spans[s_idx] = sym_cls(
                name=sp.name,
                short_name=sp.short_name,
                line_start=sp.line_start,
                line_end=i + 1,
                decorators=sp.decorators,
            )
        for s_idx in close_at_k.pop(i, ()):
            heapq.heappush(open_heap, (-pref[i], s_idx))
        stripped = lines[i].strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            pending_decos.append(stripped)
            i += 1
            continue
        m = _CS_METHOD_SIG_RE.match(lines[i])
        if m:
            fn = m.group(1)
            if fn and fn not in _CS_RESERVED_NAMES and not stripped.endswith(";"):
                full_name = f"{class_name}.{fn}" if class_name else fn
                start = i + 1
                end = min(n_lines, start + 120)
                first_open = -1
                limit = min(n_lines, i + 7)
                for k in range(i, limit):
                    if op_cl[k][0] > 0:
                        first_open = k
                        break
                    if k - i > 6:
                        end = k + 1
                        break
                else:
                    if limit > i and limit == n_lines and first_open == -1:
                        end = min(n_lines, start + 120)
                sp_idx = len(spans)
                if first_open >= 0 and pref[first_open + 1] <= pref[i]:
                    end = first_open + 1
                spans.append(
                    sym_cls(
                        name=full_name,
                        short_name=fn,
                        line_start=start,
                        line_end=end,
                        decorators="\n".join(pending_decos),
                    )
                )
                if first_open >= 0 and pref[first_open + 1] > pref[i]:
                    if first_open == i:
                        heapq.heappush(open_heap, (-pref[i], sp_idx))
                    else:
                        close_at_k.setdefault(first_open, []).append(sp_idx)
                pending_decos = []
                i += 1
                continue
        if stripped and not stripped.startswith(("//", "/*", "*")):
            pending_decos = []
        i += 1
    return spans


def _extract_ruby_spans(text: str) -> list[_SymbolSpan]:
    lines = text.splitlines()
    spans: list[_SymbolSpan] = []
    scope_stack: list[tuple[str, str, int]] = []  # (kind, name_or_idx, depth_at_open)
    depth = 0
    sym_cls = _so_attr("_SymbolSpan", _SymbolSpan)

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _RB_END_RE.match(stripped):
            while scope_stack and scope_stack[-1][2] >= depth:
                kind, val, _ = scope_stack.pop()
                if kind == "def":
                    sp_idx = int(val)
                    sp = spans[sp_idx]
                    spans[sp_idx] = sym_cls(
                        name=sp.name,
                        short_name=sp.short_name,
                        line_start=sp.line_start,
                        line_end=idx,
                        decorators=sp.decorators,
                    )
            depth = max(0, depth - 1)
            continue
        mod_m = _RB_MODULE_RE.match(stripped)
        if mod_m:
            depth += 1
            scope_stack.append(("module", mod_m.group(1), depth))
            continue
        cls_m = _RB_CLASS_RE.match(stripped)
        if cls_m:
            depth += 1
            scope_stack.append(("class", cls_m.group(1), depth))
            continue
        def_m = _RB_DEF_RE.match(stripped)
        if def_m:
            depth += 1
            fn = def_m.group(1)
            scope_parts = [name for k, name, _ in scope_stack if k in {"module", "class"}]
            qual_cls = "::".join(scope_parts)
            full_name = f"{qual_cls}.{fn}" if qual_cls else fn
            spans.append(
                sym_cls(
                    name=full_name,
                    short_name=fn,
                    line_start=idx,
                    line_end=len(lines),
                )
            )
            scope_stack.append(("def", str(len(spans) - 1), depth))
            continue
        if _RB_BLOCK_OPEN_RE.match(stripped) or _RB_DO_OPEN_RE.search(stripped):
            depth += 1

    return spans


def _spans_for_file(rel: str, text: str) -> list[_SymbolSpan]:
    suffix = _so_attr("Path", Path)(rel).suffix.lower()
    if suffix == ".cs":
        return _extract_csharp_spans(text)
    if suffix == ".rb":
        return _extract_ruby_spans(text)
    if suffix in {".cshtml", ".erb"}:
        return []
    return _so_attr("_extract_symbol_spans", _extract_symbol_spans)(rel, text)


def _build_extra_model_index(files: list[tuple[str, str]]) -> _ExtraModelIndex:
    extra = _ExtraModelIndex()
    cs_entity_table_override: dict[str, str] = {}
    cs_dbset_pairs: list[tuple[str, str]] = []
    for rel, text in files:
        suffix = _so_attr("Path", Path)(rel).suffix.lower()
        if suffix == ".cs":
            for tm in _CS_TABLE_ATTR_RE.finditer(text):
                tbl = _so_attr("_normalize_table_name", _normalize_table_name)(tm.group(1))
                if tbl:
                    cs_entity_table_override[tm.group(2)] = tbl
                    extra.cs_model_to_table[tm.group(2)] = tbl
            for fm in _CS_TOTABLE_RE.finditer(text):
                tbl = _so_attr("_normalize_table_name", _normalize_table_name)(fm.group(2))
                if tbl:
                    cs_entity_table_override[fm.group(1)] = tbl
                    extra.cs_model_to_table[fm.group(1)] = tbl
            for dm in _CS_DBSET_DECL_RE.finditer(text):
                entity, prop = dm.group(1), dm.group(2)
                extra.cs_dbsets.add(prop)
                cs_dbset_pairs.append((entity, prop))
        elif suffix == ".rb":
            cur_cls = ""
            for raw in text.splitlines():
                cm = _RB_CLASS_RE.match(raw)
                if cm:
                    cur_cls = cm.group(1).rsplit("::", 1)[-1]
                    base = cm.group(2) or ""
                    if base.endswith(("ApplicationRecord", "ActiveRecord::Base", "Base")):
                        tbl = _so_attr("_normalize_table_name", _normalize_table_name)(
                            _pluralize_snake(_camel_to_snake_local(cur_cls))
                        )
                        if tbl:
                            extra.rb_model_to_table.setdefault(cur_cls, tbl)
                    continue
                if cur_cls:
                    rb_tm = _RB_TABLE_NAME_RE.search(raw)
                    if rb_tm:
                        tbl = _so_attr("_normalize_table_name", _normalize_table_name)(
                            rb_tm.group(1)
                        )
                        if tbl:
                            extra.rb_model_to_table[cur_cls] = tbl
    for entity, prop in cs_dbset_pairs:
        tbl = cs_entity_table_override.get(entity) or _so_attr(
            "_normalize_table_name", _normalize_table_name
        )(_camel_to_snake_local(prop))
        if tbl:
            extra.cs_model_to_table[entity] = tbl
            extra.cs_model_to_table[prop] = tbl
    return extra


def _resolve_cs_table(name: str, extra_idx: _ExtraModelIndex) -> str:
    if not name:
        return ""
    if name in extra_idx.cs_model_to_table:
        return extra_idx.cs_model_to_table[name]
    return _so_attr("_normalize_table_name", _normalize_table_name)(_camel_to_snake_local(name))


def _resolve_rb_table(model_name: str, extra_idx: _ExtraModelIndex) -> str:
    short = model_name.rsplit("::", 1)[-1]
    if short in extra_idx.rb_model_to_table:
        return extra_idx.rb_model_to_table[short]
    return _so_attr("_normalize_table_name", _normalize_table_name)(
        _pluralize_snake(_camel_to_snake_local(short))
    )


def _extract_redis_hash_fields(op_low: str, args: str) -> list[str]:
    if op_low not in {"hset", "hmset", "put", "putifabsent", "hget", "hmget"}:
        return []
    parts = _so_attr("_split_top_level_args", _split_top_level_args)(args)
    if not parts:
        return []
    idx = 1 if len(parts) > 1 and _so_attr("_GO_CTX_ARG_RE", _GO_CTX_ARG_RE).match(parts[0]) else 0
    rest = parts[idx + 1 :]
    if not rest:
        return []
    fields: set[str] = set()
    norm_col = _so_attr("_normalize_column", _normalize_column)
    if op_low in {"hset", "hmset"}:
        rest_joined = ", ".join(rest)
        bm = _REDIS_HASH_BRACED_RE.search(rest_joined)
        if bm:
            for km in _REDIS_HASH_KEY_VAL_RE.finditer(bm.group(1)):
                raw = km.group(1) or km.group(2)
                if raw and raw.lower() not in _REDIS_HASH_NOISE_KEYS:
                    col = norm_col(raw)
                    if col:
                        fields.add(col)
            if fields:
                return sorted(fields)
        # Positional key, field, val, [field, val, ...]
        for step in range(0, len(rest), 2):
            fm = _REDIS_HASH_FIELD_LITERAL_RE.search(rest[step])
            if fm:
                col = norm_col(fm.group(1))
                if col and col not in _REDIS_HASH_NOISE_KEYS:
                    fields.add(col)
        return sorted(fields)
    if op_low in {"put", "putifabsent"}:
        fm = _REDIS_HASH_FIELD_LITERAL_RE.search(rest[0])
        if fm and (col := norm_col(fm.group(1))):
            fields.add(col)
        return sorted(fields)
    # hget / hmget
    for arg in rest:
        fm = _REDIS_HASH_FIELD_LITERAL_RE.search(arg)
        if fm and (col := norm_col(fm.group(1))):
            fields.add(col)
    return sorted(fields)


def _normalize_s3_bucket(expr: str, constants: dict[str, str]) -> str:
    stripped = expr.strip()
    if not stripped:
        return ""
    wm = _S3_BUCKET_WRAP_RE.match(stripped)
    if wm:
        stripped = wm.group(1).strip()
    em = _S3_ENV_BUCKET_RE.match(stripped)
    if em:
        return em.group(1).lower()[:48]
    lit = re.match(r"^[fFrRbBuU]?([\"'`])([^\"'`]+)", stripped)
    if lit:
        raw = lit.group(2).strip().lower()
        cleaned = re.sub(r"[^a-z0-9._-]", "", raw)
        return cleaned[:48] if len(cleaned) >= 2 else ""
    if stripped in constants:
        raw = constants[stripped].strip().lower()
        cleaned = re.sub(r"[^a-z0-9._-]", "", raw)
        return cleaned[:48] if len(cleaned) >= 2 else ""
    if _S3_CONFIG_BUCKET_RE.match(stripped):
        return stripped.lower()[:48]
    return ""


def _normalize_s3_key_prefix(expr: str, constants: dict[str, str]) -> str:
    stripped = expr.strip()
    if not stripped:
        return ""
    wm = _S3_BUCKET_WRAP_RE.match(stripped)
    if wm:
        stripped = wm.group(1).strip()
    # Peel simple prefix literals / constants before dynamic concatenation or interpolation.
    lit = re.match(r"^[fFrRbBuU]?([\"'`])([^\"'`]*)", stripped)
    if lit:
        raw = lit.group(2)
    else:
        ident = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\b", stripped)
        if ident and ident.group(1) in constants:
            raw = constants[ident.group(1)]
        else:
            nested = re.search(r"[\"']([^\"'\n]{2,100})[\"']", stripped)
            raw = nested.group(1) if nested else ""
    if not raw:
        return ""
    raw = re.split(r"(?:\$\{|#\{|\{|%[sdv])", raw, maxsplit=1)[0]
    raw = raw.replace("\\", "/")
    raw = re.sub(r"/+", "/", raw).strip().strip("/").lower()
    raw = re.sub(r"[^a-z0-9/._-]", "", raw).strip("/")
    return raw[:64] if len(raw) >= 2 else ""


def _extract_s3_bucket_and_key(body: str, *, allow_positional: bool) -> tuple[str, str]:
    bm = _S3_NAMED_BUCKET_RE.search(body) or _S3_BUILDER_BUCKET_RE.search(body)
    km = _S3_NAMED_KEY_RE.search(body) or _S3_BUILDER_KEY_RE.search(body)
    if bm or km:
        return (bm.group(1).strip() if bm else ""), (km.group(1).strip() if km else "")
    if not allow_positional:
        return "", ""
    inner = body
    nm = _S3_NEW_REQ_RE.search(body)
    if nm:
        inner = _extract_balanced_call_body(body, nm.end() - 1, max_chars=400)
    parts = _so_attr("_split_top_level_args", _split_top_level_args)(inner)
    if len(parts) >= 2:
        return parts[0].strip(), parts[1].strip()
    return "", ""


def _normalize_s3_target(bucket_expr: str, key_expr: str, constants: dict[str, str]) -> str:
    bucket = _normalize_s3_bucket(bucket_expr, constants)
    if not bucket:
        return ""
    prefix = _normalize_s3_key_prefix(key_expr, constants)
    if prefix:
        return f"{bucket}/{prefix}"[:80]
    return bucket[:80]


def _collect_s3_req_vars(text: str) -> dict[str, tuple[str, str]]:
    req_vars: dict[str, tuple[str, str]] = {}
    for m in _S3_JAVA_REQ_DECL_RE.finditer(text):
        var_name = m.group(2)
        chunk = text[m.end() : min(len(text), m.end() + 400)]
        stmt = chunk.split(";", 1)[0]
        b_expr, k_expr = _extract_s3_bucket_and_key(stmt, allow_positional=True)
        if b_expr:
            req_vars[var_name] = (b_expr, k_expr)
    for m in _S3_GO_INPUT_DECL_RE.finditer(text):
        var_name = m.group(1)
        body = _extract_balanced_call_body(text, m.end() - 1, max_chars=400)
        b_expr, k_expr = _extract_s3_bucket_and_key(body, allow_positional=False)
        if b_expr:
            req_vars[var_name] = (b_expr, k_expr)
    return req_vars


def _extract_s3_sites(
    rel: str,
    text: str,
    lines: list[str],
    spans: list[_SymbolSpan],
    constants: dict[str, str],
    file_is_internal: bool,
    raw_writes: list[_RawWrite],
    read_sinks: list[StorageReadSink],
    seen_reads: set[tuple[str, str, int, str]],
) -> None:
    has_s3_import = bool(_S3_IMPORT_RE.search(text))
    req_vars = _collect_s3_req_vars(text) if has_s3_import or "Object" in text else {}
    seen_writes: set[tuple[int, str]] = set()

    def _window_for(line_no: int) -> tuple[int, int, str]:
        sp = _so_attr("_symbol_at_line", _symbol_at_line)(spans, line_no)
        if sp:
            return line_no, min(sp.line_end, line_no + 30), sp.name
        return line_no, min(len(lines), line_no + 20), _so_attr("Path", Path)(rel).stem

    def _handle(match_start: int, open_paren: int, recv: str, op: str) -> None:
        op_low = op.lower()
        body = _extract_balanced_call_body(text, open_paren, max_chars=500)
        is_cmd = op_low in {"putobjectcommand", "getobjectcommand"}
        is_java = op_low in {"putobject", "getobject", "getobjectasbytes"} and (
            "ObjectRequest" in body
            or ".bucket(" in body
            or ".key(" in body
            or (bool(_S3_RECEIVER_RE.search(recv)) and not _S3_NAMED_BUCKET_RE.search(body))
        )
        recv_ok = is_cmd or bool(_S3_RECEIVER_RE.search(recv))
        has_named = bool(_S3_NAMED_BUCKET_RE.search(body) or _S3_BUILDER_BUCKET_RE.search(body))
        if not recv_ok and not has_named and not (has_s3_import and "ObjectRequest" in body):
            return
        b_expr, k_expr = _extract_s3_bucket_and_key(body, allow_positional=False)
        if not b_expr:
            # Check local PutObjectRequest / GetObjectRequest / PutObjectInput variable arg
            # before falling back to positional Java v1 (bucket, key) arguments.
            parts = _so_attr("_split_top_level_args", _split_top_level_args)(body)
            for part in parts[:2]:
                cand = part.strip().lstrip("&")
                if cand in req_vars:
                    b_expr, k_expr = req_vars[cand]
                    break
        if not b_expr and (is_java or (has_s3_import and is_cmd)):
            b_expr, k_expr = _extract_s3_bucket_and_key(body, allow_positional=True)
        target = _normalize_s3_target(b_expr, k_expr, constants)
        if not target:
            return
        line_no = text.count("\n", 0, match_start) + 1
        if op_low in _S3_WRITE_OPS:
            if (line_no, target) in seen_writes:
                return
            seen_writes.add((line_no, target))
            symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
                rel, spans, line_no, file_is_internal
            )
            raw_writes.append(
                _so_attr("_RawWrite", _RawWrite)(
                    storage_kind="s3",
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
        else:
            w_start, w_end, symbol = _window_for(line_no)
            sink = _find_sink_for_scope(lines, spans, w_start, w_end)
            if not sink:
                return
            sink_kind, cwe_id, sink_ln = sink
            rkey = ("s3", target, sink_ln, sink_kind)
            if rkey in seen_reads:
                return
            seen_reads.add(rkey)
            read_sinks.append(
                _so_attr("StorageReadSink", StorageReadSink)(
                    storage_kind="s3",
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

    for m in _S3_CALL_RE.finditer(text):
        _handle(m.start(), m.end() - 1, m.group(1), m.group(2))
    for m in _S3_JS_CMD_RE.finditer(text):
        _handle(m.start(), m.end() - 1, "s3", m.group(1))


def _extract_csharp_writes(
    rel: str,
    text: str,
    lines: list[str],
    spans: list[_SymbolSpan],
    extra_idx: _ExtraModelIndex,
    file_is_internal: bool,
    raw_writes: list[_RawWrite],
) -> None:
    seen: set[tuple[int, str]] = set()
    var_types: dict[str, str] = {}
    for vm in _CS_VAR_NEW_RE.finditer(text):
        var_types[vm.group(2)] = vm.group(3)

    emitted_span_tables: set[tuple[str, str]] = set()

    def _emit_cs_write(line_no: int, table: str, cols: list[str]) -> None:
        if not table or (line_no, table) in seen:
            return
        seen.add((line_no, table))
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        emitted_span_tables.add((symbol, table))
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind="sql",
                target_name=table,
                columns=sorted(set(cols)),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for m in _CS_DBSET_WRITE_RE.finditer(text):
        ctx, prop = m.group(1), m.group(2)
        if prop.lower() in _CS_NON_DBSET_PROPS:
            continue
        if prop not in extra_idx.cs_dbsets and not _CS_DB_CONTEXT_RE.search(ctx):
            continue
        table = _resolve_cs_table(prop, extra_idx)
        body = _extract_balanced_call_body(text, m.end() - 1, max_chars=400)
        cols = [
            c
            for k in _CS_INIT_PROP_RE.findall(body)
            if (c := _so_attr("_normalize_column", _normalize_column)(k))
        ]
        line_no = text.count("\n", 0, m.start()) + 1
        _emit_cs_write(line_no, table, cols)

    for m in _CS_SET_GENERIC_WRITE_RE.finditer(text):
        entity = m.group(2)
        table = _resolve_cs_table(entity, extra_idx)
        body = _extract_balanced_call_body(text, m.end() - 1, max_chars=400)
        cols = [
            c
            for k in _CS_INIT_PROP_RE.findall(body)
            if (c := _so_attr("_normalize_column", _normalize_column)(k))
        ]
        line_no = text.count("\n", 0, m.start()) + 1
        _emit_cs_write(line_no, table, cols)

    for m in _CS_DIRECT_CTX_WRITE_RE.finditer(text):
        ctx = m.group(1)
        if not _CS_DB_CONTEXT_RE.search(ctx):
            continue
        body = _extract_balanced_call_body(text, m.end() - 1, max_chars=300)
        nm = re.search(r"\bnew\s+([A-Z][A-Za-z0-9_]*)\b", body)
        entity = nm.group(1) if nm else ""
        if not entity:
            first_var = body.split(",", 1)[0].strip()
            entity = var_types.get(first_var, "")
        if not entity or entity not in extra_idx.cs_model_to_table:
            continue
        table = _resolve_cs_table(entity, extra_idx)
        cols = [
            c
            for k in _CS_INIT_PROP_RE.findall(body)
            if (c := _so_attr("_normalize_column", _normalize_column)(k))
        ]
        line_no = text.count("\n", 0, m.start()) + 1
        _emit_cs_write(line_no, table, cols)

    # Tracked-entity field mutations committed by SaveChanges / SaveChangesAsync.
    for sm in _CS_SAVE_CHANGES_RE.finditer(text):
        save_line = text.count("\n", 0, sm.start()) + 1
        sp = _so_attr("_symbol_at_line", _symbol_at_line)(spans, save_line)
        if sp is None:
            continue
        span_text = "\n".join(lines[sp.line_start - 1 : save_line])
        tracked: dict[str, str] = {}
        for tm in _CS_VAR_TRACKED_READ_RE.finditer(span_text):
            vname, ctx, prop = tm.group(1), tm.group(2), tm.group(3)
            if prop.lower() in _CS_NON_DBSET_PROPS:
                continue
            if prop in extra_idx.cs_dbsets or _CS_DB_CONTEXT_RE.search(ctx):
                tracked[vname] = _resolve_cs_table(prop, extra_idx)
        if not tracked:
            continue
        mutated_cols: dict[str, list[str]] = {}
        for am in _CS_VAR_FIELD_ASSIGN_RE.finditer(span_text):
            vname, field_name, rhs = am.group(1), am.group(2), am.group(3).strip()
            if vname not in tracked or _CS_CONST_RHS_RE.match(rhs):
                continue
            col = _so_attr("_normalize_column", _normalize_column)(field_name)
            if col:
                mutated_cols.setdefault(tracked[vname], []).append(col)
        for table, cols in mutated_cols.items():
            if (sp.name, table) not in emitted_span_tables:
                _emit_cs_write(save_line, table, cols)


def _extract_ruby_writes(
    rel: str,
    text: str,
    lines: list[str],
    spans: list[_SymbolSpan],
    extra_idx: _ExtraModelIndex,
    file_is_internal: bool,
    raw_writes: list[_RawWrite],
) -> None:
    seen: set[tuple[int, str]] = set()
    var_models: dict[str, tuple[str, list[str]]] = {}

    def _rb_cols(arg_text: str) -> list[str]:
        found = set(_RB_KWARG_RE.findall(arg_text)) | set(_RB_HASHROCKET_RE.findall(arg_text))
        cols = {_so_attr("_normalize_column", _normalize_column)(k) for k in found}
        cols.discard("")
        return sorted(cols)

    def _emit_rb_write(storage_kind: str, line_no: int, target: str, cols: list[str]) -> None:
        if not target or (line_no, target) in seen:
            return
        seen.add((line_no, target))
        symbol, explicit_internal, has_route_annot = _so_attr("_write_meta", _write_meta)(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _so_attr("_RawWrite", _RawWrite)(
                storage_kind=storage_kind,
                target_name=target,
                columns=cols,
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_so_attr("_clip_snippet", _clip_snippet)(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for am in _RB_AR_VAR_ASSIGN_RE.finditer(text):
        var_name, cls_name, args = am.group(1), am.group(2), am.group(3)
        short = cls_name.rsplit("::", 1)[-1]
        if short in _RB_NON_MODEL_CLASSES:
            continue
        table = _resolve_rb_table(cls_name, extra_idx)
        if table:
            var_models[var_name] = (table, _rb_cols(args))

    for m in _RB_AR_CLASS_WRITE_RE.finditer(text):
        cls_name, args = m.group(1), m.group(3)
        short = cls_name.rsplit("::", 1)[-1]
        if short in _RB_NON_MODEL_CLASSES:
            continue
        table = _resolve_rb_table(cls_name, extra_idx)
        line_no = text.count("\n", 0, m.start()) + 1
        _emit_rb_write("sql", line_no, table, _rb_cols(args))

    for m in _RB_AR_VAR_WRITE_RE.finditer(text):
        var_name, args = m.group(1), m.group(3)
        if var_name not in var_models:
            continue
        table, init_cols = var_models[var_name]
        cols = sorted(set(init_cols) | set(_rb_cols(args)))
        line_no = text.count("\n", 0, m.start()) + 1
        _emit_rb_write("sql", line_no, table, cols)

    for m in _RB_SIDEKIQ_ENQUEUE_RE.finditer(text):
        target = _normalize_mq_target(m.group(1))
        line_no = text.count("\n", 0, m.start()) + 1
        _emit_rb_write("mq", line_no, target, [])


def _find_sink_for_scope(
    lines: list[str], spans: list[_SymbolSpan], start_line: int, end_line: int
) -> tuple[str, str, int] | None:
    sink = _so_attr("_find_dangerous_sink_in_window", _find_dangerous_sink_in_window)(
        lines, start_line, end_line
    )
    if sink:
        return sink
    sp = _so_attr("_symbol_at_line", _symbol_at_line)(spans, start_line)
    fn_lo = max(1, sp.line_start) if sp else max(1, start_line - 15)
    unsafe_vars: set[str] = set()
    for ln in range(fn_lo, min(len(lines), end_line) + 1):
        txt = lines[ln - 1]
        if txt.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for am in _EXTRA_UNSAFE_SQL_ASSIGN_RE.finditer(txt):
            unsafe_vars.add(am.group(1))
    if not unsafe_vars:
        return None
    for ln in range(max(1, start_line), min(len(lines), end_line) + 1):
        txt = lines[ln - 1]
        if txt.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        for cm in _EXTRA_UNSAFE_SQL_CALL_RE.finditer(txt):
            if cm.group(1) in unsafe_vars:
                return "sql_injection", "CWE-89", ln
    return None


def _extract_writes_and_reads(
    files: list[tuple[str, str]], model_idx: _RepoModelIndex
) -> tuple[list[_RawWrite], list[StorageReadSink]]:
    raw_writes: list[_RawWrite] = []
    read_sinks: list[StorageReadSink] = []
    extra_idx = _build_extra_model_index(files)

    for rel, text in files:
        suffix = _so_attr("Path", Path)(rel).suffix.lower()
        if suffix == ".prisma":
            continue
        if suffix == ".xml":
            _so_attr("_extract_mybatis_xml_sites", _extract_mybatis_xml_sites)(
                rel, text, model_idx, raw_writes, read_sinks
            )
            continue

        spans = _spans_for_file(rel, text)
        constants = _so_attr("_extract_string_constants", _extract_string_constants)(text)
        lines = text.splitlines()
        file_is_internal = bool(_so_attr("_INTERNAL_WRITER_RE", _INTERNAL_WRITER_RE).search(rel))

        # 1. Raw SQL writes (all languages except view templates)
        if suffix not in {".cshtml", ".erb"}:
            _so_attr("_extract_raw_sql_writes", _extract_raw_sql_writes)(
                rel, text, lines, spans, file_is_internal, raw_writes
            )

        # 2. Language-specific ORM / MQ writes
        if suffix == ".java":
            _so_attr("_extract_java_writes", _extract_java_writes)(
                rel, text, lines, spans, model_idx, file_is_internal, raw_writes
            )
        elif suffix == ".py":
            _so_attr("_extract_python_writes", _extract_python_writes)(
                rel, text, lines, spans, model_idx, file_is_internal, raw_writes
            )
        elif suffix == ".go":
            _so_attr("_extract_go_writes", _extract_go_writes)(
                rel, text, lines, spans, model_idx, file_is_internal, raw_writes
            )
        elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
            _so_attr("_extract_node_writes", _extract_node_writes)(
                rel, text, lines, spans, model_idx, file_is_internal, raw_writes
            )
        elif suffix == ".cs":
            _extract_csharp_writes(rel, text, lines, spans, extra_idx, file_is_internal, raw_writes)
        elif suffix == ".rb":
            _extract_ruby_writes(rel, text, lines, spans, extra_idx, file_is_internal, raw_writes)

        # 3. Redis writes
        has_redis = bool(_so_attr("_REDIS_IMPORT_RE", _REDIS_IMPORT_RE).search(text)) or bool(
            _EXTRA_REDIS_IMPORT_RE.search(text)
        )
        redis_vars = (
            set(_so_attr("_REDIS_VAR_ASSIGN_RE", _REDIS_VAR_ASSIGN_RE).findall(text))
            | set(_EXTRA_REDIS_VAR_ASSIGN_RE.findall(text))
            if has_redis
            else set()
        )
        _so_attr("_extract_redis_writes", _extract_redis_writes)(
            rel, text, lines, spans, constants, has_redis, redis_vars, file_is_internal, raw_writes
        )

        # 4. File / upload storage writes
        if suffix not in {".cshtml", ".erb"}:
            _so_attr("_extract_file_writes", _extract_file_writes)(
                rel, text, lines, spans, constants, file_is_internal, raw_writes
            )

        # 5. Dangerous read sinks (SQL, Redis, File, S3, MQ)
        _extract_read_sinks_impl(
            rel,
            text,
            lines,
            spans,
            constants,
            has_redis,
            redis_vars,
            model_idx,
            extra_idx,
            file_is_internal,
            raw_writes,
            read_sinks,
        )

    return raw_writes, read_sinks


def _write_meta(
    rel: str, spans: list[_SymbolSpan], line_no: int, file_is_internal: bool
) -> tuple[str, bool, bool]:
    sp = _so_attr("_symbol_at_line", _symbol_at_line)(spans, line_no)
    symbol = sp.name if sp else _so_attr("Path", Path)(rel).stem
    decos = sp.decorators if sp else ""
    has_route_annot = bool(_so_attr("_ROUTE_ANNOT_RE", _ROUTE_ANNOT_RE).search(decos)) or bool(
        _EXTRA_ROUTE_ANNOT_RE.search(decos)
    )
    explicit_internal = (
        file_is_internal
        or bool(_so_attr("_INTERNAL_WRITER_RE", _INTERNAL_WRITER_RE).search(symbol))
        or (
            bool(_so_attr("_INTERNAL_ANNOT_RE", _INTERNAL_ANNOT_RE).search(decos))
            and not has_route_annot
        )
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
    for pattern in (
        _so_attr("_SQL_INSERT_RE", _SQL_INSERT_RE),
        _so_attr("_SQL_UPDATE_RE", _SQL_UPDATE_RE),
    ):
        for m in pattern.finditer(norm_text):
            line_no = norm_text.count("\n", 0, m.start()) + 1
            table, cols = _so_attr(
                "_extract_sql_write_table_and_cols", _extract_sql_write_table_and_cols
            )(m.group(0))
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
    field_types = {
        name: ftype
        for ftype, name in _so_attr("_JAVA_FIELD_TYPE_RE", _JAVA_FIELD_TYPE_RE).findall(text)
    }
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
                table = _so_attr("_resolve_model_table", _resolve_model_table)(
                    nm.group(1), model_idx
                )
            else:
                arg_var = args.strip().split(",", 1)[0].strip()
                decl = _so_attr("re", re).search(
                    rf"\b([A-Z][A-Za-z0-9_]*)\s+{_so_attr('re', re).escape(arg_var)}\b", text
                )
                if decl:
                    table = _so_attr("_resolve_model_table", _resolve_model_table)(
                        decl.group(1), model_idx
                    )
        elif recv in field_types and _so_attr("_JAVA_REPO_VAR_RE", _JAVA_REPO_VAR_RE).search(
            field_types[recv]
        ):
            table = _so_attr("_resolve_model_table", _resolve_model_table)(
                field_types[recv], model_idx
            )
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
            matched = _so_attr("_pick_matching_mybatis_stmt", _pick_matching_mybatis_stmt)(
                recv, write_stmts
            )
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
                    columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(
                        matched.columns, matched.table, model_idx
                    ),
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
            explicit_cols = [
                _so_attr("_normalize_column", _normalize_column)(c)
                for c in _so_attr("_PY_KWARG_RE", _PY_KWARG_RE).findall(kwargs)
            ]
            cols = _so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(
                [c for c in explicit_cols if c], table, model_idx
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
            [
                _so_attr("_normalize_column", _normalize_column)(c)
                for c in raw_cols
                if _so_attr("_normalize_column", _normalize_column)(c)
            ],
            table,
            model_idx,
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
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(
                    cols, table, model_idx
                ),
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
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(
                    cols, table, model_idx
                ),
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
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(
                    [], table, model_idx
                ),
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
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(
                    cols, table, model_idx
                ),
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
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(
                    cols, table, model_idx
                ),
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
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(
                    cols, table, model_idx
                ),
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
                columns=_so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(
                    cols, table, model_idx
                ),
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
        recv_matches = (
            bool(_so_attr("_REDIS_RECEIVER_RE", _REDIS_RECEIVER_RE).search(recv))
            or recv_base in redis_vars
        )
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
        cols = _extract_redis_hash_fields(op_low, args)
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
        for sink_kind, cwe_id, pattern in _EXTRA_DANGEROUS_SINKS:
            if pattern.search(line_txt):
                return sink_kind, cwe_id, ln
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
    _extract_read_sinks_impl(
        rel,
        text,
        lines,
        spans,
        constants,
        has_redis,
        redis_vars,
        model_idx,
        _ExtraModelIndex(),
        False,
        [],
        read_sinks,
    )


def _extract_read_sinks_impl(
    rel: str,
    text: str,
    lines: list[str],
    spans: list[_SymbolSpan],
    constants: dict[str, str],
    has_redis: bool,
    redis_vars: set[str],
    model_idx: _RepoModelIndex,
    extra_idx: _ExtraModelIndex,
    file_is_internal: bool,
    raw_writes: list[_RawWrite],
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
        sink = _find_sink_for_scope(lines, spans, w_start, w_end)
        if not sink:
            continue
        sink_kind, cwe_id, sink_ln = sink
        key = ("sql", table, sink_ln, sink_kind)
        if key in seen:
            continue
        seen.add(key)
        cols = _so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(
            _so_attr("_extract_select_columns", _extract_select_columns)(m.group(1)),
            table,
            model_idx,
        )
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
                table = _so_attr("_resolve_model_table", _resolve_model_table)(
                    m.group(2), model_idx
                )
            else:
                table = _so_attr("_resolve_model_table", _resolve_model_table)(
                    var_types.get(m.group(3), m.group(3)), model_idx
                )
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
            if recv in model_idx.model_to_table or _so_attr("re", re).search(
                r"(?:Repo|Repository)$", recv
            ):
                table = _so_attr("_resolve_model_table", _resolve_model_table)(recv, model_idx)
                if table:
                    orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
    elif suffix == ".java":
        for m in _so_attr("_JAVA_MAPPER_CALL_RE", _JAVA_MAPPER_CALL_RE).finditer(text):
            recv, method_name = m.group(1), m.group(2)
            # JPA repository reads (`findById`, `findAll`, `getOne`)
            if method_name.startswith(("find", "get")) and _so_attr(
                "_JAVA_REPO_VAR_RE", _JAVA_REPO_VAR_RE
            ).search(recv):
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
                matched = _so_attr("_pick_matching_mybatis_stmt", _pick_matching_mybatis_stmt)(
                    recv, stmts
                )
                if matched:
                    orm_reads.append(
                        (text.count("\n", 0, m.start()) + 1, matched.table, matched.columns)
                    )
    elif suffix == ".cs":
        for m in _CS_DBSET_READ_RE.finditer(text):
            ctx, prop = m.group(1), m.group(2)
            if prop.lower() in _CS_NON_DBSET_PROPS:
                continue
            if prop not in extra_idx.cs_dbsets and not _CS_DB_CONTEXT_RE.search(ctx):
                continue
            table = _resolve_cs_table(prop, extra_idx)
            if table:
                orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
        for m in _CS_SET_GENERIC_READ_RE.finditer(text):
            table = _resolve_cs_table(m.group(2), extra_idx)
            if table:
                orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
        for m in _CS_DAPPER_READ_RE.finditer(text):
            entity = m.group(2)
            if entity in extra_idx.cs_model_to_table:
                table = _resolve_cs_table(entity, extra_idx)
                if table:
                    orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
    elif suffix == ".cshtml":
        mm = _CSHTML_MODEL_RE.search(text)
        if mm:
            entity = mm.group(1)
            table = _resolve_cs_table(entity, extra_idx)
            if table:
                orm_reads.append((text.count("\n", 0, mm.start()) + 1, table, []))
    elif suffix == ".rb":
        for m in _RB_AR_READ_RE.finditer(text):
            cls_name = m.group(1)
            short = cls_name.rsplit("::", 1)[-1]
            if short in _RB_NON_MODEL_CLASSES:
                continue
            table = _resolve_rb_table(cls_name, extra_idx)
            if table:
                orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))

    for line_no, table, raw_cols in orm_reads:
        w_start, w_end, symbol = _window_for(line_no)
        sink = _find_sink_for_scope(lines, spans, w_start, w_end)
        if not sink:
            continue
        sink_kind, cwe_id, sink_ln = sink
        key = ("sql", table, sink_ln, sink_kind)
        if key in seen:
            continue
        seen.add(key)
        cols = _so_attr("_resolve_cols_for_target", _resolve_cols_for_target)(
            raw_cols, table, model_idx
        )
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

    # A3. Ruby Sidekiq worker `def perform` consumers
    if suffix == ".rb" and _RB_SIDEKIQ_IMPORT_RE.search(text):
        for sp in spans:
            if sp.short_name != "perform" or "." not in sp.name:
                continue
            worker_cls = sp.name.rsplit(".", 1)[0]
            mq_target = _normalize_mq_target(worker_cls)
            if not mq_target:
                continue
            sink = _find_sink_for_scope(
                lines, spans, sp.line_start, min(sp.line_end, sp.line_start + 60)
            )
            if not sink:
                continue
            sink_kind, cwe_id, sink_ln = sink
            key = ("mq", mq_target, sink_ln, sink_kind)
            if key in seen:
                continue
            seen.add(key)
            read_sinks.append(
                _so_attr("StorageReadSink", StorageReadSink)(
                    storage_kind="mq",
                    target_name=mq_target,
                    columns=[],
                    sink_kind=sink_kind,
                    cwe_id=cwe_id,
                    file_path=rel,
                    line_start=sink_ln,
                    symbol=sp.name,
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
            "leftpop",
            "rightpop",
            "getanddelete",
            "getcacheobject",
        }
    )
    for pattern in (_so_attr("_REDIS_READ_RE", _REDIS_READ_RE), _EXTRA_REDIS_READ_RE):
        for m in pattern.finditer(text):
            recv, op, args = m.group(1), m.group(2), m.group(3)
            op_low = op.lower()
            recv_base = recv.split(".", 1)[0]
            recv_matches = (
                bool(_so_attr("_REDIS_RECEIVER_RE", _REDIS_RECEIVER_RE).search(recv))
                or recv_base in redis_vars
            )
            if not recv_matches and not (op_low in unambiguous_r_ops and has_redis):
                continue
            if op_low in {"get", "entries"} and not recv_matches:
                continue
            rkey = _so_attr("_normalize_redis_key", _normalize_redis_key)(args, constants)
            if not rkey:
                continue
            line_no = text.count("\n", 0, m.start()) + 1
            w_start, w_end, symbol = _window_for(line_no)
            sink = _find_sink_for_scope(lines, spans, w_start, w_end)
            if not sink:
                continue
            sink_kind, cwe_id, sink_ln = sink
            key = ("redis", rkey, sink_ln, sink_kind)
            if key in seen:
                continue
            seen.add(key)
            cols = _extract_redis_hash_fields(op_low, args)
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
        sink = _find_sink_for_scope(lines, spans, w_start, w_end)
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
        sink = _find_sink_for_scope(lines, spans, w_start, w_end)
        if sink:
            sink_kind, cwe_id, sink_ln = sink
        elif _so_attr("_FILE_UPLOAD_HINT_RE", _FILE_UPLOAD_HINT_RE).search(target) or _so_attr(
            "re", re
        ).search(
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

    # D. S3 / object storage writes & reads (Java, Python, Node/TS, Go, C#, Ruby)
    if suffix not in {".cshtml", ".erb"}:
        _extract_s3_sites(
            rel,
            text,
            lines,
            spans,
            constants,
            file_is_internal,
            raw_writes,
            read_sinks,
            seen,
        )
