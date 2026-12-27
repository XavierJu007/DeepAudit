"""Deterministic storage-mediated 2nd-order flow bridge analyzer.

Detects write sites and dangerous read sinks across SQL (Java MyBatis XML / JPA /
JdbcTemplate, Python SQLAlchemy / Django ORM / raw SQL, Go GORM / database/sql,
Node/TS Prisma / Knex / TypeORM / Sequelize / raw SQL), Redis, and local file /
upload storage. Links writes to reads on normalized ``(storage_kind, target_name)``
only when the writer is externally reachable, and emits ``ServerOnlyStorageFact``
records when sensitive storage has solely server-internal writers.

Self-contained (stdlib only; zero internal ``audit_engine`` imports) to preserve
the zero-cycle import invariant.
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "SecondOrderChain",
    "SecondOrderReport",
    "ServerOnlyStorageFact",
    "StorageReadSink",
    "StorageWriteSite",
    "build_second_order_bridges",
]

_MAX_FILE_BYTES = 512 * 1024
_MAX_SCAN_FILES = 4000
_MAX_SNIPPET_CHARS = 220
_MAX_CHAINS = 200
_MAX_CALL_HOPS = 3

_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "target",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".gradle",
        ".mvn",
        ".idea",
        "vendor",
        "coverage",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "__MACOSX",
        "test",
        "tests",
        "__tests__",
        "spec",
        "specs",
        "testdata",
        "fixtures",
        "e2e",
    }
)
_TEST_FILE_RE = re.compile(
    r"(?:^test_.*\.py$|.*_test\.py$|.*_test\.go$|.*\.(?:test|spec)\.[cm]?[jt]sx?$"
    r"|.*Tests?\.java$|^conftest\.py$)"
)
_SOURCE_SUFFIXES = frozenset(
    {".java", ".py", ".go", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".xml", ".prisma"}
)

_SQL_NOISE_TABLES = frozenset(
    {
        "select",
        "from",
        "where",
        "into",
        "set",
        "values",
        "value",
        "table",
        "dual",
        "information_schema",
        "true",
        "false",
        "null",
        "as",
        "and",
        "or",
        "not",
        "limit",
        "order",
        "group",
        "by",
        "join",
        "inner",
        "left",
        "right",
        "outer",
        "on",
        "using",
        "exists",
        "only",
        "if",
        "temp",
        "temporary",
        "ignore",
        "replace",
        "low_priority",
        "delayed",
        "high_priority",
    }
)
_TABLE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,63}$")
_SENSITIVE_COL_RE = re.compile(
    r"(?:session_?data|serialized_\w*|payload|invoke_?target|cron_?expr(?:ession)?|"
    r"script(?:_body|_code)?|command|cmd|raw_?sql|query_?sql|template(?:_body)?|"
    r"expression|expr|pickle_?data|object_?data|marshaled_\w*|deser_\w*)",
    re.IGNORECASE,
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?:session|serialized|payload|invoke|job|task|queue|command|script|template|pickle|object)",
    re.IGNORECASE,
)

# SQL statement extraction (handles inline queries and MyBatis XML bodies).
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

# ORM model-to-table declarations.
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

_JAVA_FIELD_TYPE_RE = re.compile(
    r"\b(?:private|protected|public)\s+(?:final\s+)?([A-Z][A-Za-z0-9_]*)\s+([A-Za-z_]\w*)\s*[;=]"
)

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

# MyBatis XML.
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

# String concatenation normalization (Java/JS/Go).
_JAVA_STR_CONCAT_RE = re.compile(r'"\s*\+\s*"')

# ORM write & read patterns.
_JAVA_JPA_SAVE_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*\.\s*(save|saveAll|saveAndFlush|persist|merge)\s*\(([^)]*)\)"
)
_JAVA_MAPPER_CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(")
_JAVA_REPO_VAR_RE = re.compile(r"\b([A-Za-z_]\w*?)(?:Repository|Repo|Dao|DAO|Mapper)\b")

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

# Redis patterns.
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

# File / upload storage patterns.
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

# Simple literal constant assignments (per file) for resolving Redis/file prefixes.
_STR_CONST_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|const|let|var|val)\s+)*"
    r"(?:String\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::=?|=)\s*"
    r"(?:Path\s*\(\s*)?[fFrRbB]?[\"']([^\"'\n]{2,120})[\"']",
    re.MULTILINE,
)
_REDIS_VAR_ASSIGN_RE = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?::=?|=)\s*(?:new\s+|await\s+)?"
    r"(?:redis\.(?:Redis|StrictRedis|NewClient|from_url)|aioredis\.from_url|"
    r"createClient|Redis|IORedis|Jedis|Redisson\.create)\s*\("
)

# Dangerous sinks paired with read sites.
_DANGEROUS_SINKS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "deserialization",
        "CWE-502",
        re.compile(
            r"\b(?:ObjectInputStream|readObject|readUnshared|XMLDecoder|XStream|"
            r"SerializationUtils\.deserialize|deserialize|JSON\.parseObject|"
            r"pickle\.loads?|marshal\.loads|jsonpickle\.decode|dill\.loads|"
            r"yaml\.(?:load|unsafe_load|full_load)|new\s+Yaml\s*\(|js-yaml\.load|"
            r"node-serialize|unserialize|HessianInput|readClassAndObject)\s*\("
        ),
    ),
    (
        "command_injection",
        "CWE-78",
        re.compile(
            r"\b(?:Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder|ProcessBuilder|"
            r"subprocess\.(?:Popen|run|call|check_output|check_call)|"
            r"os\.(?:system|popen)|exec\.Command(?:Context)?|"
            r"child_process\.(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)|"
            r"\bexecSync|\bexecFile)\s*\("
        ),
    ),
    (
        "ssti",
        "CWE-1336",
        re.compile(
            r"\b(?:render_template_string|jinja2\.Template|Environment\.from_string|"
            r"SpelExpressionParser|parseExpression|Ognl\.getValue|OgnlUtil\.getValue|"
            r"Velocity\.evaluate|ejs\.render|pug\.render|handlebars\.compile|"
            r"nunjucks\.renderString|lodash\.template|text/template)\b"
        ),
    ),
    (
        "code_eval",
        "CWE-94",
        re.compile(
            r"\b(?:eval|new\s+Function|ScriptEngine\.eval|GroovyShell\.evaluate|"
            r"MVEL\.eval|vm\.runIn(?:New|This)?Context|__import__|importlib\.import_module)\s*\("
            r"|(?<![.\w])exec\s*\("
        ),
    ),
    (
        "reflection_invoke",
        "CWE-470",
        re.compile(
            r"\b(?:Class\.forName|getDeclaredMethod|getMethod)\s*\("
            r"|\.\s*invoke\s*\("
        ),
    ),
    (
        "ssrf",
        "CWE-918",
        re.compile(
            r"\b(?:requests\.(?:get|post|put|request)|httpx\.(?:get|post|put|request)|"
            r"urllib\.request\.urlopen|fetch|axios\.(?:get|post|put|request)|"
            r"http\.(?:Get|Post|NewRequest|NewRequestWithContext)|"
            r"RestTemplate|WebClient|URL\.openConnection)\s*\("
        ),
    ),
    (
        "stored_xss",
        "CWE-79",
        re.compile(
            r"\b(?:mark_safe|Markup|dangerouslySetInnerHTML|v-html|innerHTML|"
            r"outerHTML|document\.write|template\.HTML)\b"
        ),
    ),
    (
        "sql_injection",
        "CWE-89",
        re.compile(
            r"(?<![A-Za-z0-9_])(?:\$queryRawUnsafe|\$executeRawUnsafe|whereRaw)\s*\("
            r"|\b(?:execute|executemany|query|raw|Raw|Exec|Query)\s*\(\s*"
            r"(?:f[\"']|[\"'][^\"']*[\"']\s*%\s|[\"'][^\"']*\.format\s*\(|"
            r"[^)\n]*\+\s*[A-Za-z_]|`[^`]*\$\{|fmt\.Sprintf)"
        ),
    ),
    (
        "path_traversal",
        "CWE-22",
        re.compile(r"\b(?:send_file|sendFile|http\.ServeFile)\s*\("),
    ),
)

# Route / internal writer classification regexes.
_INTERNAL_WRITER_RE = re.compile(
    r"(?:asyncfactory|asynctask|asyncmanager|scheduled|scheduler|cronjob|timertask|"
    r"sessiondao|sessionlistener|sessionmanager|onlinesession|syncsession|"
    r"logininfor|operlog|auditlog|backgroundworker|daemon|seeder|migration|"
    r"bootstrap|initdata|healthcheck|metrics|collector|queueconsumer|eventlistener)",
    re.IGNORECASE,
)
_INTERNAL_ANNOT_RE = re.compile(
    r"@(?:Scheduled|Async|EventListener|PostConstruct|Cron|Celery|periodic_task)\b"
)
_CONTROLLER_FILE_RE = re.compile(
    r"(?:^|/)(?:controllers?|routes?|routers?|endpoints?|views?|api|handlers?)(?:/|[._-])|"
    r"(?:Controller|Router|Routes|Handler|Endpoint|View)\.(?:java|py|go|[jt]sx?)$",
    re.IGNORECASE,
)
_ROUTE_ANNOT_RE = re.compile(
    r"(?:@(?:Get|Post|Put|Delete|Patch|Request)Mapping\b|"
    r"@(?:app|router|bp|api)\.(?:get|post|put|delete|patch|route|api_route)\b|"
    r"\b(?:app|router)\.(?:get|post|put|delete|patch|all)\s*\(\s*[\"']/|"
    r"\.(?:GET|POST|PUT|DELETE|PATCH|HandleFunc)\s*\(\s*[\"']/)",
)
_GENERIC_CALLER_NAMES = frozenset(
    {
        "save",
        "update",
        "insert",
        "create",
        "delete",
        "remove",
        "find",
        "select",
        "query",
        "get",
        "set",
        "put",
        "add",
        "write",
        "read",
        "load",
        "run",
        "execute",
        "exec",
        "handle",
        "process",
        "sync",
        "init",
        "start",
        "stop",
        "close",
        "open",
        "copy",
        "merge",
        "build",
    }
)
_CONFIDENCE_RANK = {"high": 3, "medium": 2, "low": 1}

# Symbol extraction patterns (Java / Go / JS/TS).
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


@dataclass(frozen=True)
class StorageWriteSite:
    """A single discovered write site to SQL, Redis, or file/upload storage."""

    storage_kind: str
    target_name: str
    columns: list[str]
    file_path: str
    line_start: int
    symbol: str
    external_writable: bool
    writer_routes: list[str]
    snippet: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "storage_kind": self.storage_kind,
            "target_name": self.target_name,
            "columns": list(self.columns),
            "file_path": self.file_path,
            "line_start": self.line_start,
            "symbol": self.symbol,
            "external_writable": self.external_writable,
            "writer_routes": list(self.writer_routes),
            "snippet": self.snippet,
        }


@dataclass(frozen=True)
class StorageReadSink:
    """A storage read flowing into a dangerous sink (or unsafe upload read)."""

    storage_kind: str
    target_name: str
    columns: list[str]
    sink_kind: str
    cwe_id: str
    file_path: str
    line_start: int
    symbol: str
    snippet: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "storage_kind": self.storage_kind,
            "target_name": self.target_name,
            "columns": list(self.columns),
            "sink_kind": self.sink_kind,
            "cwe_id": self.cwe_id,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "symbol": self.symbol,
            "snippet": self.snippet,
        }


@dataclass(frozen=True)
class SecondOrderChain:
    """A linked externally writable storage write -> dangerous read sink chain."""

    chain_id: str
    storage_kind: str
    target_name: str
    write_site: StorageWriteSite
    read_sink: StorageReadSink
    confidence: str
    title: str
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "storage_kind": self.storage_kind,
            "target_name": self.target_name,
            "write_site": self.write_site.to_dict(),
            "read_sink": self.read_sink.to_dict(),
            "confidence": self.confidence,
            "title": self.title,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class ServerOnlyStorageFact:
    """Evidence that a storage target has only server-internal writers."""

    storage_kind: str
    target_name: str
    columns: list[str]
    writer_files: list[str]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "storage_kind": self.storage_kind,
            "target_name": self.target_name,
            "columns": list(self.columns),
            "writer_files": list(self.writer_files),
            "reason": self.reason,
        }


@dataclass(frozen=True)
class SecondOrderReport:
    """Complete deterministic report produced by ``build_second_order_bridges``."""

    writes: list[StorageWriteSite] = field(default_factory=list)
    read_sinks: list[StorageReadSink] = field(default_factory=list)
    second_order_chains: list[SecondOrderChain] = field(default_factory=list)
    server_only_storage_facts: list[ServerOnlyStorageFact] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "writes": [w.to_dict() for w in self.writes],
            "read_sinks": [r.to_dict() for r in self.read_sinks],
            "second_order_chains": [c.to_dict() for c in self.second_order_chains],
            "server_only_storage_facts": [f.to_dict() for f in self.server_only_storage_facts],
            "notes": list(self.notes),
            "summary": {
                "writes": len(self.writes),
                "external_writable_writes": sum(1 for w in self.writes if w.external_writable),
                "read_sinks": len(self.read_sinks),
                "second_order_chains": len(self.second_order_chains),
                "server_only_storage_facts": len(self.server_only_storage_facts),
            },
        }

    def to_slice_seeds(self) -> list[dict[str, Any]]:
        """Convert discovered 2nd-order chains into AuditSlice-compatible seeds."""
        seeds: list[dict[str, Any]] = []
        for chain in self.second_order_chains:
            target_files = sorted({chain.write_site.file_path, chain.read_sink.file_path})
            entry_points = list(chain.write_site.writer_routes) or [
                f"{chain.write_site.file_path}:{chain.write_site.line_start}:{chain.write_site.symbol}"
            ]
            priority = "P0" if chain.confidence == "high" else "P1"
            seeds.append(
                {
                    "slice_id": f"second_order_{chain.chain_id}",
                    "slice_type": "call_chain",
                    "title": chain.title,
                    "priority": priority,
                    "target_files": target_files,
                    "entry_points": entry_points,
                    "signal_ids": [],
                    "chain_id": chain.chain_id,
                    "storage_kind": chain.storage_kind,
                    "target_name": chain.target_name,
                    "sink_kind": chain.read_sink.sink_kind,
                    "cwe_id": chain.read_sink.cwe_id,
                    "confidence": chain.confidence,
                }
            )
        return seeds


@dataclass
class _SymbolSpan:
    name: str
    short_name: str
    line_start: int
    line_end: int
    decorators: str = ""


@dataclass
class _RawWrite:
    storage_kind: str
    target_name: str
    columns: list[str]
    file_path: str
    line_start: int
    symbol: str
    snippet: str
    via_heuristic: bool = False
    is_xml_mapper: bool = False
    mapper_key: tuple[str, str] | None = None
    explicit_internal: bool = False
    has_route_annot: bool = False


@dataclass
class _MyBatisStmt:
    kind: str  # insert | update | select | delete
    namespace_short: str
    stmt_id: str
    table: str
    columns: list[str]
    file_path: str
    line_start: int
    has_interp: bool
    snippet: str


@dataclass
class _RepoModelIndex:
    model_to_table: dict[str, str] = field(default_factory=dict)
    table_columns: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    mybatis_stmts: dict[tuple[str, str], _MyBatisStmt] = field(default_factory=dict)
    mybatis_by_id: dict[str, list[_MyBatisStmt]] = field(default_factory=lambda: defaultdict(list))


@dataclass
class _RouteIndex:
    routes_by_file: dict[str, list[dict[str, Any]]] = field(
        default_factory=lambda: defaultdict(list)
    )
    routes_by_file_handler: dict[tuple[str, str], list[str]] = field(
        default_factory=lambda: defaultdict(list)
    )
    has_routes: bool = False


# ---------------------------------------------------------------------------
# Normalization & safe file scanning helpers
# ---------------------------------------------------------------------------


def _camel_to_snake(name: str) -> str:
    s1 = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s1).lower()


def _short_symbol(symbol: str) -> str:
    cleaned = symbol.strip()
    if "." in cleaned:
        return cleaned.rsplit(".", 1)[-1]
    if "::" in cleaned:
        return cleaned.rsplit("::", 1)[-1]
    return cleaned


def _clip_snippet(text: str) -> str:
    compact = re.sub(r"\s+", " ", text).strip()
    if len(compact) <= _MAX_SNIPPET_CHARS:
        return compact
    return compact[: _MAX_SNIPPET_CHARS - 3].rstrip() + "..."


def _normalize_rel_path(raw: str | None) -> str:
    if not raw:
        return ""
    text = str(raw).replace("\\", "/").strip()
    while text.startswith("./"):
        text = text[2:]
    return text.lstrip("/")


def _normalize_table_name(raw: str | None) -> str:
    if not raw:
        return ""
    cleaned = raw.strip().strip("`'\"[]")
    if "." in cleaned:
        cleaned = cleaned.rsplit(".", 1)[-1]
    cleaned = cleaned.strip().strip("`'\"[]").lower()
    if cleaned in _SQL_NOISE_TABLES or not _TABLE_NAME_RE.match(cleaned):
        return ""
    return cleaned


def _normalize_column(raw: str | None) -> str:
    if not raw:
        return ""
    cleaned = raw.strip().strip("`'\"[]")
    if "." in cleaned:
        cleaned = cleaned.rsplit(".", 1)[-1]
    cleaned = cleaned.strip().strip("`'\"[]")
    if not cleaned or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", cleaned):
        return ""
    return _camel_to_snake(cleaned)


_GO_CTX_ARG_RE = re.compile(
    r"^(?:ctx|context\.Background\(\)|context\.TODO\(\)|[\w.]+\.Context\(\))$"
)


def _split_top_level_args(arg_text: str) -> list[str]:
    args: list[str] = []
    depth = 0
    in_quote: str | None = None
    escaped = False
    buf: list[str] = []
    for ch in arg_text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_quote:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
            buf.append(ch)
            continue
        if ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        args.append(tail)
    return args


def _redis_key_and_field_args(expr: str) -> tuple[str, str]:
    parts = _split_top_level_args(expr)
    if not parts:
        return "", ""
    idx = 1 if len(parts) > 1 and _GO_CTX_ARG_RE.match(parts[0]) else 0
    key_arg = parts[idx] if idx < len(parts) else ""
    field_arg = parts[idx + 1] if idx + 1 < len(parts) else ""
    return key_arg, field_arg


def _normalize_redis_key(expr: str, constants: dict[str, str]) -> str:
    first_arg, _ = _redis_key_and_field_args(expr)
    first_arg = first_arg.strip()
    if not first_arg:
        return ""
    # Resolve simple constant identifier or constant + suffix.
    const_match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(?:\s*\+|\s*$)", first_arg)
    if const_match and const_match.group(1) in constants:
        raw = constants[const_match.group(1)]
    else:
        raw = _extract_static_prefix(first_arg, constants)
    if not raw:
        return ""
    raw = re.sub(r"(?:\$\{[^}]*\}|\{[^}]*\}|%[sdv]|:[*]|:\s*$)", "", raw)
    raw = raw.lower().strip().strip(":-_/.* ")
    raw = re.sub(r"[:/\s]+", ":", raw)
    raw = re.sub(r"[^a-z0-9:_-]", "", raw).strip(":-_")
    if len(raw) < 2 or raw in {"key", "id", "val", "value", "data", "tmp"}:
        return ""
    return raw[:64]


def _normalize_file_target(expr: str, constants: dict[str, str]) -> str:
    # Handle join helpers (os.path.join, path.join, filepath.Join, Paths.get, new File)
    first_arg = _split_first_arg(expr).strip()
    if not first_arg:
        return ""
    join_inner = re.match(
        r"^(?:os\.path\.join|path\.join|filepath\.Join|Paths\.get|new\s+File|Path)\s*\((.+)",
        first_arg,
    )
    if join_inner:
        first_arg = _split_first_arg(join_inner.group(1)).strip()
    # Handle pathlib `UPLOAD_DIR / filename`
    slash_match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*/", first_arg)
    if slash_match and slash_match.group(1) in constants:
        raw = constants[slash_match.group(1)]
    else:
        raw = _extract_static_prefix(first_arg, constants)
    if not raw:
        return ""
    raw = raw.replace("\\", "/")
    raw = re.sub(r"(?:\$\{[^}]*\}|\{[^}]*\}|%[sdv]).*$", "", raw)
    raw = re.sub(r"/+", "/", raw).strip().lstrip("./").rstrip("/").lower()
    if not raw or len(raw) < 2 or raw in {"r", "rb", "w", "wb", "a", "ab", "utf-8", "utf8"}:
        return ""
    # Strip overly generic OS root prefixes so "/var/app/uploads" and "app/uploads" normalize cleanly.
    parts = [p for p in raw.split("/") if p and p not in {".", ".."}]
    if not parts:
        return ""
    if len(parts) > 2:
        parts = parts[-2:]
    return "/".join(parts)[:80]


def _extract_static_prefix(expr: str, constants: dict[str, str]) -> str:
    stripped = expr.strip()
    if stripped.startswith(("fmt.Sprintf(", "sprintf(", "String.format(")):
        inner = stripped.split("(", 1)[1]
        stripped = _split_first_arg(inner).strip()
    # Literal string (optionally followed by + var / format / etc.)
    lit = re.match(r"^[fFrRbBuU]?([\"'`])([^\"'`]*)", stripped)
    if lit:
        return lit.group(2)
    # Bare identifier matching a known constant.
    ident = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\b", stripped)
    if ident and ident.group(1) in constants:
        return constants[ident.group(1)]
    # String literal inside a second nested join or concatenation.
    nested = re.search(r"[\"']([^\"'\n]{2,100})[\"']", stripped)
    if nested:
        return nested.group(1)
    return ""


def _split_first_arg(arg_text: str) -> str:
    depth = 0
    in_quote: str | None = None
    escaped = False
    buf: list[str] = []
    for ch in arg_text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_quote:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == in_quote:
                in_quote = None
            continue
        if ch in {"'", '"', "`"}:
            in_quote = ch
            buf.append(ch)
            continue
        if ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            break
        else:
            buf.append(ch)
    return "".join(buf)


def _iter_safe_files(repo_root: Path) -> tuple[list[tuple[str, str]], list[str]]:
    """Safely enumerate repository source files with strict symlink containment."""
    notes: list[str] = []
    if not repo_root.exists() or not repo_root.is_dir():
        return [], ["repo_root is not an existing directory"]
    root = repo_root.resolve()
    files: list[tuple[str, str]] = []
    skipped_symlinks = 0
    skipped_large = 0
    capped = False

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        cur_dir = Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in _SKIP_DIRS:
                continue
            cand = cur_dir / d
            if cand.is_symlink():
                skipped_symlinks += 1
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            if len(files) >= _MAX_SCAN_FILES:
                capped = True
                break
            if _TEST_FILE_RE.match(fname):
                continue
            suffix = Path(fname).suffix.lower()
            if suffix not in _SOURCE_SUFFIXES:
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
            try:
                with resolved.open("rb") as fh:
                    raw = fh.read(_MAX_FILE_BYTES + 1)
            except OSError:
                continue
            if len(raw) > _MAX_FILE_BYTES:
                skipped_large += 1
                continue
            if b"\x00" in raw:
                continue
            rel = resolved.relative_to(root).as_posix()
            text = raw.decode("utf-8", errors="ignore")
            if suffix == ".xml" and "<mapper" not in text.lower():
                continue
            files.append((rel, text))
        if capped:
            break

    if skipped_symlinks:
        notes.append(f"Skipped {skipped_symlinks} symlink or out-of-root path(s).")
    if skipped_large:
        notes.append(f"Skipped {skipped_large} file(s) exceeding {_MAX_FILE_BYTES} bytes.")
    if capped:
        notes.append(f"File scan capped at {_MAX_SCAN_FILES} files.")
    return files, notes


# ---------------------------------------------------------------------------
# Symbol span & constant extraction
# ---------------------------------------------------------------------------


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
    suffix = Path(rel_path).suffix.lower()
    if suffix == ".py":
        spans = _extract_python_spans(text)
        if spans is not None:
            return spans
    if suffix == ".java":
        return _extract_brace_spans(text, _JAVA_METHOD_SIG_RE, _JAVA_RESERVED_NAMES, is_java=True)
    if suffix == ".go":
        return _extract_go_spans(text)
    if suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        return _extract_brace_spans(text, _JS_FUNC_SIG_RE, _JS_RESERVED_NAMES, is_java=False)
    return []


def _extract_python_spans(text: str) -> list[_SymbolSpan] | None:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    lines = text.splitlines()
    spans: list[_SymbolSpan] = []

    def _visit(node: ast.AST, cls_name: str | None = None) -> None:
        if isinstance(node, ast.ClassDef):
            for stmt in node.body:
                _visit(stmt, node.name)
            return
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = node.lineno
            end = getattr(node, "end_lineno", start) or start
            deco_start = min((d.lineno for d in node.decorator_list), default=start)
            decos = "\n".join(lines[deco_start - 1 : max(start - 1, deco_start - 1)])
            name = f"{cls_name}.{node.name}" if cls_name else node.name
            spans.append(
                _SymbolSpan(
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
        for child in ast.iter_child_nodes(node):
            _visit(child, cls_name)

    _visit(tree)
    spans.sort(key=lambda s: (s.line_start, s.line_end))
    return spans


def _extract_go_spans(text: str) -> list[_SymbolSpan]:
    lines = text.splitlines()
    spans: list[_SymbolSpan] = []
    i = 0
    while i < len(lines):
        m = _GO_FUNC_SIG_RE.match(lines[i])
        if m:
            recv, fn = m.group(1), m.group(2)
            full_name = f"{recv}.{fn}" if recv else fn
            start = i + 1
            depth = 0
            seen_open = False
            end = len(lines)
            for j in range(i, len(lines)):
                op, cl = _count_braces_outside_strings(lines[j])
                if op > 0:
                    seen_open = True
                depth += op - cl
                if seen_open and depth <= 0:
                    end = j + 1
                    break
            spans.append(_SymbolSpan(name=full_name, short_name=fn, line_start=start, line_end=end))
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
        cm = _JAVA_CLASS_DECL_RE.search(text)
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
                    op, cl = _count_braces_outside_strings(lines[j])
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
                    _SymbolSpan(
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
    for m in _STR_CONST_RE.finditer(text):
        name, val = m.group(1), m.group(2)
        if name and val:
            constants[name] = val
    return constants


# ---------------------------------------------------------------------------
# Pass 1: Build repo-wide ORM model -> table & MyBatis mapper index
# ---------------------------------------------------------------------------


def _build_model_index(files: list[tuple[str, str]]) -> _RepoModelIndex:
    idx = _RepoModelIndex()
    mybatis_frags: dict[tuple[str, str], str] = {}
    for rel, text in files:
        if Path(rel).suffix.lower() != ".xml":
            continue
        ns_match = _MYBATIS_NAMESPACE_RE.search(text)
        if not ns_match:
            continue
        ns_full = ns_match.group(1).strip()
        ns_short = ns_full.rsplit(".", 1)[-1]
        for fm in _MYBATIS_SQL_FRAG_RE.finditer(text):
            frag_id = fm.group(1).strip()
            frag_body = fm.group(2)
            if frag_id:
                mybatis_frags[(ns_full, frag_id)] = frag_body
                mybatis_frags.setdefault((ns_short, frag_id), frag_body)
    for rel, text in files:
        suffix = Path(rel).suffix.lower()
        if suffix == ".xml":
            _index_mybatis_xml(rel, text, idx, mybatis_frags)
        elif suffix == ".java":
            _index_java_entity(text, idx)
        elif suffix == ".py":
            _index_python_models(text, idx)
        elif suffix == ".go":
            _index_go_models(text, idx)
        elif suffix == ".prisma":
            _index_prisma_models(text, idx)
        elif suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}:
            _index_node_models(text, idx)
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
        return _expand_mybatis_includes(frag, ns_full, ns_short, frags, depth=depth + 1)

    return _MYBATIS_INCLUDE_RE.sub(_replace, body)


def _index_mybatis_xml(
    rel: str,
    text: str,
    idx: _RepoModelIndex,
    mybatis_frags: dict[tuple[str, str], str] | None = None,
) -> None:
    ns_match = _MYBATIS_NAMESPACE_RE.search(text)
    if not ns_match:
        return
    ns_full = ns_match.group(1).strip()
    ns_short = ns_full.rsplit(".", 1)[-1]
    result_cols = {
        c for raw in _MYBATIS_RESULT_PROP_RE.findall(text) if (c := _normalize_column(raw))
    }
    frags = mybatis_frags or {}
    for m in _MYBATIS_STMT_RE.finditer(text):
        kind = m.group(1).lower()
        stmt_id = m.group(2).strip()
        body = _expand_mybatis_includes(m.group(3), ns_full, ns_short, frags)
        line_no = text.count("\n", 0, m.start()) + 1
        table = ""
        cols: list[str] = []
        if kind in {"insert", "update"}:
            table, cols = _extract_sql_write_table_and_cols(body)
        elif kind == "select":
            sm = _MYBATIS_SELECT_RE.search(body)
            if sm:
                table = _normalize_table_name(sm.group(2))
                cols = _extract_select_columns(sm.group(1))
        if not cols and kind in {"insert", "update"}:
            cols = sorted(
                {c for raw in _MYBATIS_PARAM_RE.findall(body) if (c := _normalize_column(raw))}
            )
        if not cols and kind == "select" and result_cols:
            cols = sorted(result_cols)
        if table:
            idx.table_columns[table].update(cols)
        stmt = _MyBatisStmt(
            kind=kind,
            namespace_short=ns_short,
            stmt_id=stmt_id,
            table=table,
            columns=cols,
            file_path=rel,
            line_start=line_no,
            has_interp=bool(_MYBATIS_INTERP_RE.search(body)),
            snippet=_clip_snippet(f'<{kind} id="{stmt_id}"> {body}'),
        )
        idx.mybatis_stmts[(ns_short, stmt_id)] = stmt
        idx.mybatis_by_id[stmt_id].append(stmt)


def _index_java_entity(text: str, idx: _RepoModelIndex) -> None:
    if "@Table" not in text and "@Entity" not in text:
        return
    cls_m = _JAVA_CLASS_DECL_RE.search(text)
    if not cls_m:
        return
    cls_name = cls_m.group(1)
    table = ""
    tm = _JAVA_TABLE_ANN_RE.search(text)
    if tm:
        table = _normalize_table_name(tm.group(1))
    else:
        em = _JAVA_ENTITY_ANN_RE.search(text)
        if em:
            if em.group(1):
                nm = _JAVA_ENTITY_NAME_RE.search(em.group(1))
                if nm:
                    table = _normalize_table_name(nm.group(1))
            if not table:
                table = _normalize_table_name(_camel_to_snake(cls_name))
    if not table:
        return
    idx.model_to_table[cls_name] = table
    cols = {_normalize_column(c) for c in _JAVA_COLUMN_ANN_RE.findall(text)}
    cols.update(_normalize_column(f) for f in _JAVA_FIELD_DECL_RE.findall(text))
    cols.discard("")
    idx.table_columns[table].update(cols)


def _index_python_models(text: str, idx: _RepoModelIndex) -> None:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        table = ""
        cols: set[str] = set()
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        if (
                            tgt.id == "__tablename__"
                            and isinstance(stmt.value, ast.Constant)
                            and isinstance(stmt.value.value, str)
                        ):
                            table = _normalize_table_name(stmt.value.value)
                        elif isinstance(stmt.value, ast.Call):
                            callee = ast.unparse(stmt.value.func) if hasattr(ast, "unparse") else ""
                            if any(tok in callee for tok in ("Column", "mapped_column", "Field")):
                                cols.add(_normalize_column(tgt.id))
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                cols.add(_normalize_column(stmt.target.id))
            elif isinstance(stmt, ast.ClassDef) and stmt.name == "Meta":
                for meta_stmt in stmt.body:
                    if isinstance(meta_stmt, ast.Assign):
                        for tgt in meta_stmt.targets:
                            if (
                                isinstance(tgt, ast.Name)
                                and tgt.id == "db_table"
                                and isinstance(meta_stmt.value, ast.Constant)
                                and isinstance(meta_stmt.value.value, str)
                            ):
                                table = _normalize_table_name(meta_stmt.value.value)
        if not table:
            base_names = {
                b.id
                if isinstance(b, ast.Name)
                else (b.attr if isinstance(b, ast.Attribute) else "")
                for b in node.bases
            }
            if base_names & {"Model", "Base", "DeclarativeBase"}:
                table = _normalize_table_name(_camel_to_snake(node.name))
        if table:
            idx.model_to_table[node.name] = table
            cols.discard("")
            idx.table_columns[table].update(cols)


def _index_go_models(text: str, idx: _RepoModelIndex) -> None:
    for m in _GO_TABLE_NAME_RE.finditer(text):
        struct_name = m.group(1)
        table = _normalize_table_name(m.group(2))
        if table:
            idx.model_to_table[struct_name] = table
    for m in _GO_STRUCT_RE.finditer(text):
        struct_name = m.group(1)
        if struct_name not in idx.model_to_table:
            candidate = _normalize_table_name(_camel_to_snake(struct_name))
            if candidate:
                idx.model_to_table[struct_name] = candidate


def _index_prisma_models(text: str, idx: _RepoModelIndex) -> None:
    for m in _PRISMA_MODEL_RE.finditer(text):
        model_name = m.group(1)
        body = m.group(2)
        mm = _PRISMA_MAP_RE.search(body)
        table = _normalize_table_name(mm.group(1) if mm else _camel_to_snake(model_name))
        if not table:
            continue
        idx.model_to_table[model_name] = table
        idx.model_to_table[model_name[0].lower() + model_name[1:]] = table
        cols: set[str] = set()
        for line in body.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "@@")):
                continue
            fm = re.match(r"^([A-Za-z_]\w*)\s+", stripped)
            if fm:
                col = _normalize_column(fm.group(1))
                if col:
                    cols.add(col)
        idx.table_columns[table].update(cols)


def _index_node_models(text: str, idx: _RepoModelIndex) -> None:
    for m in _TYPEORM_ENTITY_RE.finditer(text):
        raw_table = m.group(1) or m.group(2)
        cls_name = m.group(3)
        table = _normalize_table_name(raw_table or _camel_to_snake(cls_name))
        if table:
            idx.model_to_table[cls_name] = table
            idx.model_to_table[cls_name[0].lower() + cls_name[1:]] = table
    for m in _SEQUELIZE_DEFINE_RE.finditer(text):
        var_name = m.group(1)
        table = _normalize_table_name(m.group(2))
        if table:
            idx.model_to_table[var_name] = table
    if "Model.init" in text or ".init(" in text:
        tm = _SEQUELIZE_TABLE_NAME_RE.search(text)
        cm = re.search(r"\bclass\s+([A-Za-z_]\w*)\s+extends\s+Model\b", text)
        if tm and cm:
            table = _normalize_table_name(tm.group(1))
            if table:
                idx.model_to_table[cm.group(1)] = table


# ---------------------------------------------------------------------------
# SQL parsing helpers
# ---------------------------------------------------------------------------


def _extract_sql_write_table_and_cols(snippet: str) -> tuple[str, list[str]]:
    norm = _JAVA_STR_CONCAT_RE.sub("", snippet)
    im = _SQL_INSERT_RE.search(norm)
    if im:
        table = _normalize_table_name(im.group(1))
        cols: list[str] = []
        if im.group(2):
            for part in im.group(2).split(","):
                col = _normalize_column(part)
                if col:
                    cols.append(col)
        return table, sorted(set(cols))
    um = _SQL_UPDATE_RE.search(norm)
    if um:
        table = _normalize_table_name(um.group(1))
        set_clause = re.split(r"\bWHERE\b", um.group(2), maxsplit=1, flags=re.IGNORECASE)[0]
        cols = sorted(
            {c for raw in _SQL_SET_COL_RE.findall(set_clause) if (c := _normalize_column(raw))}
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
        token = re.split(r"\s+AS\s+", token, maxsplit=1, flags=re.IGNORECASE)[0].strip()
        cm = _SQL_COL_TOKEN_RE.match(token)
        if cm:
            col = _normalize_column(cm.group(1))
            if col and col not in _SQL_NOISE_TABLES:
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
    rm = _JAVA_REPO_VAR_RE.match(raw_name)
    if rm:
        stem = rm.group(1)
        for cand in (stem, stem[0].upper() + stem[1:], stem.lower()):
            if cand in model_idx.model_to_table:
                return model_idx.model_to_table[cand]
        return _normalize_table_name(_camel_to_snake(stem))
    return _normalize_table_name(_camel_to_snake(raw_name))


def _resolve_cols_for_target(
    explicit_cols: list[str], table: str, model_idx: _RepoModelIndex
) -> list[str]:
    if explicit_cols:
        return sorted(set(explicit_cols))
    return sorted(model_idx.table_columns.get(table, ()))


# ---------------------------------------------------------------------------
# Pass 2: Extract raw writes and dangerous read sinks
# ---------------------------------------------------------------------------


def _extract_writes_and_reads(
    files: list[tuple[str, str]], model_idx: _RepoModelIndex
) -> tuple[list[_RawWrite], list[StorageReadSink]]:
    raw_writes: list[_RawWrite] = []
    read_sinks: list[StorageReadSink] = []

    for rel, text in files:
        suffix = Path(rel).suffix.lower()
        if suffix == ".prisma":
            continue
        if suffix == ".xml":
            _extract_mybatis_xml_sites(rel, text, model_idx, raw_writes, read_sinks)
            continue

        spans = _extract_symbol_spans(rel, text)
        constants = _extract_string_constants(text)
        lines = text.splitlines()
        file_is_internal = bool(_INTERNAL_WRITER_RE.search(rel))

        # 1. Raw SQL writes (all languages)
        _extract_raw_sql_writes(rel, text, lines, spans, file_is_internal, raw_writes)

        # 2. Language-specific ORM writes
        if suffix == ".java":
            _extract_java_writes(rel, text, lines, spans, model_idx, file_is_internal, raw_writes)
        elif suffix == ".py":
            _extract_python_writes(rel, text, lines, spans, model_idx, file_is_internal, raw_writes)
        elif suffix == ".go":
            _extract_go_writes(rel, text, lines, spans, model_idx, file_is_internal, raw_writes)
        elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
            _extract_node_writes(rel, text, lines, spans, model_idx, file_is_internal, raw_writes)

        # 3. Redis writes
        has_redis = bool(_REDIS_IMPORT_RE.search(text))
        redis_vars = set(_REDIS_VAR_ASSIGN_RE.findall(text)) if has_redis else set()
        _extract_redis_writes(
            rel, text, lines, spans, constants, has_redis, redis_vars, file_is_internal, raw_writes
        )

        # 4. File / upload storage writes
        _extract_file_writes(rel, text, lines, spans, constants, file_is_internal, raw_writes)

        # 5. Dangerous read sinks (SQL, Redis, File)
        _extract_read_sinks(
            rel, text, lines, spans, constants, has_redis, redis_vars, model_idx, read_sinks
        )

    return raw_writes, read_sinks


def _write_meta(
    rel: str, spans: list[_SymbolSpan], line_no: int, file_is_internal: bool
) -> tuple[str, bool, bool]:
    sp = _symbol_at_line(spans, line_no)
    symbol = sp.name if sp else Path(rel).stem
    decos = sp.decorators if sp else ""
    has_route_annot = bool(_ROUTE_ANNOT_RE.search(decos))
    explicit_internal = (
        file_is_internal
        or bool(_INTERNAL_WRITER_RE.search(symbol))
        or (bool(_INTERNAL_ANNOT_RE.search(decos)) and not has_route_annot)
    )
    return symbol, explicit_internal, has_route_annot


def _extract_mybatis_xml_sites(
    rel: str,
    text: str,
    model_idx: _RepoModelIndex,
    raw_writes: list[_RawWrite],
    read_sinks: list[StorageReadSink],
) -> None:
    ns_m = _MYBATIS_NAMESPACE_RE.search(text)
    if not ns_m:
        return
    ns_short = ns_m.group(1).strip().rsplit(".", 1)[-1]
    for m in _MYBATIS_STMT_RE.finditer(text):
        stmt_id = m.group(2).strip()
        stmt = model_idx.mybatis_stmts.get((ns_short, stmt_id))
        if not stmt or not stmt.table:
            continue
        if stmt.kind in {"insert", "update"}:
            raw_writes.append(
                _RawWrite(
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
                StorageReadSink(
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
    norm_text = _JAVA_STR_CONCAT_RE.sub("", text)
    for pattern in (_SQL_INSERT_RE, _SQL_UPDATE_RE):
        for m in pattern.finditer(norm_text):
            line_no = norm_text.count("\n", 0, m.start()) + 1
            table, cols = _extract_sql_write_table_and_cols(m.group(0))
            if not table or (line_no, table) in seen:
                continue
            # Ignore pure prose comments mentioning "update X set Y"
            line_txt = lines[line_no - 1].lstrip() if line_no <= len(lines) else ""
            if line_txt.startswith(("#", "//", "*", "/*")):
                continue
            seen.add((line_no, table))
            symbol, explicit_internal, has_route_annot = _write_meta(
                rel, spans, line_no, file_is_internal
            )
            raw_writes.append(
                _RawWrite(
                    storage_kind="sql",
                    target_name=table,
                    columns=cols,
                    file_path=rel,
                    line_start=line_no,
                    symbol=symbol,
                    snippet=_clip_snippet(m.group(0)),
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
    field_types = {name: ftype for ftype, name in _JAVA_FIELD_TYPE_RE.findall(text)}
    # JPA / Spring Data / EntityManager saves
    for m in _JAVA_JPA_SAVE_RE.finditer(text):
        recv = m.group(1)
        args = m.group(3)
        line_no = text.count("\n", 0, m.start()) + 1
        table = ""
        if recv.lower() == "entitymanager":
            # Infer type from local variable declaration or constructor call `new Foo(...)`
            nm = re.search(r"new\s+([A-Z][A-Za-z0-9_]*)", args)
            if nm:
                table = _resolve_model_table(nm.group(1), model_idx)
            else:
                arg_var = args.strip().split(",", 1)[0].strip()
                decl = re.search(rf"\b([A-Z][A-Za-z0-9_]*)\s+{re.escape(arg_var)}\b", text)
                if decl:
                    table = _resolve_model_table(decl.group(1), model_idx)
        elif recv in field_types and _JAVA_REPO_VAR_RE.search(field_types[recv]):
            table = _resolve_model_table(field_types[recv], model_idx)
        elif _JAVA_REPO_VAR_RE.search(recv):
            table = _resolve_model_table(recv, model_idx)
        if not table or (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _resolve_cols_for_target([], table, model_idx)
        symbol, explicit_internal, has_route_annot = _write_meta(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _RawWrite(
                storage_kind="sql",
                target_name=table,
                columns=cols,
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_clip_snippet(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    # MyBatis Mapper calls (resolve e.g. `onlineMapper.saveOnline(online)` -> `sys_user_online`)
    if model_idx.mybatis_by_id:
        for m in _JAVA_MAPPER_CALL_RE.finditer(text):
            recv, method_name = m.group(1), m.group(2)
            stmts = model_idx.mybatis_by_id.get(method_name)
            if not stmts:
                continue
            write_stmts = [s for s in stmts if s.kind in {"insert", "update"} and s.table]
            if not write_stmts:
                continue
            matched = _pick_matching_mybatis_stmt(recv, write_stmts)
            if not matched:
                continue
            line_no = text.count("\n", 0, m.start()) + 1
            if (line_no, matched.table) in seen:
                continue
            seen.add((line_no, matched.table))
            symbol, explicit_internal, has_route_annot = _write_meta(
                rel, spans, line_no, file_is_internal
            )
            raw_writes.append(
                _RawWrite(
                    storage_kind="sql",
                    target_name=matched.table,
                    columns=_resolve_cols_for_target(matched.columns, matched.table, model_idx),
                    file_path=rel,
                    line_start=line_no,
                    symbol=symbol,
                    snippet=_clip_snippet(lines[line_no - 1]),
                    explicit_internal=explicit_internal,
                    has_route_annot=has_route_annot,
                )
            )


def _pick_matching_mybatis_stmt(recv: str, stmts: list[_MyBatisStmt]) -> _MyBatisStmt | None:
    if len(stmts) == 1:
        recv_low = recv.lower()
        ns_low = stmts[0].namespace_short.lower()
        ns_stem = re.sub(r"(?:mapper|dao|repository|repo)$", "", ns_low)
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
        ns_stem = re.sub(r"(?:mapper|dao|repository|repo)$", "", stmt.namespace_short.lower())
        if ns_stem and ns_stem in recv_low:
            return stmt
    return None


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
    for am in _PY_MODEL_ASSIGN_RE.finditer(text):
        var_name, cls_name, kwargs = am.group(1), am.group(2), am.group(3)
        if cls_name in model_idx.model_to_table:
            cols = sorted(set(_PY_KWARG_RE.findall(kwargs)))
            var_models[var_name] = (model_idx.model_to_table[cls_name], cols)

    for pattern, mode in (
        (_PY_SA_SESSION_WRITE_RE, "sa_session"),
        (_PY_SA_CORE_WRITE_RE, "sa_core"),
        (_PY_DJANGO_WRITE_RE, "django"),
    ):
        for m in pattern.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            if mode == "sa_session":
                model_name, kwargs = m.group(1), m.group(2)
            elif mode == "sa_core":
                model_name, kwargs = m.group(2), m.group(3) or ""
            else:
                model_name, kwargs = m.group(1), m.group(3)
            table = _resolve_model_table(model_name, model_idx)
            if not table or (line_no, table) in seen:
                continue
            if mode == "sa_core" and model_name not in model_idx.model_to_table:
                continue
            seen.add((line_no, table))
            explicit_cols = [_normalize_column(c) for c in _PY_KWARG_RE.findall(kwargs)]
            cols = _resolve_cols_for_target([c for c in explicit_cols if c], table, model_idx)
            symbol, explicit_internal, has_route_annot = _write_meta(
                rel, spans, line_no, file_is_internal
            )
            raw_writes.append(
                _RawWrite(
                    storage_kind="sql",
                    target_name=table,
                    columns=cols,
                    file_path=rel,
                    line_start=line_no,
                    symbol=symbol,
                    snippet=_clip_snippet(lines[line_no - 1]),
                    explicit_internal=explicit_internal,
                    has_route_annot=has_route_annot,
                )
            )

    # Instance `obj.save()` for Django models instantiated in the same file
    for sm in _PY_INSTANCE_SAVE_RE.finditer(text):
        var_name = sm.group(1)
        if var_name not in var_models:
            continue
        table, raw_cols = var_models[var_name]
        line_no = text.count("\n", 0, sm.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _resolve_cols_for_target(
            [_normalize_column(c) for c in raw_cols if _normalize_column(c)], table, model_idx
        )
        symbol, explicit_internal, has_route_annot = _write_meta(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _RawWrite(
                storage_kind="sql",
                target_name=table,
                columns=cols,
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_clip_snippet(lines[line_no - 1]),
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
    for vm in _GO_STRUCT_VAR_RE.finditer(text):
        vname = vm.group(1) or vm.group(3)
        sname = vm.group(2) or vm.group(4)
        if vname and sname:
            var_types[vname] = sname

    for m in _GO_GORM_TABLE_WRITE_RE.finditer(text):
        table = _normalize_table_name(m.group(1))
        op, args = m.group(2), m.group(3)
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _extract_go_gorm_cols(op, args)
        symbol, explicit_internal, has_route_annot = _write_meta(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _RawWrite(
                storage_kind="sql",
                target_name=table,
                columns=_resolve_cols_for_target(cols, table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_clip_snippet(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for m in _GO_GORM_MODEL_WRITE_RE.finditer(text):
        table = _resolve_model_table(m.group(1), model_idx)
        op, args = m.group(2), m.group(3)
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _extract_go_gorm_cols(op, args)
        symbol, explicit_internal, has_route_annot = _write_meta(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _RawWrite(
                storage_kind="sql",
                target_name=table,
                columns=_resolve_cols_for_target(cols, table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_clip_snippet(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for m in _GO_GORM_DIRECT_WRITE_RE.finditer(text):
        target = m.group(2)
        struct_name = var_types.get(target, target)
        table = _resolve_model_table(struct_name, model_idx)
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        symbol, explicit_internal, has_route_annot = _write_meta(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _RawWrite(
                storage_kind="sql",
                target_name=table,
                columns=_resolve_cols_for_target([], table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_clip_snippet(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )


def _extract_go_gorm_cols(op: str, args: str) -> list[str]:
    if op.lower().startswith("update") and "updates" not in op.lower():
        km = re.match(r"\s*[\"']([A-Za-z_]\w*)[\"']", args)
        if km:
            col = _normalize_column(km.group(1))
            return [col] if col else []
    map_keys = re.findall(r"[\"']([A-Za-z_]\w*)[\"']\s*:", args)
    struct_keys = re.findall(r"\b([A-Z][A-Za-z0-9_]*)\s*:", args)
    cols = {_normalize_column(k) for k in (*map_keys, *struct_keys)}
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
    for rm in re.finditer(
        r"\b(?:const|let|var)\s+([A-Za-z_]\w*)\s*=[^;\n]{0,80}getRepository\s*\(\s*([A-Z][A-Za-z0-9_]*)\s*\)",
        text,
    ):
        local_repos[rm.group(1)] = rm.group(2)

    for m in _NODE_PRISMA_WRITE_RE.finditer(text):
        model_name, body = m.group(1), m.group(3)
        table = _resolve_model_table(model_name, model_idx)
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _extract_node_data_cols(body)
        symbol, explicit_internal, has_route_annot = _write_meta(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _RawWrite(
                storage_kind="sql",
                target_name=table,
                columns=_resolve_cols_for_target(cols, table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_clip_snippet(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for m in _NODE_KNEX_WRITE_RE.finditer(text):
        table = _normalize_table_name(m.group(1))
        body = m.group(3)
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _extract_node_data_cols(body)
        symbol, explicit_internal, has_route_annot = _write_meta(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _RawWrite(
                storage_kind="sql",
                target_name=table,
                columns=_resolve_cols_for_target(cols, table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_clip_snippet(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for m in _NODE_TYPEORM_QB_WRITE_RE.finditer(text):
        raw_tbl, entity_cls, body = m.group(1), m.group(2), m.group(3)
        table = (
            _normalize_table_name(raw_tbl)
            if raw_tbl
            else _resolve_model_table(entity_cls, model_idx)
        )
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _extract_node_data_cols(body)
        symbol, explicit_internal, has_route_annot = _write_meta(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _RawWrite(
                storage_kind="sql",
                target_name=table,
                columns=_resolve_cols_for_target(cols, table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_clip_snippet(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for m in _NODE_REPO_WRITE_RE.finditer(text):
        recv, op, body = m.group(1), m.group(2), m.group(3)
        if recv in {"prisma", "db"} and op in {"create", "update", "upsert"}:
            continue
        resolved = local_repos.get(recv)
        if resolved:
            table = _resolve_model_table(resolved, model_idx)
        elif recv in model_idx.model_to_table:
            table = model_idx.model_to_table[recv]
        elif re.search(r"(?:Repo|Repository)$", recv):
            table = _resolve_model_table(recv, model_idx)
        else:
            continue
        if not table:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, table) in seen:
            continue
        seen.add((line_no, table))
        cols = _extract_node_data_cols(body)
        symbol, explicit_internal, has_route_annot = _write_meta(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _RawWrite(
                storage_kind="sql",
                target_name=table,
                columns=_resolve_cols_for_target(cols, table, model_idx),
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_clip_snippet(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )


def _extract_node_data_cols(body: str) -> list[str]:
    cols: set[str] = set()
    data_m = re.search(r"\bdata\s*:\s*\{([^}]*)\}", body, re.DOTALL)
    segment = data_m.group(1) if data_m else body
    for key in _NODE_DATA_KEY_RE.findall(segment):
        if key in {"data", "where", "create", "update", "select", "include"}:
            continue
        col = _normalize_column(key)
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
    for m in _REDIS_WRITE_RE.finditer(text):
        recv, op, args = m.group(1), m.group(2), m.group(3)
        op_low = op.lower()
        recv_base = recv.split(".", 1)[0]
        recv_matches = bool(_REDIS_RECEIVER_RE.search(recv)) or recv_base in redis_vars
        if not recv_matches and not (op_low in unambiguous_ops and (has_redis or op_low != "sadd")):
            continue
        # Reject generic `map.put` / `obj.set` / `list.append` unless receiver is Redis-like.
        if op_low in {"put", "putifabsent", "set", "append"} and not recv_matches:
            continue
        key = _normalize_redis_key(args, constants)
        if not key:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        if (line_no, key) in seen:
            continue
        seen.add((line_no, key))
        cols: list[str] = []
        if op_low in {"hset", "put", "putifabsent"}:
            _, field_arg = _redis_key_and_field_args(args)
            fm = re.search(r"[\"']([A-Za-z_][A-Za-z0-9_.-]*)[\"']", field_arg)
            if fm:
                col = _normalize_column(fm.group(1))
                if col:
                    cols = [col]
        symbol, explicit_internal, has_route_annot = _write_meta(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _RawWrite(
                storage_kind="redis",
                target_name=key,
                columns=cols,
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_clip_snippet(lines[line_no - 1]),
                explicit_internal=explicit_internal,
                has_route_annot=has_route_annot,
            )
        )

    for m in _REDIS_DO_WRITE_RE.finditer(text):
        cmd, args = m.group(1).upper(), m.group(2)
        key = _normalize_redis_key(args, constants)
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
                fm = re.search(r"[\"']([A-Za-z_][A-Za-z0-9_.-]*)[\"']", parts[1])
                if fm and (c := _normalize_column(fm.group(1))):
                    cols = [c]
        symbol, explicit_internal, has_route_annot = _write_meta(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _RawWrite(
                storage_kind="redis",
                target_name=key,
                columns=cols,
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_clip_snippet(lines[line_no - 1]),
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
    for m in _FILE_WRITE_RE.finditer(text):
        line_no = text.count("\n", 0, m.start()) + 1
        if m.group(2):  # receiver.transferTo / save / write_text / write_bytes
            recv, op, args = m.group(1), m.group(2), m.group(3)
            # Filter out ORM `repo.save(...)` or `model.save()` calls.
            if op == "save" and not re.search(
                r"(?:file|upload|avatar|attachment|img|image|doc|media|storage|part)",
                recv + " " + args,
                re.IGNORECASE,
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
            if not _FILE_WRITE_MODE_RE.search(args):
                continue
            target_expr = args

        target = _normalize_file_target(target_expr, constants)
        if not target or (line_no, target) in seen:
            continue
        seen.add((line_no, target))
        symbol, explicit_internal, has_route_annot = _write_meta(
            rel, spans, line_no, file_is_internal
        )
        raw_writes.append(
            _RawWrite(
                storage_kind="file",
                target_name=target,
                columns=[],
                file_path=rel,
                line_start=line_no,
                symbol=symbol,
                snippet=_clip_snippet(lines[line_no - 1]),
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
        for sink_kind, cwe_id, pattern in _DANGEROUS_SINKS:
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
    norm_text = _JAVA_STR_CONCAT_RE.sub("", text)

    def _window_for(line_no: int) -> tuple[int, int, str]:
        sp = _symbol_at_line(spans, line_no)
        if sp:
            return line_no, min(sp.line_end, line_no + 30), sp.name
        return line_no, min(len(lines), line_no + 20), Path(rel).stem

    # A1. Raw SQL SELECT reads paired with a dangerous sink in the same scope
    for m in _SQL_SELECT_RE.finditer(norm_text):
        table = _normalize_table_name(m.group(2))
        if not table:
            continue
        line_no = norm_text.count("\n", 0, m.start()) + 1
        line_txt = lines[line_no - 1].lstrip() if line_no <= len(lines) else ""
        if line_txt.startswith(("#", "//", "*", "/*")):
            continue
        w_start, w_end, symbol = _window_for(line_no)
        sink = _find_dangerous_sink_in_window(lines, w_start, w_end)
        if not sink:
            continue
        sink_kind, cwe_id, sink_ln = sink
        key = ("sql", table, sink_ln, sink_kind)
        if key in seen:
            continue
        seen.add(key)
        cols = _resolve_cols_for_target(_extract_select_columns(m.group(1)), table, model_idx)
        read_sinks.append(
            StorageReadSink(
                storage_kind="sql",
                target_name=table,
                columns=cols,
                sink_kind=sink_kind,
                cwe_id=cwe_id,
                file_path=rel,
                line_start=sink_ln,
                symbol=symbol,
                snippet=_clip_snippet(lines[sink_ln - 1]),
            )
        )

    # A2. ORM SQL reads paired with a dangerous sink in the same scope
    orm_reads: list[tuple[int, str, list[str]]] = []
    suffix = Path(rel).suffix.lower()
    if suffix == ".py":
        for m in _PY_ORM_READ_RE.finditer(text):
            model_name = m.group(1) or m.group(2) or m.group(3)
            table = _resolve_model_table(model_name, model_idx)
            if table:
                orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
    elif suffix == ".go":
        var_types = {
            (vm.group(1) or vm.group(3)): (vm.group(2) or vm.group(4))
            for vm in _GO_STRUCT_VAR_RE.finditer(text)
        }
        for m in _GO_GORM_READ_RE.finditer(text):
            if m.group(1):
                table = _normalize_table_name(m.group(1))
            elif m.group(2):
                table = _resolve_model_table(m.group(2), model_idx)
            else:
                table = _resolve_model_table(var_types.get(m.group(3), m.group(3)), model_idx)
            if table:
                orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
    elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        for m in _NODE_PRISMA_READ_RE.finditer(text):
            table = _resolve_model_table(m.group(1), model_idx)
            if table:
                orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
        for m in _NODE_KNEX_READ_RE.finditer(text):
            table = _normalize_table_name(m.group(1))
            if table:
                orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
        for m in _NODE_REPO_READ_RE.finditer(text):
            recv = m.group(1)
            if recv in model_idx.model_to_table or re.search(r"(?:Repo|Repository)$", recv):
                table = _resolve_model_table(recv, model_idx)
                if table:
                    orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
    elif suffix == ".java":
        for m in _JAVA_MAPPER_CALL_RE.finditer(text):
            recv, method_name = m.group(1), m.group(2)
            # JPA repository reads (`findById`, `findAll`, `getOne`)
            if method_name.startswith(("find", "get")) and _JAVA_REPO_VAR_RE.search(recv):
                table = _resolve_model_table(recv, model_idx)
                if table:
                    orm_reads.append((text.count("\n", 0, m.start()) + 1, table, []))
            # MyBatis XML `<select>` reads
            stmts = [
                s
                for s in model_idx.mybatis_by_id.get(method_name, ())
                if s.kind == "select" and s.table
            ]
            if stmts:
                matched = _pick_matching_mybatis_stmt(recv, stmts)
                if matched:
                    orm_reads.append(
                        (text.count("\n", 0, m.start()) + 1, matched.table, matched.columns)
                    )

    for line_no, table, raw_cols in orm_reads:
        w_start, w_end, symbol = _window_for(line_no)
        sink = _find_dangerous_sink_in_window(lines, w_start, w_end)
        if not sink:
            continue
        sink_kind, cwe_id, sink_ln = sink
        key = ("sql", table, sink_ln, sink_kind)
        if key in seen:
            continue
        seen.add(key)
        cols = _resolve_cols_for_target(raw_cols, table, model_idx)
        read_sinks.append(
            StorageReadSink(
                storage_kind="sql",
                target_name=table,
                columns=cols,
                sink_kind=sink_kind,
                cwe_id=cwe_id,
                file_path=rel,
                line_start=sink_ln,
                symbol=symbol,
                snippet=_clip_snippet(lines[sink_ln - 1]),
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
    for m in _REDIS_READ_RE.finditer(text):
        recv, op, args = m.group(1), m.group(2), m.group(3)
        op_low = op.lower()
        recv_base = recv.split(".", 1)[0]
        recv_matches = bool(_REDIS_RECEIVER_RE.search(recv)) or recv_base in redis_vars
        if not recv_matches and not (op_low in unambiguous_r_ops and has_redis):
            continue
        if op_low == "get" and not recv_matches:
            continue
        rkey = _normalize_redis_key(args, constants)
        if not rkey:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        w_start, w_end, symbol = _window_for(line_no)
        sink = _find_dangerous_sink_in_window(lines, w_start, w_end)
        if not sink:
            continue
        sink_kind, cwe_id, sink_ln = sink
        key = ("redis", rkey, sink_ln, sink_kind)
        if key in seen:
            continue
        seen.add(key)
        cols = []
        if op_low == "hget":
            _, field_arg = _redis_key_and_field_args(args)
            fm = re.search(r"[\"']([A-Za-z_][A-Za-z0-9_.-]*)[\"']", field_arg)
            if fm and (c := _normalize_column(fm.group(1))):
                cols = [c]
        read_sinks.append(
            StorageReadSink(
                storage_kind="redis",
                target_name=rkey,
                columns=cols,
                sink_kind=sink_kind,
                cwe_id=cwe_id,
                file_path=rel,
                line_start=sink_ln,
                symbol=symbol,
                snippet=_clip_snippet(lines[sink_ln - 1]),
            )
        )

    for m in _REDIS_DO_READ_RE.finditer(text):
        args = m.group(2)
        rkey = _normalize_redis_key(args, constants)
        if not rkey:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        w_start, w_end, symbol = _window_for(line_no)
        sink = _find_dangerous_sink_in_window(lines, w_start, w_end)
        if not sink:
            continue
        sink_kind, cwe_id, sink_ln = sink
        key = ("redis", rkey, sink_ln, sink_kind)
        if key in seen:
            continue
        seen.add(key)
        read_sinks.append(
            StorageReadSink(
                storage_kind="redis",
                target_name=rkey,
                columns=[],
                sink_kind=sink_kind,
                cwe_id=cwe_id,
                file_path=rel,
                line_start=sink_ln,
                symbol=symbol,
                snippet=_clip_snippet(lines[sink_ln - 1]),
            )
        )

    # C. File / upload storage reads
    for m in _FILE_READ_RE.finditer(text):
        if m.group(2):
            target_expr = m.group(1)
        elif m.group(4):
            target_expr = m.group(5)
        else:
            args = m.group(6)
            if _FILE_WRITE_MODE_RE.search(args):
                continue
            target_expr = args
        target = _normalize_file_target(target_expr, constants)
        if not target:
            continue
        line_no = text.count("\n", 0, m.start()) + 1
        w_start, w_end, symbol = _window_for(line_no)
        sink = _find_dangerous_sink_in_window(lines, w_start, w_end)
        if sink:
            sink_kind, cwe_id, sink_ln = sink
        elif _FILE_UPLOAD_HINT_RE.search(target) or re.search(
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
            StorageReadSink(
                storage_kind="file",
                target_name=target,
                columns=[],
                sink_kind=sink_kind,
                cwe_id=cwe_id,
                file_path=rel,
                line_start=sink_ln,
                symbol=symbol,
                snippet=_clip_snippet(lines[sink_ln - 1]),
            )
        )


# ---------------------------------------------------------------------------
# Pass 3: Classify external_writable via route_matrix + call_supergraph
# ---------------------------------------------------------------------------


def _build_route_index(route_matrix: Any) -> _RouteIndex:
    idx = _RouteIndex()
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
        rel = _normalize_rel_path(item.get("file_path"))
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
            for key_sym in {handler, _short_symbol(handler)}:
                if label not in idx.routes_by_file_handler[(rel, key_sym)]:
                    idx.routes_by_file_handler[(rel, key_sym)].append(label)
    return idx


def _match_routes_direct(
    file_path: str, symbol: str, line_start: int, route_idx: _RouteIndex
) -> list[str]:
    if not route_idx.has_routes:
        return []
    matched: list[str] = []
    short = _short_symbol(symbol)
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
    r"(?:^|[;{}])\s*(?:(?:final|var|val|let|const)\s+)?(?:[A-Za-z_][\w<>\[\], ?]*\s+)?([A-Za-z_]\w*)\s*(?::=|=)(?!=)"
)
_GO_DIRECT_READ_RE = re.compile(
    r"\b(?:db|tx|conn|gormDB|g|r\.db|s\.db)\s*\.\s*(?:First|Find|Take|Last)\s*\(\s*&\s*([a-z_][A-Za-z0-9_]*)\b"
)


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
        if suffix == ".py" and ch == "#":
            break
        if suffix != ".py" and ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch in {"'", '"', "`"}:
            in_quote = ch
            out.append(ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _extract_param_names(rel: str, lines: list[str], sp: _SymbolSpan) -> set[str]:
    suffix = Path(rel).suffix.lower()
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
    args = _split_top_level_args(chunk[open_idx + 1 :])
    params: set[str] = set()
    for raw in args:
        token = raw.split("=", 1)[0].strip()
        if not token or token in {"self", "cls", "*args", "**kwargs"}:
            continue
        if suffix == ".go":
            m = re.match(r"^([A-Za-z_]\w*)\b", token)
        else:
            token = re.sub(r"@[A-Za-z_]\w*(?:\([^)]*\))?\s*", "", token)
            token = token.split(":", 1)[0].strip()
            m = re.search(r"([A-Za-z_]\w*)\s*$", token)
        if m:
            params.add(m.group(1))
    return params


def _is_constant_expr(rhs: str, known_vars: set[str]) -> bool:
    expr = rhs.strip()
    if _CONST_LITERAL_RE.match(expr):
        return True
    if _ENUM_CONST_RE.match(expr):
        owner = expr.split(".", 1)[0]
        return owner not in known_vars
    return False


def _is_db_lookup_rhs(rhs: str, suffix: str) -> bool:
    expr = rhs.strip()
    if suffix == ".py" and re.match(
        r"^(?:await\s+)?(?:(?:session|db\.session|db)\s*\.\s*query\s*\(|[A-Z][A-Za-z0-9_]*\s*\.\s*objects\s*\.)",
        expr,
    ):
        return True
    # Require a single direct lookup call with optional `.orElse(...)` tail (no arbitrary chaining).
    if re.search(r"\)\s*\.\s*(?!orElse(?:Throw|Get)?\s*\()", expr):
        return False
    cm = re.match(
        r"^(?:await\s+)?(?:\([A-Za-z_][\w.<>, ]*\)\s*)?(?:this\.)?"
        r"(?:([A-Za-z_]\w*)\s*\.\s*)?([A-Za-z_]\w*)\s*\(",
        expr,
    )
    if not cm:
        return False
    recv = cm.group(1) or ""
    method = cm.group(2)
    if _UNSAFE_READ_METHOD_RE.search(method) or (recv and _UNSAFE_READ_RECV_RE.search(recv)):
        return False
    if _READ_LOOKUP_METHOD_RE.match(method):
        return True
    return bool(recv and _SAFE_GET_METHOD_RE.match(method) and _SAFE_GET_RECV_RE.search(recv))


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


def _is_constant_only_entity_save_call(
    rel: str,
    lines: list[str],
    sp: _SymbolSpan,
    call_line: int,
    open_paren_col: int,
) -> bool:
    """Return True only when ``callee(entity)`` persists a DB-loaded entity with constant mutations.

    Conservative by design: any parameter-bound entity, non-DB initialization, reassignment,
    non-constant setter/field write, chained getter call, or escaping argument returns False.
    """
    if call_line < 1 or call_line > len(lines):
        return False
    parsed = _call_args_from_paren(lines[call_line - 1], open_paren_col)
    if parsed is None:
        return False
    args_text, close_paren_col = parsed
    args = _split_top_level_args(args_text)
    if len(args) != 1:
        return False
    arg_var = args[0].strip().lstrip("&").strip()
    if not re.match(r"^[a-z_][A-Za-z0-9_]*$", arg_var):
        return False

    params = _extract_param_names(rel, lines, sp)
    if arg_var in params:
        return False

    suffix = Path(rel).suffix.lower()
    body_lines = lines[sp.line_start - 1 : sp.line_end]
    known_vars = set(params)
    for raw_line in body_lines:
        stripped_line = _strip_comments_and_strings(raw_line, suffix)
        for lm in _LOCAL_VAR_DECL_RE.finditer(stripped_line):
            known_vars.add(lm.group(1))
        if re.search(rf"\bfor\s*\([^;]*\b{re.escape(arg_var)}\s*[:;]", stripped_line):
            return False
        if re.search(
            rf"\bfor\b[^:\n]*\b{re.escape(arg_var)}\b[^:\n]*\b(?:in|range)\b", stripped_line
        ):
            return False
        if re.search(rf"\bcatch\s*\([^)]*\b{re.escape(arg_var)}\b", stripped_line):
            return False

    # 1. Verify every assignment/initialization of arg_var comes strictly from a DB read lookup.
    assign_re = re.compile(
        rf"(?:^|[;{{])\s*(?:(?:final|var|val|let|const)\s+)?(?:[A-Za-z_][\w<>\[\], ?]*\s+)?"
        rf"{re.escape(arg_var)}\s*(?::=|=)(?!=)\s*([^;]+)"
    )
    go_var_decl_re = re.compile(rf"^\s*var\s+{re.escape(arg_var)}\s+\*?[A-Z][A-Za-z0-9_]*\s*$")
    init_spans: set[tuple[int, int, int]] = set()
    init_seen = False
    for offset, raw_line in enumerate(body_lines):
        abs_line = sp.line_start + offset
        masked = _strip_comments_and_strings(raw_line, suffix)
        if suffix == ".go" and go_var_decl_re.match(masked):
            init_spans.add((abs_line, 0, len(raw_line)))
            continue
        if suffix == ".go":
            gm = _GO_DIRECT_READ_RE.search(raw_line)
            if gm and gm.group(1) == arg_var:
                init_seen = True
                init_spans.add((abs_line, gm.start(1), gm.end(1)))
                continue
        for am in assign_re.finditer(masked):
            raw_rhs = raw_line[am.start(1) : am.end(1)].strip()
            if not _is_db_lookup_rhs(raw_rhs, suffix):
                return False
            init_seen = True
            var_start = masked.find(arg_var, am.start())
            if var_start >= 0:
                init_spans.add((abs_line, var_start, var_start + len(arg_var)))
    if not init_seen:
        return False

    # 2. Verify every usage of arg_var in the function body is either a constant write or read-only.
    var_re = re.compile(rf"\b{re.escape(arg_var)}\b")
    for offset, raw_line in enumerate(body_lines):
        abs_line = sp.line_start + offset
        masked = _strip_comments_and_strings(raw_line, suffix)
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
            setter_m = re.match(r"\s*\.\s*set[A-Z]\w*\s*\(", tail)
            if setter_m:
                paren_pos = end + setter_m.end() - 1
                s_parsed = _call_args_from_paren(raw_line, paren_pos)
                if s_parsed is None:
                    return False
                s_args = _split_top_level_args(s_parsed[0])
                if len(s_args) != 1 or not _is_constant_expr(s_args[0], known_vars):
                    return False
                continue
            # Case B: direct field assignment `entity.field = <const>`
            field_m = re.match(r"\s*\.\s*[A-Za-z_]\w*\s*=(?!=)\s*([^;]+)", raw_tail)
            if field_m:
                if not _is_constant_expr(field_m.group(1), known_vars):
                    return False
                continue
            # Case C: simple read-only getter / property access (no chained mutation after `()`)
            getter_m = re.match(r"\s*\.\s*(?:get[A-Z]\w*|is[A-Z]\w*|has[A-Z]\w*)\s*\(\s*\)", tail)
            if getter_m:
                if re.match(r"\s*\.", tail[getter_m.end() :]):
                    return False
                continue
            if suffix in {".py", ".go", ".js", ".ts", ".jsx", ".tsx"} and re.match(
                r"\s*\.\s*[A-Za-z_]\w*\b(?!\s*\()", tail
            ):
                continue
            # Case D: null / truthy checks (`entity == null`, `if not entity`, `isNull(entity)`)
            before = masked[:start]
            if re.match(r"\s*(?:==|!=|\bis\b)", tail) or re.search(
                r"(?:==|!=|\bnot\b)\s*$", before
            ):
                continue
            if re.search(r"\b(?:if|elif|while)\s*\(\s*!?\s*$", before) and re.match(r"\s*\)", tail):
                continue
            if _SAFE_UTIL_CALL_RE.search(before[-32:]):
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
    sp = _symbol_at_line(spans, src_line) if src_line > 0 else None
    if sp is None and src_name:
        short = _short_symbol(src_name)
        sp = next((cand for cand in spans if cand.short_name == short), None)
    if sp is None:
        if src_line < 1 or src_end < src_line:
            return False
        sp = _SymbolSpan(
            name=src_name or Path(rel).stem,
            short_name=_short_symbol(src_name),
            line_start=src_line,
            line_end=min(len(lines), src_end),
        )
    call_pat = re.compile(rf"\b{re.escape(callee_short)}\s*\(")
    found = 0
    for abs_line in range(max(1, sp.line_start), min(len(lines), sp.line_end) + 1):
        masked = _strip_comments_and_strings(lines[abs_line - 1], Path(rel).suffix.lower())
        for cm in call_pat.finditer(masked):
            found += 1
            if not _is_constant_only_entity_save_call(rel, lines, sp, abs_line, cm.end() - 1):
                return False
    return found > 0


def _is_constant_only_direct_write(
    rw: _RawWrite,
    file_texts: dict[str, str],
    spans_by_file: dict[str, list[_SymbolSpan]],
) -> bool:
    if rw.is_xml_mapper:
        return False
    text = file_texts.get(rw.file_path)
    if not text:
        return False
    lines = text.splitlines()
    if rw.line_start < 1 or rw.line_start > len(lines):
        return False
    sp = _symbol_at_line(spans_by_file.get(rw.file_path, []), rw.line_start)
    if sp is None:
        return False
    masked = _strip_comments_and_strings(
        lines[rw.line_start - 1], Path(rw.file_path).suffix.lower()
    )
    for cm in re.finditer(r"\b[A-Za-z_]\w*\s*\(", masked):
        if _is_constant_only_entity_save_call(rw.file_path, lines, sp, rw.line_start, cm.end() - 1):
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
    queue: deque[tuple[str, int]] = deque((sid, 0) for sid in start_ids)
    for sid in start_ids:
        visited[sid] = 0

    while queue:
        cur_id, depth = queue.popleft()
        node = symbols.get(cur_id)
        cur_short = default_short
        if node is not None:
            n_file = _normalize_rel_path(getattr(node, "file_path", ""))
            n_name = str(getattr(node, "name", "") or "")
            n_qname = str(getattr(node, "qualified_name", "") or "")
            n_line = int(getattr(node, "line_start", 0) or 0)
            cur_short = _short_symbol(n_qname or n_name) or default_short
            matched = _match_routes_direct(n_file, n_qname or n_name, n_line, route_idx)
            if not matched and n_name and n_name != n_qname:
                matched = _match_routes_direct(n_file, n_name, n_line, route_idx)
            if matched:
                found_routes.update(matched)
            elif getattr(node, "is_entrypoint", False):
                if not _INTERNAL_WRITER_RE.search(n_file) and not _INTERNAL_WRITER_RE.search(
                    n_qname or n_name
                ):
                    found_routes.add(f"ENTRYPOINT {n_qname or n_name}")

        if depth >= _MAX_CALL_HOPS:
            continue
        for edge in in_edges.get(cur_id, ()):
            src_id = getattr(edge, "src_id", None)
            if not isinstance(src_id, str) or src_id not in symbols:
                continue
            src_node = symbols[src_id]
            src_file = _normalize_rel_path(getattr(src_node, "file_path", ""))
            if src_file in texts and _is_constant_only_caller_edge(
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

    short = _short_symbol(symbol)
    start_ids: list[str] = []
    candidate_ids = by_file.get(file_path, ()) if isinstance(by_file, dict) else symbols.keys()
    for sid in candidate_ids:
        node = symbols.get(sid)
        if node is None:
            continue
        node_file = _normalize_rel_path(getattr(node, "file_path", ""))
        if node_file != file_path:
            continue
        node_name = str(getattr(node, "name", "") or "")
        node_qname = str(getattr(node, "qualified_name", "") or "")
        n_start = int(getattr(node, "line_start", 0) or 0)
        n_end = int(getattr(node, "line_end", 0) or 0)
        if (
            node_name in {symbol, short}
            or node_qname in {symbol, short}
            or _short_symbol(node_qname) == short
            or (n_start > 0 and n_end >= n_start and n_start <= line_start <= n_end)
        ):
            start_ids.append(sid)

    if not start_ids:
        return []
    return _bfs_supergraph_routes(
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
        node_file = _normalize_rel_path(getattr(node, "file_path", ""))
        node_name = str(getattr(node, "name", "") or "")
        node_qname = str(getattr(node, "qualified_name", "") or "")
        if (
            node_qname == full_short
            or node_qname.endswith(f".{full_short}")
            or node_name == full_short
            or (node_name == stmt_id and Path(node_file).stem == ns_short)
        ):
            start_ids.append(sid)

    if not start_ids:
        return False, []

    sg_routes = _bfs_supergraph_routes(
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
) -> dict[str, list[tuple[str, str, int, bool]]]:
    """Build lightweight symbol -> [(file, caller_symbol, line, has_route_annot)] map.

    Used only when ``call_supergraph`` is None to resolve controller -> service/mapper calls.
    """
    callers: dict[str, list[tuple[str, str, int, bool]]] = defaultdict(list)
    call_re = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
    for rel, text in files:
        if Path(rel).suffix.lower() in {".xml", ".prisma"}:
            continue
        spans = (
            spans_by_file[rel]
            if spans_by_file is not None and rel in spans_by_file
            else _extract_symbol_spans(rel, text)
        )
        file_is_internal = bool(_INTERNAL_WRITER_RE.search(rel))
        if file_is_internal:
            continue
        lines = text.splitlines()
        for ln_idx, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            if stripped.startswith(("#", "//", "/*", "*", "def ", "func ", "function ")):
                continue
            sp = _symbol_at_line(spans, ln_idx)
            if sp is None:
                continue
            if _INTERNAL_WRITER_RE.search(sp.name):
                continue
            has_annot = bool(_ROUTE_ANNOT_RE.search(sp.decorators))
            for cm in call_re.finditer(line):
                callee = cm.group(1)
                if len(callee) < 5 or callee.lower() in _GENERIC_CALLER_NAMES:
                    continue
                if callee == sp.short_name:
                    continue
                if _is_constant_only_entity_save_call(rel, lines, sp, ln_idx, cm.end() - 1):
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
        rel: text for rel, text in files if Path(rel).suffix.lower() not in {".xml", ".prisma"}
    }
    spans_by_file = {rel: _extract_symbol_spans(rel, text) for rel, text in file_texts.items()}
    lightweight_callers: dict[str, list[tuple[str, str, int, bool]]] | None = (
        _build_lightweight_callers(files, spans_by_file) if call_supergraph is None else None
    )

    # First classify non-XML writes so XML mapper statements can inherit caller reachability.
    results: list[StorageWriteSite] = []
    xml_mapper_routes: dict[tuple[str, str], tuple[bool, list[str]]] = {}

    def _resolve_writer(rw: _RawWrite) -> tuple[bool, list[str]]:
        if _is_constant_only_direct_write(rw, file_texts, spans_by_file):
            return False, []
        # Explicit internal background/session/logging code stays internal unless a route directly invokes it.
        direct_routes = _match_routes_direct(rw.file_path, rw.symbol, rw.line_start, route_idx)
        if direct_routes:
            return True, direct_routes

        if call_supergraph is not None:
            sg_routes = _trace_supergraph_routes(
                rw.file_path,
                rw.symbol,
                rw.line_start,
                route_idx,
                call_supergraph,
                file_texts=file_texts,
                spans_by_file=spans_by_file,
            )
            if sg_routes:
                return True, sg_routes
            if rw.explicit_internal:
                return False, []
            return False, []

        # Fallback heuristic when call_supergraph is None
        if rw.explicit_internal:
            return False, []
        if rw.has_route_annot or (
            _CONTROLLER_FILE_RE.search(rw.file_path) and not _INTERNAL_WRITER_RE.search(rw.symbol)
        ):
            return True, direct_routes

        # Check up to 2 hops via lightweight text callers (controller/route -> service/mapper)
        short = _short_symbol(rw.symbol)
        if short and len(short) >= 5 and short.lower() not in _GENERIC_CALLER_NAMES:
            visited = {short}
            frontier = [(short, 0)]
            found_routes: set[str] = set()
            heuristic_hit = False
            while frontier:
                cur_sym, depth = frontier.pop(0)
                if depth >= 2:
                    continue
                for c_file, c_sym, c_line, c_annot in lightweight_callers.get(cur_sym, ()):
                    matched = _match_routes_direct(c_file, c_sym, c_line, route_idx)
                    if matched:
                        found_routes.update(matched)
                    elif c_annot or _CONTROLLER_FILE_RE.search(c_file):
                        heuristic_hit = True
                    c_short = _short_symbol(c_sym)
                    if (
                        c_short
                        and c_short not in visited
                        and c_short.lower() not in _GENERIC_CALLER_NAMES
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
            StorageWriteSite(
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
                routes: set[str] = set()
                sg_resolved = False
                if call_supergraph is not None:
                    sg_resolved, sg_routes = _trace_supergraph_mapper_routes(
                        ns_short,
                        stmt_id,
                        route_idx,
                        call_supergraph,
                        file_texts=file_texts,
                        spans_by_file=spans_by_file,
                    )
                    if sg_resolved:
                        ext = bool(sg_routes)
                        routes.update(sg_routes)
                if not sg_resolved:
                    if lightweight_callers is None:
                        lightweight_callers = _build_lightweight_callers(files, spans_by_file)
                    for c_file, c_sym, c_line, c_annot in lightweight_callers.get(stmt_id, ()):
                        matched = _match_routes_direct(c_file, c_sym, c_line, route_idx)
                        if matched:
                            ext = True
                            routes.update(matched)
                        elif c_annot or _CONTROLLER_FILE_RE.search(c_file):
                            ext = True
                xml_mapper_routes[rw.mapper_key] = (ext, sorted(routes))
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
                StorageWriteSite(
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


# ---------------------------------------------------------------------------
# Pass 4: Link chains & emit server-only storage facts
# ---------------------------------------------------------------------------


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
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


def _link_chains_and_facts(
    writes: list[StorageWriteSite],
    read_sinks: list[StorageReadSink],
) -> tuple[list[SecondOrderChain], list[ServerOnlyStorageFact]]:
    writes_by_target: dict[tuple[str, str], list[StorageWriteSite]] = defaultdict(list)
    reads_by_target: dict[tuple[str, str], list[StorageReadSink]] = defaultdict(list)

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
                    cid = _chain_id(w, r)
                    if cid in seen_chains:
                        continue
                    seen_chains.add(cid)
                    w_cols = set(w.columns)
                    r_cols = set(r.columns)
                    col_overlap = bool(w_cols and r_cols and (w_cols & r_cols))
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
                            or storage_kind in {"redis", "file"}
                            or not (w_cols and r_cols)
                        )
                    ):
                        confidence = "high"
                    elif (
                        w.writer_routes or col_overlap or storage_kind in {"redis", "file"}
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
                        SecondOrderChain(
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
            has_sensitive_col = any(_SENSITIVE_COL_RE.search(c) for c in all_cols)
            has_sensitive_key = storage_kind in {"redis", "file"} and bool(
                _SENSITIVE_KEY_RE.search(target_name)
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
                    ServerOnlyStorageFact(
                        storage_kind=storage_kind,
                        target_name=target_name,
                        columns=all_cols,
                        writer_files=writer_files,
                        reason=reason,
                    )
                )

    chains.sort(
        key=lambda c: (
            -_CONFIDENCE_RANK.get(c.confidence, 0),
            c.storage_kind,
            c.target_name,
            c.write_site.file_path,
            c.write_site.line_start,
            c.read_sink.file_path,
            c.read_sink.line_start,
        )
    )
    return chains[:_MAX_CHAINS], facts


# ---------------------------------------------------------------------------
# Public entrypoint
# ---------------------------------------------------------------------------


def build_second_order_bridges(
    repo_root: Path,
    route_matrix: Any = None,
    call_supergraph: Any = None,
) -> SecondOrderReport:
    """Analyze a repository for storage-mediated 2nd-order flows and server-only storage facts."""
    root = Path(repo_root)
    files, notes = _iter_safe_files(root)
    if not files:
        return SecondOrderReport(notes=notes)

    model_idx = _build_model_index(files)
    raw_writes, read_sinks = _extract_writes_and_reads(files, model_idx)
    route_idx = _build_route_index(route_matrix)
    writes = _classify_writes(raw_writes, files, route_idx, call_supergraph)
    read_sinks.sort(
        key=lambda r: (r.storage_kind, r.target_name, r.file_path, r.line_start, r.sink_kind)
    )
    chains, facts = _link_chains_and_facts(writes, read_sinks)

    return SecondOrderReport(
        writes=writes,
        read_sinks=read_sinks,
        second_order_chains=chains,
        server_only_storage_facts=facts,
        notes=notes,
    )
