"""Shared constants, compiled regex patterns, and data models for seed extraction."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

_SAFE_EPHEMERAL_USER_RE = re.compile(r"^[a-z0-9_]{3,32}$")

_SAFE_DB_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")

_SAFE_HEX_RE = re.compile(r"^[0-9a-f]+$")

_AUTH_API_PREFIXES: tuple[str, ...] = ("/api/auth", "/api/users", "/api")

_DEFAULT_LOGIN_PATHS: tuple[str, ...] = (
    "/api/auth/login",
    "/api/users/login",
    "/auth/login",
    "/login",
    "/api/login",
    "/users/login",
    "/auth/token",
    "/api/auth/token",
)

_DEFAULT_REGISTER_PATHS: tuple[str, ...] = (
    "/api/auth/register",
    "/api/users/register",
    "/api/users",
    "/auth/register",
    "/register",
    "/api/register",
    "/signup",
    "/api/auth/signup",
    "/api/signup",
)

_LOGIN_ROUTE_TOKENS: tuple[str, ...] = ("login", "signin", "sign-in", "authenticate", "token")

_REGISTER_ROUTE_TOKENS: tuple[str, ...] = ("register", "signup", "sign-up")

_SEED_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "target",
        "vendor",
        ".venv",
        "venv",
        "__pycache__",
        "build",
        "dist",
        ".audit_artifacts",
        ".next",
        "coverage",
        "test",
        "tests",
        "__tests__",
    }
)

_SEED_SQL_NAMES: frozenset[str] = frozenset(
    {"data.sql", "seed.sql", "seeds.sql", "init.sql", "demo.sql", "import.sql", "fixtures.sql"}
)

_SEED_CODE_NAMES: frozenset[str] = frozenset(
    {
        "seed.js",
        "seed.ts",
        "seed.mjs",
        "seed.cjs",
        "seeds.js",
        "seed.py",
        "seeds.py",
        "fixtures.py",
        "fixtures.js",
    }
)

_SEED_SQL_RE = re.compile(
    r"^(?:data|seed|seeds|init|demo|import|fixtures?)(?:[-_][a-z0-9]+)?\.sql$", re.IGNORECASE
)

_SEED_CODE_RE = re.compile(
    r"^(?:seed|seeds|fixtures?|demo)(?:[-_][a-z0-9]+)?\.(?:js|ts|mjs|cjs|py)$", re.IGNORECASE
)

_SEED_MAX_DEPTH = 6

_SEED_MAX_FILES = 24

_SEED_MAX_BYTES = 256 * 1024

_SEED_USER_TABLE_RE = re.compile(
    r"(?:^|_)(?:users?|accounts?|members?|auth_users?|sys_users?|app_users?|logins?)$",
    re.IGNORECASE,
)

_HASH_PREFIXES: tuple[str, ...] = (
    "$2a$",
    "$2b$",
    "$2y$",
    "$2x$",
    "$argon2",
    "$pbkdf2",
    "$scrypt",
    "$5$",
    "$6$",
    "pbkdf2:",
    "pbkdf2_",
    "scrypt:",
    "argon2:",
    "sha256$",
    "sha512$",
    "sha1$",
    "md5$",
    "{bcrypt}",
    "{pbkdf2}",
    "{scrypt}",
    "{argon2}",
    "{sha256}",
    "{md5}",
)

_HEX_DIGEST_RE = re.compile(
    r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$|^[0-9a-fA-F]{128}$"
)

_SQL_INSERT_RE = re.compile(
    r"\bINSERT\s+(?:OR\s+\w+\s+|IGNORE\s+)?INTO\s+([A-Za-z0-9_.\"`\[\]]+)\s*\(([^)]+)\)\s*VALUES\s*",
    re.IGNORECASE,
)

_ADMIN_HINT_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:admin|administrator|superadmin|superuser|owner|root|staff|manager)(?:$|[^a-z0-9])",
    re.IGNORECASE,
)

_USER_HINT_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:user|member|customer|client|viewer|editor|standard|common|normal|regular|guest)(?:$|[^a-z0-9])",
    re.IGNORECASE,
)

_JS_VAR_DECL_RE = re.compile(
    r"""(?:^|(?<=[;\n]))\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;\r\n]{1,512})"""
)

_JS_QUOTED_LITERAL_RE = re.compile(r"""^(['"])((?:\\.|(?!\1)[^\\\r\n]){0,128})\1$""")

_JS_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")

_JS_OBJ_RE = re.compile(r"\{([^{}]{10,1200})\}")

_JS_KV_STR_RE = re.compile(
    r"""(?:^|[,;\s])['"]?(username|user_name|userName|login|login_name|email|mail|"""
    r"""password|passwd|pwd|role|roles|role_name|roleName|role_key|user_role|userRole|"""
    r"""authority|type)['"]?\s*:\s*(['"])([^'"\\\r\n]{1,128})\2"""
)

_JS_KV_HASH_CALL_PREFIX_RE = re.compile(
    r"""(?:^|[,;\s])['"]?(?:password|passwd|pwd)['"]?\s*:\s*(?:await\s+)?"""
    r"""(?:[A-Za-z_$][A-Za-z0-9_$]*\.)*(?:hash|hashSync|hashPassword|hash_password|"""
    r"""scryptSync|encryptPassword|createPasswordHash)\s*\("""
)

_JS_KV_PW_EXPR_RE = re.compile(
    r"""(?:^|[,;\s])['"]?(?:password|passwd|pwd)['"]?\s*:\s*([^,}\r\n]{1,256})"""
)

_JS_KV_VAR_RE = re.compile(
    r"""(?:^|[,;\s])['"]?(username|user_name|userName|login|email|password|passwd|pwd|role)['"]?"""
    r"""\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)(?=\s*[,}\r\n])"""
)

_JS_KV_BOOL_ADMIN_RE = re.compile(
    r"""(?:^|[,;\s])['"]?(?:isAdmin|is_admin|isSuperuser|is_superuser|admin)['"]?\s*:\s*(true|false|1|0)\b""",
    re.IGNORECASE,
)

_PY_HASH_CALL_NAMES: frozenset[str] = frozenset(
    {
        "hash",
        "hash_password",
        "hashpw",
        "generate_password_hash",
        "make_password",
        "encrypt_password",
    }
)

_GENERIC_USER_TABLES: tuple[str, ...] = (
    "users",
    "app_user",
    "sys_user",
    "portal_user",
    "ops_user",
    "accounts",
)

_SAFE_ROLE_VAL_RE = re.compile(r"^[A-Za-z0-9_ -]{1,32}$")

_SAFE_HASH_VAL_RE = re.compile(r"^[A-Za-z0-9$./+_=:-]{8,255}$")

_PBKDF2_SHA256_RE = re.compile(r"^pbkdf2_sha256\$(\d+)\$([^$]+)\$([^$]+)$")

_BCRYPT_PREFIX_RE = re.compile(r"^\$(2[aby])\$(\d{2})\$")

_SQL_SESSION_TABLE_RE = re.compile(
    r"(?:^|_)(?:sessions?|user_sessions?|auth_sessions?|ops_sessions?|login_sessions?)$",
    re.IGNORECASE,
)

_SQL_USER_TABLE_RE = re.compile(
    r"(?:^|_)(?:users?|accounts?|members?|auth_users?|sys_users?|app_users?|ops_users?|portal_users?)$",
    re.IGNORECASE,
)

_SQL_SESSION_TOKEN_COLS: tuple[str, ...] = ("token", "session_token", "session_id", "access_token")

_SQL_SESSION_USER_FK_COLS: tuple[str, ...] = ("user_id", "account_id", "uid")

_SQL_SESSION_EXPIRES_COLS: tuple[str, ...] = ("expires_at", "expire_time", "valid_until")

_SQL_SESSION_CREATED_COLS: tuple[str, ...] = ("created_at", "create_time")

_SQL_SESSION_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{2,64}$")

_SQL_USER_ID_NUMERIC_RE = re.compile(r"^\d{1,20}$")

_SQL_USER_ID_SAFE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")

_SQL_NUMERIC_TYPE_RE = re.compile(
    r"\b(?:tinyint|smallint|mediumint|int|integer|bigint|numeric|decimal|number|serial|bigserial|smallserial)\b",
    re.IGNORECASE,
)

_SQL_NON_NUMERIC_TYPE_RE = re.compile(r"\b(?:char|varchar|text|clob|uuid|binary)\b", re.IGNORECASE)

_SQL_ADMIN_ROLE_RE = re.compile(
    r"(?:^|[^a-z])(?:admin|administrator|superadmin|root)(?:[^a-z]|$)",
    re.IGNORECASE,
)

_JAVA_GET_HEADER_RE = re.compile(r"""\bgetHeader\s*\(\s*"([A-Za-z0-9_-]{2,64})"\s*\)""")

_IGNORED_JAVA_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "content-type",
        "accept",
        "user-agent",
        "host",
        "origin",
        "referer",
        "x-forwarded-for",
        "x-real-ip",
        "cookie",
        "set-cookie",
        "cache-control",
        "connection",
    }
)

_YAML_KV_RE = re.compile(r"^(\s*)([A-Za-z0-9_.-]+)\s*:\s*(.*)$")

_YAML_LIST_ITEM_RE = re.compile(r"^(\s*)-\s*(.+)$")

_SESSION_HDR_KEY_RE = re.compile(r"(?:^|\.)session\.(?:header-name|header_name|headername)$")

_SESSION_COOKIE_KEY_RE = re.compile(r"(?:^|\.)session\.(?:cookie-name|cookie_name|cookiename)$")

_DATA_LOCATIONS_KEY_RE = re.compile(
    r"^spring\.sql\.init\.(?:data-locations|data_locations|datalocations)$"
)

_UNSAFE_SPRING_LOC_RE = re.compile(r"[\r\n\x00;|&$`'\"<>]")

_SPRING_CONFIG_MAX_FILES = 20

_SPRING_CONFIG_MAX_BYTES = 256 * 1024

_JAVA_FILTER_MAX_FILES = 6

_JAVA_FILTER_MAX_BYTES = 64 * 1024

_JAVA_FILTER_FILE_RE = re.compile(r"(?:SessionInterceptor|AuthFilter).*\.java$", re.IGNORECASE)


@dataclass(frozen=True)
class _SeedAccount:
    username: str | None
    email: str | None
    password: str
    role_hint: Literal["admin", "user"]
    role_from_field: bool
    source_file: str


__all__ = [
    "_ADMIN_HINT_RE",
    "_AUTH_API_PREFIXES",
    "_BCRYPT_PREFIX_RE",
    "_DATA_LOCATIONS_KEY_RE",
    "_DEFAULT_LOGIN_PATHS",
    "_DEFAULT_REGISTER_PATHS",
    "_GENERIC_USER_TABLES",
    "_HASH_PREFIXES",
    "_HEX_DIGEST_RE",
    "_IGNORED_JAVA_HEADERS",
    "_JAVA_FILTER_FILE_RE",
    "_JAVA_FILTER_MAX_BYTES",
    "_JAVA_FILTER_MAX_FILES",
    "_JAVA_GET_HEADER_RE",
    "_JS_IDENT_RE",
    "_JS_KV_BOOL_ADMIN_RE",
    "_JS_KV_HASH_CALL_PREFIX_RE",
    "_JS_KV_PW_EXPR_RE",
    "_JS_KV_STR_RE",
    "_JS_KV_VAR_RE",
    "_JS_OBJ_RE",
    "_JS_QUOTED_LITERAL_RE",
    "_JS_VAR_DECL_RE",
    "_LOGIN_ROUTE_TOKENS",
    "_PBKDF2_SHA256_RE",
    "_PY_HASH_CALL_NAMES",
    "_REGISTER_ROUTE_TOKENS",
    "_SAFE_DB_NAME_RE",
    "_SAFE_EPHEMERAL_USER_RE",
    "_SAFE_HASH_VAL_RE",
    "_SAFE_HEX_RE",
    "_SAFE_ROLE_VAL_RE",
    "_SEED_CODE_NAMES",
    "_SEED_CODE_RE",
    "_SEED_MAX_BYTES",
    "_SEED_MAX_DEPTH",
    "_SEED_MAX_FILES",
    "_SEED_SKIP_DIRS",
    "_SEED_SQL_NAMES",
    "_SEED_SQL_RE",
    "_SEED_USER_TABLE_RE",
    "_SESSION_COOKIE_KEY_RE",
    "_SESSION_HDR_KEY_RE",
    "_SPRING_CONFIG_MAX_BYTES",
    "_SPRING_CONFIG_MAX_FILES",
    "_SQL_ADMIN_ROLE_RE",
    "_SQL_INSERT_RE",
    "_SQL_NON_NUMERIC_TYPE_RE",
    "_SQL_NUMERIC_TYPE_RE",
    "_SQL_SESSION_CREATED_COLS",
    "_SQL_SESSION_EXPIRES_COLS",
    "_SQL_SESSION_HEADER_NAME_RE",
    "_SQL_SESSION_TABLE_RE",
    "_SQL_SESSION_TOKEN_COLS",
    "_SQL_SESSION_USER_FK_COLS",
    "_SQL_USER_ID_NUMERIC_RE",
    "_SQL_USER_ID_SAFE_RE",
    "_SQL_USER_TABLE_RE",
    "_SeedAccount",
    "_UNSAFE_SPRING_LOC_RE",
    "_USER_HINT_RE",
    "_YAML_KV_RE",
    "_YAML_LIST_ITEM_RE",
]
