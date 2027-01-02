"""Compiled regex patterns and static tables for TypeScript/Node.js and PHP bridges."""

from __future__ import annotations

import re

# ---------------------------------------------------------------------------
# Shared TS / Node.js patterns
# ---------------------------------------------------------------------------
_USE_SERVER_LINE_RE = re.compile(r"""^\s*['"]use server['"]\s*;?\s*(?://.*)?$""")
_TS_EXPORT_ASYNC_RE = re.compile(
    r"\bexport\s+(?:default\s+)?(?:async\s+function\b|"
    r"(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*(?::[^=]+)?=\s*async\b)"
)
_TS_EXPORT_LIST_RE = re.compile(r"\bexport\s*\{([^}]+)\}")
_TS_EXPORT_DEFAULT_ID_RE = re.compile(r"\bexport\s+default\s+([A-Za-z_$][\w$]*)\s*;?")

_NEXT_JSX_ACTION_RE = re.compile(
    r"\b(?:action|formAction)\s*=\s*\{\s*(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\}"
)
_NEXT_HOOK_ACTION_RE = re.compile(
    r"\b(?:useActionState|useFormState)\s*\(\s*(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)"
)
_TS_CALL_SITE_RE = re.compile(r"\b(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(")

_NEST_INJECT_PARAM_RE = re.compile(
    r"@Inject\s*\(\s*([^)]+?)\s*\)\s*"
    r"(?:(?:private|protected|public|readonly)\s+)*"
    r"([A-Za-z_$][\w$]*)\s*[!?]?(?:\s*:\s*([A-Za-z_$][\w$]*))?"
)
_NEST_CTOR_PROP_RE = re.compile(
    r"(?:(?:private|protected|public|readonly)\s+)+([A-Za-z_$][\w$]*)\s*[!?]?\s*:\s*([A-Za-z_$][\w$]*)"
)
_NEST_CTOR_PARAM_RE = re.compile(r"\b([A-Za-z_$][\w$]*)\s*[!?]?\s*:\s*([A-Za-z_$][\w$]*)")
_NEST_THIS_ASSIGN_VAR_RE = re.compile(r"\bthis\.([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*;?")
_NEST_THIS_CALL_RE = re.compile(r"\bthis\.([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*\(")
_NEST_PROVIDER_OBJ_RE = re.compile(
    r"\{\s*provide\s*:\s*(['\"`]?[A-Za-z_$][\w$.:-]*['\"`]?)\s*,\s*useClass\s*:\s*([A-Za-z_$][\w$]*)",
    re.S,
)
_NEST_USE_GUARDS_RE = re.compile(r"@UseGuards\s*\(([^)]+)\)")
_NEST_USE_PIPES_RE = re.compile(r"@UsePipes\s*\(([^)]+)\)")
_NEST_ROUTE_DEC_RE = re.compile(r"@(?:Get|Post|Put|Patch|Delete|All)\s*\(")

_NEST_ON_EVENT_SINGLE_RE = re.compile(r"""@OnEvent\s*\(\s*(['"`])([^'"`${}]{1,120})\1""")
_NEST_ON_EVENT_ARRAY_RE = re.compile(r"@OnEvent\s*\(\s*\[([^\]]+)\]")
_NEST_ON_EVENT_CONST_RE = re.compile(r"@OnEvent\s*\(\s*([A-Za-z_$][\w$]*)\s*[,)]")
_NEST_EMIT_LITERAL_RE = re.compile(r"""\b(?:emit|emitAsync)\s*\(\s*(['"`])([^'"`${}]{1,120})\1""")
_NEST_EMIT_CONST_RE = re.compile(r"\b(?:emit|emitAsync)\s*\(\s*([A-Z][A-Z0-9_]*)\s*[,)]")
_TS_CONST_STR_RE = re.compile(
    r"""\b(?:const|readonly)\s+([A-Za-z_$][\w$]*)\s*=\s*(['"`])([^'"`${}]{1,120})\2"""
)

_BULL_INJECT_QUEUE_RE = re.compile(
    r"""@InjectQueue\s*\(\s*(['"`])([^'"`]+)\1\s*\)\s*(?:(?:private|protected|public|readonly)\s+)*([A-Za-z_$][\w$]*)"""
)
_BULL_NEW_QUEUE_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+Queue\s*\(\s*(['"`])([^'"`]+)\2"""
)
_BULL_THIS_QUEUE_RE = re.compile(
    r"""\bthis\.([A-Za-z_$][\w$]*)\s*=\s*new\s+Queue\s*\(\s*(['"`])([^'"`]+)\2"""
)
_BULL_PROCESSOR_RE = re.compile(
    r"""@Processor\s*\(\s*(?:['"`]([^'"`]+)['"`]|\{[^}]*name\s*:\s*['"`]([^'"`]+)['"`])"""
)
_BULL_PROCESS_DEC_RE = re.compile(
    r"""@Process\s*\(\s*(?:(?:['"`]([^'"`]+)['"`]|\{[^}]*name\s*:\s*['"`]([^'"`]+)['"`]))?\s*\)"""
)
_BULL_QUEUE_ADD_RE = re.compile(r"""\b(?:this\.)?([A-Za-z_$][\w$]*)\.(add|addBulk)\s*\(""")
_BULL_NEW_WORKER_RE = re.compile(r"""\bnew\s+Worker\s*(?:<[^>]*>)?\s*\(\s*(['"`])([^'"`]+)\1\s*,""")
_BULL_QUEUE_PROCESS_RE = re.compile(r"\b(?:this\.)?([A-Za-z_$][\w$]*)\.process\s*\(")

_TS_ZOD_PARSE_RE = re.compile(r"(?:\.safeParse\s*\(|\b(?:z\.|[A-Za-z_]\w*Schema\.)parse\s*\()")
_TS_PRISMA_SAFE_RE = re.compile(
    r"\bprisma\.[A-Za-z_]\w*\.(?:findUnique|findFirst|findMany|create|update|delete|upsert|count)\s*\("
    r"|\bPrisma\.sql\s*`"
)
_TS_PRISMA_UNSAFE_RE = re.compile(r"\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(")

# ---------------------------------------------------------------------------
# PHP ThinkPHP & Laravel patterns
# ---------------------------------------------------------------------------
_PHP_ROUTE_RE = re.compile(
    r"\bRoute::(rule|get|post|put|patch|delete|any|match)\s*\(",
    re.I,
)
_PHP_ROUTE_MW_RE = re.compile(r"->middleware\s*\(([^)]+)\)")
_PHP_STATIC_SQL_CALL_RE = re.compile(
    r"(?:\\?Db::(query|execute)|->(whereRaw|havingRaw|orderRaw|selectRaw))\s*\("
)
_PHP_SQL_VAR_ASSIGN_RE = re.compile(r"\$([A-Za-z_]\w*)\s*=\s*([^;]+);")
_PHP_PREPARE_RE = re.compile(r"->prepare\s*\(\s*(['\"])([^'\"]*)\1\s*\)")
_PHP_SAFE_GUARD_RE = re.compile(r"\b(?:basename|escapeshellarg|escapeshellcmd|in_array)\s*\(")

_LARAVEL_JOB_STATIC_DISPATCH_RE = re.compile(
    r"(?:\\?[A-Za-z_\\][\w\\]*\\)?([A-Z][A-Za-z0-9_]*)::(?:dispatch|dispatchSync|dispatchAfterResponse|dispatchIf|dispatchUnless)\s*\("
)
_LARAVEL_BUS_DISPATCH_RE = re.compile(
    r"\b(?:(?:Bus|Queue)::(?:dispatch|dispatchSync|dispatchNow|push)|(?:\$this->)?dispatch(?:_sync|_now)?)\s*\("
)
_LARAVEL_BUS_CHAIN_RE = re.compile(r"\bBus::chain\s*\(\s*\[([^\]]+)\]")
_PHP_NEW_CLASS_RE = re.compile(r"\bnew\s+\\?([A-Za-z_\\][\w\\]*)\s*\(")
_PHP_VAR_NEW_RE = re.compile(r"\$([A-Za-z_]\w*)\s*=\s*new\s+\\?([A-Za-z_\\][\w\\]*)\s*\(")

_LARAVEL_EVENT_LISTEN_RE = re.compile(r"\bEvent::listen\s*\(")
_LARAVEL_EVENT_CALL_RE = re.compile(r"\b(?:event|Event::dispatch)\s*\(")
_LARAVEL_LISTEN_MAP_RE = re.compile(
    r"\\?([A-Za-z_\\][\w\\]*)::class\s*=>\s*\[([^\]]+)\]",
    re.S,
)
_LARAVEL_CTRL_MW_RE = re.compile(r"\$this->middleware\s*\(")
_LARAVEL_KERNEL_ALIAS_RE = re.compile(
    r"""['"]([A-Za-z_][\w.:-]*)['"]\s*=>\s*\\?([A-Za-z_\\][\w\\]*)::class"""
)
_LARAVEL_AUTH_MW_RE = re.compile(
    r"(?:^|:|\.)(?:auth|sanctum|passport|verified|can|role|permission|jwt|admin|guard|signed)\b"
    r"|(?:Auth|Guard|Permission|Role|Jwt|Admin|Verify|Authorize)",
    re.I,
)
_PHP_TYPE_HINT_RE = re.compile(r"\??\\?([A-Z][A-Za-z0-9_\\]*)\s+\$[A-Za-z_]\w*")

_SKIP_CALLEE_NAMES = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "throw",
        "new",
        "typeof",
        "await",
        "async",
        "function",
        "console",
        "log",
        "error",
        "warn",
        "info",
        "debug",
        "Promise",
        "Array",
        "Object",
        "String",
        "Number",
        "Boolean",
        "JSON",
        "Date",
        "Math",
        "Error",
        "Map",
        "Set",
        "require",
        "import",
    }
)
