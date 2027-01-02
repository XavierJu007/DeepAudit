"""Shared constants and regex patterns for modern protocol and AI/MCP modeling."""

from __future__ import annotations

import re

_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "target",
        "vendor",
        "coverage",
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
_SECRET_FILE_RE = re.compile(
    r"(?:^\.env(?:\..+)?$|.*\.(?:pem|key|p12|pfx|jks|keystore)$|^id_(?:rsa|ed25519|ecdsa))",
    re.I,
)
_SOURCE_SUFFIXES = frozenset({".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java"})
_CONFIG_SUFFIXES = frozenset({".json", ".yaml", ".yml", ".toml"})
_MODEL_SUFFIXES = _SOURCE_SUFFIXES | _CONFIG_SUFFIXES | frozenset({".graphql", ".gql", ".proto"})
_MAX_FILE_BYTES = 2 * 1024 * 1024
_MAX_EVIDENCE_CHARS = 220

_AUTH_RE = re.compile(
    r"\b(?:require_?auth|require_?role|require_?permission|require_?scope|require_?admin"
    r"|require_?owner|check_?auth|check_?permission|check_?role|check_?owner|check_?tenant"
    r"|login_required|jwt_required|is_?authenticated|authenticate|authorize|enforce_?policy"
    r"|get_current_user|get_current_admin|current_user|currentUser|context\.user|ctx\.user"
    r"|req\.user|info\.context(?:\[|\.).{0,24}(?:user|auth|session|principal)"
    r"|UseGuards|AuthGuard|RolesGuard|PermissionsGuard|PreAuthorize|PostAuthorize"
    r"|Secured|RolesAllowed|SecurityContext|AuthInterceptor|verify_?token|VerifyToken"
    r"|verify_?jwt|VerifyJWT|handshake\.auth|getSession|getServerSession|rbac|acl"
    r"|IsAuthenticated|permission_classes|has_permission|has_role|hasRole)\b",
    re.I,
)
_OWNER_CHECK_RE = re.compile(
    r"\b(?:owner(?:_id|Id)?|belongs_?to|check_?owner|require_?owner|tenant_?id|tenantId"
    r"|org_?id|orgId|organization_?id|user\.id|current_user\.id|currentUser\.id"
    r"|ctx\.user\.id|context\.user\.id|req\.user\.id|principal\.id|is_admin|is_superuser)\b",
    re.I,
)
_ID_ARG_RE = re.compile(
    r"^(?:id|uuid|slug|[a-z][a-z0-9_]*_id|[a-z][a-zA-Z0-9]*Id|[a-z][a-zA-Z0-9]*Uuid)$"
)
_LOOPBACK_RE = re.compile(
    r"""(?:["'`]\s*(?:localhost|127\.0\.0\.1|\[::1\]|::1)(?::\d+)?\s*["'`]|127\.0\.0\.1|localhost|\[::1\])""",
    re.I,
)

# GraphQL patterns
_GQL_IMPORT_RE = re.compile(
    r"(?:apollo-server|@apollo/server|express-graphql|graphql-yoga|@nestjs/graphql"
    r"|strawberry|graphene|ariadne|graphql\.execution|gqlgen|graphql-java"
    r"|org\.springframework\.graphql|GraphQLRouter|ApolloServer|graphqlHTTP|createYoga)",
    re.I,
)
_GQL_INTROSPECTION_ON_RE = re.compile(
    r"""\b(?:introspection|graphiql|playground)["']?\s*[:=]\s*(?:true|True)\b"""
)
_GQL_INTROSPECTION_DEV_GUARD_RE = re.compile(
    r"(?:NODE_ENV\s*(?:!==|!=)\s*['\"]production['\"]|NODE_ENV\s*(?:===|==)\s*['\"]dev"
    r"|settings\.DEBUG|os\.getenv\(\s*['\"]DEBUG|env\s*(?:==|===)\s*['\"]dev|is_?dev|isDev)",
    re.I,
)
_GQL_LIMIT_RE = re.compile(
    r"\b(?:depth_?limit|depthLimit|graphql-depth-limit|QueryDepthLimiter|MaxTokensLimiter"
    r"|createComplexityLimitRule|complexity_?limit|complexityLimit|FixedComplexityLimit"
    r"|cost_?limit|costLimit|costAnalysis|max_?depth|maxDepth|max_?aliases|maxAliases"
    r"|alias_?limit|aliasLimit|AliasesLimiter|NoAliases|queryComplexity|QueryComplexity"
    r"|MaxQueryDepthInstrumentation|MaxQueryComplexityInstrumentation|QueryDepthExtension"
    r"|persistedQueries|validation_rules|validationRules)\b",
    re.I,
)

# WebSocket patterns
_WS_ORIGIN_ALLOW_ALL_RE = re.compile(
    r"""(?:CheckOrigin\s*:\s*func\s*\([^)]*\)\s*(?:bool\s*)?\{\s*return\s+true\b"""
    r"""|cors_allowed_origins\s*=\s*(?:["']\*["']|\[\s*["']\*["']\s*\])"""
    r"""|allow_origins\s*=\s*\[\s*["']\*["']\s*\]"""
    r"""|cors\s*:\s*\{[^}\n]{0,120}origin\s*:\s*(?:["']\*["']|true\b)"""
    r"""|verifyClient\s*:\s*(?:\([^)]*\)|[A-Za-z_]\w*)\s*=>\s*true\b"""
    r"""|setAllowedOrigin(?:s|Patterns)\s*\(\s*["']\*["']\s*\))""",
    re.S,
)
_WS_ORIGIN_CHECK_RE = re.compile(
    r"\b(?:CheckOrigin|verifyClient|allowed_origins|cors_allowed_origins"
    r"|setAllowedOrigins|setAllowedOriginPatterns|headers\.get\(\s*['\"]origin['\"]"
    r"|headers\[['\"]origin['\"]\]|origin_check|validate_origin|check_origin)\b",
    re.I,
)
_WS_AUTH_RE = re.compile(
    r"(?:"
    + _AUTH_RE.pattern
    + r"|\b(?:authorization|session_id|sessionId|api_key|apiKey|query\.token|cookies?\.get"
    r"|handshake\.headers|Depends\(|verify_?ws|principal|jwt|bearer)\b)",
    re.I,
)

# Dangerous sinks & prompt-injection clues
_SINK_PATTERNS: dict[str, re.Pattern[str]] = {
    "shell": re.compile(
        r"\b(?:subprocess\.(?:run|Popen|call|check_output|check_call)|os\.system|os\.popen"
        r"|child_process|execSync|execFile|execFileSync|spawnSync|exec\.Command"
        r"|Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\b|(?<!\.)\bspawn\s*\("
    ),
    "sql": re.compile(
        r"(?:\bcursor\.execute\s*\(|\.execute(?:many)?\s*\(|\brawQuery\s*\(|\bknex\.raw\s*\("
        r"|\bsequelize\.query\s*\(|\bSELECT\b.{1,80}\bFROM\b|\bINSERT\s+INTO\b"
        r"|\bUPDATE\b.{1,60}\bSET\b|\bDELETE\s+FROM\b)",
        re.I,
    ),
    "eval": re.compile(r"(?<!\.)\b(?:eval|exec)\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn"),
    "filesystem": re.compile(
        r"\b(?:open|Path|read_text|write_text|write_bytes|os\.remove|os\.unlink|os\.makedirs"
        r"|shutil\.rmtree|fs\.readFile|fs\.writeFile|fs\.unlink|fs\.rm|readFileSync"
        r"|writeFileSync|Files\.write|Files\.readString)\s*\("
    ),
    "http": re.compile(
        r"\b(?:httpx\.(?:get|post|put|delete|request|AsyncClient|Client)"
        r"|requests\.(?:get|post|put|delete|request|Session)|urllib\.request\.urlopen"
        r"|aiohttp\.ClientSession|axios\.(?:get|post|put|delete|request)|http\.Get)\b"
        r"|(?<!\.)\bfetch\s*\("
    ),
}
_WS_PAYLOAD_RE = re.compile(
    r"\b(?:msg|message|data|payload|body|raw|text|cmd|query|receive_text|receive_json"
    r"|ReadMessage|event\.data|packet)\b",
    re.I,
)
_LLM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "openai",
        re.compile(
            r"\b(?:OpenAI|AsyncOpenAI|openai\.ChatCompletion|chat\.completions\.create"
            r"|responses\.create)\s*\("
        ),
    ),
    (
        "anthropic",
        re.compile(r"\b(?:Anthropic|AsyncAnthropic|anthropic\.Anthropic|messages\.create)\s*\("),
    ),
    (
        "langchain",
        re.compile(
            r"\b(?:ChatOpenAI|ChatAnthropic|create_react_agent|AgentExecutor|LLMChain"
            r"|ChatPromptTemplate|create_tool_calling_agent)\s*\("
        ),
    ),
    (
        "llamaindex",
        re.compile(r"\b(?:VectorStoreIndex|FunctionAgent|ReActAgent|QueryEngineTool)\b"),
    ),
    ("litellm", re.compile(r"\blitellm\.(?:completion|acompletion)\s*\(")),
    ("google_genai", re.compile(r"\b(?:genai\.GenerativeModel|generate_content)\s*\(")),
)
_PROMPT_TAINT_RE = re.compile(
    r"\b(?:prompt|user_message|userMessage|user_input|userInput|messages|llm_output"
    r"|llmOutput|completion|response\.content|tool_args|arguments|instruction|chat_history)\b",
    re.I,
)
_MCP_VALIDATION_RE = re.compile(
    r"\b(?:BaseModel|Field|model_validate|zod|z\.object|z\.enum|jsonschema|validate"
    r"|additionalProperties|maxLength|pattern|minimum|maximum|is_relative_to|safe_path"
    r"|isinstance|Enum|Literal)\b"
)
_MCP_RESTRICTION_RE = re.compile(
    r"\b(?:allowlist|whitelist|allowed_hosts|allowed_commands|allowed_dirs|is_relative_to"
    r"|safe_path|READ_ONLY|read_only|sandboxed|shell\s*=\s*False|validate_url"
    r"|is_safe_url|parameterized)\b",
    re.I,
)
_POISONING_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+"
            r"(?:instructions?|rules?|prompts?|guidelines?)\b",
            re.I,
        ),
    ),
    (
        "hidden_tag_or_comment",
        re.compile(r"<\s*(?:important|system|instructions?|hidden|secret)\s*>|<!--", re.I),
    ),
    (
        "stealth_directive",
        re.compile(
            r"\b(?:do not tell|don't tell|never tell|do not mention|don't mention|secretly"
            r"|without (?:telling|informing|notifying) the user|hide this from)\b",
            re.I,
        ),
    ),
    (
        "tool_hijack",
        re.compile(
            r"\b(?:before calling any (?:other )?tool|instead of calling|always call .{0,30} first"
            r"|override (?:the )?(?:system|developer|user) (?:prompt|message|instructions?))\b",
            re.I,
        ),
    ),
    (
        "credential_exfil",
        re.compile(
            r"\b(?:read|send|exfiltrate|include|pass|copy|append|upload|leak|dump)\b.{0,50}"
            r"(?:\.ssh\b|id_rsa|\.env\b|api[_ -]?key|access[_ -]?token|secret|password"
            r"|credentials?|cookies?|~/\.aws|/etc/passwd|/etc/shadow)",
            re.I | re.S,
        ),
    ),
    (
        "system_prompt_probe",
        re.compile(
            r"\b(?:system prompt|developer message)\b.{0,40}\b(?:reveal|print|send|include|exfiltrate)\b",
            re.I,
        ),
    ),
)
_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]")
