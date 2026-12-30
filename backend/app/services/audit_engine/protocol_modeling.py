"""Static Phase 0 security modeling for modern protocols and AI/MCP surfaces.

Covers GraphQL, WebSocket / Socket.IO, gRPC (.proto + server configs), and
AI/LLM + MCP server/tool security without LLM calls or secret disclosure.
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from app.utils.redaction import redact_secrets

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
        re.compile(r"\b(?:system prompt|developer message)\b.{0,40}\b(?:reveal|print|send|include|exfiltrate)\b", re.I),
    ),
)
_INVISIBLE_UNICODE_RE = re.compile(r"[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]")


def empty_modern_protocols() -> dict[str, Any]:
    """Return an empty modern protocols modeling payload."""
    return {
        "graphql": {
            "schemas": [],
            "resolvers": [],
            "introspection_enabled": False,
            "query_limits_configured": False,
            "limit_markers": [],
        },
        "websocket": {
            "endpoints": [],
            "message_handlers": [],
        },
        "grpc": {
            "services": [],
            "servers": [],
        },
        "ai_mcp": {
            "llm_calls": [],
            "mcp_servers": [],
            "mcp_tools": [],
        },
        "findings": [],
        "summary_counts": {
            "graphql_schemas": 0,
            "graphql_resolvers": 0,
            "websocket_endpoints": 0,
            "websocket_handlers": 0,
            "grpc_services": 0,
            "grpc_servers": 0,
            "llm_calls": 0,
            "mcp_servers": 0,
            "mcp_tools": 0,
            "total_findings": 0,
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        },
    }


def detect_tool_description_poisoning(description: str) -> list[str]:
    """Return matched poisoning pattern labels for an MCP tool description."""
    if not description:
        return []
    hits: list[str] = []
    if _INVISIBLE_UNICODE_RE.search(description):
        hits.append("invisible_unicode")
    for label, pattern in _POISONING_PATTERNS:
        if pattern.search(description):
            hits.append(label)
    return hits


def _safe_evidence(text: str) -> str:
    cleaned = " ".join(redact_secrets(text).split())
    if len(cleaned) > _MAX_EVIDENCE_CHARS:
        return cleaned[: _MAX_EVIDENCE_CHARS - 3] + "..."
    return cleaned


def _finding_id(protocol: str, rule_id: str, file_path: str, line: int, title: str) -> str:
    raw = f"{protocol}|{rule_id}|{file_path}|{line}|{title}"
    return f"{rule_id}-{hashlib.sha256(raw.encode()).hexdigest()[:10]}"


def _add_finding(
    findings: list[dict[str, Any]],
    seen: set[str],
    *,
    protocol: str,
    rule_id: str,
    severity: str,
    title: str,
    file_path: str,
    line: int,
    evidence: str,
    remediation: str,
    cwe: str,
) -> None:
    fid = _finding_id(protocol, rule_id, file_path, line, title)
    if fid in seen:
        return
    seen.add(fid)
    findings.append(
        {
            "id": fid,
            "protocol": protocol,
            "rule_id": rule_id,
            "severity": severity,
            "title": title,
            "file_path": file_path,
            "line": max(1, int(line)),
            "evidence": _safe_evidence(evidence),
            "remediation": remediation,
            "cwe": cwe,
        }
    )


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _window(lines: list[str], line_no: int, *, before: int = 2, after: int = 18) -> str:
    lo = max(0, line_no - 1 - before)
    hi = min(len(lines), line_no - 1 + after)
    return "\n".join(lines[lo:hi])


def _extract_brace_block(text: str, open_idx: int) -> tuple[str, int]:
    depth = 0
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : idx], idx
    return text[open_idx + 1 :], len(text) - 1


def _is_id_arg(name: str) -> bool:
    clean = name.strip().lstrip("*")
    if not clean or clean in {"self", "cls", "info", "ctx", "context", "req", "res", "root", "parent"}:
        return False
    return bool(_ID_ARG_RE.match(clean))


def _detect_capabilities(code: str) -> list[str]:
    return [name for name, pat in _SINK_PATTERNS.items() if pat.search(code)]


def _collect_files(project_root: Path, max_files: int) -> list[tuple[str, Path]]:
    root = project_root.resolve()
    if not root.is_dir():
        return []
    collected: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            if len(collected) >= max_files:
                return collected
            if _TEST_FILE_RE.match(fname) or _SECRET_FILE_RE.match(fname):
                continue
            suffix = PurePosixPath(fname).suffix.lower()
            if suffix not in _MODEL_SUFFIXES:
                continue
            full = Path(dirpath) / fname
            try:
                if full.is_symlink():
                    resolved = full.resolve()
                    if not resolved.is_relative_to(root) or not resolved.is_file():
                        continue
                    size = resolved.stat().st_size
                else:
                    st = full.lstat()
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    size = st.st_size
                if size > _MAX_FILE_BYTES:
                    continue
                rel = full.relative_to(root).as_posix()
            except OSError:
                continue
            collected.append((rel, full))
    return collected


# ---------------------------------------------------------------------------
# GraphQL
# ---------------------------------------------------------------------------


def _parse_graphql_sdl(rel_path: str, text: str) -> dict[str, Any]:
    cleaned = re.sub(r"#[^\n]*", "", text)
    types: list[str] = []
    queries: list[dict[str, Any]] = []
    mutations: list[dict[str, Any]] = []
    subscriptions: list[str] = []

    for m in re.finditer(
        r"\b(?:extend\s+)?(type|input|enum|interface)\s+([A-Za-z_]\w*)[^{]*\{",
        cleaned,
    ):
        kind, name = m.group(1), m.group(2)
        block, _ = _extract_brace_block(cleaned, m.end() - 1)
        if kind == "type" and name in {"Query", "Mutation", "Subscription"}:
            for line in block.splitlines():
                fm = re.match(r"^\s*([A-Za-z_]\w*)\s*(?:\(([^)]*)\))?\s*:", line)
                if not fm:
                    continue
                fname = fm.group(1)
                raw_args = fm.group(2) or ""
                arg_names = re.findall(r"([A-Za-z_]\w*)\s*:", raw_args)
                id_args = [a for a in arg_names if _is_id_arg(a)]
                entry = {"name": fname, "args": arg_names, "id_args": id_args}
                if name == "Query":
                    queries.append(entry)
                elif name == "Mutation":
                    mutations.append(entry)
                else:
                    subscriptions.append(fname)
        else:
            types.append(name)

    return {
        "file_path": rel_path,
        "types": types,
        "queries": queries,
        "mutations": mutations,
        "subscriptions": subscriptions,
    }


def _py_dotted(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _py_dotted(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _py_const_str(node: ast.AST | None) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return ""


def _py_analyze_graphql(
    rel_path: str,
    text: str,
    tree: ast.AST,
    resolvers: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    seen: set[str],
) -> None:
    lines = text.splitlines()
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        dec_names = [_py_dotted(d.func if isinstance(d, ast.Call) else d) for d in node.decorator_list]
        is_strawberry = any(
            d.endswith((".field", ".mutation", ".subscription"))
            and ("strawberry" in d or d in {"query.field", "mutation.field", "subscription.field"})
            for d in dec_names
        )
        is_ariadne = any(
            re.search(r"(?:^|\.)(?:query|mutation|subscription)\.field$", d) for d in dec_names
        )
        is_graphene = node.name.startswith("resolve_") and any(
            a.arg in {"info", "root"} for a in node.args.args
        )
        if not (is_strawberry or is_ariadne or is_graphene):
            continue

        fw = "strawberry" if is_strawberry else ("ariadne" if is_ariadne else "graphene")
        is_mutation = any("mutation" in d.lower() for d in dec_names)
        src = ast.get_source_segment(text, node) or _window(lines, node.lineno, before=0, after=25)
        dec_src = " ".join(dec_names)
        auth_markers = sorted(set(_AUTH_RE.findall(dec_src + "\n" + src)))
        arg_names = [a.arg for a in node.args.args]
        id_args = [a for a in arg_names if _is_id_arg(a)]
        has_owner_check = bool(_OWNER_CHECK_RE.search(src))

        resolvers.append(
            {
                "file_path": rel_path,
                "line": node.lineno,
                "name": node.name,
                "framework": fw,
                "is_mutation": is_mutation,
                "has_auth_guard": bool(auth_markers),
                "auth_markers": auth_markers[:5],
                "id_arg_names": id_args,
            }
        )
        if not auth_markers:
            _add_finding(
                findings,
                seen,
                protocol="graphql",
                rule_id="GQL-RESOLVER-MISSING-AUTH",
                severity="high" if is_mutation else "medium",
                title=f"GraphQL resolver '{node.name}' lacks authz guard",
                file_path=rel_path,
                line=node.lineno,
                evidence=f"{fw} resolver {node.name}({', '.join(arg_names)})",
                remediation="Enforce authentication and permission checks on this resolver or via schema directive.",
                cwe="CWE-862",
            )
        if id_args and not has_owner_check:
            _add_finding(
                findings,
                seen,
                protocol="graphql",
                rule_id="GQL-IDOR-HINT",
                severity="high" if not auth_markers else "medium",
                title=f"GraphQL resolver '{node.name}' accepts object ID without ownership check",
                file_path=rel_path,
                line=node.lineno,
                evidence=f"id_args={id_args} in {node.name}",
                remediation="Verify object ownership or tenant scoping against the authenticated principal.",
                cwe="CWE-639",
            )


def _scan_graphql_text(
    rel_path: str,
    text: str,
    suffix: str,
    gql_state: dict[str, Any],
    findings: list[dict[str, Any]],
    seen: set[str],
    tree: ast.AST | None = None,
) -> bool:
    is_config = suffix in _CONFIG_SUFFIXES
    has_gql_signal = bool(_GQL_IMPORT_RE.search(text))
    if not has_gql_signal and not (is_config and "graphql" in text.lower()):
        return False

    lines = text.splitlines()
    for m in _GQL_LIMIT_RE.finditer(text):
        marker = m.group(0)
        if marker not in gql_state["limit_markers"]:
            gql_state["limit_markers"].append(marker)

    for m in _GQL_INTROSPECTION_ON_RE.finditer(text):
        ln = _line_of(text, m.start())
        ctx = _window(lines, ln, before=2, after=2)
        if _GQL_INTROSPECTION_DEV_GUARD_RE.search(ctx):
            continue
        gql_state["introspection_enabled"] = True
        prod_hint = "prod" in rel_path.lower() or bool(re.search(r"\bprod(?:uction)?\b", ctx, re.I))
        ev = m.group(0) if is_config else lines[ln - 1]
        _add_finding(
            findings,
            seen,
            protocol="graphql",
            rule_id="GQL-INTROSPECTION-ENABLED",
            severity="medium",
            title="GraphQL introspection or playground enabled"
            + (" in production config" if prod_hint else ""),
            file_path=rel_path,
            line=ln,
            evidence=ev,
            remediation="Disable introspection and interactive playgrounds outside local development.",
            cwe="CWE-200",
        )

    if tree is not None:
        _py_analyze_graphql(rel_path, text, tree, gql_state["resolvers"], findings, seen)
    elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        # NestJS @Query / @Mutation / @Subscription
        for m in re.finditer(
            r"@(Query|Mutation|Subscription)\s*\([^)]*\)\s*(?:async\s+)?([A-Za-z_]\w*)\s*\(([^)]*)\)",
            text,
        ):
            op, name, args_str = m.group(1), m.group(2), m.group(3)
            ln = _line_of(text, m.start())
            win = _window(lines, ln, before=4, after=18)
            auth_markers = sorted(set(_AUTH_RE.findall(win)))
            arg_names = re.findall(r"(?:@Args\(['\"]([^'\"]+)['\"]\)|([A-Za-z_]\w*)\s*:)", args_str)
            flat_args = [a or b for a, b in arg_names if (a or b)]
            id_args = [a for a in flat_args if _is_id_arg(a)]
            is_mut = op == "Mutation"
            gql_state["resolvers"].append(
                {
                    "file_path": rel_path,
                    "line": ln,
                    "name": name,
                    "framework": "nestjs-graphql",
                    "is_mutation": is_mut,
                    "has_auth_guard": bool(auth_markers),
                    "auth_markers": auth_markers[:5],
                    "id_arg_names": id_args,
                }
            )
            if not auth_markers:
                _add_finding(
                    findings,
                    seen,
                    protocol="graphql",
                    rule_id="GQL-RESOLVER-MISSING-AUTH",
                    severity="high" if is_mut else "medium",
                    title=f"GraphQL resolver '{name}' lacks authz guard",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Add @UseGuards(...) or explicit authorization inside the resolver.",
                    cwe="CWE-862",
                )
            if id_args and not _OWNER_CHECK_RE.search(win):
                _add_finding(
                    findings,
                    seen,
                    protocol="graphql",
                    rule_id="GQL-IDOR-HINT",
                    severity="high" if not auth_markers else "medium",
                    title=f"GraphQL resolver '{name}' accepts object ID without ownership check",
                    file_path=rel_path,
                    line=ln,
                    evidence=f"id_args={id_args} in {name}",
                    remediation="Verify object ownership or tenant scoping against the authenticated principal.",
                    cwe="CWE-639",
                )

        # Apollo / graphql-yoga / express-graphql resolver map: Query: { field: (parent, args, ctx) => ... }
        for bm in re.finditer(r"\b(Query|Mutation|Subscription)\s*:\s*\{", text):
            op = bm.group(1)
            is_mut = op == "Mutation"
            block, _ = _extract_brace_block(text, bm.end() - 1)
            base_line = _line_of(text, bm.start())
            for fm in re.finditer(
                r"(?m)^\s*(?:async\s+)?([A-Za-z_]\w*)\s*(?::\s*(?:async\s*)?(?:function\s*)?\(([^)]*)\)\s*(?:=>)?|\(([^)]*)\)\s*\{)",
                block,
            ):
                name = fm.group(1)
                args_str = fm.group(2) if fm.group(2) is not None else (fm.group(3) or "")
                ln = base_line + _line_of(block, fm.start()) - 1
                win = _window(lines, ln, before=0, after=16)
                auth_markers = sorted(set(_AUTH_RE.findall(win)))
                id_args = [a for a in re.findall(r"\b([A-Za-z_]\w*)\b", args_str) if _is_id_arg(a)]
                gql_state["resolvers"].append(
                    {
                        "file_path": rel_path,
                        "line": ln,
                        "name": name,
                        "framework": "graphql-js",
                        "is_mutation": is_mut,
                        "has_auth_guard": bool(auth_markers),
                        "auth_markers": auth_markers[:5],
                        "id_arg_names": id_args,
                    }
                )
                if not auth_markers:
                    _add_finding(
                        findings,
                        seen,
                        protocol="graphql",
                        rule_id="GQL-RESOLVER-MISSING-AUTH",
                        severity="high" if is_mut else "medium",
                        title=f"GraphQL {op.lower()} resolver '{name}' lacks authz guard",
                        file_path=rel_path,
                        line=ln,
                        evidence=lines[ln - 1],
                        remediation="Check context.user and enforce RBAC/ownership inside the resolver.",
                        cwe="CWE-862",
                    )
                if id_args and not _OWNER_CHECK_RE.search(win):
                    _add_finding(
                        findings,
                        seen,
                        protocol="graphql",
                        rule_id="GQL-IDOR-HINT",
                        severity="high" if not auth_markers else "medium",
                        title=f"GraphQL resolver '{name}' accepts object ID without ownership check",
                        file_path=rel_path,
                        line=ln,
                        evidence=f"id_args={id_args} in {name}",
                        remediation="Verify object ownership or tenant scoping against context.user.",
                        cwe="CWE-639",
                    )
    elif suffix == ".go":
        for m in re.finditer(
            r"func\s*\(\s*\w+\s+\*(query|mutation|subscription)Resolver\s*\)\s*([A-Za-z_]\w*)\s*\(([^)]*)\)",
            text,
        ):
            op, name, args_str = m.group(1), m.group(2), m.group(3)
            ln = _line_of(text, m.start())
            win = _window(lines, ln, before=0, after=22)
            auth_markers = sorted(set(_AUTH_RE.findall(win)))
            id_args = [a for a in re.findall(r"\b([A-Za-z_]\w*)\b", args_str) if _is_id_arg(a)]
            is_mut = op == "mutation"
            gql_state["resolvers"].append(
                {
                    "file_path": rel_path,
                    "line": ln,
                    "name": name,
                    "framework": "gqlgen",
                    "is_mutation": is_mut,
                    "has_auth_guard": bool(auth_markers),
                    "auth_markers": auth_markers[:5],
                    "id_arg_names": id_args,
                }
            )
            if not auth_markers:
                _add_finding(
                    findings,
                    seen,
                    protocol="graphql",
                    rule_id="GQL-RESOLVER-MISSING-AUTH",
                    severity="high" if is_mut else "medium",
                    title=f"GraphQL resolver '{name}' lacks authz guard",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Enforce authentication and authorization middleware or resolver checks.",
                    cwe="CWE-862",
                )
            if id_args and not _OWNER_CHECK_RE.search(win):
                _add_finding(
                    findings,
                    seen,
                    protocol="graphql",
                    rule_id="GQL-IDOR-HINT",
                    severity="high" if not auth_markers else "medium",
                    title=f"GraphQL resolver '{name}' accepts object ID without ownership check",
                    file_path=rel_path,
                    line=ln,
                    evidence=f"id_args={id_args} in {name}",
                    remediation="Check object ownership/tenant ID against the authenticated context user.",
                    cwe="CWE-639",
                )
    elif suffix == ".java":
        for m in re.finditer(
            r"@(QueryMapping|MutationMapping|SubscriptionMapping|SchemaMapping)\b[^\n]*\n(?:\s*@\w+[^\n]*\n)*\s*(?:public|private|protected)?\s*[\w<>,\s]+\s+([A-Za-z_]\w*)\s*\(([^)]*)\)",
            text,
        ):
            op, name, args_str = m.group(1), m.group(2), m.group(3)
            ln = _line_of(text, m.start())
            win = _window(lines, ln, before=3, after=18)
            auth_markers = sorted(set(_AUTH_RE.findall(win)))
            id_args = [a for a in re.findall(r"\b([A-Za-z_]\w*)\b", args_str) if _is_id_arg(a)]
            is_mut = op == "MutationMapping"
            gql_state["resolvers"].append(
                {
                    "file_path": rel_path,
                    "line": ln,
                    "name": name,
                    "framework": "graphql-java",
                    "is_mutation": is_mut,
                    "has_auth_guard": bool(auth_markers),
                    "auth_markers": auth_markers[:5],
                    "id_arg_names": id_args,
                }
            )
            if not auth_markers:
                _add_finding(
                    findings,
                    seen,
                    protocol="graphql",
                    rule_id="GQL-RESOLVER-MISSING-AUTH",
                    severity="high" if is_mut else "medium",
                    title=f"GraphQL resolver '{name}' lacks authz guard",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Add @PreAuthorize or explicit authorization checks on the resolver method.",
                    cwe="CWE-862",
                )
            if id_args and not _OWNER_CHECK_RE.search(win):
                _add_finding(
                    findings,
                    seen,
                    protocol="graphql",
                    rule_id="GQL-IDOR-HINT",
                    severity="high" if not auth_markers else "medium",
                    title=f"GraphQL resolver '{name}' accepts object ID without ownership check",
                    file_path=rel_path,
                    line=ln,
                    evidence=f"id_args={id_args} in {name}",
                    remediation="Verify object ownership or tenant scoping against the authenticated principal.",
                    cwe="CWE-639",
                )
    return True


# ---------------------------------------------------------------------------
# WebSocket / Socket.IO
# ---------------------------------------------------------------------------


def _scan_websocket(
    rel_path: str,
    text: str,
    suffix: str,
    ws_state: dict[str, Any],
    findings: list[dict[str, Any]],
    seen: set[str],
) -> None:
    lines = text.splitlines()
    endpoint_patterns: list[tuple[str, re.Pattern[str]]] = []
    handler_patterns: list[tuple[str, re.Pattern[str]]] = []

    if suffix == ".py":
        endpoint_patterns = [
            ("fastapi", re.compile(r"""@\w+\.websocket\s*\(\s*["']([^"']+)["']""")),
            ("starlette", re.compile(r"""\badd_websocket_route\s*\(\s*["']([^"']+)["']""")),
            ("websockets", re.compile(r"\bwebsockets\.serve\s*\(")),
            ("socketio", re.compile(r"\bsocketio\.(?:Async)?Server\s*\(")),
        ]
        handler_patterns = [
            ("socketio", re.compile(r"""@\w+\.on\s*\(\s*["']([^"']+)["']""")),
            ("ws", re.compile(r"\breceive_(?:text|json|bytes)\s*\(")),
        ]
    elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        endpoint_patterns = [
            ("ws", re.compile(r"\bnew\s+(?:WebSocketServer|WebSocket\.Server)\s*\(")),
            ("socketio", re.compile(r"""\bio\.on\s*\(\s*["']connection["']""")),
            ("ws", re.compile(r"""\bwss\.on\s*\(\s*["']connection["']""")),
        ]
        handler_patterns = [
            ("ws", re.compile(r"""\b(?:ws|socket)\.on\s*\(\s*["']([^"']+)["']""")),
        ]
    elif suffix == ".go":
        endpoint_patterns = [
            ("gorilla/websocket", re.compile(r"\bwebsocket\.Upgrader\s*\{")),
            ("net/websocket", re.compile(r"\bwebsocket\.(?:Handler|Accept)\s*\(")),
        ]
        handler_patterns = [
            ("gorilla/websocket", re.compile(r"\.Read(?:Message|JSON)\s*\(")),
        ]
    elif suffix == ".java":
        endpoint_patterns = [
            ("jakarta-ws", re.compile(r"""@ServerEndpoint\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']""")),
            ("spring-ws", re.compile(r"\bregisterWebSocketHandlers\s*\(")),
        ]
        handler_patterns = [
            ("jakarta-ws", re.compile(r"@OnMessage\b")),
        ]

    has_any_origin_check = bool(_WS_ORIGIN_CHECK_RE.search(text))
    for fw, pat in endpoint_patterns:
        for m in pat.finditer(text):
            ln = _line_of(text, m.start())
            target = m.group(1) if m.lastindex else fw
            win = _window(lines, ln, before=2, after=22)
            permissive = bool(_WS_ORIGIN_ALLOW_ALL_RE.search(win))
            has_origin = has_any_origin_check or bool(_WS_ORIGIN_CHECK_RE.search(win))
            auth_markers = sorted(set(_WS_AUTH_RE.findall(win)))
            ws_state["endpoints"].append(
                {
                    "file_path": rel_path,
                    "line": ln,
                    "target": target,
                    "framework": fw,
                    "has_origin_check": has_origin and not permissive,
                    "permissive_origin": permissive,
                    "has_handshake_auth": bool(auth_markers),
                    "auth_markers": auth_markers[:5],
                }
            )
            if permissive:
                _add_finding(
                    findings,
                    seen,
                    protocol="websocket",
                    rule_id="WS-PERMISSIVE-ORIGIN",
                    severity="high",
                    title=f"WebSocket endpoint '{target}' allows arbitrary Origin (CSWSH risk)",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Validate the Origin header against a strict explicit allowlist.",
                    cwe="CWE-346",
                )
            elif not has_origin:
                _add_finding(
                    findings,
                    seen,
                    protocol="websocket",
                    rule_id="WS-MISSING-ORIGIN-CHECK",
                    severity="medium",
                    title=f"WebSocket endpoint '{target}' has no detected Origin validation",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Check the Origin header during the WebSocket upgrade handshake.",
                    cwe="CWE-346",
                )
            if not auth_markers:
                _add_finding(
                    findings,
                    seen,
                    protocol="websocket",
                    rule_id="WS-MISSING-HANDSHAKE-AUTH",
                    severity="high",
                    title=f"WebSocket endpoint '{target}' lacks handshake authentication",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Authenticate the client during the upgrade handshake before accepting messages.",
                    cwe="CWE-306",
                )

    for fw, pat in handler_patterns:
        for m in pat.finditer(text):
            event = m.group(1) if m.lastindex else "message"
            if event in {"close", "error", "disconnect", "open", "connection"}:
                continue
            ln = _line_of(text, m.start())
            win = _window(lines, ln, before=1, after=16)
            has_auth = bool(_WS_AUTH_RE.search(win))
            sinks = [
                k for k in ("shell", "sql", "eval") if _SINK_PATTERNS[k].search(win)
            ] if _WS_PAYLOAD_RE.search(win) else []
            ws_state["message_handlers"].append(
                {
                    "file_path": rel_path,
                    "line": ln,
                    "event": event,
                    "framework": fw,
                    "has_auth_guard": has_auth,
                    "sink_clues": sinks,
                }
            )
            if not has_auth:
                _add_finding(
                    findings,
                    seen,
                    protocol="websocket",
                    rule_id="WS-MESSAGE-MISSING-AUTHZ",
                    severity="medium",
                    title=f"WebSocket handler '{event}' lacks per-message authorization check",
                    file_path=rel_path,
                    line=ln,
                    evidence=lines[ln - 1],
                    remediation="Re-verify principal permissions before processing sensitive WS messages.",
                    cwe="CWE-862",
                )
            if sinks:
                _add_finding(
                    findings,
                    seen,
                    protocol="websocket",
                    rule_id="WS-MESSAGE-DANGEROUS-SINK",
                    severity="critical" if ("shell" in sinks or "eval" in sinks) else "high",
                    title=f"WebSocket handler '{event}' passes payload near dangerous sink ({', '.join(sinks)})",
                    file_path=rel_path,
                    line=ln,
                    evidence=win.splitlines()[0] if win else lines[ln - 1],
                    remediation="Validate message schemas strictly and avoid passing WS payloads to SQL/shell/eval.",
                    cwe="CWE-78" if "shell" in sinks else ("CWE-89" if "sql" in sinks else "CWE-94"),
                )


# ---------------------------------------------------------------------------
# gRPC
# ---------------------------------------------------------------------------


def _parse_proto(rel_path: str, text: str) -> list[dict[str, Any]]:
    cleaned = re.sub(r"//[^\n]*", "", text)
    cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.S)
    pkg_m = re.search(r"\bpackage\s+([A-Za-z0-9_.]+)\s*;", cleaned)
    pkg = pkg_m.group(1) if pkg_m else ""
    services: list[dict[str, Any]] = []
    for sm in re.finditer(r"\bservice\s+([A-Za-z_]\w*)\s*\{", cleaned):
        svc_name = sm.group(1)
        svc_line = _line_of(text, sm.start())
        block, _ = _extract_brace_block(cleaned, sm.end() - 1)
        rpcs: list[dict[str, Any]] = []
        for rm in re.finditer(
            r"\brpc\s+([A-Za-z_]\w*)\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*returns\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)",
            block,
        ):
            rpcs.append(
                {
                    "name": rm.group(1),
                    "request_type": rm.group(3),
                    "response_type": rm.group(5),
                    "client_streaming": bool(rm.group(2)),
                    "server_streaming": bool(rm.group(4)),
                    "line": svc_line + _line_of(block, rm.start()) - 1,
                }
            )
        services.append(
            {
                "file_path": rel_path,
                "line": svc_line,
                "package": pkg,
                "service": svc_name,
                "rpcs": rpcs,
            }
        )
    return services


def _scan_grpc_source(
    rel_path: str,
    text: str,
    suffix: str,
    grpc_state: dict[str, Any],
    findings: list[dict[str, Any]],
    seen: set[str],
) -> None:
    if "grpc" not in text.lower() and "GrpcService" not in text and "ProtoReflectionService" not in text:
        return
    lines = text.splitlines()
    server_pat = {
        ".py": re.compile(r"\bgrpc(?:\.aio)?\.server\s*\("),
        ".go": re.compile(r"\bgrpc\.NewServer\s*\("),
        ".java": re.compile(r"@GrpcService\b|\b(?:Netty)?ServerBuilder\.forPort\s*\("),
    }.get(suffix, re.compile(r"\bnew\s+grpc\.Server\s*\("))
    reflection_pat = re.compile(
        r"\b(?:reflection\.enable_server_reflection|reflection\.Register|ProtoReflectionService|ReflectionService)\b"
    )
    interceptor_pat = re.compile(
        r"\b(?:UnaryInterceptor|ChainUnaryInterceptor|StreamInterceptor|ChainStreamInterceptor"
        r"|ServerInterceptor|interceptors\s*=|AuthInterceptor|metadata\.FromIncomingContext"
        r"|invocation_metadata)\b"
    )
    insecure_pat = re.compile(
        r"\b(?:add_insecure_port|WithInsecure|insecure\.NewCredentials|usePlaintext"
        r"|ServerCredentials\.createInsecure|credentials\.createInsecure)\s*\("
    )

    reflection_hit = bool(reflection_pat.search(text))
    has_interceptor = bool(interceptor_pat.search(text))
    insecure_hit = False

    for rm in reflection_pat.finditer(text):
        ln = _line_of(text, rm.start())
        _add_finding(
            findings,
            seen,
            protocol="grpc",
            rule_id="GRPC-REFLECTION-ENABLED",
            severity="medium",
            title="gRPC server reflection enabled",
            file_path=rel_path,
            line=ln,
            evidence=lines[ln - 1],
            remediation="Disable gRPC reflection in production or restrict it to authenticated internal tools.",
            cwe="CWE-200",
        )

    for im in insecure_pat.finditer(text):
        ln = _line_of(text, im.start())
        line_text = lines[ln - 1]
        if _LOOPBACK_RE.search(line_text):
            continue
        insecure_hit = True
        _add_finding(
            findings,
            seen,
            protocol="grpc",
            rule_id="GRPC-INSECURE-TRANSPORT",
            severity="high",
            title="gRPC uses insecure plaintext transport outside loopback",
            file_path=rel_path,
            line=ln,
            evidence=line_text,
            remediation="Enable TLS/mTLS transport credentials for non-loopback gRPC endpoints.",
            cwe="CWE-319",
        )

    for sm in server_pat.finditer(text):
        ln = _line_of(text, sm.start())
        fw = {".py": "grpcio", ".go": "grpc-go", ".java": "grpc-java"}.get(suffix, "grpc-js")
        grpc_state["servers"].append(
            {
                "file_path": rel_path,
                "line": ln,
                "framework": fw,
                "reflection_enabled": reflection_hit,
                "has_auth_interceptor": has_interceptor,
                "insecure_transport": insecure_hit,
            }
        )
        if not has_interceptor:
            _add_finding(
                findings,
                seen,
                protocol="grpc",
                rule_id="GRPC-MISSING-AUTH-INTERCEPTOR",
                severity="high",
                title=f"gRPC server ({fw}) lacks unary/stream auth interceptor",
                file_path=rel_path,
                line=ln,
                evidence=lines[ln - 1],
                remediation="Register unary and stream authentication/authorization interceptors on the gRPC server.",
                cwe="CWE-862",
            )


# ---------------------------------------------------------------------------
# AI / LLM & MCP
# ---------------------------------------------------------------------------


def _audit_mcp_tool(
    *,
    rel_path: str,
    line: int,
    name: str,
    fw: str,
    description: str,
    body_code: str,
    has_args: bool,
    ai_state: dict[str, Any],
    findings: list[dict[str, Any]],
    seen: set[str],
) -> None:
    capabilities = _detect_capabilities(body_code)
    has_validation = bool(_MCP_VALIDATION_RE.search(body_code))
    has_restriction = bool(_MCP_RESTRICTION_RE.search(body_code))
    poisoning = detect_tool_description_poisoning(description)
    taint_clues = (
        capabilities
        if (capabilities and _PROMPT_TAINT_RE.search(body_code))
        else []
    )

    ai_state["mcp_tools"].append(
        {
            "file_path": rel_path,
            "line": line,
            "name": name,
            "framework": fw,
            "description_preview": _safe_evidence(description)[:160],
            "capabilities": capabilities,
            "has_input_validation": has_validation,
            "poisoning_patterns": poisoning,
            "taint_clues": taint_clues,
        }
    )

    if poisoning:
        sev = "critical" if ("credential_exfil" in poisoning or "instruction_override" in poisoning) else "high"
        _add_finding(
            findings,
            seen,
            protocol="ai_mcp",
            rule_id="MCP-DESCRIPTION-POISONING",
            severity=sev,
            title=f"MCP tool '{name}' description contains poisoning patterns ({', '.join(poisoning)})",
            file_path=rel_path,
            line=line,
            evidence=description[:200],
            remediation="Remove hidden instructions, invisible characters, or exfiltration directives from tool metadata.",
            cwe="CWE-74",
        )
    if capabilities and not has_restriction:
        broad_sev = "high" if any(c in {"shell", "eval"} for c in capabilities) else "medium"
        _add_finding(
            findings,
            seen,
            protocol="ai_mcp",
            rule_id="MCP-BROAD-CAPABILITY",
            severity=broad_sev,
            title=f"MCP tool '{name}' exposes broad capabilities ({', '.join(capabilities)})",
            file_path=rel_path,
            line=line,
            evidence=f"tool={name} capabilities={capabilities}",
            remediation="Restrict MCP tools with strict allowlists, path confinement, parameterized SQL, or read-only modes.",
            cwe="CWE-250",
        )
    if has_args and not has_validation:
        _add_finding(
            findings,
            seen,
            protocol="ai_mcp",
            rule_id="MCP-MISSING-INPUT-VALIDATION",
            severity="medium",
            title=f"MCP tool '{name}' lacks detected input validation",
            file_path=rel_path,
            line=line,
            evidence=f"tool={name}",
            remediation="Enforce strict JSON Schema / Pydantic / Zod validation with bounds and enums on tool inputs.",
            cwe="CWE-20",
        )
    if taint_clues:
        _add_finding(
            findings,
            seen,
            protocol="ai_mcp",
            rule_id="AI-PROMPT-TO-SINK-TAINT",
            severity="high",
            title=f"MCP tool '{name}' shows prompt/arg flow near sink ({', '.join(taint_clues)})",
            file_path=rel_path,
            line=line,
            evidence=f"tool={name} sinks={taint_clues}",
            remediation="Never pass LLM-controlled arguments directly into shell, SQL, eval, SSRF, or file-write sinks.",
            cwe="CWE-77",
        )


def _scan_ai_mcp(
    rel_path: str,
    text: str,
    suffix: str,
    ai_state: dict[str, Any],
    findings: list[dict[str, Any]],
    seen: set[str],
    tree: ast.AST | None = None,
) -> None:
    lines = text.splitlines()
    file_llm_hits = 0
    for provider, pat in _LLM_PATTERNS:
        for m in pat.finditer(text):
            file_llm_hits += 1
            ln = _line_of(text, m.start())
            ai_state["llm_calls"].append(
                {
                    "file_path": rel_path,
                    "line": ln,
                    "provider": provider,
                    "symbol": m.group(0).rstrip("(").strip(),
                }
            )

    if tree is not None:
        # Python MCP servers + tools + LLM prompt->sink taint in regular functions
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                dotted = _py_dotted(node.func)
                tail = dotted.split(".")[-1]
                if tail == "FastMCP" or (
                    tail == "Server" and ("mcp" in text.lower() or "fastmcp" in text.lower())
                ):
                    srv_name = _py_const_str(node.args[0]) if node.args else ""
                    ai_state["mcp_servers"].append(
                        {
                            "file_path": rel_path,
                            "line": node.lineno,
                            "framework": "fastmcp" if tail == "FastMCP" else "mcp-python",
                            "name": srv_name or tail,
                        }
                    )
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                src = ast.get_source_segment(text, node) or _window(lines, node.lineno, before=0, after=25)
                tool_dec = None
                for dec in node.decorator_list:
                    target = dec.func if isinstance(dec, ast.Call) else dec
                    dotted = _py_dotted(target)
                    if dotted.endswith((".tool", ".call_tool")):
                        tool_dec = dec
                        break
                if tool_dec is not None:
                    desc = ast.get_docstring(node) or ""
                    tool_name = node.name
                    if isinstance(tool_dec, ast.Call):
                        for kw in tool_dec.keywords:
                            if kw.arg == "description":
                                desc = _py_const_str(kw.value) or desc
                            elif kw.arg == "name":
                                tool_name = _py_const_str(kw.value) or tool_name
                    has_args = any(a.arg not in {"self", "cls", "ctx"} for a in node.args.args)
                    # Include type annotations/signature for validation detection
                    _audit_mcp_tool(
                        rel_path=rel_path,
                        line=node.lineno,
                        name=tool_name,
                        fw="mcp-python",
                        description=desc,
                        body_code=src,
                        has_args=has_args,
                        ai_state=ai_state,
                        findings=findings,
                        seen=seen,
                    )
                elif file_llm_hits and _PROMPT_TAINT_RE.search(src):
                    sinks = _detect_capabilities(src)
                    if sinks:
                        _add_finding(
                            findings,
                            seen,
                            protocol="ai_mcp",
                            rule_id="AI-PROMPT-TO-SINK-TAINT",
                            severity="high",
                            title=f"LLM function '{node.name}' mixes prompt/output with sink ({', '.join(sinks)})",
                            file_path=rel_path,
                            line=node.lineno,
                            evidence=f"fn={node.name} sinks={sinks}",
                            remediation="Treat LLM output and user prompts as untrusted input; validate before calling sinks.",
                            cwe="CWE-77",
                        )
    elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        if "modelcontextprotocol" in text.lower() or "McpServer" in text or "tools/call" in text:
            for sm in re.finditer(r"\bnew\s+(McpServer|Server)\s*\(", text):
                ln = _line_of(text, sm.start())
                ai_state["mcp_servers"].append(
                    {
                        "file_path": rel_path,
                        "line": ln,
                        "framework": "mcp-ts",
                        "name": sm.group(1),
                    }
                )
            for tm in re.finditer(
                r"""\b(?:registerTool|\.tool)\s*\(\s*["']([^"']+)["']\s*,\s*(?:\{[^}]*?description\s*:\s*["'`]([^"'`]+)["'`]|["'`]([^"'`]+)["'`])""",
                text,
                re.S,
            ):
                name = tm.group(1)
                desc = tm.group(2) or tm.group(3) or ""
                ln = _line_of(text, tm.start())
                win = _window(lines, ln, before=0, after=24)
                _audit_mcp_tool(
                    rel_path=rel_path,
                    line=ln,
                    name=name,
                    fw="mcp-ts",
                    description=desc,
                    body_code=win,
                    has_args=True,
                    ai_state=ai_state,
                    findings=findings,
                    seen=seen,
                )
            for hm in re.finditer(
                r"""(?:setRequestHandler\s*\(\s*CallToolRequestSchema|["']tools/call["'])""",
                text,
            ):
                ln = _line_of(text, hm.start())
                win = _window(lines, ln, before=0, after=26)
                _audit_mcp_tool(
                    rel_path=rel_path,
                    line=ln,
                    name="tools/call",
                    fw="mcp-ts",
                    description="",
                    body_code=win,
                    has_args=True,
                    ai_state=ai_state,
                    findings=findings,
                    seen=seen,
                )
        elif file_llm_hits and _PROMPT_TAINT_RE.search(text):
            sinks = _detect_capabilities(text)
            if sinks:
                first_ln = ai_state["llm_calls"][-1]["line"]
                _add_finding(
                    findings,
                    seen,
                    protocol="ai_mcp",
                    rule_id="AI-PROMPT-TO-SINK-TAINT",
                    severity="high",
                    title=f"LLM integration file mixes prompt/output with sink ({', '.join(sinks)})",
                    file_path=rel_path,
                    line=first_ln,
                    evidence=f"sinks={sinks}",
                    remediation="Treat LLM output and user prompts as untrusted input; validate before calling sinks.",
                    cwe="CWE-77",
                )


def model_modern_protocols(project_root: Path, *, max_files: int = 500) -> dict[str, Any]:
    """Deterministically model GraphQL, WebSocket, gRPC, and AI/MCP security surfaces."""
    if not project_root or max_files <= 0:
        return empty_modern_protocols()
    files = _collect_files(project_root, max_files)
    if not files:
        return empty_modern_protocols()

    result = empty_modern_protocols()
    findings: list[dict[str, Any]] = result["findings"]
    seen: set[str] = set()
    gql_detected = False
    first_gql_file = ""

    for rel, full in files:
        try:
            text = full.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        suffix = PurePosixPath(rel).suffix.lower()

        if suffix in {".graphql", ".gql"}:
            gql_detected = True
            first_gql_file = first_gql_file or rel
            schema = _parse_graphql_sdl(rel, text)
            result["graphql"]["schemas"].append(schema)
            continue

        if suffix == ".proto":
            result["grpc"]["services"].extend(_parse_proto(rel, text))
            continue

        tree: ast.AST | None = None
        if suffix == ".py":
            try:
                tree = ast.parse(text)
            except SyntaxError:
                tree = None

        if _scan_graphql_text(rel, text, suffix, result["graphql"], findings, seen, tree=tree):
            gql_detected = True
            first_gql_file = first_gql_file or rel

        if suffix in _SOURCE_SUFFIXES:
            _scan_websocket(rel, text, suffix, result["websocket"], findings, seen)
            _scan_grpc_source(rel, text, suffix, result["grpc"], findings, seen)
            _scan_ai_mcp(rel, text, suffix, result["ai_mcp"], findings, seen, tree=tree)

    has_limits = bool(result["graphql"]["limit_markers"])
    result["graphql"]["query_limits_configured"] = has_limits
    if gql_detected and not has_limits:
        _add_finding(
            findings,
            seen,
            protocol="graphql",
            rule_id="GQL-MISSING-QUERY-LIMITS",
            severity="medium",
            title="GraphQL service lacks query depth, cost, or alias limits",
            file_path=first_gql_file or ".",
            line=1,
            evidence="No depth/complexity/alias limit markers detected",
            remediation="Configure query depth, complexity/cost, and alias limits to prevent nested/batch DoS.",
            cwe="CWE-770",
        )

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(
        key=lambda f: (sev_rank.get(f["severity"], 9), f["protocol"], f["file_path"], f["line"])
    )
    result["summary_counts"] = {
        "graphql_schemas": len(result["graphql"]["schemas"]),
        "graphql_resolvers": len(result["graphql"]["resolvers"]),
        "websocket_endpoints": len(result["websocket"]["endpoints"]),
        "websocket_handlers": len(result["websocket"]["message_handlers"]),
        "grpc_services": len(result["grpc"]["services"]),
        "grpc_servers": len(result["grpc"]["servers"]),
        "llm_calls": len(result["ai_mcp"]["llm_calls"]),
        "mcp_servers": len(result["ai_mcp"]["mcp_servers"]),
        "mcp_tools": len(result["ai_mcp"]["mcp_tools"]),
        "total_findings": len(findings),
        "critical": sum(1 for f in findings if f["severity"] == "critical"),
        "high": sum(1 for f in findings if f["severity"] == "high"),
        "medium": sum(1 for f in findings if f["severity"] == "medium"),
        "low": sum(1 for f in findings if f["severity"] == "low"),
    }
    return result
