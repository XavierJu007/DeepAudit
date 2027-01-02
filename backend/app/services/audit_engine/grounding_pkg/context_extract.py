"""Cross-file context models and regex extractors for symbols, imports, defenses, and entrypoints."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..ast_context import AstEnrichment
from .common import _CONTROL_KEYWORDS, _is_comment_line

_ENTRYPOINT_LINE_RE = re.compile(
    r"""
    (?:@\s*(?:[\w.]+\.)?(?:route|get|post|put|patch|delete|head|options|websocket|api_route)\s*\()
    | (?:@\s*(?:RestController|Controller|RequestMapping|GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|api_view)\b)
    | (?:\b(?:app|router|server|api|bp|\w+_bp|\w+_router)\s*\.\s*(?:get|post|put|patch|delete|head|options|all|use|route|GET|POST|PUT|PATCH|DELETE|Any|Handle|HandleFunc|add_url_rule|add_api_route)\s*\()
    | (?:\bhttp\.Handle(?:Func)?\s*\()
    | (?:\bRoute::(?:get|post|put|patch|delete|any|match)\s*\()
    | (?:\[\s*(?:Http(?:Get|Post|Put|Delete|Patch)|Route)\b)
    | (?:\bMap(?:Get|Post|Put|Delete|Patch)\s*\()
    | (?:\b(?:re_)?path\s*\(\s*['"])
    | (?:\bif\s+__name__\s*==\s*['"]__main__['"])
    | (?:@\s*click\.(?:command|group)\b)
    | (?:\bargparse\.ArgumentParser\b)
    | (?:\bcobra\.Command\b)
    | (?:\bpublic\s+static\s+void\s+main\s*\()
    """,
    re.X,
)
_NEXT_ROUTE_FILE_RE = re.compile(
    r"(?:^|/)(?:app/(?:.*/)?route\.[cm]?[jt]sx?$|pages/api/.*\.[cm]?[jt]sx?$)"
)
_ENTRYPOINT_PATH_RE = re.compile(
    r"(?:^|/)(?:routes?|controllers?|handlers?|views?|endpoints?|api)(?:/|$)|(?:^|/)urls\.py$|(?:^|/)config/routes\.rb$|(?:^|/)index\.php$",
    re.I,
)
_DEFENSE_MODULE_PATH_RE = re.compile(
    r"(?:^|[/_.-])(auth|authz|security|middleware|guard|guards|perm|permissions|rbac|acl|sanitiz\w*|validat\w*|csrf|cors|escape|crypto|db|database)(?:[/_.-]|$)",
    re.I,
)
_DEFENSE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "auth",
        re.compile(
            r"\b(?:login_required|requires_auth|require_auth|get_current_user|verify_token|"
            r"jwt\.(?:decode|verify)|passport\.authenticate|authMiddleware|AuthMiddleware|"
            r"check_permission|has_role|is_authenticated|getServerSession|authenticate_user|"
            r"ShiroFilterFactoryBean|filterChainDefinitionMap|SecurityFilterChain|"
            r"authorizeHttpRequests|authorizeRequests)\b"
            r"|@\s*(?:PreAuthorize|Secured|RolesAllowed|login_required|permission_required|"
            r"RequiresPermissions|RequiresRoles|RequiresAuthentication|RequiresUser)\b"
            r"|\[\s*Authorize\b"
            r"|before_action\s+:authenticate",
            re.I,
        ),
    ),
    (
        "csrf_cors",
        re.compile(
            r"\b(?:CSRFProtect|csurf|csrf_token|csrf_protect|CORSMiddleware|EnableCors|"
            r"helmet\s*\(|cors\s*\()\b",
            re.I,
        ),
    ),
    (
        "validation",
        re.compile(
            r"\b(?:BaseModel|pydantic|marshmallow|express-validator|class-validator|"
            r"z\.object|Joi\.object|yup\.object|Schema\s*\(|validate_\w+\s*\(|UUID\s*\()\b"
            r"|@\s*(?:Valid|Validated|field_validator|validator)\b",
            re.I,
        ),
    ),
    (
        "sanitization",
        re.compile(
            r"\b(?:html\.escape|DOMPurify\.sanitize|bleach\.clean|markupsafe\.escape|"
            r"encodeURIComponent|shlex\.quote|escapeshellarg|strip_tags|secure_filename|"
            r"safe_join|validator\.escape|os\.path\.realpath|os\.path\.commonpath|"
            r"is_relative_to|path\.basename|sanitize_\w+)\b",
            re.I,
        ),
    ),
    (
        "parameterized_db",
        re.compile(
            r"\b(?:PreparedStatement|bindParam|bindValue|bindparams|parameterized)\b"
            r"|\.(?:execute|query)\s*\([^)]*(?:,\s*[\[\(\{]|\$\d+|%s|\?)"
            r"|\bprepare\s*\([^)]*(?:\$\d+|\?|:\w+)"
            r"|#\{\s*\w+\s*\}",
            re.I,
        ),
    ),
    (
        "rate_limit",
        re.compile(r"\b(?:RateLimit\w*|express-rate-limit|slowapi|throttle|limiter)\b", re.I),
    ),
)

_PY_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(|^\s*class\s+([A-Za-z_]\w*)\b")
_JS_DEF_RE = re.compile(
    r"^\s*(?:export\s+(?:default\s+)?)?(?:(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(|"
    r"(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)\b|"
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>))"
)
_JS_METHOD_RE = re.compile(
    r"^\s*(?:public|private|protected|static|async|readonly|\s)*([A-Za-z_$][\w$]*)\s*\([^;]*\)\s*(?::\s*[\w<>\[\]|&? ]+)?\{"
)
_JVM_CS_DEF_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|async|virtual|override|internal|sealed)\s+)*"
    r"(?:class|interface|record|enum|struct)\s+([A-Za-z_]\w*)\b"
    r"|^\s*(?:(?:public|private|protected|static|final|abstract|synchronized|async|virtual|override|internal)\s+)+"
    r"[\w<>\[\],.? ]+\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:throws\s+[\w,\s]+)?\{?"
)
_GO_DEF_RE = re.compile(
    r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(|^\s*type\s+([A-Za-z_]\w*)\s+(?:struct|interface)\b"
)
_PHP_DEF_RE = re.compile(
    r"^\s*(?:(?:public|private|protected|static|abstract|final)\s+)*function\s+&?\s*([A-Za-z_]\w*)\s*\("
    r"|^\s*(?:(?:abstract|final)\s+)?(?:class|interface|trait)\s+([A-Za-z_]\w*)\b"
)
_RB_DEF_RE = re.compile(
    r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[?!]?)|^\s*(?:class|module)\s+([A-Za-z_]\w*)\b"
)
_C_DEF_RE = re.compile(
    r"^\s*(?:class|struct)\s+([A-Za-z_]\w*)\b"
    r"|^\s*(?:[\w:*&<>]+\s+)+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{"
)

_PY_IMPORT_RE = re.compile(r"^\s*(?:from\s+([.\w]+)\s+import\s+|import\s+([\w.,\s]+))")
_JS_IMPORT_RE = re.compile(r"""(?:from\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\))""")
_GO_IMPORT_RE = re.compile(r"""^\s*(?:\w+\s+)?"([^"]+)"\s*$""")
_PHP_IMPORT_RE = re.compile(
    r"""(?:require(?:_once)?|include(?:_once)?)\s*\(?\s*['"]([^'"]+)['"]|^\s*use\s+([\\\w]+);"""
)
_JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([\w.]+);")
_RB_IMPORT_RE = re.compile(r"""^\s*require(?:_relative)?\s*\(?\s*['"]([^'"]+)['"]""")
_C_IMPORT_RE = re.compile(r'^\s*#\s*include\s*"([^"]+)"')


@dataclass
class CallerRef:
    file_path: str
    line: int
    snippet: str
    is_entrypoint: bool
    is_test: bool


@dataclass
class DefenseRef:
    file_path: str
    line: int
    kind: str
    snippet: str


@dataclass
class CrossFileContext:
    file_path: str
    defined_symbols: list[str] = field(default_factory=list)
    callers: list[CallerRef] = field(default_factory=list)
    defenses: list[DefenseRef] = field(default_factory=list)
    is_test_or_dead_file: bool = False
    has_external_entrypoint_caller: bool = False
    counter_evidence: list[str] = field(default_factory=list)
    sink_safety: list[str] = field(default_factory=list)
    ast_summary_lines: list[str] = field(default_factory=list)
    ast_enrichment: AstEnrichment | None = None

    def to_prompt_block(self, max_chars: int = 3500) -> str:
        if max_chars <= 0:
            return ""
        sections: list[str] = [f"### Cross-file context for `{self.file_path}`"]
        if self.is_test_or_dead_file:
            sections.append(
                "- File classification: TEST / FIXTURE / MOCK / EXAMPLE (likely non-production)"
            )
        sections.append(
            f"- External entrypoint caller found: {'yes' if self.has_external_entrypoint_caller else 'no'}"
        )
        if self.defined_symbols:
            sections.append(f"- Defined symbols: {', '.join(self.defined_symbols[:20])}")
        if self.callers:
            sections.append("- Cross-file callers:")
            for ref in self.callers:
                tags = []
                if ref.is_entrypoint:
                    tags.append("entrypoint")
                if ref.is_test:
                    tags.append("test")
                if not tags:
                    tags.append("internal")
                snippet = ref.snippet.strip()[:160]
                sections.append(f"  - `{ref.file_path}:{ref.line}` [{','.join(tags)}] `{snippet}`")
        else:
            sections.append("- Cross-file callers: none found in repository index")
        if self.defenses:
            sections.append("- Security defenses observed:")
            for d in self.defenses:
                snippet = d.snippet.strip()[:160]
                sections.append(f"  - `{d.file_path}:{d.line}` [{d.kind}] `{snippet}`")
        else:
            sections.append("- Security defenses observed: none detected")
        if self.ast_summary_lines:
            sections.append("- AST cross-file summary:")
            for line in self.ast_summary_lines:
                sections.append(f"  - {line}")
        text = "\n".join(sections)
        if len(text) <= max_chars:
            return text
        if max_chars <= 3:
            return text[:max_chars]
        return text[: max_chars - 3].rstrip() + "..."


@dataclass
class _IndexedFile:
    rel_path: str
    suffix: str
    lines: list[str]
    symbols: list[str]
    symbol_lines: set[int]
    imports: list[str]
    defenses: list[DefenseRef]
    is_test: bool
    has_entrypoint_marker: bool


def _extract_symbols(lines: list[str], suffix: str) -> tuple[list[str], set[int]]:
    found: list[str] = []
    seen: set[str] = set()
    def_lines: set[int] = set()
    patterns: list[re.Pattern[str]]
    if suffix == ".py":
        patterns = [_PY_DEF_RE]
    elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
        patterns = [_JS_DEF_RE, _JS_METHOD_RE]
    elif suffix in {".java", ".cs"}:
        patterns = [_JVM_CS_DEF_RE]
    elif suffix == ".go":
        patterns = [_GO_DEF_RE]
    elif suffix == ".php":
        patterns = [_PHP_DEF_RE]
    elif suffix == ".rb":
        patterns = [_RB_DEF_RE]
    else:
        patterns = [_C_DEF_RE]

    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line, suffix):
            continue
        for pattern in patterns:
            match = pattern.match(line)
            if not match:
                continue
            name = next((g for g in match.groups() if g), None)
            if not name or name.lower() in _CONTROL_KEYWORDS:
                continue
            def_lines.add(idx)
            if name not in seen:
                seen.add(name)
                found.append(name)
            break
    return found, def_lines


def _extract_imports(lines: list[str], suffix: str) -> list[str]:
    imports: list[str] = []
    in_go_import_block = False
    for line in lines:
        stripped = line.strip()
        if not stripped or _is_comment_line(line, suffix):
            continue
        if suffix == ".py":
            if match := _PY_IMPORT_RE.match(line):
                if match.group(1):
                    imports.append(match.group(1))
                elif match.group(2):
                    for part in match.group(2).split(","):
                        mod = part.strip().split(" as ")[0].strip()
                        if mod:
                            imports.append(mod)
        elif suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
            for match in _JS_IMPORT_RE.finditer(line):
                target = match.group(1) or match.group(2)
                if target:
                    imports.append(target)
        elif suffix == ".go":
            if stripped.startswith("import ("):
                in_go_import_block = True
                continue
            if in_go_import_block:
                if stripped.startswith(")"):
                    in_go_import_block = False
                elif match := _GO_IMPORT_RE.match(line):
                    imports.append(match.group(1))
            elif stripped.startswith("import "):
                if match := _GO_IMPORT_RE.match(stripped[len("import ") :]):
                    imports.append(match.group(1))
        elif suffix == ".php":
            for match in _PHP_IMPORT_RE.finditer(line):
                target = match.group(1) or match.group(2)
                if target:
                    imports.append(target)
        elif suffix == ".java":
            if match := _JAVA_IMPORT_RE.match(line):
                imports.append(match.group(1))
        elif suffix == ".rb":
            if match := _RB_IMPORT_RE.match(line):
                imports.append(match.group(1))
        elif suffix in {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"}:
            if match := _C_IMPORT_RE.match(line):
                imports.append(match.group(1))
    return imports


def _extract_defenses(rel_path: str, lines: list[str], suffix: str) -> list[DefenseRef]:
    refs: list[DefenseRef] = []
    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line, suffix):
            continue
        for kind, pattern in _DEFENSE_PATTERNS:
            if pattern.search(line):
                refs.append(DefenseRef(rel_path, idx, kind, line.strip()[:200]))
                break
    return refs


def _line_is_entrypoint(indexed: _IndexedFile, line_no: int) -> bool:
    if _NEXT_ROUTE_FILE_RE.search(indexed.rel_path):
        return True
    idx = line_no - 1
    if 0 <= idx < len(indexed.lines) and _ENTRYPOINT_LINE_RE.search(indexed.lines[idx]):
        return True
    # Scan up to 25 lines upward for an enclosing route decorator / handler registration.
    lo = max(0, idx - 25)
    indent = (
        len(indexed.lines[idx]) - len(indexed.lines[idx].lstrip())
        if 0 <= idx < len(indexed.lines)
        else 0
    )
    for back in range(idx - 1, lo - 1, -1):
        text = indexed.lines[back]
        stripped = text.strip()
        if not stripped:
            continue
        if _ENTRYPOINT_LINE_RE.search(text):
            return True
        if indexed.suffix == ".py" and stripped.startswith(("def ", "async def ", "class ")):
            cur_indent = len(text) - len(text.lstrip())
            if cur_indent < indent or back == lo:
                # Check decorators immediately above this def.
                for dec_idx in range(back - 1, max(-1, back - 6), -1):
                    dec_line = indexed.lines[dec_idx].strip()
                    if not dec_line.startswith("@"):
                        break
                    if _ENTRYPOINT_LINE_RE.search(dec_line):
                        return True
                break
    return bool(indexed.has_entrypoint_marker and _ENTRYPOINT_PATH_RE.search(indexed.rel_path))
