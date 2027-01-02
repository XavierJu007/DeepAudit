"""Modern web framework RCE, auth bypass, XSS, SQLi, and misconfiguration rules."""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import (
    _FUNC_DECL_RE,
    _LANG_ALIASES,
    _blank_comments,
    _emit,
    _find_enclosing_window,
    _is_static_literal_expr,
    _is_test_path,
    _split_top_level_args,
)

_EXT_LANG_MAP: dict[str, str] = {
    f".{e}": lg
    for part in "python:py,javascript:js jsx mjs cjs,typescript:ts tsx mts cts,java:java,kotlin:kt kts,php:php phtml,xml:xml,yaml:yml yaml,properties:properties,html:html,blade:blade".split(
        ","
    )
    for lg, raw in [part.split(":")]
    for e in raw.split()
}
_LOCAL_LANG_ALIASES: dict[str, str] = {
    **_LANG_ALIASES,
    **{k[1:]: v for k, v in _EXT_LANG_MAP.items()},
}

# rule_id -> "CWE|severity|category|title|title_zh|remediation"
_RULE_META: dict[str, str] = {
    "v34-fw-nextjs-action-missing-auth": "CWE-306|high|auth|Next.js Server Action lacks authentication/session check|Next.js Server Action 缺少身份认证或会话校验|Verify session and permissions via auth()/getServerSession() at the start of every Server Action.",
    "v34-fw-nextjs-action-origin-wildcard": "CWE-352|high|csrf|Next.js Server Actions allow wildcard origin (CSRF bypass)|Next.js Server Actions 配置通配符 allowedOrigins 削弱 CSRF 防护|Restrict serverActions.allowedOrigins to explicit trusted hostnames and keep origin checks enabled.",
    "v34-fw-nextjs-middleware-subrequest-bypass": "CWE-287|critical|auth|Next.js middleware trusts spoofable x-middleware-subrequest header|Next.js 中间件信任可伪造的 x-middleware-subrequest 请求头导致鉴权绕过|Upgrade Next.js and reject or strip untrusted x-middleware-subrequest headers at edge and middleware.",
    "v34-fw-ssr-unescaped-json-state-xss": "CWE-79|high|xss|Unescaped JSON.stringify embedded in SSR script/__NEXT_DATA__ state (XSS)|SSR 模板将未转义 JSON.stringify 直接写入 script/状态对象存在 XSS 风险|Escape '<' as '\\u003c' or serialize SSR state with serialize-javascript/devalue.",
    "v34-fw-react-dangerously-set-innerhtml": "CWE-79|high|xss|React dangerouslySetInnerHTML renders unsanitized dynamic HTML (XSS)|React dangerouslySetInnerHTML 渲染未净化动态 HTML 存在 XSS 风险|Avoid dangerouslySetInnerHTML or sanitize dynamic HTML strictly with DOMPurify.sanitize().",
    "v34-fw-graphql-introspection-prod": "CWE-200|medium|graphql|GraphQL introspection enabled unconditionally in production|GraphQL 生产配置无条件开启 introspection 内省接口|Disable GraphQL introspection in production or gate it strictly on development mode.",
    "v34-fw-graphql-missing-depth-limit": "CWE-400|medium|graphql|GraphQL server missing query depth or complexity limit|GraphQL 服务缺少查询深度或复杂度限制 (DoS)|Configure query depth limiting (e.g. depthLimit) and query cost/complexity bounds.",
    "v34-fw-graphql-mutation-missing-authz": "CWE-862|high|graphql|GraphQL mutation resolver missing authentication/authorization guard|GraphQL Mutation 解析器缺少认证或权限校验|Enforce authentication and role/ownership checks on every GraphQL mutation resolver.",
    "v34-fw-spring-spel-injection": "CWE-917|critical|expression_injection|Spring SpEL expression parsed from non-literal input (RCE)|Spring SpelExpressionParser 解析动态表达式存在 RCE 风险|Never pass untrusted input to SpEL; restrict evaluation to SimpleEvaluationContext.forReadOnlyDataBinding().",
    "v34-fw-spring-actuator-exposed": "CWE-200|high|misconfiguration|Spring Boot Actuator sensitive endpoints publicly exposed|Spring Boot Actuator 敏感运维端点对外暴露|Expose only health/info publicly and require admin authentication for all other Actuator endpoints.",
    "v34-fw-spring-csrf-disabled-session-auth": "CWE-352|high|csrf|Spring Security disables CSRF alongside session/cookie authentication|Spring Security 在 Cookie/Session 认证场景下禁用 CSRF 防护|Keep CSRF enabled for browser session/cookie flows; disable only for stateless token-header APIs.",
    "v34-fw-mybatis-dollar-sqli": "CWE-89|critical|sql_injection|MyBatis ${...} string substitution enables SQL injection|MyBatis 使用 ${...} 字符串直拼存在 SQL 注入风险|Replace ${...} with bound #{...} parameters, or validate dynamic identifiers against a strict allowlist.",
    "v34-fw-shiro-hardcoded-cipherkey": "CWE-798|critical|deserialization|Apache Shiro rememberMe uses hardcoded or default AES cipherKey|Apache Shiro rememberMe 使用硬编码或默认 AES 密钥导致反序列化 RCE|Load a unique 128/256-bit AES cipherKey from a secret manager/env or generate one randomly.",
    "v34-fw-quartz-job-invoke-rce": "CWE-470|critical|rce|Quartz JobInvokeUtil reflective invocation lacks strict allowlist|Quartz JobInvokeUtil 反射调用缺少严格类/Bean 白名单存在 RCE 风险|Validate job class/bean and method names against a strict server-side allowlist before reflection.",
    "v34-fw-fastapi-cors-wildcard-credentials": "CWE-942|high|cors|FastAPI/Starlette CORSMiddleware combines wildcard origin with credentials|FastAPI/Starlette CORSMiddleware 同时配置 allow_origins=['*'] 与 allow_credentials=True|Specify explicit trusted origins in allow_origins when allow_credentials=True.",
    "v34-fw-celery-pickle-serializer": "CWE-502|critical|deserialization|Celery enables unsafe pickle serializer/deserializer (RCE)|Celery 启用不安全的 pickle 序列化/反序列化存在 RCE 风险|Restrict Celery task_serializer, result_serializer, and accept_content strictly to ['json'].",
    "v34-fw-django-mark-safe-xss": "CWE-79|high|xss|Django mark_safe/format_html misused with interpolated dynamic HTML (XSS)|Django mark_safe/format_html 误用动态拼接 HTML 存在 XSS 风险|Use format_html() with a static format template and positional/keyword args, or sanitize HTML first.",
    "v34-fw-python-open-redirect": "CWE-601|medium|open_redirect|FastAPI/Flask unvalidated redirect from user-controlled input|FastAPI/Flask 重定向目标来自用户输入且缺少域名白名单校验 (Open Redirect)|Validate redirect targets with url_has_allowed_host_and_scheme() or enforce empty netloc/scheme.",
    "v34-fw-express-trust-proxy-wildcard": "CWE-348|medium|misconfiguration|Express 'trust proxy' enabled globally with wildcard true|Express 全局设置 trust proxy 为 true 可被伪造 X-Forwarded-For 绕过限流/IP 校验|Set trust proxy to an explicit hop count (e.g. 1) or trusted proxy CIDR/subnet list.",
    "v34-fw-express-render-path-traversal": "CWE-22|high|path_traversal|Express res.render() receives user-controlled view name (path traversal)|Express res.render() 使用用户可控视图路径存在目录遍历风险|Map user-selected views through a strict server-side allowlist before calling res.render().",
    "v34-fw-nestjs-mutation-missing-guard": "CWE-306|high|auth|NestJS mutating controller endpoint missing @UseGuards authorization|NestJS 写操作 Controller 接口缺少 @UseGuards 认证/鉴权守卫|Protect mutating NestJS controllers or routes with @UseGuards(JwtAuthGuard, RolesGuard) or APP_GUARD.",
    "v34-fw-laravel-unsafe-unserialize": "CWE-502|critical|deserialization|PHP/Laravel unserialize() called without allowed_classes restriction|PHP/Laravel unserialize() 未限制 allowed_classes 存在反序列化 RCE 风险|Use json_decode() instead of unserialize(), or pass ['allowed_classes' => false].",
    "v34-fw-laravel-blade-raw-xss": "CWE-79|high|xss|Laravel Blade unescaped raw output {!! ... !!} (XSS)|Laravel Blade 模板使用未转义输出 {!! ... !!} 存在 XSS 风险|Use escaped Blade syntax {{ ... }} or sanitize trusted HTML via Purifier::clean().",
    "v34-fw-thinkphp-raw-sqli": "CWE-89|critical|sql_injection|ThinkPHP raw SQL query interpolates dynamic input (SQLi)|ThinkPHP Db::query/whereRaw 直接拼接动态用户输入存在 SQL 注入风险|Use static SQL with '?' or ':name' placeholders and pass user values strictly in the bindings array.",
}

# Strictly linear-time compiled regexes (bounded quantifiers, zero nested repetition)
_RX: dict[str, re.Pattern[str]] = {
    k: re.compile(v)
    for k, v in {
        "next_dir": r"""["']use server["']""",
        "next_fn": r"""(?:\bexport\s+)?(?:async\s+function\s+([A-Za-z_]\w*)\s*\(|\b(?:const|let)\s+([A-Za-z_]\w*)\s*=\s*async\s*\()""",
        "next_auth": r"""(?:\b(?:getServerSession|getSession|currentUser|getAuth|requireAuth|requireSession|requireUser|verifySession|checkAuth|assertAuth|validateRequest|validateSession|createServerClient|withAuth|authActionClient|authenticatedAction)\b|\bauth\s*\(|cookies\s*\(\s*\)\s*\.get\s*\(|if\s*\(\s*!\s*(?:session|user|authUser)\b|session\?\.user\b)""",
        "next_mut": r"""(?i)\b(?:create|update|delete|remove|insert|upsert|save|set|edit|transfer|pay|grant|revoke|ban|promote|admin|prisma|drizzle|revalidatePath|revalidateTag|db\.|sql`|execute|mutate)\b""",
        "pub_route": r"""(?i)(?:^|_)(?:login|signin|sign_in|signup|sign_up|register|logout|signout|forgot|resetPassword|reset_password|verifyEmail|health|ping|webhook|callback|contact|subscribe)""",
        "next_wild": r"""\ballowedOrigins\s*:\s*\[[^\]]{0,200}["']\*["']|\b(?:csrfProtection|checkOrigin)\s*:\s*false\b""",
        "next_hdr": r"""(?i)["']x-(?:middleware-subrequest|middleware-invoke|invoke-path)["']""",
        "next_blk": r"""(?i)(?:\.delete\s*\(|\bdelete\s+|\bstatus\s*:\s*40[013]\b|\b403\b|\bForbidden\b|\bstrip\w*\b|\breject\w*\b|\bremoveHeader\b)""",
        "ssr_state": r"""(?i)(?:<script\b|__NEXT_DATA__|__INITIAL_STATE__|__PRELOADED_STATE__|window\.__)""",
        "ssr_safe": r"""(?:\\u003c|\\x3c|replace\s*\(\s*/</g|replaceAll\s*\(\s*["']<["']|\b(?:serialize|htmlescape|jsesc|devalue|safeJsonStringify|DOMPurify)\b)""",
        "react_safe": r"""(?:\b(?:DOMPurify\.sanitize|sanitizeHtml|sanitize|xss|escapeHtml|he\.encode|serialize)\s*\(|\\u003c|\\x3c|replace\s*\(\s*/</g)""",
        "gql_ctx": r"""(?i)(?:\b(?:ApolloServer|createYoga|GraphQLModule|mercurius|strawberry|graphene|graphqlHTTP|GraphQLSchema|MutationMapping|spring\.graphql)\b|@nestjs/graphql|@Mutation\s*\(|\bgraphql\s*:|\bMutation\s*:\s*\{)""",
        "gql_intro": r"""(?i)\bintrospection\s*[:=]\s*(?:true|True)\b|\bEnableIntrospection\s*\(|spring\.graphql\.schema\.introspection\.enabled\s*[:=]\s*true\b""",
        "gql_dev": r"""(?i)(?:\bNODE_ENV\b[^\n]{0,40}(?:prod|dev)|\b(?:isDev|is_dev|isProd|IS_PROD|DEBUG|ENVIRONMENT|APP_ENV)\b)""",
        "gql_limit": r"""\b(?:depthLimit|depth_limit|maxDepth|max_depth|QueryDepthLimiter|complexityLimit|complexity_limit|costLimit|cost_limit|MaxDepth|MaxComplexity|DepthLimit|QueryComplexity|createComplexityLimitRule|max_query_depth|maxDepthPlugin|maxTokens|depth_limit_validator)\b""",
        "gql_build": r"""\b(?:new\s+ApolloServer|createYoga|GraphQLModule\.forRoot|strawberry\.Schema|graphene\.Schema|graphqlHTTP)\s*\(""",
        "gql_authz": r"""(?i)(?:@(?:UseGuards|PreAuthorize|Secured|Roles|Authorized)\b|\b(?:requireAuth|require_auth|isAuthenticated|current_user|currentUser|get_current_user|context\.user|ctx\.user|info\.context\.user|AuthenticationError|Unauthorized|Forbidden|PermissionDenied|PermissionError|hasPermission|checkAuth|verifyToken)\b|if\s*\(\s*!\s*(?:ctx|context|user)\b|if\s+not\s+(?:ctx|context|user|info\.context)\b)""",
        "gql_write": r"""(?i)\b(?:delete|destroy|remove|update|create|insert|drop|grant|promote|setRole|ban|transfer|refund|save|admin|mutate|write|modify|changePassword)\b""",
        "gql_js_fn": r"""^\s*(?:async\s+)?[A-Za-z_]\w*\s*(?::\s*(?:async\s*)?\([^)\n]{0,120}\)\s*=>|\([^)\n]{0,120}\)\s*\{)""",
        "act_ep": r"""(?i)(?:\*|\b(?:env|heapdump|jolokia|beans|mappings|shutdown|gateway|logfile|threaddump|configprops)\b)""",
        "act_java": r"""(?:\b(?:requestMatchers|antMatchers|mvcMatchers)\s*\([^)\n]{0,160}["']/actuator(?:/\*\*|/\*)?["']|\bEndpointRequest\.toAnyEndpoint\s*\(\s*\))""",
        "sp_csrf": r"""\.csrf\s*\(\s*(?:\)\s*\.disable\s*\(|(?:AbstractHttpConfigurer|CsrfConfigurer)::disable\s*\)|[A-Za-z_]\w*\s*->\s*[A-Za-z_]\w*\.disable\s*\(\s*\)\s*\))""",
        "sp_sess": r"""\b(?:formLogin|rememberMe|oauth2Login|SessionCreationPolicy\.(?:IF_REQUIRED|ALWAYS)|JSESSIONID|CookieSecurityContextRepository|httpSession)\b""",
        "mb_xml": r"""(?i)(?:<mapper\b|mybatis-3-mapper|<(?:select|insert|update|delete)\s+(?:id\s*=|[^>\s][^>]{0,160}\bid\s*=))""",
        "mb_dollar": r"""\$\{[A-Za-z_][\w.]{0,80}\}""",
        "mb_anno": r"""@(?:Select|Update|Delete|Insert)\s*\(""",
        "shiro_safe": r"""(?:\b(?:System\.getenv|System\.getProperty|KeyGenerator|generateNewKey|SecureRandom|env\.getProperty|environment\.getProperty|secretManager|vault|kms)\b|@Value\s*\(\s*["']\$\{)""",
        "shiro_lit": r"""(?:Base64\.decode\s*\(\s*["'][^"']+["']|["'][A-Za-z0-9+/=_-]{8,}["']|\bnew\s+byte\s*\[)""",
        "shiro_cfg": r"""(?i)(?:cipher-?key\s*[:=]\s*|name\s*=\s*["']cipherKey["'][^>]{0,60}value\s*=\s*)["']?([A-Za-z0-9+/=_-]{8,})["']?""",
        "qz_ctx": r"""\b(?:JobInvokeUtil|QuartzJob|QuartzDisallowConcurrentExecution|QuartzJobExecution|AbstractQuartzJob|invokeTarget|SysJob)\b""",
        "qz_allow": r"""(?i)\b(?:ALLOWED_CLASSES|ALLOWED_BEANS|ALLOWED_JOB_CLASSES|ALLOWED_TARGETS|ALLOWLIST|JOB_WHITELIST|WHITELIST_CLASSES|allowedPackages|isAllowedTarget|isAllowedClass)\b""",
        "qz_ref": r"""\b(?:Class\.forName|getDeclaredMethod|getMethod)\s*\(""",
        "fa_cors": r"""\b(?:add_middleware|Middleware|CORSMiddleware)\s*\(""",
        "fa_wild": r"""\ballow_origins\s*=\s*[\[\(][^\]\)]{0,200}["']\*["']|\ballow_origin_regex\s*=\s*r?["']\.\*["']""",
        "cel_pkl": r"""(?i)(?:\b(?:CELERY_)?(?:TASK|RESULT|EVENT)_SERIALIZER\s*=\s*["']pickle["']|\b(?:task_serializer|result_serializer|event_serializer)\s*[:=]\s*["']pickle["']|\b(?:CELERY_)?ACCEPT_CONTENT\s*=\s*[\[\(\{][^\]\)\}]{0,160}["']pickle["']|\baccept_content\s*[:=]\s*[\[\(\{][^\]\)\}]{0,160}["']pickle["'])""",
        "dj_safe": r"""\b(?:escape|conditional_escape|html\.escape|bleach\.clean|nh3\.clean|format_html|sanitize)\s*\(""",
        "py_redir": r"""\b(?:redirect|RedirectResponse|HttpResponseRedirect)\s*\(""",
        "py_req": r"""\b(?:request|req)\.(?:args|query_params|GET|POST|form|values|json|params)\b""",
        "py_rgrd": r"""\b(?:url_has_allowed_host_and_scheme|is_safe_url|validate_redirect|ALLOWED_HOSTS|ALLOWED_REDIRECT\w*|ALLOWED_DOMAINS|url_for|reverse)\b""",
        "ex_proxy": r"""\.\s*(?:set\s*\(\s*["']trust proxy["']\s*,\s*true\s*\)|enable\s*\(\s*["']trust proxy["']\s*\))""",
        "ex_rend": r"""\b(?:res|response|reply)\.render\s*\(""",
        "ex_vgrd": r"""\b(?:ALLOWED_VIEWS|ALLOWED_TEMPLATES|VIEW_ALLOWLIST|SAFE_VIEWS|validViews|path\.basename|is_relative_to)\b|\.(?:includes|has)\s*\(|\bswitch\s*\(""",
        "nest_grd": r"""@(?:UseGuards|Auth|Roles)\s*\(""",
        "nest_mut": r"""@(?:Post|Put|Delete|Patch)\s*\(""",
        "php_unser": r"""(?i)(?<![\w>$])unserialize\s*\(""",
        "php_acl": r"""(?i)["']allowed_classes["']\s*=>\s*(?:false|\[\s*\])""",
        "blade_ok": r"""\b(?:e|htmlspecialchars|htmlentities|Purifier::clean|clean|strip_tags|csrf_field|method_field|vite|mix|Js::from)\s*\(""",
        "tp_raw": r"""(?:\bDb::(?:query|execute)|->\s*(?:whereRaw|orderRaw|fieldRaw|havingRaw))\s*\(""",
    }.items()
}
_SHIRO_DEFAULT_KEYS: tuple[str, ...] = tuple(
    "kPH+bIxk5D2deZiIxcaaaA== 4AvVhmFLUs0KTA3Kprsdag== 2AvVhdsgUs0FSA3SDFAdag== 3AvVhmFLUs0KTA3Kprsdag== wGiHplamyXlVB11UXWol8g==".split()
)


@dataclass(slots=True)
class _ScanCtx:
    file_path: str
    lang: str
    clean: str
    clean_lines: list[str]
    orig_lines: list[str]
    starts: list[int] = field(init=False)
    decl_lines: list[int] | None = field(default=None, init=False)
    out: list[dict[str, Any]] = field(default_factory=list)
    seen: set[tuple[str, int, str]] = field(default_factory=set)

    def __post_init__(self) -> None:
        self.starts = [0]
        pos = self.clean.find("\n")
        while pos != -1:
            self.starts.append(pos + 1)
            pos = self.clean.find("\n", pos + 1)

    def line_of(self, offset: int) -> int:
        return 1 if offset <= 0 else bisect.bisect_right(self.starts, offset)

    def win(self, lineno: int, before: int, after: int) -> str:
        return "\n".join(
            self.clean_lines[max(0, lineno - before) : min(len(self.clean_lines), lineno + after)]
        )

    def enc_win(self, lineno: int, before: int, after: int) -> str:
        if not self.clean_lines:
            return ""
        idx = max(0, min(lineno - 1, len(self.clean_lines) - 1))
        if self.decl_lines is None:
            self.decl_lines = (
                ([1] if "def " in self.clean else [])
                if self.lang == "python"
                else [i for i, ln in enumerate(self.clean_lines) if _FUNC_DECL_RE.match(ln)]
            )
        if self.lang == "python" and self.decl_lines:
            ws, we = _find_enclosing_window(
                self.clean_lines, lineno, "python", max_before=before, max_after=after
            )
            return "\n".join(self.clean_lines[ws:we])
        ws, we = max(0, idx - before), min(len(self.clean_lines), idx + after)
        if self.decl_lines:
            pos = bisect.bisect_right(self.decl_lines, idx)
            if pos > 0 and self.decl_lines[pos - 1] > idx - 80:
                ws = self.decl_lines[pos - 1]
            if after > 0 and pos < len(self.decl_lines) and self.decl_lines[pos] < ws + 120:
                we = self.decl_lines[pos]
        return "\n".join(self.clean_lines[ws:we])

    def call_args(self, open_idx: int, max_scan: int = 900) -> list[str]:
        return _split_top_level_args(_bounded_delim(self.clean, open_idx, "(", ")", max_scan))

    def emit(self, rule_id: str, line: int, *, confidence: str = "high", secret: str = "") -> None:
        cwe_id, severity, category, title, title_zh, remediation = _RULE_META[rule_id].split("|", 5)
        before = len(self.out)
        _emit(
            self.out,
            self.seen,
            rule_id=rule_id,
            title=title,
            title_zh=title_zh,
            description=title,
            cwe_id=cwe_id,
            severity=severity,
            category=category,
            language=self.lang,
            confidence=confidence,
            file_path=self.file_path,
            line=line,
            orig_lines=self.orig_lines,
            remediation=remediation,
            redact_secret=bool(secret),
        )
        if len(self.out) > before and len(raw := secret.strip("\"'")) >= 3:
            hit = self.out[-1]
            hit["snippet"] = hit["evidence"] = str(hit.get("snippet") or "").replace(
                raw, "<redacted>"
            )


def _normalize_language(rel_posix: str, language: str) -> str:
    raw = (language or "").strip().lower()
    if raw:
        return _LOCAL_LANG_ALIASES.get(raw, raw)
    lower = rel_posix.lower()
    return "blade" if lower.endswith(".blade.php") else _EXT_LANG_MAP.get(Path(lower).suffix, "")


def _strip_delimited(text: str, open_tok: str, close_tok: str) -> str:
    if open_tok not in text:
        return text
    buf, i, n, olen, clen = list(text), 0, len(text), len(open_tok), len(close_tok)
    while i < n and (start := text.find(open_tok, i)) != -1:
        end = text.find(close_tok, start + olen)
        stop = n if end == -1 else end + clen
        for k in range(start, stop):
            if buf[k] != "\n":
                buf[k] = " "
        i = stop
    return "".join(buf)


def _strip_hash_comments(text: str) -> str:
    out_lines: list[str] = []
    for line in text.splitlines():
        quote, i, n = "", 0, len(line)
        while i < n:
            ch = line[i]
            if quote:
                if quote == '"' and ch == "\\":
                    i += 2
                else:
                    quote, i = ("" if ch == quote else quote), i + 1
            elif ch in "'\"":
                quote, i = ch, i + 1
            elif ch == "#":
                break
            else:
                i += 1
        out_lines.append(line[:i] + " " * (n - i))
    return "\n".join(out_lines)


def _bounded_delim(
    text: str, open_idx: int, open_ch: str, close_ch: str, max_scan: int = 900
) -> str:
    if open_idx >= len(text) or text[open_idx] != open_ch:
        return ""
    limit = min(len(text), open_idx + max_scan)
    first_close = text.find(close_ch, open_idx + 1, limit)
    if first_close == -1:
        return text[open_idx + 1 : limit] if open_ch == "{" else ""
    fast = text[open_idx + 1 : first_close]
    if open_ch not in fast and "'" not in fast and '"' not in fast and "`" not in fast:
        return fast
    depth, quote, i = 0, None, open_idx
    while i < limit:
        ch = text[i]
        if quote is not None:
            if quote != "`" and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in {"'", '"', "`"}:
            quote = ch
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i]
        i += 1
    return text[open_idx + 1 : limit] if open_ch == "{" else ""


def _scan_nextjs_and_react(ctx: _ScanCtx) -> None:
    clean = ctx.clean
    if "use server" in clean:
        file_level = any(
            _RX["next_dir"].fullmatch(ln.strip().rstrip(";"))
            for ln in ctx.clean_lines[:5]
            if ln.strip()
        )
        for m in _RX["next_fn"].finditer(clean):
            fn_name = m.group(1) or m.group(2) or ""
            exported = m.group(0).lstrip().startswith("export")
            brace_pos = clean.find("{", m.end(), min(len(clean), m.end() + 200))
            arrow_pos = clean.find("=>", m.end(), min(len(clean), m.end() + 200))
            if brace_pos != -1 and (arrow_pos == -1 or brace_pos < arrow_pos + 6):
                body = _bounded_delim(clean, brace_pos, "{", "}", 2400)
            elif arrow_pos != -1:
                semi = clean.find(";", arrow_pos, min(len(clean), arrow_pos + 300))
                body = clean[
                    arrow_pos + 2 : semi if semi != -1 else min(len(clean), arrow_pos + 300)
                ]
            else:
                continue
            inline = bool(_RX["next_dir"].search(body[:120]))
            if not (inline or (file_level and exported)) or _RX["pub_route"].search(fn_name):
                continue
            if (_RX["next_mut"].search(fn_name) or _RX["next_mut"].search(body)) and not _RX[
                "next_auth"
            ].search(body):
                ctx.emit("v34-fw-nextjs-action-missing-auth", ctx.line_of(m.start()))

    if "allowedOrigins" in clean or "serverActions" in clean:
        for m in _RX["next_wild"].finditer(clean):
            ctx.emit("v34-fw-nextjs-action-origin-wildcard", ctx.line_of(m.start()))

    if "middleware" in clean.lower() or "x-invoke-path" in clean.lower():
        seen_hdr: set[int] = set()
        for m in _RX["next_hdr"].finditer(clean):
            lineno = ctx.line_of(m.start())
            if lineno in seen_hdr:
                continue
            seen_hdr.add(lineno)
            if not _RX["next_blk"].search(ctx.enc_win(lineno, 4, 8)):
                ctx.emit("v34-fw-nextjs-middleware-subrequest-bypass", lineno)

    if "JSON.stringify" in clean and _RX["ssr_state"].search(clean):
        seen_json: set[int] = set()
        for m in re.finditer(r"\bJSON\.stringify\s*\(", clean):
            lineno = ctx.line_of(m.start())
            if lineno in seen_json:
                continue
            seen_json.add(lineno)
            win = ctx.win(lineno, 3, 4)
            if _RX["ssr_state"].search(win) and not _RX["ssr_safe"].search(win):
                ctx.emit("v34-fw-ssr-unescaped-json-state-xss", lineno)

    if "dangerouslySetInnerHTML" in clean:
        for m in re.finditer(r"\bdangerouslySetInnerHTML\s*=\s*\{", clean):
            inner = _bounded_delim(clean, m.end() - 1, "{", "}", 400)
            hm = re.search(r"__html\s*:\s*([\s\S]{1,320})", inner)
            expr = hm.group(1).strip().rstrip("}").strip() if hm else ""
            if (
                expr
                and not _is_static_literal_expr(expr, ctx.lang)
                and not _RX["react_safe"].search(expr)
            ):
                ctx.emit("v34-fw-react-dangerously-set-innerhtml", ctx.line_of(m.start()))


def _scan_graphql_pack(ctx: _ScanCtx) -> None:
    clean = ctx.clean
    if not _RX["gql_ctx"].search(clean):
        return
    for m in _RX["gql_intro"].finditer(clean):
        lineno = ctx.line_of(m.start())
        if not _RX["gql_dev"].search(ctx.win(lineno, 5, 3)):
            ctx.emit("v34-fw-graphql-introspection-prod", lineno)
    if ctx.lang in {"yaml", "properties"}:
        if "introspection:" in clean and "enabled:" in clean:
            for lineno, ln in enumerate(ctx.clean_lines, start=1):
                if re.match(r"^\s*enabled\s*:\s*true\b", ln, re.IGNORECASE):
                    pre = ctx.win(lineno, 4, 0)
                    if "introspection:" in pre and not _RX["gql_dev"].search(pre):
                        ctx.emit("v34-fw-graphql-introspection-prod", lineno)
        return

    if not _RX["gql_limit"].search(clean):
        for m in _RX["gql_build"].finditer(clean):
            ctx.emit("v34-fw-graphql-missing-depth-limit", ctx.line_of(m.start()))

    class_guarded = False
    for lineno, line_txt in enumerate(ctx.clean_lines, start=1):
        if "@Resolver" in line_txt:
            class_guarded = bool(_RX["nest_grd"].search(ctx.win(lineno, 6, 2)))
        is_nest = ctx.lang in {"javascript", "typescript"} and "@Mutation(" in line_txt
        is_py = ctx.lang == "python" and "@strawberry.mutation" in line_txt
        is_java = ctx.lang in {"java", "kotlin"} and "@MutationMapping" in line_txt
        is_js = (
            ctx.lang in {"javascript", "typescript"}
            and not is_nest
            and bool(_RX["gql_js_fn"].match(line_txt))
            and bool(re.search(r"\bMutation\s*:\s*\{", ctx.win(lineno, 12, 0)))
        )
        if not (is_nest or is_py or is_java or is_js) or (is_nest and class_guarded):
            continue
        win = ctx.win(lineno, 4, 14)
        if _RX["gql_write"].search(win) and not _RX["gql_authz"].search(win):
            ctx.emit("v34-fw-graphql-mutation-missing-authz", lineno, confidence="medium")


def _scan_spring_java_and_configs(ctx: _ScanCtx) -> None:
    clean, lang = ctx.clean, ctx.lang
    is_cfg, is_xml, is_jvm = (
        lang in {"yaml", "properties"},
        lang == "xml",
        lang in {"java", "kotlin"},
    )

    if is_jvm and ("SpelExpressionParser" in clean or "ExpressionParser" in clean):
        for m in re.finditer(r"\.parseExpression\s*\(", clean):
            args = ctx.call_args(m.end() - 1)
            if not args or _is_static_literal_expr(args[0], lang):
                continue
            lineno = ctx.line_of(m.start())
            win = ctx.enc_win(lineno, 10, 15)
            if not ("SimpleEvaluationContext" in win and "StandardEvaluationContext" not in win):
                ctx.emit("v34-fw-spring-spel-injection", lineno)

    if is_cfg and "management" in clean and "exposure" in clean:
        for lineno, ln in enumerate(ctx.clean_lines, start=1):
            mp = re.search(r"management\.endpoints\.web\.exposure\.include\s*[:=]\s*(.+)", ln)
            if mp and _RX["act_ep"].search(mp.group(1)):
                ctx.emit("v34-fw-spring-actuator-exposed", lineno)
            elif re.match(r"^\s*include\s*:\s*(.*)$", ln) and "exposure:" in ctx.win(lineno, 6, 0):
                val = ln.split(":", 1)[1].strip()
                if val and _RX["act_ep"].search(val):
                    ctx.emit("v34-fw-spring-actuator-exposed", lineno)
                elif not val:
                    for sub_no in range(lineno + 1, min(len(ctx.clean_lines) + 1, lineno + 10)):
                        sub = ctx.clean_lines[sub_no - 1]
                        if sub.strip() and not sub.lstrip().startswith("-"):
                            break
                        if _RX["act_ep"].search(sub):
                            ctx.emit("v34-fw-spring-actuator-exposed", sub_no)
                            break
    if is_jvm and ("actuator" in clean.lower() or "EndpointRequest" in clean):
        for m in _RX["act_java"].finditer(clean):
            if re.search(r"\.permitAll\s*\(\s*\)", clean[m.end() : min(len(clean), m.end() + 140)]):
                ctx.emit("v34-fw-spring-actuator-exposed", ctx.line_of(m.start()))

    if is_jvm and "csrf" in clean and "disable" in clean:
        for m in _RX["sp_csrf"].finditer(clean):
            lineno = ctx.line_of(m.start())
            win = ctx.enc_win(lineno, 15, 25)
            if _RX["sp_sess"].search(win) or (
                "httpBasic" in win and "SessionCreationPolicy.STATELESS" not in win
            ):
                ctx.emit("v34-fw-spring-csrf-disabled-session-auth", lineno)

    if is_xml and "${" in clean and _RX["mb_xml"].search(clean):
        for m in _RX["mb_dollar"].finditer(clean):
            ctx.emit("v34-fw-mybatis-dollar-sqli", ctx.line_of(m.start()))
    if is_jvm and "${" in clean:
        for m in _RX["mb_anno"].finditer(clean):
            if _RX["mb_dollar"].search(_bounded_delim(clean, m.end() - 1, "(", ")")):
                ctx.emit("v34-fw-mybatis-dollar-sqli", ctx.line_of(m.start()))

    if any(k in clean.lower() for k in ("shiro", "rememberme", "cipherkey")):
        rid = "v34-fw-shiro-hardcoded-cipherkey"
        for key in _SHIRO_DEFAULT_KEYS:
            if (pos := clean.find(key)) != -1:
                ctx.emit(rid, ctx.line_of(pos), secret=key)
        if is_jvm:
            for m in re.finditer(r"\.setCipherKey\s*\(", clean):
                args_str, lineno = (
                    _bounded_delim(clean, m.end() - 1, "(", ")"),
                    ctx.line_of(m.start()),
                )
                win = args_str + "\n" + ctx.enc_win(lineno, 8, 2)
                if not _RX["shiro_safe"].search(win) and (
                    lit_m := _RX["shiro_lit"].search(args_str)
                ):
                    q_m = re.search(r"""["']([^"'\n]{4,})["']""", lit_m.group(0))
                    ctx.emit(rid, lineno, secret=q_m.group(1) if q_m else "")
        elif is_cfg or is_xml:
            for m in _RX["shiro_cfg"].finditer(clean):
                if "${" not in m.group(0):
                    ctx.emit(rid, ctx.line_of(m.start()), secret=m.group(1))

    if is_jvm and _RX["qz_ctx"].search(clean) and not _RX["qz_allow"].search(clean):
        for m in _RX["qz_ref"].finditer(clean):
            args = ctx.call_args(m.end() - 1)
            if args and not _is_static_literal_expr(args[0], lang):
                ctx.emit("v34-fw-quartz-job-invoke-rce", ctx.line_of(m.start()))


def _scan_python_frameworks(ctx: _ScanCtx) -> None:
    clean = ctx.clean
    if "CORSMiddleware" in clean:
        for m in _RX["fa_cors"].finditer(clean):
            args_str = _bounded_delim(clean, m.end() - 1, "(", ")", 1000)
            if (
                ("CORSMiddleware" in m.group(0) or "CORSMiddleware" in args_str)
                and _RX["fa_wild"].search(args_str)
                and re.search(r"\ballow_credentials\s*=\s*True\b", args_str)
            ):
                ctx.emit("v34-fw-fastapi-cors-wildcard-credentials", ctx.line_of(m.start()))

    if "pickle" in clean.lower():
        for m in _RX["cel_pkl"].finditer(clean):
            ctx.emit("v34-fw-celery-pickle-serializer", ctx.line_of(m.start()))

    if "mark_safe" in clean:
        for m in re.finditer(r"\bmark_safe\s*\(", clean):
            args_str = _bounded_delim(clean, m.end() - 1, "(", ")")
            if (
                args_str.strip()
                and not _is_static_literal_expr(args_str, "python")
                and not _RX["dj_safe"].search(args_str)
            ):
                ctx.emit("v34-fw-django-mark-safe-xss", ctx.line_of(m.start()))
    if "format_html" in clean:
        for m in re.finditer(r"\bformat_html\s*\(", clean):
            args = ctx.call_args(m.end() - 1)
            if (
                args
                and not _is_static_literal_expr(args[0], "python")
                and not _RX["dj_safe"].search(args[0])
            ):
                ctx.emit("v34-fw-django-mark-safe-xss", ctx.line_of(m.start()))

    if any(t in clean for t in ("redirect(", "RedirectResponse(", "HttpResponseRedirect(")):
        for m in _RX["py_redir"].finditer(clean):
            args = ctx.call_args(m.end() - 1)
            if not args:
                continue
            target = next(
                (
                    km.group(1).strip()
                    for a in args
                    if (km := re.match(r"^(?:url|location)\s*=\s*(.+)$", a))
                ),
                args[0],
            )
            if (
                not target
                or _is_static_literal_expr(target, "python")
                or re.search(r"\b(?:url_for|reverse)\s*\(", target)
            ):
                continue
            lineno = ctx.line_of(m.start())
            win = ctx.enc_win(lineno, 18, 3)
            if _RX["py_rgrd"].search(win) or ("urlparse" in win and "netloc" in win):
                continue
            tainted = bool(_RX["py_req"].search(target))
            if not tainted and re.fullmatch(r"[A-Za-z_]\w*", target):
                v = re.escape(target)
                tainted = bool(
                    re.search(rf"\b{v}\s*=\s*[^\n]{{0,120}}\brequest\.", win)
                    or re.search(rf"\bdef\s+\w+\s*\([^)\n]{{0,160}}\b{v}\b", win)
                )
            if tainted:
                ctx.emit("v34-fw-python-open-redirect", lineno)


def _scan_express_and_nestjs(ctx: _ScanCtx) -> None:
    clean = ctx.clean
    if "trust proxy" in clean:
        for m in _RX["ex_proxy"].finditer(clean):
            ctx.emit("v34-fw-express-trust-proxy-wildcard", ctx.line_of(m.start()))

    if ".render(" in clean:
        for m in _RX["ex_rend"].finditer(clean):
            args = ctx.call_args(m.end() - 1)
            if not args or _is_static_literal_expr(args[0], ctx.lang):
                continue
            view_arg, lineno = args[0], ctx.line_of(m.start())
            win = ctx.enc_win(lineno, 15, 2)
            if _RX["ex_vgrd"].search(win):
                continue
            is_user = bool(re.search(r"\breq\.(?:query|params|body|path)\b", view_arg))
            if not is_user and re.fullmatch(r"[A-Za-z_]\w*", view_arg):
                is_user = bool(
                    re.search(
                        rf"\b{re.escape(view_arg)}\b[^\n]{{0,80}}\breq\.(?:query|params|body|path)\b",
                        win,
                    )
                )
            if is_user:
                ctx.emit("v34-fw-express-render-path-traversal", lineno)

    if "@Controller" in clean:
        class_guarded = False
        for lineno, line_txt in enumerate(ctx.clean_lines, start=1):
            if "@Controller(" in line_txt:
                class_guarded = bool(_RX["nest_grd"].search(ctx.win(lineno, 8, 3)))
                continue
            if not _RX["nest_mut"].search(line_txt) or class_guarded:
                continue
            dec_win = ctx.win(lineno, 6, 6)
            if _RX["nest_grd"].search(dec_win) or "@Public(" in dec_win:
                continue
            sig_m = re.search(r"^\s*(?:async\s+)?([A-Za-z_]\w*)\s*\(", ctx.win(lineno, 0, 5), re.M)
            if not (sig_m and _RX["pub_route"].search(sig_m.group(1))):
                ctx.emit("v34-fw-nestjs-mutation-missing-guard", lineno)


def _is_php_static(expr: str) -> bool:
    s = expr.strip()
    if len(s) < 2 or s[0] not in {"'", '"'} or s[-1] != s[0]:
        return False
    q, i, n = s[0], 1, len(s) - 1
    while i < n:
        if s[i] == "\\":
            i += 2
            continue
        if s[i] == q or (q == '"' and s[i] == "$"):
            return False
        i += 1
    return True


def _scan_php_and_blade(ctx: _ScanCtx) -> None:
    clean = ctx.clean
    if ctx.lang == "php" and "unserialize" in clean.lower():
        for m in _RX["php_unser"].finditer(clean):
            args = ctx.call_args(m.end() - 1)
            if args and not _is_php_static(args[0]):
                safe_opts = False
                if len(args) >= 2:
                    opt_arg = args[1].strip()
                    if _RX["php_acl"].search(opt_arg):
                        safe_opts = True
                    elif re.fullmatch(r"\$[A-Za-z_]\w*", opt_arg):
                        win = ctx.win(ctx.line_of(m.start()), 8, 0)
                        safe_opts = bool(
                            re.search(
                                rf"{re.escape(opt_arg)}\s*=\s*[^\n;]*allowed_classes[^\n;]*=>\s*false\b",
                                win,
                                re.I,
                            )
                        )
                if not safe_opts:
                    ctx.emit("v34-fw-laravel-unsafe-unserialize", ctx.line_of(m.start()))

    if "{!!" in clean:
        pos = 0
        while (start := clean.find("{!!", pos)) != -1:
            if (end := clean.find("!!}", start + 3)) == -1:
                break
            pos, expr = end + 3, clean[start + 3 : end].strip()
            if expr and not _is_php_static(expr) and not _RX["blade_ok"].search(expr):
                ctx.emit("v34-fw-laravel-blade-raw-xss", ctx.line_of(start))

    if ctx.lang == "php" and any(
        t in clean
        for t in ("Db::query", "Db::execute", "whereRaw", "orderRaw", "fieldRaw", "havingRaw")
    ):
        for m in _RX["tp_raw"].finditer(clean):
            args = ctx.call_args(m.end() - 1)
            if not args or _is_php_static(args[0]):
                continue
            sql_arg, lineno = args[0], ctx.line_of(m.start())
            if re.fullmatch(r"\$[A-Za-z_]\w*", sql_arg):
                am = re.search(rf"{re.escape(sql_arg)}\s*=\s*([^\n;]+)", ctx.win(lineno, 6, 0))
                if not am or _is_php_static(am.group(1)):
                    continue
            ctx.emit("v34-fw-thinkphp-raw-sqli", lineno)


def scan_modern_frameworks_rules(
    rel_posix: str,
    language: str,
    source: str,
    lines: list[str],
    blanked: str,
) -> list[dict[str, Any]]:
    """Run modern framework RCE, auth, XSS, SQLi, and misconfiguration rules."""
    if not source or _is_test_path(rel_posix):
        return []
    lang = _normalize_language(rel_posix, language)
    is_blade = rel_posix.lower().endswith(".blade.php") or lang == "blade"
    if not lang and not is_blade:
        return []

    orig_lines = lines if lines else source.splitlines()
    if lang == "xml":
        clean = _strip_delimited(blanked or source, "<!--", "-->")
    elif lang in {"yaml", "properties"}:
        clean = _strip_hash_comments(blanked or source)
    elif is_blade:
        clean = _strip_delimited(blanked or source, "{{--", "--}}")
    else:
        clean = blanked if blanked else _blank_comments(source, lang)

    ctx = _ScanCtx(rel_posix, lang or "blade", clean, clean.splitlines(), orig_lines)
    if lang in {"javascript", "typescript"}:
        _scan_nextjs_and_react(ctx)
        _scan_express_and_nestjs(ctx)
    if lang in {"javascript", "typescript", "python", "java", "kotlin", "yaml", "properties"}:
        _scan_graphql_pack(ctx)
    if lang in {"java", "kotlin", "xml", "yaml", "properties"}:
        _scan_spring_java_and_configs(ctx)
    if lang == "python":
        _scan_python_frameworks(ctx)
    if lang in {"php", "blade", "html"} or is_blade:
        _scan_php_and_blade(ctx)
    return ctx.out
