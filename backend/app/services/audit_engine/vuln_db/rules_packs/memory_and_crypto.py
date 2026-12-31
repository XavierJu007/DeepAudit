"""JWT, weak randomness, TLS, memory-safety, and deep-language sink rules."""

from __future__ import annotations

import re
from typing import Any

from . import (
    _JWT_CALL_SECRET_RE,
    _JWT_SECRET_ASSIGN_RE,
    _PATH_ALLOWLIST_GUARD_RE,
    _SQL_PARAM_MARKER_RE,
    _SQL_VERB_RE,
    _emit,
    _extract_balanced_parens,
    _find_enclosing_window,
    _is_static_literal_expr,
    _line_of_offset,
    _split_top_level_args,
    _sr_attr,
)

_PUBLIC_KEY_VAR_RE = re.compile(
    r"\b(?:\w*pub(?:lic)?_?key\w*|rsa_?pub\w*|x509\w*|jwks?_?key\w*|PUBLIC_KEY|PUB_KEY|pem_?pub\w*)\b",
    re.IGNORECASE,
)

_HS_ALG_RE = re.compile(r"""["']HS(?:256|384|512)["']|SigningMethodHMAC|Algorithm\.HMAC""")

_SAFE_ASYM_ALG_RE = re.compile(
    r"""algorithms?\s*["']?\s*[:=]\s*[\[(][^\]\)\n]*["'](?:RS|ES|PS|Ed)(?:256|384|512|DSA)["']"""
)

_AUTH_TOKEN_CTX_RE = re.compile(
    r"\b(?:token|reset|otp|pin|code|invite|nonce|secret|session|verify|verification|"
    r"magic\s+link|auth|password|passwd|csrf|api\s+key|apikey|salt|recovery)\b",
    re.IGNORECASE,
)

_CSPRNG_SAFE_RE = re.compile(
    r"\b(?:secrets\.|SystemRandom|crypto\.randomBytes|crypto\.randomUUID|"
    r"crypto\.getRandomValues|SecureRandom|random_bytes|random_int|uuid4|"
    r"openssl_random_pseudo_bytes|crypto/rand)\b"
)

_JWT_ALG_NONE_RE = re.compile(
    r"""
    (?:
        \balgorithms?\s*["']?\s*[:=]\s*[\[(][^\]\)\n]*["']none["']
      | \balg["']?\s*[:=]\s*["']none["']
      | \bSigningMethodNone\b
      | \bAlgorithm\.none\s*\(\s*\)
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)

_ALG_NONE_REJECT_RE = re.compile(
    r"""
    (?:
        \b(?:if|unless|assert)\b[^;\n]*["']none["']
      | (?:==|===|!=|!==|\.equals(?:IgnoreCase)?\s*\()\s*["']none["']
      | \b(?:DISALLOWED|FORBIDDEN|DENY|BLOCKED|REJECT|INVALID|UNSUPPORTED)\w*
      | \b(?:raise|throw)\b
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)

_KID_ASSIGN_RE = re.compile(
    r"""
    (?:(?:const|let|var|final|val|String)\s+)?
    (?P<var>[A-Za-z_]\w*)
    \s*(?::=|=)\s*
    [^;\n]*
    (?:
        \[["']kid["']\]
      | \.get\s*\(\s*["']kid["']
      | \.header\.kid\b
      | \.Header\[["']kid["']\]
      | \.getKeyId\s*\(\s*\)
      | \bgetHeader\s*\(\s*["']kid["']
    )
    """,
    re.VERBOSE,
)

_KID_INLINE_RE = re.compile(
    r"""(?:\[["']kid["']\]|\.get\s*\(\s*["']kid["']|\.header\.kid\b|\.Header\[["']kid["']\]|\.getKeyId\s*\(\s*\))"""
)

_PATH_SINK_RE = re.compile(
    r"\b(?:open|os\.path\.join|Path|readFile|readFileSync|path\.join|new\s+File|"
    r"Files\.read\w*|os\.ReadFile|ioutil\.ReadFile|file_get_contents)\s*\("
)

_SQL_CALL_RE = re.compile(
    r"\b(?:execute|executemany|query|raw|Query|QueryRow|QueryContext|Exec|ExecContext|"
    r"createNativeQuery|prepareStatement|mysqli_query)\s*\("
)

_WEAK_RANDOM_PATTERNS: dict[str, re.Pattern[str]] = {
    "python": re.compile(
        r"\brandom\.(?:random|randint|randrange|choice|choices|getrandbits|sample)\s*\("
    ),
    "javascript": re.compile(r"\bMath\.random\s*\("),
    "typescript": re.compile(r"\bMath\.random\s*\("),
    "java": re.compile(
        r"\b(?:new\s+(?:java\.util\.)?Random\s*\(|ThreadLocalRandom\.current\s*\(\))"
    ),
    "kotlin": re.compile(
        r"\b(?:(?:java\.util\.)?Random\s*\(|kotlin\.random\.Random\.|ThreadLocalRandom\.current\s*\(\))"
    ),
    "php": re.compile(r"\b(?:rand|mt_rand|uniqid|str_shuffle)\s*\("),
}

_GO_MATH_RAND_IMPORT_RE = re.compile(r"""(?:(?P<alias>[A-Za-z_]\w*)\s+)?["']math/rand(?:/v2)?["']""")

_UNSAFE_RAW_PTR_GUARD_RE = re.compile(
    r"(?:\.is_null\s*\(\s*\)|ptr::null\w*\s*\(\s*\)|NonNull|\.as_ref\s*\(\s*\)|\.as_mut\s*\(\s*\))"
)

_PROTO_GUARD_RE = re.compile(
    r"""(?:\b__proto__\b|\bconstructor\b|\bprototype\b)[\s\S]{0,80}(?:===|==|!==|!=|\bincludes\b|\bhas\b|\bcontinue\b|\breturn\b|\bthrow\b)|\bObject\.create\s*\(\s*null\s*\)"""
)

def _scan_jwt(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    # 1. alg: none / algorithms=["none"] / SigningMethodNone
    for m in _sr_attr("_JWT_ALG_NONE_RE", _JWT_ALG_NONE_RE).finditer(clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        line_txt = clean_lines[lineno - 1]
        if _sr_attr("_ALG_NONE_REJECT_RE", _ALG_NONE_REJECT_RE).search(line_txt) and "SigningMethodNone" not in m.group(0):
            continue
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="sem-jwt-alg-none",
            title="JWT accepts unsigned 'none' algorithm",
            title_zh="JWT 允许未签名 none 算法绕过认证",
            description=(
                "JWT configuration permits the unsigned 'none' algorithm, allowing attackers "
                "to forge arbitrary claims without a signing key."
            ),
            cwe_id="CWE-347",
            severity="critical",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Reject alg='none' explicitly and pin verification to an allowlist of strong "
                "signing algorithms (e.g. RS256, ES256)."
            ),
        )

    # 2. Signature verification disabled / unverified parsing
    for m in _sr_attr("re", re).finditer(
        r"""verify_signature["']?\s*[:=]\s*False\b|\bjwt\.decode\s*\([^;\n]*\bverify\s*=\s*False\b|\bignoreExpiration\s*:\s*true\b""",
        clean,
    ):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="sem-jwt-verify-disabled",
            title="JWT signature or expiration verification disabled",
            title_zh="JWT 签名或过期校验被禁用",
            description=(
                "JWT decoding disables signature or expiration verification, allowing forged "
                "or expired tokens to be accepted."
            ),
            cwe_id="CWE-347",
            severity="critical",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Keep verify_signature and expiration checks enabled and verify tokens with an "
                "explicit algorithm allowlist."
            ),
        )

    for m in _sr_attr("re", re).finditer(r"\b(?:ParseUnverified|parseClaimsJwt)\s*\(", clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=5, max_after=20)
        window = "\n".join(clean_lines[ws:we])
        if "ParseUnverified" in m.group(0) and _sr_attr("re", re).search(
            r"\bjwt\.WithValidMethods\b|\b\w+\.Method\.\(\*jwt\.SigningMethod(?:RSA|ECDSA|Ed25519)\)",
            window,
        ):
            continue
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="sem-jwt-verify-disabled",
            title="JWT parsed without signature verification",
            title_zh="JWT 未验签解析声明",
            description=(
                f"{m.group(0).rstrip('(')} parses JWT claims without verifying the cryptographic "
                "signature."
            ),
            cwe_id="CWE-347",
            severity="critical",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Use verified parsing APIs (e.g. parseClaimsJws in JJWT, jwt.ParseWithClaims "
                "with jwt.WithValidMethods in Go)."
            ),
        )

    if lang in {"javascript", "typescript"}:
        for m in _sr_attr("re", re).finditer(r"\bjwt\.decode\s*\(", clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=10, max_after=20)
            window = "\n".join(clean_lines[ws:we])
            if _sr_attr("re", re).search(r"\bcomplete\s*:\s*true\b", args_str) and _sr_attr("re", re).search(
                r"\bjwt\.verify\s*\(", window
            ):
                continue
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-jwt-verify-disabled",
                title="JS/TS jwt.decode() used without jwt.verify()",
                title_zh="JS/TS 使用 jwt.decode() 而未调用 jwt.verify() 验签",
                description=(
                    "jwt.decode() only Base64-decodes token claims without verifying the signature "
                    "and no jwt.verify() call appears in the enclosing function."
                ),
                cwe_id="CWE-347",
                severity="critical",
                category="auth",
                language=lang,
                confidence="medium",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Replace jwt.decode() with jwt.verify(token, key, { algorithms: ['RS256'] }) "
                    "for any trust decision."
                ),
            )

    # 3. RS256 -> HS256 algorithm confusion & hardcoded weak secrets
    for m in _sr_attr("_JWT_CALL_SECRET_RE", _JWT_CALL_SECRET_RE).finditer(clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
        args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
        call_text = f"{m.group(0)}{args_str})"
        if len(args) >= 2:
            key_arg = args[1]
            # Public key passed with HS* or without explicit algorithm allowlist
            if _sr_attr("_PUBLIC_KEY_VAR_RE", _PUBLIC_KEY_VAR_RE).search(key_arg) and not _sr_attr("_SAFE_ASYM_ALG_RE", _SAFE_ASYM_ALG_RE).search(call_text):
                if _sr_attr("_HS_ALG_RE", _HS_ALG_RE).search(call_text) or not _sr_attr("re", re).search(
                    r"\balgorithms?\b", call_text
                ):
                    _sr_attr("_emit", _emit)(
                        out,
                        seen,
                        rule_id="sem-jwt-alg-confusion",
                        title="JWT RS256/HS256 algorithm confusion risk",
                        title_zh="JWT 公钥传入对称算法或缺少算法白名单（算法混淆）",
                        description=(
                            "A public key is passed to JWT verification/signing with an HMAC "
                            "algorithm or without an explicit asymmetric algorithm allowlist."
                        ),
                        cwe_id="CWE-347",
                        severity="critical",
                        category="auth",
                        language=lang,
                        confidence="high",
                        file_path=file_path,
                        line=lineno,
                        orig_lines=orig_lines,
                        remediation=(
                            "Pin verification explicitly to the expected asymmetric algorithm "
                            "(e.g. algorithms=['RS256']) and never accept HS* with a public key."
                        ),
                    )
            # Hardcoded literal secret directly in jwt.encode/decode/sign/verify
            if (
                _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(key_arg, lang)
                and not _sr_attr("re", re).search(r"BEGIN\s+(?:RSA\s+)?PUBLIC\s+KEY", key_arg)
                and len(key_arg.strip("\"'` ")) >= 3
            ):
                _sr_attr("_emit", _emit)(
                    out,
                    seen,
                    rule_id="sem-jwt-hardcoded-secret",
                    title="Hardcoded JWT signing or verification secret",
                    title_zh="JWT 使用硬编码密钥签名或验签",
                    description=(
                        "A hardcoded literal secret is passed directly to a JWT signing or "
                        "verification call, enabling token forgery."
                    ),
                    cwe_id="CWE-798",
                    severity="critical",
                    category="auth",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Load high-entropy JWT signing secrets from a secrets manager or "
                        "environment variable and fail closed if unset."
                    ),
                    redact_secret=True,
                )

    for m in _sr_attr("_JWT_SECRET_ASSIGN_RE", _JWT_SECRET_ASSIGN_RE).finditer(clean):
        lit = (m.group("lit1") or m.group("lit2") or m.group("lit3") or "").strip("\"'")
        if len(lit) < 3 or lit.lower() in {"changeme_disabled"}:
            continue
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="sem-jwt-hardcoded-secret",
            title="Hardcoded or fallback weak JWT secret",
            title_zh="JWT 密钥存在硬编码或默认回退值",
            description=(
                "A JWT secret variable is assigned a hardcoded literal or fallback default value."
            ),
            cwe_id="CWE-798",
            severity="high",
            category="auth",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Remove hardcoded JWT secret fallbacks and fail startup when the secret env var "
                "is missing or too short."
            ),
            redact_secret=True,
        )

    if lang == "go":
        for m in _sr_attr("re", re).finditer(r"\bjwt\.Parse(?:WithClaims)?\s*\(", clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=10, max_after=25)
            window = args_str + "\n" + "\n".join(clean_lines[ws:we])
            if _sr_attr("re", re).search(
                r"\bjwt\.WithValidMethods\b|\b\w+\.Method\.\(\*jwt\.SigningMethod(?:RSA|ECDSA|Ed25519)\)|"
                r"\bSigningMethod(?:RSA|ECDSA)\b",
                window,
            ):
                continue
            if "func(" in args_str or "func (" in args_str:
                _sr_attr("_emit", _emit)(
                    out,
                    seen,
                    rule_id="sem-jwt-alg-confusion",
                    title="Go JWT keyfunc missing signing algorithm validation",
                    title_zh="Go JWT keyfunc 未校验签名算法",
                    description=(
                        "Go jwt.Parse/ParseWithClaims supplies a key callback without restricting "
                        "accepted signing methods via jwt.WithValidMethods or a token.Method check."
                    ),
                    cwe_id="CWE-347",
                    severity="high",
                    category="auth",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Pass jwt.WithValidMethods([]string{\"RS256\"}) and assert token.Method "
                        "inside the keyfunc."
                    ),
                )

    # 4. JWT kid header passed into file path or SQL query
    kid_vars: list[tuple[str, int]] = []
    for m in _sr_attr("_KID_ASSIGN_RE", _KID_ASSIGN_RE).finditer(clean):
        var_name = m.group("var")
        if var_name and var_name not in {"if", "return"}:
            kid_vars.append((var_name, _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())))

    for lineno, line_txt in enumerate(clean_lines, start=1):
        inline_kid = bool(_sr_attr("_KID_INLINE_RE", _KID_INLINE_RE).search(line_txt))
        active_vars: list[str] = []
        if not inline_kid:
            for var_name, assign_line in kid_vars:
                if assign_line < lineno <= assign_line + 35 and _sr_attr("re", re).search(
                    rf"\b{_sr_attr('re', re).escape(var_name)}\b", line_txt
                ):
                    active_vars.append(var_name)
        if not inline_kid and not active_vars:
            continue

        ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=15, max_after=3)
        guard_window = "\n".join(clean_lines[ws:lineno])

        if _sr_attr("_PATH_SINK_RE", _PATH_SINK_RE).search(line_txt) and not _sr_attr("_PATH_ALLOWLIST_GUARD_RE", _PATH_ALLOWLIST_GUARD_RE).search(guard_window):
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-jwt-kid-path-traversal",
                title="JWT 'kid' header used in filesystem path without allowlist",
                title_zh="JWT kid 头未经白名单校验直接拼接文件路径",
                description=(
                    "Untrusted JWT 'kid' header value reaches a filesystem path operation without "
                    "an allowlist or canonical directory containment check."
                ),
                cwe_id="CWE-22",
                severity="critical",
                category="path_traversal",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=(
                    "Look up keys strictly from an in-memory map keyed by allowlisted kid values "
                    "instead of constructing file paths from the JWT header."
                ),
            )

        if _sr_attr("_SQL_CALL_RE", _SQL_CALL_RE).search(line_txt) and _sr_attr("_SQL_VERB_RE", _SQL_VERB_RE).search(line_txt):
            call_m = _sr_attr("_SQL_CALL_RE", _SQL_CALL_RE).search(line_txt)
            assert call_m is not None
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(line_txt, call_m.end() - 1)
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            # Parameterized queries pass kid as a separate parameter alongside placeholder
            if len(args) >= 2 and _sr_attr("_SQL_PARAM_MARKER_RE", _SQL_PARAM_MARKER_RE).search(args[0]) and all(
                not _sr_attr("re", re).search(rf"\b{_sr_attr('re', re).escape(v)}\b", args[0]) for v in active_vars
            ):
                continue
            if _sr_attr("re", re).search(r"""f["']|`[^`]*\$\{|["']\s*(?:\+|\.|%)|\b(?:fmt\.Sprintf|\.format\s*\()""", args_str):
                _sr_attr("_emit", _emit)(
                    out,
                    seen,
                    rule_id="sem-jwt-kid-sqli",
                    title="JWT 'kid' header interpolated into SQL query",
                    title_zh="JWT kid 头拼接到 SQL 查询中存在注入风险",
                    description=(
                        "Untrusted JWT 'kid' header value is dynamically interpolated into a SQL "
                        "statement instead of bound as a query parameter."
                    ),
                    cwe_id="CWE-89",
                    severity="critical",
                    category="sql_injection",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation=(
                        "Use parameterized queries when looking up signing keys by kid and "
                        "validate kid against an expected format."
                    ),
                )

def _scan_weak_random_tokens(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    pattern: re.Pattern[str] | None = None
    if lang == "go":
        aliases = [
            alias if (alias := m.group("alias")) and alias != "import" else "rand"
            for m in _sr_attr("_GO_MATH_RAND_IMPORT_RE", _GO_MATH_RAND_IMPORT_RE).finditer(clean)
        ]
        if not aliases:
            return
        alias_alt = "|".join(_sr_attr("re", re).escape(a) for a in dict.fromkeys(aliases))
        pattern = _sr_attr("re", re).compile(
            rf"\b(?:{alias_alt})\.(?:Int|Intn|Int63|Int63n|Uint64|Read|Float64|Perm)\s*\("
        )
    else:
        pattern = _sr_attr("_WEAK_RANDOM_PATTERNS", _WEAK_RANDOM_PATTERNS).get(lang)
    if pattern is None:
        return

    for m in pattern.finditer(clean):
        lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
        line_txt = clean_lines[lineno - 1]
        if _sr_attr("_CSPRNG_SAFE_RE", _CSPRNG_SAFE_RE).search(line_txt):
            continue
        ctx_start = max(0, lineno - 3)
        ctx_end = min(len(clean_lines), lineno + 2)
        context_lines = [
            ln
            for idx, ln in enumerate(clean_lines[ctx_start:ctx_end], start=ctx_start + 1)
            if idx == lineno or not _sr_attr("_CSPRNG_SAFE_RE", _CSPRNG_SAFE_RE).search(ln)
        ]
        ws, _ = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=20, max_after=0)
        func_header = clean_lines[ws] if ws < len(clean_lines) else ""
        # Split camelCase and snake_case so reset_token / makeOtp match word boundaries.
        ctx_words = _sr_attr("re", re).sub(
            r"([a-z0-9])([A-Z])",
            r"\1 \2",
            "\n".join((*context_lines, func_header)),
        ).replace("_", " ")
        if not _sr_attr("_AUTH_TOKEN_CTX_RE", _AUTH_TOKEN_CTX_RE).search(ctx_words):
            continue
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="sem-weak-auth-token-random",
            title="Weak PRNG used to generate auth/reset token or OTP",
            title_zh="使用非密码学安全随机数生成认证/重置令牌或验证码",
            description=(
                "A predictable non-cryptographic PRNG is used in a password-reset, OTP, invite, "
                "or authentication token generation context."
            ),
            cwe_id="CWE-330",
            severity="high",
            category="crypto",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation=(
                "Use a CSPRNG: secrets.token_urlsafe / secrets.choice (Python), "
                "crypto.randomBytes (Node.js), crypto/rand (Go), SecureRandom (Java), "
                "random_bytes / random_int (PHP)."
            ),
        )

def _scan_deep_lang_sinks(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    if lang == "go":
        # 1. Go template.HTML unsanitized cast
        for m in _sr_attr("re", re).finditer(r"\btemplate\.(?:HTML|JS|URL|CSS)\s*\(", clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if not args_str.strip() or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args_str, lang):
                continue
            if _sr_attr("re", re).search(r"\b(?:EscapeString|bluemonday|Sanitize)\b", args_str):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-go-template-html-xss",
                title="Go template.HTML/JS/URL cast bypasses auto-escaping (XSS)",
                title_zh="Go template.HTML/JS/URL 强转绕过自动转义存在 XSS 风险",
                description="Wrapping dynamic content in template.HTML/JS/URL disables Go html/template escaping.",
                cwe_id="CWE-79",
                severity="high",
                category="xss",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Pass plain strings to html/template or sanitize HTML with bluemonday before casting to template.HTML.",
            )

        # 2. Go filepath.Join traversal without prefix guard
        for m in _sr_attr("re", re).finditer(r"\bfilepath\.Join\s*\(", clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if len(args) < 2 or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[1], lang):
                continue
            if _sr_attr("re", re).search(r"\bfilepath\.Base\s*\(", args_str):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=5, max_after=10)
            window = "\n".join(clean_lines[ws:we])
            has_io = bool(_sr_attr("re", re).search(r"\b(?:os\.(?:Open|ReadFile|WriteFile|Create|Remove)|ioutil\.ReadFile|http\.ServeFile)\s*\(", window))
            if not has_io:
                continue
            has_guard = bool(
                _sr_attr("re", re).search(r"\b(?:strings\.HasPrefix|filepath\.Rel|os\.Root)\b", window)
                and _sr_attr("re", re).search(r"(?:filepath\.Separator|os\.PathSeparator|[\"']/[\"']|\"\.\.\")", window)
            )
            if has_guard:
                continue
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-go-filepath-join-traversal",
                title="Go filepath.Join used in file I/O without directory prefix guard",
                title_zh="Go filepath.Join 拼接路径缺少目录前缀校验 (Path Traversal)",
                description="filepath.Join output reaches filesystem I/O without verifying containment inside the base directory.",
                cwe_id="CWE-22",
                severity="high",
                category="path_traversal",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Clean both paths and assert strings.HasPrefix(target, base+string(os.PathSeparator)) or use os.Root.",
            )

        # 3. Go InsecureSkipVerify: true
        for m in _sr_attr("re", re).finditer(r"\bInsecureSkipVerify\s*:\s*true\b", clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-go-tls-insecure-skip-verify",
                title="Go TLS config sets InsecureSkipVerify: true",
                title_zh="Go TLS 配置设置 InsecureSkipVerify: true 跳过证书校验",
                description="Disabling TLS certificate verification enables man-in-the-middle attacks.",
                cwe_id="CWE-295",
                severity="high",
                category="tls",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Remove InsecureSkipVerify: true and configure trusted RootCAs instead.",
            )

    elif lang == "rust":
        # 1. Rust Command::new("sh").arg("-c") tainted shell
        for m in _sr_attr("re", re).finditer(
            r"""\bCommand::new\s*\(\s*["'](?:sh|bash|cmd(?:\.exe)?|powershell|pwsh)["']\s*\)""",
            clean,
        ):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            stmt_tail = clean[m.end() : min(len(clean), m.end() + 220)].split(";", 1)[0]
            if not _sr_attr("re", re).search(r"""\.arg\s*\(\s*["'](?:-c|/c|/C|-Command)["']\s*\)""", stmt_tail):
                continue
            arg_calls = list(_sr_attr("re", re).finditer(r"\.arg\s*\(", stmt_tail))
            if len(arg_calls) < 2:
                continue
            cmd_arg, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(stmt_tail, arg_calls[1].end() - 1)
            if _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(cmd_arg, lang):
                continue
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-rust-command-shell-injection",
                title="Rust Command spawns shell interpreter with dynamic command string",
                title_zh="Rust Command 调用 shell 并传入动态命令存在注入风险",
                description="Command::new(\"sh\").arg(\"-c\").arg(dynamic) passes non-static data to a shell interpreter.",
                cwe_id="CWE-78",
                severity="critical",
                category="command_injection",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Invoke the target binary directly via Command::new(bin).arg(arg) without a shell wrapper.",
            )

        # 2. Rust unchecked unsafe raw pointer dereference
        for m in _sr_attr("re", re).finditer(r"\bunsafe\s*\{", clean):
            brace_open = m.end() - 1
            depth = 0
            end_idx = brace_open
            for idx in range(brace_open, len(clean)):
                if clean[idx] == "{":
                    depth += 1
                elif clean[idx] == "}":
                    depth -= 1
                    if depth == 0:
                        end_idx = idx
                        break
            block = clean[brace_open + 1 : end_idx]
            block_start_line = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, _ = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, block_start_line, lang, max_before=8, max_after=0)
            pre_ctx = "\n".join(clean_lines[ws : block_start_line])
            if _sr_attr("_UNSAFE_RAW_PTR_GUARD_RE", _UNSAFE_RAW_PTR_GUARD_RE).search(pre_ctx + "\n" + block):
                continue
            deref_m = _sr_attr("re", re).search(
                r"(?:(?:=\s*|return\s+|;\s*|\(\s*|^\s*)\*\s*(?!mut\b|const\b)[a-zA-Z_]\w*|\b(?:ptr::read|ptr::write|ptr::copy_nonoverlapping|slice::from_raw_parts(?:_mut)?)\s*\()",
                block,
                _sr_attr("re", re).MULTILINE,
            )
            if not deref_m:
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, brace_open + 1 + deref_m.start())
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-rust-unsafe-raw-ptr-deref",
                title="Rust unsafe raw pointer dereference without null/bounds guard",
                title_zh="Rust unsafe 代码块未校验空指针直接解引用裸指针",
                description="Raw pointer is dereferenced inside an unsafe block without checking .is_null() or using NonNull/as_ref().",
                cwe_id="CWE-119",
                severity="high",
                category="memory_safety",
                language=lang,
                confidence="medium",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Verify !ptr.is_null() (and alignment/length invariants) or use NonNull / safe slice APIs before dereferencing.",
            )

    elif lang == "python":
        # 1. pickle / _pickle / cPickle / dill / cloudpickle
        has_restricted = "RestrictedUnpickler" in clean
        for m in _sr_attr("re", re).finditer(r"\b(?:pickle|_pickle|cPickle|dill|cloudpickle)\.(?:loads|load)\s*\(", clean):
            if has_restricted:
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-python-pickle-deserialize",
                title="Python unsafe pickle/dill deserialization",
                title_zh="Python pickle/dill 不安全反序列化可导致 RCE",
                description="pickle/dill/cloudpickle deserialization can execute arbitrary code when processing untrusted bytes.",
                cwe_id="CWE-502",
                severity="critical",
                category="deserialization",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Replace pickle with JSON/MessagePack or strictly restrict classes via a custom RestrictedUnpickler.",
            )

        # 2. marshal / shelve
        for m in _sr_attr("re", re).finditer(r"\b(?:marshal\.(?:loads|load)|shelve\.open)\s*\(", clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-python-marshal-shelve-deserialize",
                title="Python unsafe marshal/shelve deserialization",
                title_zh="Python marshal/shelve 不安全反序列化风险",
                description="marshal and shelve are not safe against malicious or untrusted serialized data.",
                cwe_id="CWE-502",
                severity="high",
                category="deserialization",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Use safe data formats such as JSON, SQLite, or protobuf instead of marshal/shelve.",
            )

        # 3. torch.load without weights_only=True
        for m in _sr_attr("re", re).finditer(r"\btorch\.load\s*\(", clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if _sr_attr("re", re).search(r"\bweights_only\s*=\s*True\b", args_str):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-python-torch-load-unsafe",
                title="PyTorch torch.load() missing weights_only=True",
                title_zh="PyTorch torch.load() 未设置 weights_only=True 存在反序列化 RCE 风险",
                description="torch.load() uses pickle by default unless weights_only=True is specified.",
                cwe_id="CWE-502",
                severity="high",
                category="deserialization",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Pass weights_only=True to torch.load() or migrate model weights to safetensors.",
            )

    elif lang in {"javascript", "typescript"}:
        # 1. JS/TS prototype pollution recursive merge / __proto__ / constructor.prototype
        for m in _sr_attr("re", re).finditer(
            r"(?:(?:\[\s*[\"']__proto__[\"']\s*\]|\.__proto__\b|\.constructor\.prototype\b)\s*(?:\[|=)|\b(?:deepMerge|mergeDeep|recursiveMerge|merge)\s*\([^)]*\)\s*\{)",
            clean,
        ):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(clean_lines, lineno, lang, max_before=4, max_after=16)
            window = "\n".join(clean_lines[ws:we])
            if _sr_attr("re", re).search(r"\b__proto__\b|\bconstructor\.prototype\b", m.group(0)):
                if _sr_attr("_PROTO_GUARD_RE", _PROTO_GUARD_RE).search(clean_lines[lineno - 1]) or _sr_attr("re", re).search(r"(?:===|!==|==|!=)\s*[\"']__proto__[\"']", clean_lines[lineno - 1]):
                    continue
            else:
                if not _sr_attr("re", re).search(r"\b[A-Za-z_]\w*\s*\[\s*[A-Za-z_]\w*\s*\]\s*=", window):
                    continue
                if _sr_attr("_PROTO_GUARD_RE", _PROTO_GUARD_RE).search(window):
                    continue
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-js-prototype-pollution-merge",
                title="JS/TS recursive merge or prototype assignment risks prototype pollution",
                title_zh="JS/TS 递归合并或原型链赋值存在原型污染风险",
                description="Dynamic object merge assigns keys without blocking __proto__, constructor, or prototype.",
                cwe_id="CWE-1321",
                severity="high",
                category="prototype_pollution",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Reject '__proto__', 'constructor', and 'prototype' keys during merges and prefer Object.create(null) or Map.",
            )

        # 2. JS/TS vm.runInNewContext / runInThisContext / vm.Script escape
        for m in _sr_attr("re", re).finditer(r"\b(?:vm\.(?:runInNewContext|runInThisContext|runInContext)|new\s+vm\.Script)\s*\(", clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if not args or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-js-vm-sandbox-escape",
                title="Node.js vm module executes dynamic code (sandbox escape risk)",
                title_zh="Node.js vm 模块执行动态代码存在沙箱逃逸风险",
                description="Node.js vm contexts are not a security boundary and can be escaped by untrusted code.",
                cwe_id="CWE-94",
                severity="critical",
                category="code_injection",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Do not run untrusted code in node:vm; use isolated-vm, OS sandboxes, or structured expression evaluators.",
            )

        # 3. JS/TS child_process spawn/execFile with shell: true
        for m in _sr_attr("re", re).finditer(r"\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(", clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(clean, m.end() - 1)
            if not _sr_attr("re", re).search(r"\bshell\s*:\s*true\b", args_str):
                continue
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if args and _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang) and (
                len(args) < 3 or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[1].strip("[] "), lang)
            ):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-js-child-process-shell-true",
                title="Node.js child_process enables shell: true with dynamic input",
                title_zh="Node.js child_process 启用 shell: true 并传入动态参数 (命令注入)",
                description="Setting shell: true on spawn/execFile exposes dynamic arguments to shell metacharacter injection.",
                cwe_id="CWE-78",
                severity="critical",
                category="command_injection",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Set shell: false (default) and pass arguments strictly as an array.",
            )
