"""JWT, weak randomness, TLS, memory-safety, and deep-language sink rules."""

from __future__ import annotations

import bisect
import re
from typing import Any, cast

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
    \b(?:(?:const|let|var|final|val|String)[ \t]+)?
    (?P<var>[A-Za-z_]\w{0,64})\b
    [ \t]*(?::=|=)[ \t]*
    [^;\n]{0,200}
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

_GO_MATH_RAND_IMPORT_RE = re.compile(
    r"""(?:\b(?P<alias>[A-Za-z_]\w{0,48})\b[ \t]+)?["']math/rand(?:/v2)?["']"""
)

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
    clean_lower = clean.lower()
    if "none" in clean_lower or "SigningMethodNone" in clean:
        for m in _sr_attr("_JWT_ALG_NONE_RE", _JWT_ALG_NONE_RE).finditer(clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            line_txt = clean_lines[lineno - 1]
            if _sr_attr("_ALG_NONE_REJECT_RE", _ALG_NONE_REJECT_RE).search(
                line_txt
            ) and "SigningMethodNone" not in m.group(0):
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
    if "verify" in clean or "ignoreExpiration" in clean:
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

    if "ParseUnverified" in clean or "parseClaimsJwt" in clean:
        for m in _sr_attr("re", re).finditer(r"\b(?:ParseUnverified|parseClaimsJwt)\s*\(", clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=5, max_after=20
            )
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

    if lang in {"javascript", "typescript"} and "jwt.decode" in clean:
        seen_js_decode_lines: set[int] = set()
        for m in _sr_attr("re", re).finditer(r"\bjwt\.decode\s*\(", clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            if lineno in seen_js_decode_lines:
                continue
            seen_js_decode_lines.add(lineno)
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=10, max_after=20
            )
            window = "\n".join(clean_lines[ws:we])
            if _sr_attr("re", re).search(r"\bcomplete\s*:\s*true\b", args_str) and _sr_attr(
                "re", re
            ).search(r"\bjwt\.verify\s*\(", window):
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
    if "jwt." in clean_lower:
        for m in _sr_attr("_JWT_CALL_SECRET_RE", _JWT_CALL_SECRET_RE).finditer(clean):
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            call_text = f"{m.group(0)}{args_str})"
            if len(args) >= 2:
                key_arg = args[1]
                # Public key passed with HS* or without explicit algorithm allowlist
                if _sr_attr("_PUBLIC_KEY_VAR_RE", _PUBLIC_KEY_VAR_RE).search(
                    key_arg
                ) and not _sr_attr("_SAFE_ASYM_ALG_RE", _SAFE_ASYM_ALG_RE).search(call_text):
                    if _sr_attr("_HS_ALG_RE", _HS_ALG_RE).search(call_text) or not _sr_attr(
                        "re", re
                    ).search(r"\balgorithms?\b", call_text):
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

    if "jwt" in clean_lower:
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

    if lang == "go" and "jwt.Parse" in clean:
        seen_go_parse_lines: set[int] = set()
        for m in _sr_attr("re", re).finditer(r"\bjwt\.Parse(?:WithClaims)?\s*\(", clean):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            if "func(" not in args_str and "func (" not in args_str:
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            if lineno in seen_go_parse_lines:
                continue
            seen_go_parse_lines.add(lineno)
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=10, max_after=25
            )
            window = args_str + "\n" + "\n".join(clean_lines[ws:we])
            if _sr_attr("re", re).search(
                r"\bjwt\.WithValidMethods\b|\b\w+\.Method\.\(\*jwt\.SigningMethod(?:RSA|ECDSA|Ed25519)\)|"
                r"\bSigningMethod(?:RSA|ECDSA)\b",
                window,
            ):
                continue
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
                    'Pass jwt.WithValidMethods([]string{"RS256"}) and assert token.Method '
                    "inside the keyfunc."
                ),
            )

    # 4. JWT kid header passed into file path or SQL query
    if "kid" not in clean and "getKeyId" not in clean:
        return
    kid_vars: list[tuple[str, int]] = []
    for m in _sr_attr("_KID_ASSIGN_RE", _KID_ASSIGN_RE).finditer(clean):
        var_name = m.group("var")
        if var_name and var_name not in {"if", "return"}:
            kid_vars.append(
                (var_name, _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start()))
            )

    path_sink_re = _sr_attr("_PATH_SINK_RE", _PATH_SINK_RE)
    sql_call_re = _sr_attr("_SQL_CALL_RE", _SQL_CALL_RE)
    sql_verb_re = _sr_attr("_SQL_VERB_RE", _SQL_VERB_RE)
    kid_inline_re = _sr_attr("_KID_INLINE_RE", _KID_INLINE_RE)
    re_mod = _sr_attr("re", re)

    for lineno, line_txt in enumerate(clean_lines, start=1):
        has_path = bool(path_sink_re.search(line_txt))
        sql_m = sql_call_re.search(line_txt) if sql_verb_re.search(line_txt) else None
        if not has_path and sql_m is None:
            continue
        inline_kid = bool(kid_inline_re.search(line_txt))
        active_vars: list[str] = []
        if not inline_kid:
            for var_name, assign_line in kid_vars:
                if (
                    assign_line < lineno <= assign_line + 35
                    and var_name in line_txt
                    and re_mod.search(rf"\b{re_mod.escape(var_name)}\b", line_txt)
                ):
                    active_vars.append(var_name)
        if not inline_kid and not active_vars:
            continue

        ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
            clean_lines, lineno, lang, max_before=15, max_after=3
        )
        guard_window = "\n".join(clean_lines[ws:lineno])

        if has_path and not _sr_attr("_PATH_ALLOWLIST_GUARD_RE", _PATH_ALLOWLIST_GUARD_RE).search(
            guard_window
        ):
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

        if sql_m is not None:
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                line_txt, sql_m.end() - 1
            )
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            # Parameterized queries pass kid as a separate parameter alongside placeholder
            if (
                len(args) >= 2
                and _sr_attr("_SQL_PARAM_MARKER_RE", _SQL_PARAM_MARKER_RE).search(args[0])
                and all(
                    not _sr_attr("re", re).search(rf"\b{_sr_attr('re', re).escape(v)}\b", args[0])
                    for v in active_vars
                )
            ):
                continue
            if _sr_attr("re", re).search(
                r"""f["']|`[^`]*\$\{|["']\s*(?:\+|\.|%)|\b(?:fmt\.Sprintf|\.format\s*\()""",
                args_str,
            ):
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
        if "math/rand" not in clean:
            return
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
        ws, _ = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
            clean_lines, lineno, lang, max_before=20, max_after=0
        )
        func_header = clean_lines[ws] if ws < len(clean_lines) else ""
        # Split camelCase and snake_case so reset_token / makeOtp match word boundaries.
        ctx_words = (
            _sr_attr("re", re)
            .sub(
                r"([a-z0-9])([A-Z])",
                r"\1 \2",
                "\n".join((*context_lines, func_header)),
            )
            .replace("_", " ")
        )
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
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            if not args_str.strip() or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(
                args_str, lang
            ):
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
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if len(args) < 2 or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(
                args[1], lang
            ):
                continue
            if _sr_attr("re", re).search(r"\bfilepath\.Base\s*\(", args_str):
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=5, max_after=10
            )
            window = "\n".join(clean_lines[ws:we])
            has_io = bool(
                _sr_attr("re", re).search(
                    r"\b(?:os\.(?:Open|ReadFile|WriteFile|Create|Remove)|ioutil\.ReadFile|http\.ServeFile)\s*\(",
                    window,
                )
            )
            if not has_io:
                continue
            has_guard = bool(
                _sr_attr("re", re).search(
                    r"\b(?:strings\.HasPrefix|filepath\.Rel|os\.Root)\b", window
                )
                and _sr_attr("re", re).search(
                    r"(?:filepath\.Separator|os\.PathSeparator|[\"']/[\"']|\"\.\.\")", window
                )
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
            if not _sr_attr("re", re).search(
                r"""\.arg\s*\(\s*["'](?:-c|/c|/C|-Command)["']\s*\)""", stmt_tail
            ):
                continue
            arg_calls = list(_sr_attr("re", re).finditer(r"\.arg\s*\(", stmt_tail))
            if len(arg_calls) < 2:
                continue
            cmd_arg, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                stmt_tail, arg_calls[1].end() - 1
            )
            if _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(cmd_arg, lang):
                continue
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="sem-rust-command-shell-injection",
                title="Rust Command spawns shell interpreter with dynamic command string",
                title_zh="Rust Command 调用 shell 并传入动态命令存在注入风险",
                description='Command::new("sh").arg("-c").arg(dynamic) passes non-static data to a shell interpreter.',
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
            end_limit = min(len(clean), brace_open + 2000)
            if clean.find("}", brace_open + 1, end_limit) == -1:
                continue
            depth = 0
            end_idx = brace_open
            for idx in range(brace_open, end_limit):
                if clean[idx] == "{":
                    depth += 1
                elif clean[idx] == "}":
                    depth -= 1
                    if depth == 0:
                        end_idx = idx
                        break
            block = clean[brace_open + 1 : end_idx]
            block_start_line = _sr_attr("_line_of_offset", _line_of_offset)(clean, m.start())
            ws, _ = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, block_start_line, lang, max_before=8, max_after=0
            )
            pre_ctx = "\n".join(clean_lines[ws:block_start_line])
            if _sr_attr("_UNSAFE_RAW_PTR_GUARD_RE", _UNSAFE_RAW_PTR_GUARD_RE).search(
                pre_ctx + "\n" + block
            ):
                continue
            deref_m = _sr_attr("re", re).search(
                r"(?:(?:=\s*|return\s+|;\s*|\(\s*|^\s*)\*\s*(?!mut\b|const\b)[a-zA-Z_]\w*|\b(?:ptr::read|ptr::write|ptr::copy_nonoverlapping|slice::from_raw_parts(?:_mut)?)\s*\()",
                block,
                _sr_attr("re", re).MULTILINE,
            )
            if not deref_m:
                continue
            lineno = _sr_attr("_line_of_offset", _line_of_offset)(
                clean, brace_open + 1 + deref_m.start()
            )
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
        for m in _sr_attr("re", re).finditer(
            r"\b(?:pickle|_pickle|cPickle|dill|cloudpickle)\.(?:loads|load)\s*\(", clean
        ):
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
        for m in _sr_attr("re", re).finditer(
            r"\b(?:marshal\.(?:loads|load)|shelve\.open)\s*\(", clean
        ):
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
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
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
            ws, we = _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                clean_lines, lineno, lang, max_before=4, max_after=16
            )
            window = "\n".join(clean_lines[ws:we])
            if _sr_attr("re", re).search(r"\b__proto__\b|\bconstructor\.prototype\b", m.group(0)):
                if _sr_attr("_PROTO_GUARD_RE", _PROTO_GUARD_RE).search(
                    clean_lines[lineno - 1]
                ) or _sr_attr("re", re).search(
                    r"(?:===|!==|==|!=)\s*[\"']__proto__[\"']", clean_lines[lineno - 1]
                ):
                    continue
            else:
                if not _sr_attr("re", re).search(
                    r"\b[A-Za-z_]\w*\s*\[\s*[A-Za-z_]\w*\s*\]\s*=", window
                ):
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
        for m in _sr_attr("re", re).finditer(
            r"\b(?:vm\.(?:runInNewContext|runInThisContext|runInContext)|new\s+vm\.Script)\s*\(",
            clean,
        ):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if not args or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(
                args[0], lang
            ):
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
        for m in _sr_attr("re", re).finditer(
            r"\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(", clean
        ):
            args_str, _ = _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(
                clean, m.end() - 1
            )
            if not _sr_attr("re", re).search(r"\bshell\s*:\s*true\b", args_str):
                continue
            args = _sr_attr("_split_top_level_args", _split_top_level_args)(args_str)
            if (
                args
                and _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(args[0], lang)
                and (
                    len(args) < 3
                    or _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(
                        args[1].strip("[] "), lang
                    )
                )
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

    _scan_crypto_ciphers_and_keys(file_path, clean, clean_lines, orig_lines, lang, out, seen)
    _scan_tls_and_secrets(file_path, clean, clean_lines, orig_lines, lang, out, seen)
    if lang in {"c", "cpp"}:
        _scan_c_cpp_memory(file_path, clean, clean_lines, orig_lines, lang, out, seen)
    elif lang == "go":
        _scan_go_unsafe_header(file_path, clean, clean_lines, orig_lines, lang, out, seen)


_LINE_REJECTION_GUARD_RE = re.compile(
    r"(?:!=|!==|==|===|\b(?:DISALLOWED|FORBIDDEN|DENY|BLOCKED|REJECT|UNSUPPORTED|INSECURE)\w*\b|"
    r"\b(?:raise|throw)\b)"
)

_AES_ECB_RE = re.compile(
    r"""
    (?:
        \bAES\.MODE_ECB\b
      | \bmodes\.ECB\s*\(
      | \bcreate(?:Cipher|Decipher)iv\s*\(\s*["']aes-(?:128|192|256)-ecb["']
      | \bCryptoJS\.mode\.ECB\b
      | \bCipher\.getInstance\s*\(\s*["']AES(?:/ECB(?:/[A-Za-z0-9]+)?)?["']
      | \bCipherMode\.ECB\b
      | \bEVP_aes_(?:128|192|256)_ecb\s*\(
      | \bCipher::aes_(?:128|192|256)_ecb\s*\(
      | \bOpenSSL::Cipher(?:::AES)?\.new\s*\(\s*["']aes-(?:128|192|256)-ecb["']
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)

_PHP_OPENSSL_ECB_RE = re.compile(
    r"""\bopenssl_(?:encrypt|decrypt)\s*\([^;\n]{0,200}["']aes-(?:128|192|256)-ecb["']""",
    re.IGNORECASE,
)

_DEPRECATED_CIPHER_RE = re.compile(
    r"""
    (?:
        \b(?:DES|DES3|ARC4|Blowfish)\.new\s*\(
      | \balgorithms\.(?:TripleDES|Blowfish|ARC4|CAST5|SEED|IDEA)\s*\(
      | \bcreate(?:Cipher|Decipher)(?:iv)?\s*\(\s*["'](?:des(?:-[a-z0-9-]+)?|3des|rc4|arcfour|bf(?:-[a-z0-9-]+)?|blowfish)["']
      | \bCryptoJS\.(?:DES|TripleDES|RC4|RC4Drop)\b
      | \bCipher\.getInstance\s*\(\s*["'](?:DES|DESede|3DES|RC4|ARCFOUR|Blowfish|RC2)(?:/[^"'\n]*)?["']
      | \b(?:des\.New(?:TripleDES)?Cipher|rc4\.NewCipher|blowfish\.NewCipher)\s*\(
      | \bmcrypt_(?:encrypt|decrypt)\s*\(
      | \bnew\s+(?:DES|TripleDES|RC2)CryptoServiceProvider\s*\(
      | \b(?:DES|TripleDES|RC2)\.Create\s*\(
      | \bEVP_(?:des_|des_ede|rc4|bf_|cast5_|idea_)[A-Za-z0-9_]*\s*\(
      | \bOpenSSL::Cipher\.new\s*\(\s*["'](?:des(?:-[a-z0-9-]+)?|rc4|bf(?:-[a-z0-9-]+)?|blowfish)["']
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)

_PHP_OPENSSL_DEPRECATED_RE = re.compile(
    r"""\bopenssl_(?:encrypt|decrypt)\s*\([^;\n]{0,200}["'](?:des(?:-[a-z0-9-]+)?|rc4|bf(?:-[a-z0-9-]+)?|blowfish)["']""",
    re.IGNORECASE,
)

_INT_LITERAL_RE = re.compile(r"^(?:0[xX][0-9A-Fa-f_]+|[0-9][0-9_]*)$")
_IDENT_RE = re.compile(r"^[A-Za-z_]\w*$")

_STATIC_BYTES_EXPR_RE = re.compile(
    r"""
    (?:
        ^(?:b|u|r|rb|br)?["'][^"'\n]*["'](?:\s*\*\s*\d+)?$
      | ^(?:bytes|bytearray)\s*\(\s*\d+\s*\)$
      | ^bytes\.fromhex\s*\(\s*["'][0-9a-fA-F]*["']\s*\)$
      | ^["'][^"'\n]*["']\.encode\s*\([^)\n]*\)$
      | ^Buffer\.alloc\s*\(\s*\d+(?:\s*,\s*0)?\s*\)$
      | ^Buffer\.from\s*\(\s*(?:["'][^"'\n]*["']|\[[0-9xXa-fA-F,\s]*\])\s*(?:,\s*["'][^"'\n]*["']\s*)?\)$
      | ^new\s+Uint8Array\s*\(\s*(?:\d+|\[[0-9xXa-fA-F,\s]*\])\s*\)$
      | ^["'][^"'\n]*["']\.getBytes\s*\([^)\n]*\)$
      | ^new\s+byte\s*\[\s*\d+\s*\]$
      | ^(?:new\s+byte\s*\[\s*\]\s*)?\{[0-9xXa-fA-F,\s]*\}$
      | ^byteArrayOf\s*\([^)\n]*\)$
      | ^ByteArray\s*\(\s*\d+\s*\)$
      | ^\[\s*\]byte\s*\(\s*["'][^"'\n]*["']\s*\)$
      | ^make\s*\(\s*\[\s*\]byte\s*,[^;\n]+\)$
      | ^\[\s*(?:\d+)?\s*\]byte\s*\{[^}\n]*\}$
      | ^str_repeat\s*\(\s*["'][^"'\n]*["']\s*,\s*\d+\s*\)$
      | ^Encoding\.\w+\.GetBytes\s*\(\s*["'][^"'\n]*["']\s*\)$
      | ^Convert\.FromBase64String\s*\(\s*["'][^"'\n]*["']\s*\)$
    )
    """,
    re.VERBOSE,
)

_CSPRNG_CALL_RE = re.compile(
    r"\b(?:os\.urandom|secrets\.token_bytes|crypto\.randomBytes|crypto\.randomFillSync|"
    r"crypto\.getRandomValues|SecureRandom|rand\.Read|io\.ReadFull|random_bytes|"
    r"openssl_random_pseudo_bytes|RandomNumberGenerator|RNGCryptoServiceProvider|"
    r"RAND_bytes|getrandom|arc4random_buf)\b"
)

_CIPHER_CTX_RE = re.compile(
    r"\b(?:AES|AESGCM|ChaCha20Poly1305|modes\.(?:CBC|CFB|OFB|CTR|GCM)|Cipher\.getInstance|"
    r"createCipheriv|createDecipheriv|IvParameterSpec|GCMParameterSpec|NewCBCEncrypter|"
    r"NewCBCDecrypter|NewGCM|openssl_encrypt|EVP_EncryptInit_ex|EVP_DecryptInit_ex)\b"
)

_WEAK_HASH_RE = re.compile(
    r"""
    (?:
        \bhashlib\.(?:md5|sha1)\s*\(
      | \bhashlib\.new\s*\(\s*["'](?:md5|sha1)["']
      | \b(?:crypto\.)?createHash\s*\(\s*["'](?:md5|sha1)["']\s*\)
      | \bMessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']\s*\)
      | \bDigestUtils\.(?:md5|sha1)(?:Hex)?\s*\(
      | \b(?:md5|sha1)\.(?:New|Sum)\s*\(
      | \b(?:MD5|SHA1)\.Create\s*\(
      | \bnew\s+(?:MD5|SHA1)(?:CryptoServiceProvider|Managed)\s*\(
      | \b(?:md5::compute|Md5::new|Sha1::new)\s*\(
    )
    """,
    re.VERBOSE,
)

_PHP_WEAK_HASH_RE = re.compile(r"\b(?:md5|sha1)\s*\(")

_PASSWORD_CTX_RE = re.compile(
    r"\b(?:password|passwd|pwd|passcode|passphrase|user\s+pass|raw\s+pass|plain\s+pass|"
    r"hash\s+pass|verify\s+pass|check\s+pass|store\s+pass|save\s+pass|credential)\b",
    re.IGNORECASE,
)

_TLS_PY_HTTP_CTX_RE = re.compile(
    r"\b(?:requests|httpx|aiohttp|urllib3|session|client|Session|Client|AsyncClient|"
    r"get|post|put|delete|patch|head|request)\b"
)

_TLS_JAVA_NOOP_RE = re.compile(
    r"\b(?:ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier(?:\.INSTANCE)?|"
    r"TrustAllStrategy(?:\.INSTANCE)?|TrustAllManager|TrustAllCerts|TrustAll|"
    r"InsecureTrustManagerFactory)\b"
)

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----"
)

_PEM_CHECK_GUARD_RE = re.compile(
    r"""(?:\.(?:startswith|startsWith|includes|contains|indexOf|find)\s*\(|"""
    r"""(?:==|===|!=|!==|\bin\b)\s*["']-----BEGIN|re\.compile\s*\()"""
)

_HMAC_VAR_ASSIGN_RE = re.compile(
    r"""
    \b(?P<name>[A-Za-z_]{0,24}hmac[A-Za-z_]{0,24}(?:key|secret)|HMAC_(?:SECRET|KEY|SIGNING_KEY)|WEBHOOK_SECRET|SIGNING_SECRET)\b
    \s*(?::=|=)\s*
    (?:
        (?:os\.getenv|os\.environ\.get|getenv|env\.get)\s*\([^,\n]+,\s*(?P<lit1>b?["'][^"'\n]+["'])
      | (?:process\.env\.\w+|os\.getenv\([^)\n]+\)|os\.environ\.get\([^)\n]+\))\s*(?:\|\||\?\?|\bor\b)\s*(?P<lit2>b?["'][^"'\n]+["'])
      | (?P<lit3>b?["'][^"'\n]+["'])
    )
    """,
    re.IGNORECASE | re.VERBOSE,
)

_C_FIXED_BUF_RE = re.compile(
    r"\b(?:(?:unsigned|signed)\s+)?(?:char|wchar_t|uint8_t|int8_t|uint16_t|int16_t|int|short|byte|std::byte)"
    r"\s+(?P<name>[A-Za-z_]\w*)\s*\[\s*(?P<cap>[A-Za-z_0-9]+)\s*\]"
    r"|\bstd::array\s*<[^,>\n]+,\s*(?P<cap2>[A-Za-z_0-9]+)\s*>\s+(?P<name2>[A-Za-z_]\w*)"
)

_C_OVERFLOW_GUARD_RE = re.compile(
    r"\b(?:__builtin_(?:mul|add)_overflow|ckd_(?:mul|add)|SafeInt|SIZE_MAX\s*[/\-]|"
    r"INT_MAX\s*[/\-]|UINT_MAX\s*[/\-]|UINT32_MAX\s*[/\-]|check_mul_overflow|size_mul)\b"
    r"|\bif\s*\([^)\n]{0,120}>\s*(?:MAX_[A-Z0-9_]+|SIZE_MAX|UINT_MAX|INT_MAX|0x[0-9a-fA-F]+|\d{2,})\b"
)

_C_ALLOC_ASSIGN_RE = re.compile(
    r"(?:^|[;\n])[ \t]*(?:(?:const|static)[ \t]+)?(?:(?:size_t|ssize_t|uint\w*|int|unsigned|long|auto)[ \t]+)?"
    r"(?P<var>[A-Za-z_]\w*)[ \t]*=[ \t]*(?P<rhs>[^\s;\n][^;\n]*);"
)

_C_FREE_STMT_RE = re.compile(
    r"(?:\bfree\s*\(\s*(?P<ptr>[A-Za-z_]\w*)\s*\)\s*;|\bdelete(?:\s*\[\s*\])?\s+(?P<dptr>[A-Za-z_]\w*)\s*;)"
)

_C_FUNC_BOUNDARY_RE = re.compile(
    r"^\}[ \t]*$"
    r"|^(?!(?:if|for|while|switch|catch|else|return)\b)[A-Za-z_~][^;\n()=]*\([^;\n)]*\)(?:[ \t]+const)?(?:[ \t]*\{)?[ \t]*$"
    r"|^[ \t]+(?!(?:if|for|while|switch|catch|else|return)\b)[A-Za-z_~][^;\n()=]{0,120}[ \t*&:][A-Za-z_~]\w*[ \t]*\([^;\n)]*\)(?:[ \t]+(?:const|noexcept|override|final)){0,4}[ \t]*\{[ \t]*$"
)

_STATIC_IV_SINKS_BY_LANG: dict[str, list[tuple[re.Pattern[str], int, tuple[str, ...]]]] = {
    "python": [
        (re.compile(r"\bAES\.new\s*\("), 2, ("iv", "nonce")),
        (re.compile(r"\bmodes\.(?:CBC|CFB|OFB|CTR|GCM)\s*\("), 0, ("initialization_vector",)),
        (re.compile(r"\.(?:encrypt|decrypt)\s*\("), 0, ("nonce",)),
    ],
    "javascript": [(re.compile(r"\b(?:crypto\.)?create(?:Cipher|Decipher)iv\s*\("), 2, ())],
    "typescript": [(re.compile(r"\b(?:crypto\.)?create(?:Cipher|Decipher)iv\s*\("), 2, ())],
    "java": [
        (re.compile(r"\bnew\s+IvParameterSpec\s*\("), 0, ()),
        (re.compile(r"\bnew\s+GCMParameterSpec\s*\("), 1, ()),
    ],
    "kotlin": [
        (re.compile(r"\bIvParameterSpec\s*\("), 0, ()),
        (re.compile(r"\bGCMParameterSpec\s*\("), 1, ()),
    ],
    "go": [
        (
            re.compile(
                r"\bcipher\.New(?:CBCEncrypter|CBCDecrypter|CFBEncrypter|CFBDecrypter|OFB|CTR)\s*\("
            ),
            1,
            (),
        ),
        (re.compile(r"\b(?:gcm|aead)\.(?:Seal|Open)\s*\("), 1, ()),
    ],
    "php": [(re.compile(r"\bopenssl_encrypt\s*\("), 4, ())],
    "c": [(re.compile(r"\bEVP_(?:Encrypt|Decrypt)Init_ex\s*\("), 4, ())],
    "cpp": [(re.compile(r"\bEVP_(?:Encrypt|Decrypt)Init_ex\s*\("), 4, ())],
}

_BCRYPT_SINKS_BY_LANG: dict[str, list[tuple[re.Pattern[str], int, tuple[str, ...]]]] = {
    "python": [(re.compile(r"\bbcrypt\.gensalt\s*\("), 0, ("rounds",))],
    "javascript": [(re.compile(r"\bbcrypt\.(?:hash|hashSync|genSalt|genSaltSync)\s*\("), 1, ())],
    "typescript": [(re.compile(r"\bbcrypt\.(?:hash|hashSync|genSalt|genSaltSync)\s*\("), 1, ())],
    "java": [
        (re.compile(r"\bBCrypt\.gensalt\s*\("), 0, ()),
        (re.compile(r"\bnew\s+BCryptPasswordEncoder\s*\("), 0, ()),
    ],
    "kotlin": [
        (re.compile(r"\bBCrypt\.gensalt\s*\("), 0, ()),
        (re.compile(r"\bBCryptPasswordEncoder\s*\("), 0, ()),
    ],
    "go": [(re.compile(r"\bbcrypt\.GenerateFromPassword\s*\("), 1, ())],
}

_PBKDF2_SINKS_BY_LANG: dict[
    str, list[tuple[re.Pattern[str], int, tuple[str, ...], int, tuple[str, ...]]]
] = {
    "python": [
        (re.compile(r"\bhashlib\.pbkdf2_hmac\s*\("), 2, ("salt",), 3, ("iterations",)),
        (re.compile(r"\bPBKDF2HMAC\s*\("), 2, ("salt",), 3, ("iterations",)),
    ],
    "javascript": [(re.compile(r"\b(?:crypto\.)?pbkdf2(?:Sync)?\s*\("), 1, (), 2, ())],
    "typescript": [(re.compile(r"\b(?:crypto\.)?pbkdf2(?:Sync)?\s*\("), 1, (), 2, ())],
    "java": [(re.compile(r"\bnew\s+PBEKeySpec\s*\("), 1, (), 2, ())],
    "kotlin": [(re.compile(r"\bPBEKeySpec\s*\("), 1, (), 2, ())],
    "go": [(re.compile(r"\bpbkdf2\.Key\s*\("), 1, (), 2, ())],
    "csharp": [(re.compile(r"\bnew\s+Rfc2898DeriveBytes\s*\("), 1, (), 2, ())],
}

_SCRYPT_SINKS_BY_LANG: dict[
    str, list[tuple[re.Pattern[str], int, tuple[str, ...], int, tuple[str, ...]]]
] = {
    "python": [
        (re.compile(r"\bhashlib\.scrypt\s*\("), 1, ("salt",), 2, ("n",)),
        (re.compile(r"\bScrypt\s*\("), 0, ("salt",), 2, ("n",)),
    ],
    "javascript": [(re.compile(r"\b(?:crypto\.)?scrypt(?:Sync)?\s*\("), 1, (), 3, ())],
    "typescript": [(re.compile(r"\b(?:crypto\.)?scrypt(?:Sync)?\s*\("), 1, (), 3, ())],
    "go": [(re.compile(r"\bscrypt\.Key\s*\("), 1, (), 2, ())],
}

_HMAC_CALL_SINKS_BY_LANG: dict[str, list[tuple[re.Pattern[str], int]]] = {
    "python": [(re.compile(r"\bhmac\.(?:new|digest)\s*\("), 0)],
    "javascript": [(re.compile(r"\b(?:crypto\.)?createHmac\s*\("), 1)],
    "typescript": [(re.compile(r"\b(?:crypto\.)?createHmac\s*\("), 1)],
    "go": [(re.compile(r"\bhmac\.New\s*\("), 1)],
    "php": [(re.compile(r"\bhash_hmac\s*\("), 2)],
    "java": [(re.compile(r"\bnew\s+SecretKeySpec\s*\("), 0)],
    "kotlin": [(re.compile(r"\bSecretKeySpec\s*\("), 0)],
    "csharp": [(re.compile(r"\bnew\s+HMAC(?:SHA256|SHA512|SHA1|MD5)\s*\("), 0)],
}


def _build_line_starts(text: str) -> list[int]:
    """Build 0-based start offsets for each line to enable O(log N) offset->line lookup."""
    starts: list[int] = [0]
    pos = text.find("\n")
    while pos != -1:
        starts.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return starts


def _fast_line_of(line_starts: list[int], offset: int) -> int:
    return bisect.bisect_right(line_starts, max(0, offset))


def _bounded_pre_ctx(
    clean: str,
    clean_lines: list[str],
    line_starts: list[int],
    offset: int,
    lineno: int,
    lang: str,
    max_lines: int = 15,
    max_chars: int = 1500,
) -> str:
    ws, _ = cast(
        tuple[int, int],
        _sr_attr("_find_enclosing_window", _find_enclosing_window)(
            clean_lines, lineno, lang, max_before=max_lines, max_after=0
        ),
    )
    start_off = max(line_starts[ws] if ws < len(line_starts) else 0, offset - max_chars)
    return clean[start_off:offset]


def _bounded_call_args(clean: str, paren_idx: int, limit: int = 512) -> tuple[str, list[str]]:
    """Extract balanced call arguments over a bounded slice to guarantee O(1) work."""
    tail = clean[paren_idx : min(len(clean), paren_idx + limit)]
    if ")" not in tail:
        return "", []
    args_str, _ = cast(
        tuple[str, int],
        _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(tail, 0),
    )
    args = cast(list[str], _sr_attr("_split_top_level_args", _split_top_level_args)(args_str))
    return args_str, args


def _bounded_brace_body(clean: str, brace_idx: int, limit: int = 1500) -> str:
    """Extract balanced {...} body over a bounded slice to prevent quadratic scans."""
    if brace_idx < 0 or brace_idx >= len(clean) or clean[brace_idx] != "{":
        return ""
    end_limit = min(len(clean), brace_idx + limit)
    depth = 0
    quote: str | None = None
    i = brace_idx
    while i < end_limit:
        ch = clean[i]
        if quote is not None:
            if quote != "`" and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in {"'", '"', "`"}:
            quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return clean[brace_idx + 1 : i]
        i += 1
    return clean[brace_idx + 1 : end_limit]


def _parse_int_literal(expr: str) -> int | None:
    s = expr.strip()
    if "=" in s and not s.startswith(("=", "!")):
        _, _, rhs = s.partition("=")
        s = rhs.strip()
    if not _INT_LITERAL_RE.match(s):
        return None
    try:
        if s.lower().startswith("0x"):
            return int(s, 16)
        return int(s.replace("_", ""), 10)
    except ValueError:
        return None


def _resolve_int_const(expr: str, pre_ctx: str) -> int | None:
    val = _parse_int_literal(expr)
    if val is not None:
        return val
    s = expr.strip()
    if "=" in s and not s.startswith(("=", "!")):
        _, _, rhs = s.partition("=")
        s = rhs.strip()
    if not _IDENT_RE.match(s):
        return None
    rx = re.compile(rf"\b{re.escape(s)}\s*(?::=|=)(?!=)\s*(0[xX][0-9A-Fa-f_]+|[0-9][0-9_]*)\b")
    last_val: int | None = None
    for m in rx.finditer(pre_ctx):
        parsed = _parse_int_literal(m.group(1))
        if parsed is not None:
            last_val = parsed
    return last_val


def _strip_kw_label(expr: str) -> str:
    s = expr.strip()
    m = re.match(r"^[A-Za-z_]\w*\s*=\s*([^\s][\s\S]*)$", s)
    return m.group(1).strip() if m else s


def _kw_or_pos_arg(args: list[str], kw_names: tuple[str, ...], pos: int) -> str | None:
    for arg in args:
        for kw in kw_names:
            if re.match(rf"^{re.escape(kw)}\s*=", arg.strip()):
                return _strip_kw_label(arg)
    if pos < len(args):
        candidate = args[pos].strip()
        if not re.match(r"^[A-Za-z_]\w*\s*=", candidate):
            return candidate
    return None


def _is_static_or_zero_bytes(expr: str, pre_ctx: str, lang: str) -> bool:
    s = _strip_kw_label(expr)
    if not s:
        return False
    if _STATIC_BYTES_EXPR_RE.match(s):
        return not (lang in {"javascript", "typescript"} and s.startswith("`") and "${" in s)
    if not _IDENT_RE.match(s):
        return False
    esc = re.escape(s)
    # Check if variable is populated by CSPRNG before sink.
    csprng_fill = re.search(
        rf"(?:nextBytes|randomFillSync|getRandomValues|rand\.Read|ReadFull|Fill|GetBytes|"
        rf"RAND_bytes|getrandom|arc4random_buf)\s*\([^)\n]*\b{esc}\b",
        pre_ctx,
    )
    if csprng_fill:
        return False
    assign_rx = re.compile(
        rf"(?:^|[;\n])[ \t]*(?:(?:const|let|var|final|val|static|byte[ \t]*\[\]|uint8_t[ \t]+\*?)[ \t]+)?"
        rf"{esc}[ \t]*(?::=|=)(?!=)[ \t]*([^\s\n;][^\n;]*)"
    )
    last_rhs: str | None = None
    for m in assign_rx.finditer(pre_ctx):
        last_rhs = m.group(1).strip()
    if last_rhs is None:
        return bool(lang == "go" and re.search(rf"\bvar\s+{esc}\s+\[\d+\]byte\b", pre_ctx))
    if _CSPRNG_CALL_RE.search(last_rhs):
        return False
    return bool(_STATIC_BYTES_EXPR_RE.match(last_rhs))


def _emit_redacted_secret(
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
    *,
    rule_id: str,
    title: str,
    title_zh: str,
    description: str,
    cwe_id: str,
    severity: str,
    category: str,
    language: str,
    confidence: str,
    file_path: str,
    line: int,
    orig_lines: list[str],
    remediation: str,
    secret_literal: str | None = None,
) -> None:
    before_len = len(out)
    _sr_attr("_emit", _emit)(
        out,
        seen,
        rule_id=rule_id,
        title=title,
        title_zh=title_zh,
        description=description,
        cwe_id=cwe_id,
        severity=severity,
        category=category,
        language=language,
        confidence=confidence,
        file_path=file_path,
        line=line,
        orig_lines=orig_lines,
        remediation=remediation,
        redact_secret=True,
    )
    if len(out) <= before_len:
        return
    finding = out[-1]
    snippet = str(finding.get("snippet") or "")
    if secret_literal:
        if secret_literal in snippet:
            snippet = snippet.replace(secret_literal, '"<redacted>"')
        raw_inner = secret_literal.lstrip("bBuU").strip("\"'`")
        if len(raw_inner) >= 3 and raw_inner in snippet:
            snippet = snippet.replace(raw_inner, "<redacted>")
    pem_idx = snippet.find("PRIVATE KEY-----")
    if pem_idx != -1:
        tail_start = pem_idx + len("PRIVATE KEY-----")
        if snippet[tail_start:].strip("\"'` \\n"):
            snippet = snippet[:tail_start] + " <redacted>"
    max_chars = int(_sr_attr("_MAX_SNIPPET_CHARS", 240))
    snippet = snippet[:max_chars]
    finding["snippet"] = snippet
    finding["evidence"] = snippet


def _scan_crypto_ciphers_and_keys(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    line_starts = _build_line_starts(clean)
    clean_lower = clean.lower()

    # 1. AES-ECB mode
    if "ecb" in clean_lower or "aes" in clean_lower:
        ecb_re = _PHP_OPENSSL_ECB_RE if lang == "php" else _AES_ECB_RE
        for m in ecb_re.finditer(clean):
            lineno = _fast_line_of(line_starts, m.start())
            if _LINE_REJECTION_GUARD_RE.search(clean_lines[lineno - 1]):
                continue
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="v34-crypto-aes-ecb-mode",
                title="AES cipher configured in insecure ECB mode",
                title_zh="AES 使用不安全的 ECB 分组模式",
                description=(
                    "AES-ECB encrypts identical plaintext blocks into identical ciphertext blocks "
                    "without semantic security or integrity protection."
                ),
                cwe_id="CWE-327",
                severity="high",
                category="crypto",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Use authenticated encryption such as AES-GCM (MODE_GCM / AES/GCM/NoPadding) or ChaCha20-Poly1305.",
            )

    # 2. Deprecated/broken symmetric ciphers (DES, 3DES, RC4/ARC4, Blowfish)
    if any(
        tok in clean_lower
        for tok in (
            "des",
            "rc4",
            "rc2",
            "arc4",
            "arcfour",
            "blowfish",
            "bf-",
            "bf_",
            "cast5",
            "seed",
            "idea",
            "mcrypt_",
        )
    ):
        dep_re = _PHP_OPENSSL_DEPRECATED_RE if lang == "php" else _DEPRECATED_CIPHER_RE
        for m in dep_re.finditer(clean):
            lineno = _fast_line_of(line_starts, m.start())
            if _LINE_REJECTION_GUARD_RE.search(clean_lines[lineno - 1]):
                continue
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="v34-crypto-deprecated-cipher",
                title="Deprecated or broken symmetric cipher used (DES/3DES/RC4/Blowfish)",
                title_zh="使用已被淘汰的弱对称加密算法 (DES/3DES/RC4/Blowfish)",
                description=(
                    "Legacy ciphers such as DES, 3DES, RC4/ARC4, and Blowfish suffer from small "
                    "key/block sizes or statistical biases enabling plaintext recovery."
                ),
                cwe_id="CWE-327",
                severity="high",
                category="crypto",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Migrate symmetric encryption to AES-256-GCM or ChaCha20-Poly1305.",
            )

    # 3. Static or zero IV/nonce in AES-CBC/GCM/ChaCha20
    _scan_static_iv_nonce(file_path, clean, clean_lines, orig_lines, line_starts, lang, out, seen)

    # 4. Weak PBKDF2/scrypt/bcrypt cost or missing/static salt
    _scan_weak_kdf(file_path, clean, clean_lines, orig_lines, line_starts, lang, out, seen)

    # 5. MD5/SHA1 used for password hashing
    if "md5" in clean_lower or "sha1" in clean_lower or "sha-1" in clean_lower:
        hash_re = _PHP_WEAK_HASH_RE if lang == "php" else _WEAK_HASH_RE
        for m in hash_re.finditer(clean):
            lineno = _fast_line_of(line_starts, m.start())
            line_txt = clean_lines[lineno - 1]
            if lang == "python" and re.search(r"\busedforsecurity\s*=\s*False\b", line_txt):
                continue
            ws, we = cast(
                tuple[int, int],
                _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                    clean_lines, lineno, lang, max_before=15, max_after=3
                ),
            )
            func_header = clean_lines[ws] if ws < len(clean_lines) else ""
            ctx_start = max(ws, lineno - 3)
            ctx_end = min(we, lineno + 2)
            ctx_raw = "\n".join((*clean_lines[ctx_start:ctx_end], func_header))
            ctx_words = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", ctx_raw).replace("_", " ")
            if not _PASSWORD_CTX_RE.search(ctx_words):
                continue
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="v34-crypto-weak-password-hash",
                title="MD5/SHA-1 used for password hashing",
                title_zh="使用 MD5/SHA-1 弱哈希算法存储或校验密码",
                description=(
                    "Fast unsalted cryptographic hashes like MD5 and SHA-1 allow rapid offline "
                    "brute-force and rainbow-table cracking of passwords."
                ),
                cwe_id="CWE-328",
                severity="high",
                category="crypto",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Use Argon2id, scrypt, or bcrypt with a high work factor and per-password random salt.",
            )

    # 6. RSA PKCS1v15 encryption
    _scan_rsa_pkcs1v15(file_path, clean, clean_lines, orig_lines, line_starts, lang, out, seen)

    # 7. Weak RSA/DSA key size (< 2048 bits)
    _scan_weak_key_size(file_path, clean, clean_lines, orig_lines, line_starts, lang, out, seen)


def _scan_static_iv_nonce(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    line_starts: list[int],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    flagged_vars: set[str] = set()
    for rx, pos_idx, kw_names in _STATIC_IV_SINKS_BY_LANG.get(lang, ()):
        for m in rx.finditer(clean):
            matched_text = m.group(0)
            if matched_text.startswith("."):
                recv_slice = clean[max(0, m.start() - 120) : m.start()]
                is_direct_aead = bool(
                    re.search(r"\b(?:AESGCM|ChaCha20Poly1305|AESCCM)\s*\([^)\n]*\)\s*$", recv_slice)
                )
                is_var_aead = False
                if not is_direct_aead:
                    rm = re.search(r"\b([A-Za-z_]\w*)\s*$", recv_slice)
                    if rm:
                        rname = re.escape(rm.group(1))
                        is_var_aead = bool(
                            re.search(
                                rf"\b{rname}\s*=\s*(?:AESGCM|ChaCha20Poly1305|AESCCM)\s*\(",
                                clean[max(0, m.start() - 1200) : m.start()],
                            )
                        )
                if not (is_direct_aead or is_var_aead):
                    continue
            args_str, args = _bounded_call_args(clean, m.end() - 1)
            if matched_text.startswith("AES.new") and "MODE_ECB" in args_str:
                continue
            iv_arg = _kw_or_pos_arg(args, kw_names, pos_idx)
            if not iv_arg:
                continue
            stripped_iv = _strip_kw_label(iv_arg)
            lineno = _fast_line_of(line_starts, m.start())
            pre_ctx = (
                _bounded_pre_ctx(clean, clean_lines, line_starts, m.start(), lineno, lang, 20)
                if _IDENT_RE.match(stripped_iv)
                else ""
            )
            if _is_static_or_zero_bytes(iv_arg, pre_ctx, lang):
                if _IDENT_RE.match(stripped_iv):
                    flagged_vars.add(stripped_iv)
                _sr_attr("_emit", _emit)(
                    out,
                    seen,
                    rule_id="v34-crypto-static-iv-nonce",
                    title="Static or zero IV/nonce used in symmetric cipher",
                    title_zh="对称加密使用固定或全零 IV/Nonce",
                    description=(
                        "Reusing or zero-initializing an IV or nonce in CBC, CTR, GCM, or ChaCha20 "
                        "leaks plaintext equality and breaks AEAD authenticity."
                    ),
                    cwe_id="CWE-329",
                    severity="high",
                    category="crypto",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation="Generate a fresh CSPRNG IV/nonce per encryption (os.urandom, secrets.token_bytes, crypto.randomBytes, SecureRandom).",
                )

    # C# aes.IV = ... and standalone static iv/nonce assignments in cipher context
    if lang == "csharp":
        for m in re.finditer(r"\.\s*IV\s*=\s*([^;\n]+);", clean):
            rhs = m.group(1).strip()
            lineno = _fast_line_of(line_starts, m.start())
            pre_ctx = (
                _bounded_pre_ctx(clean, clean_lines, line_starts, m.start(), lineno, lang, 15)
                if _IDENT_RE.match(rhs)
                else ""
            )
            if _is_static_or_zero_bytes(rhs, pre_ctx, lang):
                _sr_attr("_emit", _emit)(
                    out,
                    seen,
                    rule_id="v34-crypto-static-iv-nonce",
                    title="Static or zero IV assigned to .NET symmetric cipher",
                    title_zh=".NET 对称加密算法配置固定或全零 IV",
                    description="Assigning a hardcoded or zero-filled byte array to cipher.IV compromises confidentiality.",
                    cwe_id="CWE-329",
                    severity="high",
                    category="crypto",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation="Use RandomNumberGenerator.Fill(iv) or cipher.GenerateIV().",
                )

    if _CIPHER_CTX_RE.search(clean):
        for m in re.finditer(
            r"(?:^|[;\n])[ \t]*(?:(?:const|let|var|final|val)[ \t]+)?(?P<name>(?:aes_)?(?:iv|nonce))[ \t]*(?::=|=)(?!=)[ \t]*(?P<rhs>[^\s\n;][^\n;]*)",
            clean,
        ):
            name = m.group("name")
            if name in flagged_vars:
                continue
            rhs = m.group("rhs").strip()
            if _CSPRNG_CALL_RE.search(rhs):
                continue
            if not _is_static_or_zero_bytes(rhs, "", lang):
                continue
            lineno = _fast_line_of(line_starts, m.start())
            ws, we = cast(
                tuple[int, int],
                _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                    clean_lines, lineno, lang, max_before=5, max_after=15
                ),
            )
            post_ctx = "\n".join(clean_lines[lineno:we])
            if re.search(
                rf"(?:nextBytes|randomFillSync|getRandomValues|rand\.Read|ReadFull|Fill|RAND_bytes)\s*\([^)\n]*\b{re.escape(name)}\b",
                post_ctx,
            ):
                continue
            if _CIPHER_CTX_RE.search("\n".join(clean_lines[ws:we])):
                _sr_attr("_emit", _emit)(
                    out,
                    seen,
                    rule_id="v34-crypto-static-iv-nonce",
                    title="Static or zero IV/nonce assigned in cryptographic routine",
                    title_zh="加密流程中将 IV/Nonce 赋值为常量或全零字节",
                    description="A static or zero-filled IV/nonce compromises CBC/CTR/GCM/ChaCha20 confidentiality.",
                    cwe_id="CWE-329",
                    severity="high",
                    category="crypto",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation="Generate a fresh random IV/nonce per encryption using a CSPRNG.",
                )


def _scan_weak_kdf(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    line_starts: list[int],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    def _emit_kdf(lineno: int, detail: str) -> None:
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="v34-crypto-weak-kdf-cost",
            title=f"Weak KDF/password-hashing cost or static salt ({detail})",
            title_zh="密钥派生或密码哈希参数过弱或使用固定盐值",
            description=(
                f"Password hashing or key derivation uses insufficient work factor or non-random salt ({detail}), "
                "weakening resistance to offline GPU/ASIC cracking."
            ),
            cwe_id="CWE-916",
            severity="high",
            category="crypto",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Use >=100,000 PBKDF2 iterations (SHA-256), scrypt N >= 16384, or bcrypt cost >= 10 with a CSPRNG salt.",
        )

    clean_lower = clean.lower()
    # 1. bcrypt low rounds/cost (< 10)
    if "bcrypt" in clean_lower:
        for rx, pos, kws in _BCRYPT_SINKS_BY_LANG.get(lang, ()):
            for m in rx.finditer(clean):
                _, args = _bounded_call_args(clean, m.end() - 1)
                cost_arg = _kw_or_pos_arg(args, kws, pos)
                if "genSalt" in m.group(0) and pos == 1 and args:
                    cost_arg = args[0]
                if not cost_arg:
                    continue
                if "bcrypt.MinCost" in cost_arg:
                    _emit_kdf(_fast_line_of(line_starts, m.start()), "bcrypt.MinCost")
                    continue
                cost = _parse_int_literal(cost_arg)
                if cost is None and _IDENT_RE.match(_strip_kw_label(cost_arg)):
                    lineno = _fast_line_of(line_starts, m.start())
                    pre_ctx = _bounded_pre_ctx(
                        clean, clean_lines, line_starts, m.start(), lineno, lang
                    )
                    cost = _resolve_int_const(cost_arg, pre_ctx)
                if cost is not None and cost < 10:
                    _emit_kdf(_fast_line_of(line_starts, m.start()), f"bcrypt cost={cost} < 10")

    if lang == "php" and "password_hash" in clean:
        for m in re.finditer(r"\bpassword_hash\s*\(", clean):
            args_str, _ = _bounded_call_args(clean, m.end() - 1)
            cm = re.search(r"""["']cost["']\s*=>\s*(\d+)""", args_str)
            if cm and int(cm.group(1)) < 10:
                _emit_kdf(
                    _fast_line_of(line_starts, m.start()), f"PHP bcrypt cost={cm.group(1)} < 10"
                )

    # 2. PBKDF2 iterations < 100000 or static/empty salt
    if any(tok in clean_lower for tok in ("pbkdf2", "pbekeyspec", "rfc2898derivebytes")):
        for rx, salt_pos, salt_kws, iter_pos, iter_kws in _PBKDF2_SINKS_BY_LANG.get(lang, ()):
            for m in rx.finditer(clean):
                _, args = _bounded_call_args(clean, m.end() - 1)
                iter_arg = _kw_or_pos_arg(args, iter_kws, iter_pos)
                salt_arg = _kw_or_pos_arg(args, salt_kws, salt_pos)
                if iter_arg is None and salt_arg is None:
                    continue
                p_lineno: int | None = None
                p_pre_ctx: str | None = None

                if iter_arg is not None:
                    iters = _parse_int_literal(iter_arg)
                    if iters is None and _IDENT_RE.match(_strip_kw_label(iter_arg)):
                        p_lineno = _fast_line_of(line_starts, m.start())
                        p_pre_ctx = _bounded_pre_ctx(
                            clean, clean_lines, line_starts, m.start(), p_lineno, lang
                        )
                        iters = _resolve_int_const(iter_arg, p_pre_ctx)
                    if iters is not None and iters < 100_000:
                        ln = (
                            p_lineno
                            if p_lineno is not None
                            else _fast_line_of(line_starts, m.start())
                        )
                        _emit_kdf(ln, f"PBKDF2 iterations={iters} < 100000")
                        continue
                if salt_arg is not None:
                    stripped_salt = _strip_kw_label(salt_arg)
                    ctx_s = ""
                    if _IDENT_RE.match(stripped_salt):
                        if p_lineno is None:
                            p_lineno = _fast_line_of(line_starts, m.start())
                        if p_pre_ctx is None:
                            p_pre_ctx = _bounded_pre_ctx(
                                clean, clean_lines, line_starts, m.start(), p_lineno, lang
                            )
                        ctx_s = p_pre_ctx
                    if _is_static_or_zero_bytes(salt_arg, ctx_s, lang):
                        ln = (
                            p_lineno
                            if p_lineno is not None
                            else _fast_line_of(line_starts, m.start())
                        )
                        _emit_kdf(ln, "PBKDF2 static/empty salt")

    # 3. scrypt N/cost < 16384 or static/empty salt
    if "scrypt" in clean_lower:
        for rx, salt_pos, salt_kws, n_pos, n_kws in _SCRYPT_SINKS_BY_LANG.get(lang, ()):
            for m in rx.finditer(clean):
                _, args = _bounded_call_args(clean, m.end() - 1)
                n_arg = _kw_or_pos_arg(args, n_kws, n_pos)
                salt_arg = _kw_or_pos_arg(args, salt_kws, salt_pos)
                if n_arg is None and salt_arg is None:
                    continue
                lineno = _fast_line_of(line_starts, m.start())
                pre_ctx_s: str | None = None
                if n_arg is not None:
                    if "scrypt" in m.group(0) and n_pos == 3:
                        nm = re.search(r"\b(?:N|cost)\s*:\s*(\d+)\b", n_arg)
                        n_val = int(nm.group(1)) if nm else None
                    else:
                        n_val = _parse_int_literal(n_arg)
                        if n_val is None and _IDENT_RE.match(_strip_kw_label(n_arg)):
                            pre_ctx_s = _bounded_pre_ctx(
                                clean, clean_lines, line_starts, m.start(), lineno, lang
                            )
                            n_val = _resolve_int_const(n_arg, pre_ctx_s)
                    if n_val is not None and n_val < 16384:
                        _emit_kdf(lineno, f"scrypt N={n_val} < 16384")
                        continue
                if salt_arg is not None:
                    if _IDENT_RE.match(_strip_kw_label(salt_arg)) and pre_ctx_s is None:
                        pre_ctx_s = _bounded_pre_ctx(
                            clean, clean_lines, line_starts, m.start(), lineno, lang
                        )
                    if _is_static_or_zero_bytes(salt_arg, pre_ctx_s or "", lang):
                        _emit_kdf(lineno, "scrypt static/empty salt")


def _scan_rsa_pkcs1v15(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    line_starts: list[int],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    def _emit_pkcs(lineno: int) -> None:
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="v34-crypto-rsa-pkcs1v15",
            title="RSA encryption uses vulnerable PKCS#1 v1.5 padding",
            title_zh="RSA 加密使用易受 Bleichenbacher 攻击的 PKCS#1 v1.5 填充",
            description=(
                "RSA PKCS#1 v1.5 encryption padding is vulnerable to adaptive chosen-ciphertext "
                "padding-oracle attacks (Bleichenbacher)."
            ),
            cwe_id="CWE-327",
            severity="high",
            category="crypto",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Use RSA-OAEP with SHA-256 (padding.OAEP / RSA/ECB/OAEPWithSHA-256AndMGF1Padding / RSA_PKCS1_OAEP_PADDING).",
        )

    if lang == "python":
        for m in re.finditer(r"\bPKCS1_v1_5\.new\s*\(", clean):
            _emit_pkcs(_fast_line_of(line_starts, m.start()))
        for m in re.finditer(r"\bpadding\.PKCS1v15\s*\(", clean):
            lineno = _fast_line_of(line_starts, m.start())
            ctx = "\n".join(clean_lines[max(0, lineno - 6) : min(len(clean_lines), lineno + 2)])
            if re.search(r"\.(?:sign|verify)\s*\(", ctx) and not re.search(
                r"\.(?:encrypt|decrypt)\s*\(", ctx
            ):
                continue
            _emit_pkcs(lineno)
    elif lang in {"javascript", "typescript"}:
        for m in re.finditer(r"\bRSA_PKCS1_PADDING\b", clean):
            lineno = _fast_line_of(line_starts, m.start())
            ctx = "\n".join(clean_lines[max(0, lineno - 3) : min(len(clean_lines), lineno + 2)])
            if re.search(r"\b(?:sign|verify)\s*\(", ctx) and not re.search(
                r"\b(?:publicEncrypt|privateDecrypt)\s*\(", ctx
            ):
                continue
            _emit_pkcs(lineno)
    elif lang in {"java", "kotlin"}:
        for m in re.finditer(
            r"""\bCipher\.getInstance\s*\(\s*["']RSA(?:/(?:ECB|NONE)/PKCS1Padding)?["']\s*\)""",
            clean,
        ):
            _emit_pkcs(_fast_line_of(line_starts, m.start()))
    elif lang == "go":
        for m in re.finditer(
            r"\brsa\.(?:EncryptPKCS1v15|DecryptPKCS1v15|DecryptPKCS1v15SessionKey)\s*\(", clean
        ):
            _emit_pkcs(_fast_line_of(line_starts, m.start()))
    elif lang == "php":
        for m in re.finditer(r"\bopenssl_(?:public_encrypt|private_decrypt)\s*\(", clean):
            args_str, args = _bounded_call_args(clean, m.end() - 1)
            if "OPENSSL_PKCS1_OAEP_PADDING" in args_str:
                continue
            if "OPENSSL_PKCS1_PADDING" in args_str or len(args) < 4:
                _emit_pkcs(_fast_line_of(line_starts, m.start()))
    elif lang == "csharp":
        for m in re.finditer(r"\bRSAEncryptionPadding\.Pkcs1\b", clean):
            _emit_pkcs(_fast_line_of(line_starts, m.start()))
        for m in re.finditer(r"\.\s*(?:Encrypt|Decrypt)\s*\(", clean):
            _, args = _bounded_call_args(clean, m.end() - 1)
            if len(args) == 2 and args[1].strip() == "false":
                lineno = _fast_line_of(line_starts, m.start())
                ws, we = cast(
                    tuple[int, int],
                    _sr_attr("_find_enclosing_window", _find_enclosing_window)(
                        clean_lines, lineno, lang, max_before=15, max_after=3
                    ),
                )
                if re.search(
                    r"\b(?:RSA|RSACryptoServiceProvider)\b", "\n".join(clean_lines[ws:we])
                ):
                    _emit_pkcs(lineno)


def _scan_weak_key_size(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    line_starts: list[int],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    def _emit_keysize(lineno: int, bits: int) -> None:
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="v34-crypto-weak-key-size",
            title=f"Weak asymmetric RSA/DSA key size ({bits} bits < 2048)",
            title_zh="非对称加密密钥长度过短 (< 2048 位)",
            description=(
                f"RSA/DSA key generation uses {bits} bits, below the 2048-bit minimum required "
                "to withstand modern factoring attacks."
            ),
            cwe_id="CWE-326",
            severity="high",
            category="crypto",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Use at least 2048-bit (preferably 3072/4096-bit) RSA keys or Ed25519/P-256 ECC keys.",
        )

    if lang == "python":
        for m in re.finditer(
            r"\b(?:(?:rsa|dsa)\.generate_private_key|(?:RSA|DSA)\.generate)\s*\(", clean
        ):
            _, args = _bounded_call_args(clean, m.end() - 1)
            pos = 0 if "RSA.generate" in m.group(0) or "DSA.generate" in m.group(0) else 1
            if "dsa." in m.group(0):
                pos = 0
            size_arg = _kw_or_pos_arg(args, ("key_size", "bits"), pos)
            if size_arg:
                lineno = _fast_line_of(line_starts, m.start())
                bits = _parse_int_literal(size_arg)
                if bits is None and _IDENT_RE.match(_strip_kw_label(size_arg)):
                    pre_ctx = _bounded_pre_ctx(
                        clean, clean_lines, line_starts, m.start(), lineno, lang, 10
                    )
                    bits = _resolve_int_const(size_arg, pre_ctx)
                if bits is not None and bits < 2048:
                    _emit_keysize(lineno, bits)
    elif lang in {"javascript", "typescript"}:
        for m in re.finditer(r"\bgenerateKeyPair(?:Sync)?\s*\(", clean):
            args_str, args = _bounded_call_args(clean, m.end() - 1)
            if not args or not re.match(
                r"""^["'](?:rsa|rsa-pss|dsa)["']$""", args[0].strip(), re.IGNORECASE
            ):
                continue
            mm = re.search(r"\bmodulusLength\s*:\s*(\d+)\b", args_str)
            if mm and int(mm.group(1)) < 2048:
                _emit_keysize(_fast_line_of(line_starts, m.start()), int(mm.group(1)))
    elif lang in {"java", "kotlin"}:
        for m in re.finditer(
            r"""\bKeyPairGenerator\.getInstance\s*\(\s*["'](?:RSA|DSA)["']\s*\)""", clean
        ):
            lineno = _fast_line_of(line_starts, m.start())
            for off in range(lineno - 1, min(len(clean_lines), lineno + 8)):
                im = re.search(r"\.\s*initialize\s*\(\s*(\d+)\b", clean_lines[off])
                if im and int(im.group(1)) < 2048:
                    _emit_keysize(off + 1, int(im.group(1)))
                    break
    elif lang == "go":
        for m in re.finditer(r"\brsa\.GenerateKey\s*\(", clean):
            _, args = _bounded_call_args(clean, m.end() - 1)
            if len(args) >= 2:
                bits = _parse_int_literal(args[1])
                if bits is not None and bits < 2048:
                    _emit_keysize(_fast_line_of(line_starts, m.start()), bits)
        for m in re.finditer(r"\bdsa\.L1024N160\b", clean):
            _emit_keysize(_fast_line_of(line_starts, m.start()), 1024)
    elif lang == "php":
        for m in re.finditer(r"\bopenssl_pkey_new\s*\(", clean):
            args_str, _ = _bounded_call_args(clean, m.end() - 1)
            bm = re.search(r"""["']private_key_bits["']\s*=>\s*(\d+)""", args_str)
            if bm and int(bm.group(1)) < 2048 and "OPENSSL_KEYTYPE_EC" not in args_str:
                _emit_keysize(_fast_line_of(line_starts, m.start()), int(bm.group(1)))
    elif lang == "csharp":
        for m in re.finditer(
            r"\b(?:new\s+(?:RSA|DSA)CryptoServiceProvider|(?:RSA|DSA)\.Create)\s*\(\s*(\d+)\s*\)",
            clean,
        ):
            bits = int(m.group(1))
            if bits < 2048:
                _emit_keysize(_fast_line_of(line_starts, m.start()), bits)
    elif lang in {"c", "cpp"}:
        for m in re.finditer(r"\b(?:RSA_generate_key(?:_ex)?|EVP_RSA_gen)\s*\(", clean):
            _, args = _bounded_call_args(clean, m.end() - 1)
            idx = 1 if "RSA_generate_key_ex" in m.group(0) else 0
            if idx < len(args):
                bits = _parse_int_literal(args[idx])
                if bits is not None and bits < 2048:
                    _emit_keysize(_fast_line_of(line_starts, m.start()), bits)


def _scan_tls_and_secrets(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    line_starts = _build_line_starts(clean)

    def _emit_tls(lineno: int, detail: str) -> None:
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="v34-crypto-tls-verify-disabled",
            title=f"TLS certificate verification disabled ({detail})",
            title_zh="TLS 证书校验被禁用存在中间人攻击风险",
            description=(
                f"Disabling TLS certificate or hostname verification ({detail}) allows attackers "
                "to intercept traffic with forged certificates."
            ),
            cwe_id="CWE-295",
            severity="high",
            category="tls",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Keep TLS peer and hostname verification enabled and configure a trusted CA bundle.",
        )

    # Note: Go InsecureSkipVerify and C# ServerCertificateCustomValidationCallback are already handled.
    if lang == "python":
        for m in re.finditer(
            r"\bverify\s*=\s*False\b|\bssl\._create_unverified_context\s*\(|\bssl\.CERT_NONE\b|"
            r"\.check_hostname\s*=\s*False\b|\bTCPConnector\s*\(",
            clean,
        ):
            matched = m.group(0)
            lineno = _fast_line_of(line_starts, m.start())
            line_txt = clean_lines[lineno - 1]
            if matched.startswith("TCPConnector"):
                args_str, _ = _bounded_call_args(clean, m.end() - 1)
                if not re.search(r"\bssl\s*=\s*False\b", args_str):
                    continue
                _emit_tls(lineno, "aiohttp TCPConnector(ssl=False)")
                continue
            if "CERT_NONE" in matched and _LINE_REJECTION_GUARD_RE.search(line_txt):
                continue
            if "verify" in matched and "check_hostname" not in matched:
                if re.search(r"\bjwt\.|^\s*def\s+", line_txt):
                    continue
                ctx = "\n".join(clean_lines[max(0, lineno - 3) : min(len(clean_lines), lineno + 1)])
                if not _TLS_PY_HTTP_CTX_RE.search(ctx):
                    continue
            _emit_tls(lineno, matched.strip())

    elif lang in {"javascript", "typescript"}:
        for m in re.finditer(
            r"""\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0["']?|\brejectUnauthorized\s*:\s*false\b""",
            clean,
        ):
            _emit_tls(_fast_line_of(line_starts, m.start()), m.group(0).strip())

    elif lang in {"java", "kotlin"}:
        for m in re.finditer(r"\bcheckServerTrusted\s*\(", clean):
            paren_tail = clean[m.end() - 1 : min(len(clean), m.end() + 400)]
            if ")" not in paren_tail or "{" not in paren_tail:
                continue
            _, end_paren = cast(
                tuple[str, int],
                _sr_attr("_extract_balanced_parens", _extract_balanced_parens)(paren_tail, 0),
            )
            after_paren = paren_tail[end_paren + 1 :]
            brace_rel = after_paren.find("{")
            if brace_rel == -1:
                continue
            body = _bounded_brace_body(clean, m.end() - 1 + end_paren + 1 + brace_rel)
            if re.match(r"^(?:return\s*;)?\s*$", body.strip()):
                _emit_tls(
                    _fast_line_of(line_starts, m.start()),
                    "empty X509TrustManager.checkServerTrusted",
                )
        for m in _TLS_JAVA_NOOP_RE.finditer(clean):
            lineno = _fast_line_of(line_starts, m.start())
            if clean_lines[lineno - 1].lstrip().startswith("import "):
                continue
            _emit_tls(lineno, m.group(0))
        for m in re.finditer(r"\bnew\s+HostnameVerifier\s*\(\s*\)\s*\{", clean):
            body = _bounded_brace_body(clean, m.end() - 1, limit=500)
            if re.search(r"\breturn\s+true\s*;", body) and not re.search(
                r"\b(?:equals|verify|getDefaultHostnameVerifier)\b", body
            ):
                _emit_tls(
                    _fast_line_of(line_starts, m.start()), "HostnameVerifier always returns true"
                )

    elif lang == "php":
        for m in re.finditer(
            r"""["']verify_peer(?:_name)?["']\s*=>\s*false\b|["']verify["']\s*=>\s*false\b|"""
            r"""\bCURLOPT_SSL_VERIFYPEER\b\s*,\s*(?:false|0)\b|\bCURLOPT_SSL_VERIFYHOST\b\s*,\s*0\b""",
            clean,
            re.IGNORECASE,
        ):
            lineno = _fast_line_of(line_starts, m.start())
            if '"verify"' in m.group(0).replace("'", '"') and not re.search(
                r"\b(?:guzzle|http|client|curl|ssl|tls|RequestOptions)\b",
                "\n".join(clean_lines[max(0, lineno - 4) : min(len(clean_lines), lineno + 4)]),
                re.IGNORECASE,
            ):
                continue
            _emit_tls(lineno, m.group(0).strip())

    elif lang == "rust":
        for m in re.finditer(
            r"\.danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)", clean
        ):
            _emit_tls(_fast_line_of(line_starts, m.start()), m.group(0))

    elif lang in {"c", "cpp"}:
        for m in re.finditer(
            r"\bSSL_VERIFY_NONE\b|\bCURLOPT_SSL_VERIFYPEER\b\s*,\s*0L?\b|\bCURLOPT_SSL_VERIFYHOST\b\s*,\s*0L?\b",
            clean,
        ):
            lineno = _fast_line_of(line_starts, m.start())
            if "SSL_VERIFY_NONE" in m.group(0) and _LINE_REJECTION_GUARD_RE.search(
                clean_lines[lineno - 1]
            ):
                continue
            _emit_tls(lineno, m.group(0))

    elif lang == "ruby":
        for m in re.finditer(r"\bOpenSSL::SSL::VERIFY_NONE\b", clean):
            lineno = _fast_line_of(line_starts, m.start())
            if _LINE_REJECTION_GUARD_RE.search(clean_lines[lineno - 1]):
                continue
            _emit_tls(lineno, "OpenSSL::SSL::VERIFY_NONE")

    # Hardcoded PEM private key
    if "PRIVATE KEY-----" in clean:
        for m in _PEM_PRIVATE_KEY_RE.finditer(clean):
            lineno = _fast_line_of(line_starts, m.start())
            line_txt = clean_lines[lineno - 1]
            if _PEM_CHECK_GUARD_RE.search(line_txt):
                continue
            _emit_redacted_secret(
                out,
                seen,
                rule_id="v34-crypto-hardcoded-pem-private-key",
                title="Hardcoded PEM private key embedded in source code",
                title_zh="源码中硬编码 PEM 私钥材料",
                description=(
                    "Embedding private cryptographic keys directly in source code exposes sensitive "
                    "signing or decryption credentials to anyone with repository access."
                ),
                cwe_id="CWE-798",
                severity="critical",
                category="crypto",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Store private keys in a secrets manager/HSM and load them at runtime from secure storage.",
            )

    # Hardcoded HMAC secret literal or fallback
    clean_lower = clean.lower()
    if "hmac" in clean_lower or "secret" in clean_lower:
        for m in _HMAC_VAR_ASSIGN_RE.finditer(clean):
            if _sr_attr("_JWT_SECRET_ASSIGN_RE", _JWT_SECRET_ASSIGN_RE).search(m.group(0)):
                continue
            lit = m.group("lit1") or m.group("lit2") or m.group("lit3") or ""
            if len(lit.lstrip("bBuU").strip("\"'")) < 3:
                continue
            lineno = _fast_line_of(line_starts, m.start())
            _emit_redacted_secret(
                out,
                seen,
                rule_id="v34-crypto-hardcoded-hmac-secret",
                title="Hardcoded HMAC secret literal or default fallback",
                title_zh="HMAC 密钥使用硬编码字面量或默认回退值",
                description=(
                    "An HMAC signing key is assigned a hardcoded literal or fallback default value, "
                    "enabling attackers to forge message authentication tags."
                ),
                cwe_id="CWE-798",
                severity="high",
                category="crypto",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation="Load HMAC secrets strictly from a secrets manager or fail closed when missing.",
                secret_literal=lit,
            )

    if "hmac" in clean_lower or "secretkeyspec" in clean_lower:
        for rx, key_idx in _HMAC_CALL_SINKS_BY_LANG.get(lang, ()):
            for m in rx.finditer(clean):
                args_str, args = _bounded_call_args(clean, m.end() - 1)
                if "SecretKeySpec" in m.group(0) and "hmac" not in args_str.lower():
                    continue
                if len(args) <= key_idx:
                    continue
                key_arg = _strip_kw_label(args[key_idx])
                lit_m = re.search(
                    r"""(?:^\s*|\b(?:or|\|\||\?\?)\s*|\[?\]byte\s*\(\s*|GetBytes\s*\(\s*|"""
                    r"""(?:getenv|environ\.get|env\.get)\s*\([^,\n]+,\s*)(b?["'][^"'\n]{3,}["'])""",
                    key_arg,
                )
                if not lit_m and not (
                    key_arg.startswith(('"', "'", 'b"', "b'"))
                    and len(key_arg.lstrip("bB").strip("\"'")) >= 3
                ):
                    continue
                lit_val = lit_m.group(1) if lit_m else key_arg
                if key_arg.endswith(".getBytes()") or ".getBytes(" in key_arg:
                    gm = re.match(r"""^\s*(["'][^"'\n]{3,}["'])\.getBytes\s*\(""", key_arg)
                    if not gm:
                        continue
                    lit_val = gm.group(1)
                elif not lit_m and not _sr_attr("_is_static_literal_expr", _is_static_literal_expr)(
                    key_arg.lstrip("bB"), lang
                ):
                    continue
                lineno = _fast_line_of(line_starts, m.start())
                _emit_redacted_secret(
                    out,
                    seen,
                    rule_id="v34-crypto-hardcoded-hmac-secret",
                    title="Hardcoded literal key passed to HMAC primitive",
                    title_zh="HMAC 运算传入硬编码字面量密钥",
                    description="Passing a hardcoded string/bytes literal as the HMAC key compromises MAC integrity.",
                    cwe_id="CWE-798",
                    severity="high",
                    category="crypto",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation="Inject a high-entropy key from environment/KMS rather than embedding a literal.",
                    secret_literal=lit_val,
                )


def _c_func_pre_context(
    clean: str, clean_lines: list[str], line_starts: list[int], offset: int, lineno: int
) -> str:
    """Return bounded enclosing C/C++ function text preceding `offset`, stopping at function boundaries."""
    start_line = max(0, lineno - 40)
    for idx in range(lineno - 2, max(-1, lineno - 41), -1):
        raw_line = clean_lines[idx]
        if ";" in raw_line:
            continue
        if _C_FUNC_BOUNDARY_RE.match(raw_line):
            start_line = idx + 1 if raw_line.rstrip() == "}" else idx
            break
    start_off = max(line_starts[start_line] if start_line < len(line_starts) else 0, offset - 2000)
    return clean[start_off:offset]


def _has_unchecked_arith(expr: str, pre_ctx: str, *, check_guard: bool = True) -> bool:
    """Return True if `expr` performs * or + with a non-constant variable and lacks overflow guards."""
    if "*" not in expr and "+" not in expr:
        return False
    if check_guard and _C_OVERFLOW_GUARD_RE.search(pre_ctx):
        return False
    stripped = re.sub(r"\bsizeof\s*\([^)\n]*\)", "1", expr)
    stripped = re.sub(r"\bstrlen\s*\([^)\n]*\)", "", stripped)
    return bool(re.search(r"\b[A-Za-z_]\w*\b", stripped))


def _scan_c_cpp_memory(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    line_starts = _build_line_starts(clean)
    all_fixed_bufs: list[tuple[int, str, str]] = [
        (bm.start(), bname, bcap)
        for bm in _C_FIXED_BUF_RE.finditer(clean)
        if (bname := bm.group("name") or bm.group("name2"))
        and (bcap := bm.group("cap") or bm.group("cap2"))
    ]

    # 1. C/C++ unchecked memcpy/memmove/strncpy length from variable into fixed buffer
    if all_fixed_bufs:
        for m in re.finditer(r"\b(?P<fn>memcpy|memmove|strncpy)\s*\(", clean):
            _, args = _bounded_call_args(clean, m.end() - 1)
            if len(args) < 3:
                continue
            dst_raw = re.sub(
                r"^\(\s*(?:void|char|uint8_t|unsigned\s+char)\s*\*\s*\)\s*", "", args[0].strip()
            )
            dst_raw = dst_raw.lstrip("&").strip()
            dst_m = re.match(r"^([A-Za-z_]\w*)(?:\.data\s*\(\s*\)|\[\s*0\s*\])?$", dst_raw)
            if not dst_m:
                continue
            dst_name = dst_m.group(1)
            len_expr = args[2].strip()
            if re.match(rf"^sizeof\s*\(\s*{re.escape(dst_name)}\s*\)(?:\s*-\s*1)?$", len_expr):
                continue

            lineno = _fast_line_of(line_starts, m.start())
            pre_ctx = _c_func_pre_context(clean, clean_lines, line_starts, m.start(), lineno)
            pre_start_off = m.start() - len(pre_ctx)
            cap: str | None = None
            for buf_off, bname, bcap in all_fixed_bufs:
                if pre_start_off <= buf_off < m.start() and bname == dst_name:
                    cap = bcap
            if cap is None:
                continue

            if re.search(r"\b(?:std::)?min\s*\(", len_expr, re.IGNORECASE) and (
                f"sizeof({dst_name})" in len_expr.replace(" ", "") or cap in len_expr
            ):
                continue
            lit_len = _parse_int_literal(len_expr)
            lit_cap = _parse_int_literal(cap)
            if lit_len is not None and lit_cap is not None and lit_len <= lit_cap:
                continue

            len_idents = [
                tok
                for tok in re.findall(r"\b[A-Za-z_]\w*\b", len_expr)
                if tok not in {"sizeof", "strlen"}
            ]
            bound_pattern = rf"(?:sizeof\s*\(\s*{re.escape(dst_name)}\s*\)|{re.escape(cap)})"
            guarded = False
            if len_idents:
                ident_alt = "|".join(re.escape(i) for i in dict.fromkeys(len_idents))
                guarded = bool(
                    re.search(
                        rf"(?:(?:{ident_alt})\b[^;\n]{{0,40}}(?:<=?|>=?)\s*{bound_pattern}"
                        rf"|{bound_pattern}[^;\n]{{0,40}}(?:<=?|>=?)\s*\b(?:{ident_alt})\b)",
                        pre_ctx,
                    )
                )
            if guarded:
                continue
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="v34-mem-c-unchecked-copy",
                title=f"C/C++ unchecked {m.group('fn')}() length into fixed buffer '{dst_name}[{cap}]'",
                title_zh=f"C/C++ {m.group('fn')}() 向定长缓冲区拷贝时缺少长度上界校验",
                description=(
                    f"{m.group('fn')}() copies a variable or oversized length into fixed-size buffer "
                    f"'{dst_name}[{cap}]' without a bounds check against buffer capacity."
                ),
                cwe_id="CWE-120",
                severity="high",
                category="memory_safety",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=f"Validate length <= sizeof({dst_name}) (or sizeof({dst_name}) - 1 for strings) before copying.",
            )

    # 2. C/C++ arithmetic overflow before malloc/calloc/realloc
    if "*" in clean or "+" in clean:
        file_has_guard = bool(_C_OVERFLOW_GUARD_RE.search(clean))
        for m in re.finditer(r"\b(?P<fn>malloc|calloc|realloc)\s*\(", clean):
            fn = m.group("fn")
            _, args = _bounded_call_args(clean, m.end() - 1)
            if not args:
                continue
            if fn == "malloc":
                targets = [args[0]]
            elif fn == "realloc" and len(args) >= 2:
                targets = [args[1]]
            elif fn == "calloc" and len(args) >= 2:
                targets = [a for a in args[:2] if "*" in a or "+" in a]
            else:
                targets = []

            arg_idents = {
                tok
                for expr in (args if fn == "calloc" else targets)
                for tok in re.findall(r"^[A-Za-z_]\w*$", expr.strip())
            }
            if not any("*" in e or "+" in e for e in targets) and not arg_idents:
                continue

            lineno = _fast_line_of(line_starts, m.start())
            pre_ctx = _c_func_pre_context(clean, clean_lines, line_starts, m.start(), lineno)
            overflow_hit = any(
                _has_unchecked_arith(expr, pre_ctx, check_guard=file_has_guard) for expr in targets
            )
            if (
                not overflow_hit
                and arg_idents
                and not (file_has_guard and _C_OVERFLOW_GUARD_RE.search(pre_ctx))
            ):
                for am in _C_ALLOC_ASSIGN_RE.finditer(pre_ctx):
                    if am.group("var") in arg_idents and _has_unchecked_arith(
                        am.group("rhs"), pre_ctx, check_guard=file_has_guard
                    ):
                        overflow_hit = True
                        break
            if overflow_hit:
                _sr_attr("_emit", _emit)(
                    out,
                    seen,
                    rule_id="v34-mem-c-alloc-int-overflow",
                    title=f"C/C++ potential integer overflow before {fn}()",
                    title_zh=f"C/C++ {fn}() 内存分配尺寸计算存在整数溢出风险",
                    description=(
                        f"Allocation size passed to {fn}() computes an unchecked multiplication or addition "
                        "that can wrap around and allocate an undersized heap buffer."
                    ),
                    cwe_id="CWE-190",
                    severity="critical",
                    category="memory_safety",
                    language=lang,
                    confidence="high",
                    file_path=file_path,
                    line=lineno,
                    orig_lines=orig_lines,
                    remediation="Use calloc(n, elem_size) directly or validate with __builtin_mul_overflow / SIZE_MAX division.",
                )

    # 3. C/C++ potential use-after-free (free(p) followed by deref without p = NULL)
    for m in re.finditer(_C_FREE_STMT_RE, clean):
        ptr = m.group("ptr") or m.group("dptr")
        if not ptr:
            continue
        esc = re.escape(ptr)
        tail = clean[m.end() : min(len(clean), m.end() + 1500)]
        deref_rx = re.compile(
            rf"(?<!\.)(?<!->)\b{esc}\s*(?:->|\[)"
            rf"|(?<![A-Za-z0-9_.*>&])\*\s*{esc}\b"
            rf"|\bfree\s*\(\s*{esc}\s*\)"
            rf"|\b(?:memcpy|memmove|strcpy|strcmp|strlen|printf|fprintf)\s*\([^;\n]{{0,120}}(?<!\.)(?<!->)\b{esc}\b"
        )
        null_or_reassign_rx = re.compile(rf"^(?:\s|\n)*(?:{esc}\s*=\s*(?!=))")
        term_rx = re.compile(r"\b(?:return|goto|break|continue|throw)\b|\b(?:exit|abort)\s*\(")

        depth = 0
        quote: str | None = None
        stmt_start = 0
        uaf_offset: int | None = None
        i = 0
        n = len(tail)
        while i < n:
            ch = tail[i]
            if quote is not None:
                if ch == "\\":
                    i += 2
                    continue
                if ch == quote:
                    quote = None
                i += 1
                continue
            if ch in {"'", '"'}:
                quote = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth < 0:
                    break
            elif ch == ";":
                stmt = tail[stmt_start : i + 1]
                cur_stmt_start = stmt_start
                stmt_start = i + 1
                stmt_no_sizeof = re.sub(r"\bsizeof\s*\([^;\n)]*\)", "", stmt)
                dm = deref_rx.search(stmt_no_sizeof)
                if depth == 0 and null_or_reassign_rx.match(stmt) and not dm:
                    break
                if dm:
                    dm_orig = deref_rx.search(stmt)
                    uaf_offset = m.end() + cur_stmt_start + (dm_orig.start() if dm_orig else 0)
                    break
                if depth == 0 and term_rx.search(stmt):
                    break
            i += 1

        if uaf_offset is not None:
            lineno = _fast_line_of(line_starts, uaf_offset)
            _sr_attr("_emit", _emit)(
                out,
                seen,
                rule_id="v34-mem-c-use-after-free",
                title=f"C/C++ potential use-after-free of pointer '{ptr}'",
                title_zh=f"C/C++ 指针 '{ptr}' 释放后未置空并再次解引用 (UAF)",
                description=(
                    f"Pointer '{ptr}' is freed and subsequently dereferenced or passed to a sink "
                    "without being reset to NULL or reassigned."
                ),
                cwe_id="CWE-416",
                severity="critical",
                category="memory_safety",
                language=lang,
                confidence="high",
                file_path=file_path,
                line=lineno,
                orig_lines=orig_lines,
                remediation=f"Assign {ptr} = NULL immediately after free({ptr}) and do not access it afterwards.",
            )


def _scan_go_unsafe_header(
    file_path: str,
    clean: str,
    clean_lines: list[str],
    orig_lines: list[str],
    lang: str,
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    has_unsafe = "unsafe." in clean or '"unsafe"' in clean
    if not has_unsafe:
        return
    line_starts = _build_line_starts(clean)
    rx = re.compile(
        r"\breflect\.(?:SliceHeader|StringHeader)\b"
        r"|\(\s*\*\s*(?:\[\s*\]byte|string)\s*\)\s*\(\s*unsafe\.Pointer\s*\("
    )
    for m in rx.finditer(clean):
        lineno = _fast_line_of(line_starts, m.start())
        _sr_attr("_emit", _emit)(
            out,
            seen,
            rule_id="v34-mem-go-unsafe-slice-header",
            title="Go unsafe.Pointer slice/string header reinterpretation",
            title_zh="Go 使用 unsafe.Pointer 与 SliceHeader/StringHeader 重解释切片或字符串头",
            description=(
                "Reinterpreting memory via reflect.SliceHeader, reflect.StringHeader, or "
                "*(*string/[]byte)(unsafe.Pointer(...)) violates Go pointer rules and risks GC memory corruption."
            ),
            cwe_id="CWE-704",
            severity="high",
            category="memory_safety",
            language=lang,
            confidence="high",
            file_path=file_path,
            line=lineno,
            orig_lines=orig_lines,
            remediation="Use Go 1.20+ safe helpers unsafe.String(unsafe.SliceData(b), len(b)) / unsafe.Slice(...) or safe copies.",
        )
