"""Framework truth parsers for ASP.NET Core, Rails, Rust, and Next.js/GraphQL.

Stdlib + intra-package helpers only. Single-pass O(n) comment blankers and
linear-time regexes. Secrets, tokens, and connection strings are never emitted
raw in ``config_facts``, ``notes``, or SQL snippets.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any, Literal

from . import _ft_attr
from .models import (
    _MAX_SNIPPET_CHARS,
    FilterRule,
    FrameworkTruthTable,
    SqlBindingKind,
    SqlBindingSite,
    _is_secret_key,
    _iter_balanced_call_args,
    _line_of_offset,
    _make_config_fact,
    _norm_key,
    _record_feature_flag,
    _record_permissive_cors,
)

_Kind = Literal["feature", "defense"]
_C = re.compile
_EXTRA_SECRETS = frozenset(
    "connectionstring connstr dsn sharedaccesskey accountkey databaseurl redisurl credentials".split()
)
_KEY_SCOPES = frozenset("jwt auth token signing hmac bearer crypto cookie session security".split())
_SECRET_KEYS_PAT = (
    r"password|passwd|pwd|pw|accountkey|sharedaccesskey|client_?secret|api_?key|secret|token"
)
_SECRET_VAL_RE = _C(
    rf"(?:(?:{_SECRET_KEYS_PAT})\s*=\s*[^\s;,'\"?$:{{}}]+"
    r"|://[^:@/\s]*:[^@/\s]+@|\bbearer\s+[A-Za-z0-9._~+/=-]{8,})",
    re.I,
)
_SNIP_KV_RE = _C(
    rf"\b({_SECRET_KEYS_PAT})\s*=\s*(?:'[^']*'|\"[^\"]*\"|[^\s;,'\"?$:{{}}]+)",
    re.I,
)
_SNIP_URI_RE = _C(r"(://)[^:@/\s]*:[^@/\s]+@")
_SNIP_BEARER_RE = _C(r"\b(Bearer)\s+[A-Za-z0-9._~+/=-]{8,}", re.I)
_COMMA_RE = _C(r",(\s*[}\]])")
_SNAKE_RE = _C(r"([a-z0-9])([A-Z])")

_ASP = "aspnet_core"
_JWT_PFX = "aspnet_core.jwt."
_CS_AUTH_RE = (
    (_C(r"\.\s*UseAuthentication\s*\(\s*\)"), "UseAuthentication()", f"{_ASP}.use_authentication"),
    (_C(r"\.\s*UseAuthorization\s*\(\s*\)"), "UseAuthorization()", f"{_ASP}.use_authorization"),
)
_CS_CORS_CALLS = (
    (True, _C(r"\.\s*UseCors\s*\("), "UseCors"),
    (False, _C(r"\.\s*AddCors\s*\("), "AddCors policy"),
)
_CS_PERM_CORS_RE = _C(
    r'\.\s*(?:AllowAnyOrigin\s*\(\s*\)|WithOrigins\s*\([^)\n]{0,200}"\*"'
    r"|SetIsOriginAllowed\s*\(\s*[A-Za-z_]\w*\s*=>\s*true\s*\))"
)
_CS_CREDS_RE = _C(r"\.\s*AllowCredentials\s*\(\s*\)")
_CS_SINGLE_FLAGS = (
    (_C(r"\.\s*UseHttpsRedirection\s*\(\s*\)"), f"{_ASP}.use_https_redirection", None),
    (_C(r"\.\s*AddAntiforgery\s*\("), f"{_ASP}.add_antiforgery", f"{_ASP}.antiforgery"),
)
_CS_BOOL_RE = _C(
    r"\b(RequireHttpsMetadata|ValidateIssuer|ValidateAudience|"
    r"ValidateLifetime|ValidateIssuerSigningKey)\s*=\s*(true|false)\b"
)
_CS_RAW_SQL_RE = _C(r"\.\s*FromSqlRaw\s*\(")
_CS_INTERP_SQL_RE = _C(r"\.\s*FromSqlInterpolated\s*\(")
_CS_PURE_LIT_RE = _C(r'^(?:"(?:[^"\\]|\\.)*"|@"(?:[^"]|"")*")$')
_CS_CUES = (
    "Microsoft.AspNetCore WebApplication IApplicationBuilder IServiceCollection "
    "UseAuthentication UseAuthorization UseCors UseHttpsRedirection AddAntiforgery "
    "AddJwtBearer TokenValidationParameters RequireHttpsMetadata ValidateIssuer "
    "ValidateAudience FromSqlRaw FromSqlInterpolated EntityFrameworkCore"
).split()
_ASPNET_BOOLS = frozenset(
    "requirehttpsmetadata validateissuer validateaudience validatelifetime validateissuersigningkey".split()
)

_GEM_RE = _C(r"""^[ \t]*gem[ \t]+['"]([A-Za-z0-9_.-]+)['"]""", re.M)
_RB_AUTH_RE = _C(r"\bbefore_action\s+:authenticate_[a-z_]+!")
_RB_GEMS = (
    (_C(r"\b(?:devise_for|devise)\b"), "devise"),
    (_C(r"\binclude\s+Pundit(?:::Authorization)?\b"), "pundit"),
    (_C(r"\b(?:load_and_authorize_resource|CanCan::Ability)\b"), "cancancan"),
)
_RB_CSRF_RE = _C(r"\bprotect_from_forgery\b(?:[^\n]{0,120}\bwith:\s*:([a-z_]+))?")
_RB_SKIP_CSRF_RE = _C(
    r"\b(?:skip_before_action\s+:verify_authenticity_token|skip_forgery_protection)\b"
)
_RB_SSL_RE = _C(r"\bconfig\.force_ssl\s*=\s*(true|false)\b")
_RB_FILTER_RE = _C(r"\bconfig\.filter_parameters\s*\+?=\s*(%[iwIW])?\[([^\]]{0,500})\]")
_RB_FILTER_TOK_RE = _C(r":([A-Za-z_]\w*)|['\"]([A-Za-z0-9_]+)['\"]")
_RB_WORD_RE = _C(r"[A-Za-z_]\w*")
_RB_FIND_SQL_RE = _C(r"\bfind_by_sql\s*\(")
_RB_WHERE_RE = _C(r"\.\s*where\s*\(")
_RB_INTERP_RE = _C(r'#\{|["\']\s*\+|\+\s*["\']')
_RB_PARAM_RE = _C(r"(?<![A-Za-z0-9_])[A-Za-z_]\w*\s*:|\?|(?<![A-Za-z0-9_:]):[A-Za-z_]\w*")
_RB_STATIC_RE = _C(r"""^(?:"[^"\\]*(?:\\.[^"\\]*)*"|'[^'\\]*(?:\\.[^'\\]*)*')$""")
_RB_CUES = (
    "Rails ApplicationController ActionController ActiveRecord devise_for authenticate_user! "
    "Pundit CanCan load_and_authorize_resource protect_from_forgery verify_authenticity_token "
    "skip_forgery_protection config.force_ssl config.filter_parameters find_by_sql"
).split()

_RS_CORS = (
    (_C(r"\bCorsLayer::permissive\s*\(\s*\)"), False, "CorsLayer::permissive()"),
    (_C(r"\.\s*allow_origin\s*\(\s*(?:tower_http::cors::)?Any\s*\)"), True, "allow_origin(Any)"),
)
_RS_CREDS_RE = _C(r"\.\s*allow_credentials\s*\(\s*true\s*\)")
_RS_DANGER_RE = _C(r"\.\s*danger_accept_invalid_certs\s*\(\s*(true|false)\s*\)")
_RS_SQLX_RE = _C(r"\bsqlx::query(?:_as|_scalar)?(?:::<[^\n()]{0,120}>)?\s*\(")
_RS_SQLX_MACRO_RE = _C(r"\bsqlx::query(?:_as|_scalar)?!\s*\(")
_RS_FMT_RE = _C(r"\bformat!\s*\(")
_RS_RAW_LIT_RE = _C(r'^r(#{0,8})"')
_RS_CRATES = "axum actix-web rocket tower-http jsonwebtoken sqlx".split()
_RS_TOKS = "axum:: actix_web:: rocket:: tower_http:: jsonwebtoken:: sqlx::".split()

_NX_AO_CFG = "nextjs.server_actions.allowed_origins_configured"
_NX_AO_VAL = "nextjs.server_actions.allowed_origins"
_NEXT_USE_SRV_RE = _C(r"""^[ \t]*['"]use server['"][ \t]*;?""", re.M)
_NEXT_SA_RE = _C(r"\bserverActions\s*:\s*\{")
_NEXT_AO_RE = _C(r"\ballowedOrigins\s*:\s*\[([^\]]{0,400})\]")
_NEXT_APP_RE = _C(r"(?:^|/)app/.*/(?:page|layout|route|actions)\.(?:[tj]sx?|[mc]js)$")
_NEXT_HANDLER_RE = _C(r"\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|PATCH)\s*\(")
_NEXT_IMPORTS = ("next/server", "next/headers", "next/navigation", "next/cache")
_GQL_SPECS: tuple[tuple[re.Pattern[str], str, bool, _Kind], ...] = (
    (_C(r"\bintrospection\s*:\s*(true|false)\b"), "graphql.introspection", True, "feature"),
    (_C(r"\bcsrfPrevention\s*:\s*(true|false)\b"), "graphql.csrf_prevention", False, "defense"),
)
_GQL_CUES = tuple(
    "@apollo/ apollo-server ApolloServer graphql-yoga createYoga type-graphql".split()
) + (
    "from 'graphql'",
    'from "graphql"',
    "require('graphql')",
    'require("graphql")',
)


_RB = "rails"
_NX = "nextjs"
_GQ = "graphql"


def _e(
    t: FrameworkTruthTable,
    rel: str,
    fw: str,
    key: str,
    val: Any,
    ln: int,
    fl: bool = False,
    fk: str | None = None,
    on: bool | None = None,
    kd: _Kind = "defense",
    dt: str | None = None,
    sc: bool | None = None,
) -> None:
    if key:
        mk = _ft_attr("_make_config_fact", _make_config_fact)
        t.config_facts.append(
            mk(key=key, raw_value=val, file_path=rel, line_start=ln, framework=fw, force_secret=sc)
        )
    if fl:
        b = bool(val) if on is None else on
        _ft_attr("_record_feature_flag", _record_feature_flag)(
            t, fk or key, b, file_path=rel, line_start=ln, framework=fw, kind=kd, detail=dt
        )


def _rule(t: FrameworkTruthTable, rel: str, fw: str, expr: str, auth: bool, ln: int) -> None:
    t.filter_rules.append(_ft_attr("FilterRule", FilterRule)("/**", expr, auth, rel, ln, fw))


def _sql(t: FrameworkTruthTable, rel: str, ln: int, kind: SqlBindingKind, raw: str) -> None:
    s = _SNIP_KV_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", raw.strip())
    s = _SNIP_BEARER_RE.sub(r"\1 [REDACTED]", _SNIP_URI_RE.sub(r"\1[REDACTED]@", s))
    lim = _ft_attr("_MAX_SNIPPET_CHARS", _MAX_SNIPPET_CHARS)
    t.sql_binding_sites.append(_ft_attr("SqlBindingSite", SqlBindingSite)(rel, ln, kind, s[:lim]))


def _cors(t: FrameworkTruthTable, fw: str, rel: str, ln: int, creds: bool, msg: str) -> None:
    rec = _ft_attr("_record_permissive_cors", _record_permissive_cors)
    rec(t, framework=fw, rel_path=rel, line_no=ln, allow_credentials=creds, detail=msg, note=msg)


def _ln(text: str, off: int) -> int:
    return _ft_attr("_line_of_offset", _line_of_offset)(text, off)


def _blank_comments(text: str, mode: Literal["c", "rs", "rb"]) -> str:
    """Single-pass O(n) comment blanker for C#, Rust (lifetimes/raw strings), and Ruby."""
    n, i, keep, bol, out = len(text), 0, 0, True, []
    while i < n:
        ch, nxt = text[i], text[i + 1] if i + 1 < n else ""
        if (
            mode == "rb"
            and bol
            and text.startswith("=begin", i)
            and (i + 6 == n or text[i + 6] in " \t\n\r")
        ):
            em = text.find("\n=end", i + 6)
            end = n if em < 0 else (n if (nl := text.find("\n", em + 5)) < 0 else nl)
            out += [text[keep:i], "".join("\n" if c == "\n" else " " for c in text[i:end])]
            i, keep, bol = end, end, False
        elif (mode == "rb" and ch == "#") or (mode != "rb" and ch == "/" and nxt in "/*"):
            if mode != "rb" and nxt == "*":
                end = n if (j := text.find("*/", i + 2)) < 0 else j + 2
                pad = "".join("\n" if c == "\n" else " " for c in text[i:end])
            else:
                end = n if (j := text.find("\n", i + (1 if mode == "rb" else 2))) < 0 else j
                pad = " " * (end - i)
            out += [text[keep:i], pad]
            i, keep, bol = end, end, False
        elif mode == "c" and ch == "@" and nxt == '"':
            i += 2
            while i < n:
                if text[i] == '"' and i + 1 < n and text[i + 1] == '"':
                    i += 2
                elif text[i] == '"':
                    i += 1
                    break
                else:
                    i += 1
        elif (
            mode == "rs"
            and ch == "r"
            and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_"))
        ):
            k = i + 1
            while k < n and text[k] == "#" and k - i <= 16:
                k += 1
            cl = '"' + ("#" * (k - i - 1))
            i = (
                (n if (ep := text.find(cl, k + 1)) < 0 else ep + len(cl))
                if k < n and text[k] == '"'
                else i + 1
            )
        elif mode == "rs" and ch == "'":
            i += (
                3
                if i + 2 < n and text[i + 2] == "'" and text[i + 1] != "\n"
                else (4 if i + 3 < n and text[i + 1] == "\\" and text[i + 3] == "'" else 1)
            )
        elif ch in "\"'":
            q, i, bol = ch, i + 1, False
            while i < n and not (mode == "c" and q == "'" and text[i] == "\n"):
                if text[i] == "\\":
                    i += 2
                elif text[i] == q:
                    i += 1
                    break
                else:
                    i += 1
        else:
            bol, i = ch == "\n", i + 1
    return "".join([*out, text[keep:n]])


def _is_sensitive(key: str, val: Any) -> bool:
    norm = _ft_attr("_norm_key", _norm_key)(key)
    if _ft_attr("_is_secret_key", _is_secret_key)(key) or any(t in norm for t in _EXTRA_SECRETS):
        return True
    parts = [p.lower() for p in key.split(".") if p]
    if len(parts) >= 2 and parts[-1] == "key":
        if any(s in ".".join(parts[:-1]) for s in _KEY_SCOPES):
            return True
    return isinstance(val, str) and bool(_SECRET_VAL_RE.search(val))


def _is_appsettings_json(name_lower: str) -> bool:
    return name_lower == "appsettings.json" or (
        name_lower.startswith("appsettings.") and name_lower.endswith(".json")
    )


def _flatten_json(obj: Any, pfx: str = "", depth: int = 0) -> list[tuple[str, Any]]:
    if depth > 16 or not isinstance(obj, dict):
        return []
    out: list[tuple[str, Any]] = []
    for k, v in obj.items():
        full = f"{pfx}.{str(k).strip()}" if pfx else str(k).strip()
        out.extend(_flatten_json(v, full, depth + 1) if isinstance(v, dict) else [(full, v)])
    return out


def _parse_appsettings_json(text: str, rel: str, t: FrameworkTruthTable, fws: set[str]) -> None:
    cleaned = _blank_comments(text, "c")
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError:
        try:
            data = json.loads(_COMMA_RE.sub(r"\1", cleaned))
        except json.JSONDecodeError:
            t.notes.append(f"Malformed ASP.NET Core appsettings JSON in {rel}")
            return
    if not isinstance(data, dict):
        return
    fws.add(_ASP)
    norm_fn, cur, cur_line = _ft_attr("_norm_key", _norm_key), 0, 1
    for full, val in _flatten_json(data):
        leaf = full.rsplit(".", 1)[-1]
        pos = cleaned.find(f'"{leaf}"', cur)
        if pos >= 0:
            cur_line += cleaned.count("\n", cur, pos)
            cur, ln = pos + len(leaf) + 2, cur_line
        else:
            pos = cleaned.find(f'"{leaf}"')
            ln = _ln(cleaned, pos) if pos >= 0 else 1
        nf, ll = norm_fn(full), leaf.lower()
        if "connectionstrings" in nf or _is_sensitive(full, val):
            _e(t, rel, _ASP, full, val, ln, sc=True)
        elif ll == "allowedhosts":
            sv = str(val).strip()
            _e(t, rel, _ASP, full, sv, ln, sc=False)
            if sv == "*":
                fk = f"{_ASP}.allowed_hosts_wildcard"
                _e(t, rel, _ASP, "", True, ln, True, fk, kd="feature", dt='AllowedHosts="*"')
                t.notes.append(f'ASP.NET Core AllowedHosts is wildcard "*" in {rel}:{ln}')
        elif ll in _ASPNET_BOOLS and isinstance(val, bool):
            key = f"{_JWT_PFX}{_SNAKE_RE.sub(r'\1_\2', leaf).lower()}"
            _e(t, rel, _ASP, key, val, ln, True, sc=False)
            if not val:
                t.notes.append(f"ASP.NET Core {leaf} is disabled (false) in {rel}:{ln}")
        elif "cors" in nf and ll == "allowedorigins":
            items = val if isinstance(val, list) else [val]
            if any(str(x).strip() == "*" for x in items):
                _cors(t, _ASP, rel, ln, False, f"appsettings CORS wildcard '*' in {rel}:{ln}")


def _parse_csharp_file(text: str, rel: str, t: FrameworkTruthTable, fws: set[str]) -> None:
    cleaned = _blank_comments(text, "c")
    if not any(cue in cleaned for cue in _CS_CUES):
        return
    fws.add(_ASP)
    iter_calls = _ft_attr("_iter_balanced_call_args", _iter_balanced_call_args)
    found = [(rx.search(cleaned), expr, key) for rx, expr, key in _CS_AUTH_RE]
    for m, expr, key in found:
        if m:
            ln = _ln(cleaned, m.start())
            _rule(t, rel, _ASP, expr, True, ln)
            _e(t, rel, _ASP, key, True, ln, True)
    if found[0][0] and found[1][0] and found[1][0].start() < found[0][0].start():
        z_ln = _ln(cleaned, found[1][0].start())
        t.notes.append(f"ASP.NET Core UseAuthorization precedes UseAuthentication in {rel}:{z_ln}")
    seen: set[int] = set()
    for is_use, rx, label in _CS_CORS_CALLS:
        for off, args in iter_calls(cleaned, rx):
            base_ln = _ln(cleaned, off)
            if is_use:
                short = re.sub(r"\s+", " ", args)[:80]
                _rule(t, rel, _ASP, f"UseCors({short})" if short else "UseCors()", False, base_ln)
                _e(t, rel, _ASP, "", True, base_ln, True, f"{_ASP}.use_cors")
            if (pm := _CS_PERM_CORS_RE.search(args)) is None:
                continue
            ln = base_ln if is_use else _ln(cleaned, cleaned.find("(", off) + 1 + pm.start())
            if ln in seen:
                continue
            seen.add(ln)
            s0 = 0 if is_use else args.rfind(";", 0, pm.start()) + 1
            s1 = len(args) if (is_use or (semi := args.find(";", pm.end())) < 0) else semi
            creds = bool(_CS_CREDS_RE.search(args[s0:s1]))
            sfx = " with credentials" if creds else ""
            _cors(t, _ASP, rel, ln, creds, f"{label} AllowAnyOrigin{sfx} in {rel}:{ln}")
    for rx, k, fk in _CS_SINGLE_FLAGS:
        if m := rx.search(cleaned):
            _e(t, rel, _ASP, k, True, _ln(cleaned, m.start()), True, fk)
    for m in _CS_BOOL_RE.finditer(cleaned):
        prop, val, ln = m.group(1), m.group(2) == "true", _ln(cleaned, m.start())
        _e(t, rel, _ASP, f"{_JWT_PFX}{_SNAKE_RE.sub(r'\1_\2', prop).lower()}", val, ln, True)
        if not val:
            t.notes.append(f"ASP.NET Core {prop} is disabled (false) in {rel}:{ln}")
    for off, a in iter_calls(cleaned, _CS_RAW_SQL_RE):
        lit = bool(_CS_PURE_LIT_RE.match(a.split(",", 1)[0].strip()))
        k_sql: SqlBindingKind = "parameterized" if lit else "interpolated"
        _sql(t, rel, _ln(cleaned, off), k_sql, f"FromSqlRaw({a})")
    for off, args in iter_calls(cleaned, _CS_INTERP_SQL_RE):
        _sql(t, rel, _ln(cleaned, off), "parameterized", f"FromSqlInterpolated({args})")


def _parse_gemfile(text: str, rel: str, t: FrameworkTruthTable, fws: set[str]) -> None:
    cleaned = _blank_comments(text, "rb")
    for m in _GEM_RE.finditer(cleaned):
        if (gem := m.group(1).lower()) == _RB:
            fws.add(_RB)
        elif gem in ("devise", "pundit", "cancancan"):
            fws.update((_RB, gem))
            _e(t, rel, _RB, f"rails.gem.{gem}", True, _ln(cleaned, m.start()), True)


def _parse_ruby_file(text: str, rel: str, t: FrameworkTruthTable, fws: set[str]) -> None:
    cleaned = _blank_comments(text, "rb")
    if not any(cue in cleaned for cue in _RB_CUES):
        return
    fws.add(_RB)
    iter_calls = _ft_attr("_iter_balanced_call_args", _iter_balanced_call_args)
    for rx, gem in _RB_GEMS:
        if m := rx.search(cleaned):
            fws.add(gem)
            _e(t, rel, _RB, "", True, _ln(cleaned, m.start()), True, f"rails.{gem}")
    for m in _RB_AUTH_RE.finditer(cleaned):
        _rule(t, rel, _RB, m.group(0).strip(), True, _ln(cleaned, m.start()))
    for m in _RB_CSRF_RE.finditer(cleaned):
        ln, strat = _ln(cleaned, m.start()), m.group(1) or "default"
        dt = f"with=:{strat}" if m.group(1) else None
        _e(t, rel, _RB, "rails.protect_from_forgery", strat, ln, True, on=True, dt=dt, sc=False)
        if strat == "null_session":
            t.notes.append(f"Rails protect_from_forgery uses :null_session in {rel}:{ln}")
    for m in _RB_SKIP_CSRF_RE.finditer(cleaned):
        ln = _ln(cleaned, m.start())
        _rule(t, rel, _RB, m.group(0).strip(), False, ln)
        _e(t, rel, _RB, "rails.verify_authenticity_token", False, ln, True)
        t.notes.append(f"Rails skips CSRF check (:verify_authenticity_token) in {rel}:{ln}")
    for m in _RB_SSL_RE.finditer(cleaned):
        on, ln = m.group(1) == "true", _ln(cleaned, m.start())
        _e(t, rel, _RB, "rails.config.force_ssl", on, ln, True, "rails.force_ssl")
        if not on:
            t.notes.append(f"Rails config.force_ssl is false in {rel}:{ln}")
    for m in _RB_FILTER_RE.finditer(cleaned):
        ln, body = _ln(cleaned, m.start()), m.group(2)
        ps = (
            _RB_WORD_RE.findall(body)
            if m.group(1)
            else [z.group(1) or z.group(2) for z in _RB_FILTER_TOK_RE.finditer(body)]
        )
        fk, val = "rails.filter_parameters", ",".join(ps)
        _e(t, rel, _RB, "rails.config.filter_parameters", val, ln, True, fk, bool(ps), sc=False)
    for off, a in iter_calls(cleaned, _RB_FIND_SQL_RE):
        s = a.strip()
        ok = not _RB_INTERP_RE.search(s) and (s.startswith("[") or bool(_RB_STATIC_RE.match(s)))
        k_sql: SqlBindingKind = "parameterized" if ok else "interpolated"
        _sql(t, rel, _ln(cleaned, off), k_sql, f"find_by_sql({s})")
    for off, args in iter_calls(cleaned, _RB_WHERE_RE):
        if (s := args.strip()) and _RB_INTERP_RE.search(s):
            _sql(t, rel, _ln(cleaned, off), "interpolated", f"where({s})")
        elif s and _RB_PARAM_RE.search(s):
            _sql(t, rel, _ln(cleaned, off), "parameterized", f"where({s})")


def _parse_cargo_toml(text: str, rel: str, t: FrameworkTruthTable, fws: set[str]) -> None:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        t.notes.append(f"Malformed Cargo.toml in {rel}")
        return
    deps: dict[str, Any] = {}
    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
        if isinstance(data.get(sec), dict):
            deps.update(data[sec])
    if isinstance(ws := data.get("workspace"), dict) and isinstance(ws.get("dependencies"), dict):
        deps.update(ws["dependencies"])
    norm = {k.lower().replace("_", "-"): k for k in deps}
    for crate in _RS_CRATES:
        if (orig := norm.get(crate)) is None:
            continue
        fws.add(crate)
        ln = _ln(text, pos) if (pos := text.find(orig)) >= 0 else 1
        key = f"rust.dependency.{crate.replace('-', '_')}"
        _e(t, rel, crate, key, True, ln, crate == "jsonwebtoken", "rust.jsonwebtoken")


def _parse_rust_file(text: str, rel: str, t: FrameworkTruthTable, fws: set[str]) -> None:
    cleaned = _blank_comments(text, "rs")
    for tok, fw in zip(_RS_TOKS, _RS_CRATES, strict=True):
        if tok in cleaned:
            fws.add(fw)
    iter_calls = _ft_attr("_iter_balanced_call_args", _iter_balanced_call_args)
    for rx, is_any, label in _RS_CORS:
        for m in rx.finditer(cleaned):
            fws.add("tower-http")
            ln = _ln(cleaned, m.start())
            creds = is_any and bool(_RS_CREDS_RE.search(cleaned[m.start() : m.end() + 200]))
            sfx = " with credentials" if creds else ""
            _cors(t, "tower-http", rel, ln, creds, f"Rust CORS ({label}){sfx} in {rel}:{ln}")
    for m in _RS_DANGER_RE.finditer(cleaned):
        on, ln = m.group(1) == "true", _ln(cleaned, m.start())
        _e(t, rel, "rust", "rust.tls.danger_accept_invalid_certs", on, ln, True, kd="feature")
        if on:
            t.notes.append(f"Rust danger_accept_invalid_certs(true) disables TLS in {rel}:{ln}")
    for off, a in iter_calls(cleaned, _RS_SQLX_RE):
        fws.add("sqlx")
        f = a.strip().lstrip("&").strip()
        bad = bool(_RS_FMT_RE.search(f)) or not (f.startswith('"') or _RS_RAW_LIT_RE.match(f))
        k_sql: SqlBindingKind = "interpolated" if bad else "parameterized"
        _sql(t, rel, _ln(cleaned, off), k_sql, f"sqlx::query({a})")
    for off, args in iter_calls(cleaned, _RS_SQLX_MACRO_RE):
        fws.add("sqlx")
        _sql(t, rel, _ln(cleaned, off), "parameterized", f"sqlx::query!({args})")


def _parse_nextjs_graphql_file(text: str, rel: str, t: FrameworkTruthTable, fws: set[str]) -> None:
    cleaned = _blank_comments(text, "c")
    if Path(rel).name.lower().startswith("next.config."):
        fws.add(_NX)
        if not (sa_m := _NEXT_SA_RE.search(cleaned)):
            _e(t, rel, _NX, _NX_AO_CFG, False, 1)
            t.notes.append(f"Next.js config lacks serverActions.allowedOrigins hint in {rel}:1")
        else:
            ln, depth, idx = _ln(cleaned, sa_m.start()), 1, sa_m.end()
            end = min(len(cleaned), idx + 1200)
            while idx < end and depth > 0:
                depth += (cleaned[idx] == "{") - (cleaned[idx] == "}")
                idx += 1
            ao_m = _NEXT_AO_RE.search(cleaned[sa_m.end() : idx])
            items = [x.strip().strip("'\"") for x in ao_m.group(1).split(",")] if ao_m else []
            items = [x for x in items if x]
            if not items:
                _e(t, rel, _NX, _NX_AO_CFG, False, ln)
                t.notes.append(f"Next.js serverActions missing allowedOrigins in {rel}:{ln}")
            elif "*" in items:
                _e(t, rel, _NX, _NX_AO_VAL, "*", ln, sc=False)
                t.notes.append(f'Next.js serverActions allowedOrigins has "*" in {rel}:{ln}')
            else:
                _e(t, rel, _NX, _NX_AO_CFG, True, ln)
    if any(tok in cleaned for tok in _NEXT_IMPORTS) or (
        _NEXT_APP_RE.search(rel) and _NEXT_HANDLER_RE.search(cleaned)
    ):
        fws.add(_NX)
    if m := _NEXT_USE_SRV_RE.search(cleaned):
        fws.add(_NX)
        ln, fk = _ln(cleaned, m.start()), f"{_NX}.server_actions"
        _e(t, rel, _NX, "", True, ln, True, fk, kd="feature")
    if any(cue in cleaned for cue in _GQL_CUES):
        fws.add(_GQ)
        for rx, key, bad, kind in _GQL_SPECS:
            for m in rx.finditer(cleaned):
                on, ln = m.group(1) == "true", _ln(cleaned, m.start())
                _e(t, rel, _GQ, key, on, ln, True, kd=kind)
                if on is bad:
                    lbl = "introspection: true" if bad else "csrfPrevention: false"
                    t.notes.append(f"GraphQL {lbl} in {rel}:{ln}")
