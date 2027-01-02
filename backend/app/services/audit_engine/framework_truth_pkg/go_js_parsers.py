"""Go (Gin, Echo, net/http) and Node/TS (Express, NestJS, Vite/Webpack) parsers."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from . import _ft_attr
from .models import (
    _AUTH_MW_RE,
    FilterRule,
    FrameworkTruthTable,
    _iter_balanced_call_args,
    _join_route_paths,
    _line_of_offset,
    _make_config_fact,
    _normalize_path,
    _record_feature_flag,
    _record_permissive_cors,
    _split_top_level_args,
    _strip_c_comments,
)

_GO_USE_CALL_RE = re.compile(r"\b\w+\.Use\s*\(")
_GO_TEMPLATE_IMPORT_RE = re.compile(r'"(html/template|text/template)"')
_GO_SERVER_BLOCK_RE = re.compile(r"&?http\.Server\s*\{([^}]*)\}", re.DOTALL)
_GO_TLS_CALL_RE = re.compile(r"\bListenAndServe(TLS)?\s*\(")
_GO_ECHO_CORS_DEFAULT_RE = re.compile(r"\bmiddleware\.CORS\s*\(\s*\)")
_GO_ECHO_CORS_CFG_RE = re.compile(r"\bmiddleware\.CORSWithConfig\s*\(([\s\S]*)\)")
_GO_GIN_CORS_DEFAULT_RE = re.compile(r"\bcors\.Default\s*\(\s*\)")
_GO_GIN_CORS_NEW_RE = re.compile(r"\bcors\.New\s*\(([\s\S]*)\)")
_GO_ALLOW_ALL_ORIGINS_RE = re.compile(r"\bAllowAllOrigins\s*:\s*true\b")
_GO_ALLOW_ORIGINS_FIELD_RE = re.compile(r"\bAllowOrigins\s*:\s*\[\]string\s*\{([^}]*)\}", re.DOTALL)
_GO_ALLOW_ORIGIN_FUNC_RE = re.compile(r"\bAllowOriginFunc\s*:")
_GO_ALLOW_CREDS_TRUE_RE = re.compile(r"\bAllowCredentials\s*:\s*true\b")
_GO_WILDCARD_STR_RE = re.compile(r'["`]\*["`]')

_JS_USE_CALL_RE = re.compile(r"\b(?:app|router)\s*\.\s*use\s*\(")
_JS_CORS_CALL_RE = re.compile(r"\bcors\s*\(")
_JS_WILDCARD_ORIGIN_RE = re.compile(
    r"""\borigin\s*:\s*(?:['"`]\*['"`]|\[[^\]]*['"`]\*['"`][^\]]*\])"""
)
_JS_CORS_CREDS_TRUE_RE = re.compile(r"\bcredentials\s*:\s*true\b")
_NEST_APP_GUARD_RE = re.compile(
    r"provide\s*:\s*APP_GUARD\s*,\s*(?:useClass|useExisting|useValue)\s*:\s*([A-Za-z_$][\w$]*)",
    re.DOTALL,
)
_NEST_GLOBAL_GUARD_RE = re.compile(r"useGlobalGuards\s*\(([^)]*)\)", re.DOTALL)
_NEST_VALIDATION_PIPE_RE = re.compile(
    r"useGlobalPipes\s*\(\s*new\s+ValidationPipe\s*\(([^)]*)\)", re.DOTALL
)
_NEST_PUBLIC_RE = re.compile(r"@Public\s*\(\s*\)")
_JS_ROUTE_PATH_RE = re.compile(
    r"@(?:Get|Post|Put|Delete|Patch|All)\s*\(\s*['\"]([^'\"]*)['\"]\s*\)"
)
_PROXY_ENTRY_RE = re.compile(
    r"['\"](/[^'\"]*)['\"]\s*:\s*(?:\{[^}]*target\s*:\s*['\"]([^'\"]+)['\"]|['\"]([^'\"]+)['\"])",
    re.DOTALL,
)


def _parse_go_file(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    cleaned = _ft_attr("_strip_c_comments", _strip_c_comments)(text)
    line_of = _ft_attr("_line_of_offset", _line_of_offset)
    norm_path = _ft_attr("_normalize_path", _normalize_path)
    iter_calls = _ft_attr("_iter_balanced_call_args", _iter_balanced_call_args)
    split_args = _ft_attr("_split_top_level_args", _split_top_level_args)
    record_cors = _ft_attr("_record_permissive_cors", _record_permissive_cors)
    make_fact = _ft_attr("_make_config_fact", _make_config_fact)
    record_flag = _ft_attr("_record_feature_flag", _record_feature_flag)
    filter_rule_cls = _ft_attr("FilterRule", FilterRule)
    auth_mw_re = _ft_attr("_AUTH_MW_RE", _AUTH_MW_RE)

    fw: str | None = None
    if (
        "github.com/gin-gonic/gin" in cleaned
        or "github.com/gin-contrib/cors" in cleaned
        or "gin.Default(" in cleaned
        or "gin.New(" in cleaned
    ):
        fw = "gin"
        frameworks.add("gin")
    elif "github.com/labstack/echo" in cleaned or "echo.New(" in cleaned:
        fw = "echo"
        frameworks.add("echo")
    elif '"net/http"' in cleaned:
        fw = "net/http"
        frameworks.add("net/http")

    if fw is not None:
        root_vars = set(
            re.findall(r"\b(\w+)\s*:?=\s*(?:gin\.(?:New|Default)|echo\.New)\s*\(", cleaned)
        )
        root_vars.update(re.findall(r"\b(\w+)\s+\*(?:gin\.Engine|echo\.Echo)\b", cleaned))
        group_params = set(
            re.findall(r"\b(\w+)\s+\*(?:gin\.RouterGroup|echo\.Group)\b", cleaned)
        )
        group_decls = re.findall(
            r'\b(\w+)\s*:?=\s*(\w+)\.Group\s*\(\s*"([^"]*)"', cleaned
        )
        group_prefixes: dict[str, str] = {}
        for _ in range(4):
            changed = False
            for var, parent, seg in group_decls:
                base = group_prefixes.get(parent, "")
                joined = f"{base.rstrip('/')}/{seg.lstrip('/')}" if base else seg
                norm = norm_path(joined) if joined else "/"
                if group_prefixes.get(var) != norm:
                    group_prefixes[var] = norm
                    changed = True
            if not changed:
                break

        echo_default_re = _ft_attr("_GO_ECHO_CORS_DEFAULT_RE", _GO_ECHO_CORS_DEFAULT_RE)
        echo_cfg_re = _ft_attr("_GO_ECHO_CORS_CFG_RE", _GO_ECHO_CORS_CFG_RE)
        gin_default_re = _ft_attr("_GO_GIN_CORS_DEFAULT_RE", _GO_GIN_CORS_DEFAULT_RE)
        gin_new_re = _ft_attr("_GO_GIN_CORS_NEW_RE", _GO_GIN_CORS_NEW_RE)
        origins_field_re = _ft_attr("_GO_ALLOW_ORIGINS_FIELD_RE", _GO_ALLOW_ORIGINS_FIELD_RE)
        wildcard_re = _ft_attr("_GO_WILDCARD_STR_RE", _GO_WILDCARD_STR_RE)
        origin_func_re = _ft_attr("_GO_ALLOW_ORIGIN_FUNC_RE", _GO_ALLOW_ORIGIN_FUNC_RE)
        creds_true_re = _ft_attr("_GO_ALLOW_CREDS_TRUE_RE", _GO_ALLOW_CREDS_TRUE_RE)
        allow_all_re = _ft_attr("_GO_ALLOW_ALL_ORIGINS_RE", _GO_ALLOW_ALL_ORIGINS_RE)

        for offset, raw_args in iter_calls(cleaned, _ft_attr("_GO_USE_CALL_RE", _GO_USE_CALL_RE)):
            dot_idx = cleaned.find(".", offset)
            recv = cleaned[offset:dot_idx].strip() if dot_idx > offset else ""
            pattern: str | None = "/**"
            if recv in group_prefixes:
                pfx = group_prefixes[recv]
                pattern = f"{pfx.rstrip('/')}/**" if pfx != "/" else "/**"
            elif recv in group_params or (root_vars and recv not in root_vars):
                pattern = None

            search_pos = cleaned.find("(", offset)
            if search_pos >= 0:
                search_pos += 1
            else:
                search_pos = offset
            for mw in split_args(raw_args):
                mw_pos = cleaned.find(mw, search_pos)
                if mw_pos >= 0:
                    line_no = line_of(cleaned, mw_pos)
                    search_pos = mw_pos + len(mw)
                else:
                    line_no = line_of(cleaned, offset)
                if pattern is not None:
                    table.filter_rules.append(
                        filter_rule_cls(
                            pattern=pattern,
                            expression=mw,
                            auth_required=bool(auth_mw_re.search(mw)),
                            file_path=rel_path,
                            line_start=line_no,
                            framework=fw,
                        )
                    )
                if fw == "echo":
                    if echo_default_re.search(mw):
                        record_cors(
                            table,
                            framework="echo",
                            rel_path=rel_path,
                            line_no=line_no,
                            allow_credentials=False,
                            detail="middleware.CORS() uses default wildcard AllowOrigins=['*']",
                            note=(
                                "Permissive default Echo CORS (middleware.CORS()) allows "
                                f"wildcard origin in {rel_path}:{line_no}"
                            ),
                        )
                    elif cfg_m := echo_cfg_re.search(mw):
                        cfg_body = cfg_m.group(1)
                        origins_m = origins_field_re.search(cfg_body)
                        has_wildcard = (
                            origins_m is not None
                            and bool(wildcard_re.search(origins_m.group(1)))
                        ) or (
                            origins_m is None and origin_func_re.search(cfg_body) is None
                        )
                        if has_wildcard:
                            creds = bool(creds_true_re.search(cfg_body))
                            record_cors(
                                table,
                                framework="echo",
                                rel_path=rel_path,
                                line_no=line_no,
                                allow_credentials=creds,
                                detail=(
                                    "middleware.CORSWithConfig allows wildcard origin with "
                                    "credentials"
                                    if creds
                                    else "middleware.CORSWithConfig allows wildcard origin"
                                ),
                                note=(
                                    "Permissive Echo CORS allows wildcard origin"
                                    + (" with credentials" if creds else "")
                                    + f" in {rel_path}:{line_no}"
                                ),
                            )
                elif fw == "gin":
                    if gin_default_re.search(mw):
                        record_cors(
                            table,
                            framework="gin",
                            rel_path=rel_path,
                            line_no=line_no,
                            allow_credentials=False,
                            detail="cors.Default() enables AllowAllOrigins=true",
                            note=(
                                "Permissive default Gin CORS (cors.Default()) allows all "
                                f"origins in {rel_path}:{line_no}"
                            ),
                        )
                    elif cfg_m := gin_new_re.search(mw):
                        cfg_body = cfg_m.group(1)
                        origins_m = origins_field_re.search(cfg_body)
                        has_wildcard = bool(allow_all_re.search(cfg_body)) or (
                            origins_m is not None
                            and bool(wildcard_re.search(origins_m.group(1)))
                        )
                        if has_wildcard:
                            creds = bool(creds_true_re.search(cfg_body))
                            record_cors(
                                table,
                                framework="gin",
                                rel_path=rel_path,
                                line_no=line_no,
                                allow_credentials=creds,
                                detail=(
                                    "cors.New allows wildcard origin with credentials"
                                    if creds
                                    else "cors.New allows wildcard origin"
                                ),
                                note=(
                                    "Permissive Gin CORS allows wildcard origin"
                                    + (" with credentials" if creds else "")
                                    + f" in {rel_path}:{line_no}"
                                ),
                            )

    for match in _ft_attr("_GO_TEMPLATE_IMPORT_RE", _GO_TEMPLATE_IMPORT_RE).finditer(cleaned):
        pkg = match.group(1)
        line_no = line_of(cleaned, match.start())
        is_html = pkg == "html/template"
        flag_key = "go.html_template" if is_html else "go.text_template"
        record_flag(
            table,
            flag_key,
            True,
            file_path=rel_path,
            line_start=line_no,
            framework=fw or "go",
            kind="defense" if is_html else "feature",
        )
        table.config_facts.append(
            make_fact(
                key=flag_key,
                raw_value=True,
                file_path=rel_path,
                line_start=line_no,
                framework=fw or "go",
            )
        )

    for match in _ft_attr("_GO_SERVER_BLOCK_RE", _GO_SERVER_BLOCK_RE).finditer(cleaned):
        body = match.group(1)
        line_no = line_of(cleaned, match.start())
        has_read = "ReadTimeout" in body or "ReadHeaderTimeout" in body
        has_write = "WriteTimeout" in body
        has_tls = "TLSConfig" in body
        table.config_facts.append(
            make_fact(
                key="go.http.server.timeouts_configured",
                raw_value=has_read and has_write,
                file_path=rel_path,
                line_start=line_no,
                framework="net/http",
            )
        )
        if has_tls:
            table.config_facts.append(
                make_fact(
                    key="go.http.server.tls_configured",
                    raw_value=True,
                    file_path=rel_path,
                    line_start=line_no,
                    framework="net/http",
                )
            )

    for match in _ft_attr("_GO_TLS_CALL_RE", _GO_TLS_CALL_RE).finditer(cleaned):
        uses_tls = bool(match.group(1))
        table.config_facts.append(
            make_fact(
                key="go.http.server.listen_tls",
                raw_value=uses_tls,
                file_path=rel_path,
                line_start=line_of(cleaned, match.start()),
                framework="net/http",
            )
        )


def _parse_js_ts_file(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    name = Path(rel_path).name.lower()
    cleaned = _ft_attr("_strip_c_comments", _strip_c_comments)(text)
    line_of = _ft_attr("_line_of_offset", _line_of_offset)
    iter_calls = _ft_attr("_iter_balanced_call_args", _iter_balanced_call_args)
    make_fact = _ft_attr("_make_config_fact", _make_config_fact)
    record_flag = _ft_attr("_record_feature_flag", _record_feature_flag)
    record_cors = _ft_attr("_record_permissive_cors", _record_permissive_cors)
    join_paths = _ft_attr("_join_route_paths", _join_route_paths)
    filter_rule_cls = _ft_attr("FilterRule", FilterRule)
    auth_mw_re = _ft_attr("_AUTH_MW_RE", _AUTH_MW_RE)

    if name.startswith(("vite.config.", "webpack.config.")):
        for match in _ft_attr("_PROXY_ENTRY_RE", _PROXY_ENTRY_RE).finditer(cleaned):
            prefix = match.group(1)
            target = match.group(2) or match.group(3)
            table.config_facts.append(
                make_fact(
                    key=f"proxy.{prefix}",
                    raw_value=target,
                    file_path=rel_path,
                    line_start=line_of(cleaned, match.start()),
                    framework="vite" if name.startswith("vite.") else "webpack",
                )
            )
        return

    is_express = "express" in cleaned and (
        "app.use" in cleaned or "router.use" in cleaned or "express()" in cleaned
    )
    is_nest = (
        "@nestjs/" in cleaned
        or "APP_GUARD" in cleaned
        or "useGlobalGuards" in cleaned
        or "useGlobalPipes" in cleaned
    )

    if is_express:
        frameworks.add("express")
        express_apps = set(
            re.findall(
                r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*express\s*\(\s*\)", cleaned
            )
        )
        express_routers = set(
            re.findall(
                r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:express\s*\.\s*)?Router\s*\(",
                cleaned,
            )
        )
        has_router_ctor = bool(re.search(r"\b(?:express\s*\.\s*)?Router\s*\(", cleaned))
        js_cors_re = _ft_attr("_JS_CORS_CALL_RE", _JS_CORS_CALL_RE)
        wildcard_origin_re = _ft_attr("_JS_WILDCARD_ORIGIN_RE", _JS_WILDCARD_ORIGIN_RE)
        creds_true_re = _ft_attr("_JS_CORS_CREDS_TRUE_RE", _JS_CORS_CREDS_TRUE_RE)

        for offset, arg_str in iter_calls(cleaned, _ft_attr("_JS_USE_CALL_RE", _JS_USE_CALL_RE)):
            dot_idx = cleaned.find(".", offset)
            recv = cleaned[offset:dot_idx].strip() if dot_idx > offset else ""
            is_subrouter = recv in express_routers or (
                recv == "router" and has_router_ctor and recv not in express_apps
            )
            line_no = line_of(cleaned, offset)
            pattern = "/**"
            expr = arg_str
            path_m = re.match(r"^['\"](/[^'\"]*)['\"]\s*,\s*(.+)$", arg_str, re.DOTALL)
            if path_m:
                pattern = path_m.group(1)
                expr = path_m.group(2).strip()
            short_expr = re.sub(r"\s+", " ", expr)[:120]
            auth_req = bool(auth_mw_re.search(short_expr))
            if not (is_subrouter and pattern == "/**"):
                table.filter_rules.append(
                    filter_rule_cls(
                        pattern=pattern,
                        expression=short_expr,
                        auth_required=auth_req,
                        file_path=rel_path,
                        line_start=line_no,
                        framework="express",
                    )
                )
            lower_expr = short_expr.lower()
            for token, flag_name in (
                ("helmet", "express.helmet"),
                ("csurf", "express.csurf"),
                ("cors", "express.cors"),
            ):
                if token in lower_expr and pattern == "/**":
                    record_flag(
                        table,
                        flag_name,
                        True,
                        file_path=rel_path,
                        line_start=line_no,
                        framework="express",
                        kind="defense",
                    )
            if "cors" in lower_expr:
                expr_pos = cleaned.find(expr, offset) if expr else offset
                for cors_off, cors_args in iter_calls(expr, js_cors_re):
                    cors_line = (
                        line_of(cleaned, expr_pos + cors_off) if expr_pos >= 0 else line_no
                    )
                    has_wildcard = bool(wildcard_origin_re.search(cors_args))
                    creds = bool(creds_true_re.search(cors_args))
                    if has_wildcard and creds:
                        record_cors(
                            table,
                            framework="express",
                            rel_path=rel_path,
                            line_no=cors_line,
                            allow_credentials=True,
                            detail=(
                                "cors({ origin: '*', credentials: true }) allows "
                                "credentialed cross-origin access"
                            ),
                            note=(
                                "Permissive Express CORS with wildcard origin and "
                                f"credentials in {rel_path}:{cors_line}"
                            ),
                        )
                    elif has_wildcard:
                        table.config_facts.append(
                            make_fact(
                                key="express.cors.allow_origins",
                                raw_value="*",
                                file_path=rel_path,
                                line_start=cors_line,
                                framework="express",
                                force_secret=False,
                            )
                        )

    if is_nest:
        frameworks.add("nestjs")
        for match in _ft_attr("_NEST_APP_GUARD_RE", _NEST_APP_GUARD_RE).finditer(cleaned):
            guard = match.group(1)
            line_no = line_of(cleaned, match.start())
            table.filter_rules.append(
                filter_rule_cls(
                    pattern="/**",
                    expression=f"APP_GUARD:{guard}",
                    auth_required=True,
                    file_path=rel_path,
                    line_start=line_no,
                    framework="nestjs",
                )
            )
            record_flag(
                table,
                "nestjs.app_guard",
                True,
                file_path=rel_path,
                line_start=line_no,
                framework="nestjs",
                kind="defense",
                detail=guard,
            )
        for match in _ft_attr("_NEST_GLOBAL_GUARD_RE", _NEST_GLOBAL_GUARD_RE).finditer(cleaned):
            guards = re.sub(r"\s+", " ", match.group(1).strip())[:120]
            if guards:
                line_no = line_of(cleaned, match.start())
                table.filter_rules.append(
                    filter_rule_cls(
                        pattern="/**",
                        expression=f"useGlobalGuards({guards})",
                        auth_required=True,
                        file_path=rel_path,
                        line_start=line_no,
                        framework="nestjs",
                    )
                )
        for match in _ft_attr("_NEST_VALIDATION_PIPE_RE", _NEST_VALIDATION_PIPE_RE).finditer(
            cleaned
        ):
            opts = match.group(1)
            line_no = line_of(cleaned, match.start())
            wl_m = re.search(r"whitelist\s*:\s*(true|false)", opts)
            detail = f"whitelist={wl_m.group(1)}" if wl_m else None
            record_flag(
                table,
                "nestjs.validation_pipe",
                True,
                file_path=rel_path,
                line_start=line_no,
                framework="nestjs",
                kind="defense",
                detail=detail,
            )
            if wl_m:
                table.config_facts.append(
                    make_fact(
                        key="nestjs.validation_pipe.whitelist",
                        raw_value=(wl_m.group(1) == "true"),
                        file_path=rel_path,
                        line_start=line_no,
                        framework="nestjs",
                    )
                )
        nest_public_re = _ft_attr("_NEST_PUBLIC_RE", _NEST_PUBLIC_RE)
        js_route_re = _ft_attr("_JS_ROUTE_PATH_RE", _JS_ROUTE_PATH_RE)
        if nest_public_re.search(cleaned):
            ctrl_m = re.search(r"@Controller\s*\(\s*['\"]([^'\"]*)['\"]\s*\)", cleaned)
            ctrl_prefix = ctrl_m.group(1) if ctrl_m else ""
            for pub_m in nest_public_re.finditer(cleaned):
                window = cleaned[pub_m.end() : pub_m.end() + 200]
                route_m = js_route_re.search(window)
                if route_m:
                    table.anonymous_paths.append(join_paths(ctrl_prefix, route_m.group(1)))

    suffix = Path(rel_path).suffix.lower()
    if suffix in (".jsx", ".tsx"):
        frameworks.add("react")
    elif suffix == ".vue":
        frameworks.add("vue")


def _parse_package_json(text: str, frameworks: set[str]) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    if not isinstance(data, dict):
        return
    deps: dict[str, Any] = {}
    for section in ("dependencies", "devDependencies"):
        sec = data.get(section)
        if isinstance(sec, dict):
            deps.update(sec)
    for pkg, fw in (
        ("express", "express"),
        ("@nestjs/core", "nestjs"),
        ("react", "react"),
        ("vue", "vue"),
    ):
        if pkg in deps:
            frameworks.add(fw)
