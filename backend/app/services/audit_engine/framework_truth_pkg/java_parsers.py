"""Java, YAML, properties, and MyBatis XML framework truth parsers."""

from __future__ import annotations

import re
from typing import Any

import yaml  # type: ignore[import-untyped]

from . import _ft_attr
from .models import (
    _MAX_SNIPPET_CHARS,
    FilterRule,
    FrameworkTruthTable,
    SqlBindingSite,
    _is_secret_key,
    _join_route_paths,
    _line_of_offset,
    _make_config_fact,
    _norm_key,
    _record_feature_flag,
    _strip_c_comments,
    _strip_xml_comments,
)

# Relaxed normalized suffixes (lowercase, no separators) for Java config filtering.
_JAVA_CONFIG_EXACT_SUFFIXES = (
    "allowoverwrite",
    "autoremovepre",
    "tableprefix",
    "captchaenabled",
    "captchatype",
    "cipherkey",
    "httponly",
    "secure",
    "maxage",
    "loginurl",
    "unauthorizedurl",
    "loginusername",
    "loginpassword",
    "resetenable",
    "urlpatterns",
    "urlpattern",
    "excludes",
    "exclusions",
    "allow",
    "deny",
    "profilesactive",
    "contextpath",
    "exposureinclude",
)
_JAVA_CONFIG_SCOPES = (
    "statviewservlet",
    "webstatfilter",
    "csrf",
    "xss",
    "shiro",
    "druid",
    "gen",
    "h2console",
    "swagger",
    "springdoc",
    "ssl",
)

_SHIRO_AUTH_TOKENS = frozenset(
    {"authc", "user", "authcbasic", "jwt", "roles", "perms", "oauth", "oauth2", "ssl", "rest"}
)
_JAVA_MAP_PUT_RE = re.compile(
    r"\b(?:put|addPathDefinition)\s*\(\s*\"([^\"]+)\"\s*,\s*\"([^\"]+)\"\s*\)"
)
_JAVA_CLASS_MAPPING_RE = re.compile(
    r"@RequestMapping\s*\(([^)]*)\)",
    re.DOTALL,
)
_JAVA_METHOD_ANNOT_RE = re.compile(
    r"((?:@[A-Za-z_]\w*(?:\s*\([^)]*\))?\s*)+)"
    r"(?:public|protected|private)\s+[\w<>\[\], ?]+\s+\w+\s*\(",
    re.DOTALL,
)
_JAVA_MAPPING_VALUE_RE = re.compile(
    r"@(?:Get|Post|Put|Delete|Patch|Request)Mapping(?:\s*\(([^)]*)\))?",
    re.DOTALL,
)
_JAVA_ANON_RE = re.compile(r"@(?:Anonymous|AnonymousAccess|PermitAll)\b")
_JAVA_QUOTED_STR_RE = re.compile(r'"([^"]*)"')
_SPRING_MATCHER_RE = re.compile(
    r"\.(?:requestMatchers|antMatchers|mvcMatchers)\s*\(([^)]*)\)\s*\."
    r"(permitAll|authenticated|denyAll|hasRole|hasAnyRole|hasAuthority|hasAnyAuthority)\s*\(",
    re.DOTALL,
)
_SPRING_ANY_REQ_RE = re.compile(
    r"\.anyRequest\s*\(\s*\)\s*\.(permitAll|authenticated|denyAll|hasRole|hasAuthority)\s*\("
)
_SPRING_CSRF_DISABLE_RE = re.compile(
    r"\.csrf\s*\(\s*(?:[A-Za-z_]\w*\s*->\s*[A-Za-z_]\w*\.disable\s*\(\s*\)|AbstractHttpConfigurer\s*::\s*disable)\s*\)"
    r"|\.csrf\s*\(\s*\)\s*\.disable\s*\(\s*\)"
)
_SERVLET_REG_RE = re.compile(r"new\s+StatViewServlet\s*\(\s*\)\s*,\s*\"([^\"]+)\"")
_MYBATIS_INTERP_RE = re.compile(r"\$\{[^}]+\}")
_MYBATIS_PARAM_RE = re.compile(r"#\{[^}]+\}")


def _is_relevant_java_config_key(key: str) -> bool:
    norm = _ft_attr("_norm_key", _norm_key)(key)
    if _ft_attr("_is_secret_key", _is_secret_key)(key):
        return True
    suffixes = _ft_attr("_JAVA_CONFIG_EXACT_SUFFIXES", _JAVA_CONFIG_EXACT_SUFFIXES)
    scopes = _ft_attr("_JAVA_CONFIG_SCOPES", _JAVA_CONFIG_SCOPES)
    if any(norm.endswith(sfx) for sfx in suffixes):
        return True
    if norm.endswith("enabled") and any(scope in norm for scope in scopes):
        return True
    return any(scope in norm for scope in ("statviewservlet", "webstatfilter"))


def _java_framework_for_key(key: str) -> str:
    norm = _ft_attr("_norm_key", _norm_key)(key)
    if "shiro" in norm:
        return "shiro"
    if "druid" in norm or "statviewservlet" in norm or "webstatfilter" in norm:
        return "druid"
    if "gen" in norm and "allowoverwrite" in norm:
        return "spring_boot"
    if "security" in norm:
        return "spring_security"
    return "spring_boot"


def _record_java_kv(
    table: FrameworkTruthTable,
    frameworks: set[str],
    key: str,
    value: Any,
    rel_path: str,
    line_start: int,
) -> None:
    if not _ft_attr("_is_relevant_java_config_key", _is_relevant_java_config_key)(key):
        return
    fw = _ft_attr("_java_framework_for_key", _java_framework_for_key)(key)
    frameworks.add("spring_boot")
    if fw != "spring_boot":
        frameworks.add(fw)
    fact = _ft_attr("_make_config_fact", _make_config_fact)(
        key=key,
        raw_value=value,
        file_path=rel_path,
        line_start=line_start,
        framework=fw,
    )
    table.config_facts.append(fact)
    if fact.raw_bool is not None:
        norm = _ft_attr("_norm_key", _norm_key)(key)
        record_flag = _ft_attr("_record_feature_flag", _record_feature_flag)
        if "allowoverwrite" in norm:
            record_flag(
                table,
                key,
                fact.raw_bool,
                file_path=rel_path,
                line_start=line_start,
                framework=fw,
                kind="feature",
            )
        elif "captchaenabled" in norm:
            record_flag(
                table,
                key,
                fact.raw_bool,
                file_path=rel_path,
                line_start=line_start,
                framework=fw,
                kind="defense",
            )
        elif "csrf" in norm and norm.endswith("enabled"):
            record_flag(
                table,
                key,
                fact.raw_bool,
                file_path=rel_path,
                line_start=line_start,
                framework=fw,
                kind="defense",
            )
        elif "xss" in norm and norm.endswith("enabled"):
            record_flag(
                table,
                key,
                fact.raw_bool,
                file_path=rel_path,
                line_start=line_start,
                framework=fw,
                kind="defense",
            )
        elif "statviewservlet" in norm and norm.endswith("enabled"):
            record_flag(
                table,
                key,
                fact.raw_bool,
                file_path=rel_path,
                line_start=line_start,
                framework=fw,
                kind="feature",
            )
        elif "h2console" in norm and norm.endswith("enabled"):
            record_flag(
                table,
                key,
                fact.raw_bool,
                file_path=rel_path,
                line_start=line_start,
                framework=fw,
                kind="feature",
            )


def _flatten_yaml_node(
    node: yaml.Node | None,
    loader: yaml.SafeLoader,
    prefix: str = "",
) -> list[tuple[str, Any, int]]:
    out: list[tuple[str, Any, int]] = []
    if not isinstance(node, yaml.MappingNode):
        return out
    flatten_fn = _ft_attr("_flatten_yaml_node", _flatten_yaml_node)
    for key_node, val_node in node.value:
        if not isinstance(key_node, yaml.ScalarNode):
            continue
        key_str = str(key_node.value).strip()
        full_key = f"{prefix}.{key_str}" if prefix else key_str
        line_no = key_node.start_mark.line + 1
        if isinstance(val_node, yaml.MappingNode):
            out.extend(flatten_fn(val_node, loader, full_key))
        elif isinstance(val_node, yaml.ScalarNode):
            try:
                scalar_val = loader.construct_object(val_node, deep=True)
            except yaml.YAMLError:
                scalar_val = val_node.value
            out.append((full_key, scalar_val, line_no))
        elif isinstance(val_node, yaml.SequenceNode):
            items = [
                str(child.value) for child in val_node.value if isinstance(child, yaml.ScalarNode)
            ]
            out.append((full_key, ",".join(items), line_no))
    return out


def _fallback_yaml_parse(text: str) -> list[tuple[str, str, int]]:
    """Minimal indentation-aware fallback parser for malformed YAML files."""
    out: list[tuple[str, str, int]] = []
    stack: list[tuple[int, str]] = []
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or stripped == "---":
            continue
        if ":" not in stripped:
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        key_part, val_part = stripped.split(":", 1)
        key_part = key_part.strip().strip("\"'")
        if not key_part or key_part.startswith("-"):
            continue
        while stack and stack[-1][0] >= indent:
            stack.pop()
        val_clean = val_part.strip()
        if not val_clean or val_clean.startswith("#"):
            stack.append((indent, key_part))
            continue
        # Strip inline comment only when unquoted.
        if val_clean[0] in ("'", '"') and len(val_clean) >= 2:
            quote = val_clean[0]
            end_q = val_clean.find(quote, 1)
            val_clean = val_clean[1:end_q] if end_q > 0 else val_clean.strip(quote)
        else:
            val_clean = re.split(r"\s+#", val_clean, maxsplit=1)[0].strip()
        full_key = ".".join([*(part for _, part in stack), key_part])
        out.append((full_key, val_clean, line_no))
    return out


def _parse_yaml_file(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    entries: list[tuple[str, Any, int]] = []
    flatten_fn = _ft_attr("_flatten_yaml_node", _flatten_yaml_node)
    try:
        # Compose nodes directly to preserve exact source line numbers per key.
        loader = yaml.SafeLoader(text)
        try:
            while loader.check_node():
                node = loader.get_node()
                entries.extend(flatten_fn(node, loader))
        finally:
            loader.dispose()
    except yaml.YAMLError:
        table.notes.append(f"Malformed YAML parsed via fallback line parser: {rel_path}")
        entries = _ft_attr("_fallback_yaml_parse", _fallback_yaml_parse)(text)

    record_kv = _ft_attr("_record_java_kv", _record_java_kv)
    for key, val, line_no in entries:
        record_kv(table, frameworks, key, val, rel_path, line_no)


def _parse_properties_file(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    record_kv = _ft_attr("_record_java_kv", _record_java_kv)
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        match = re.match(r"^([^=:\s]+)\s*[=:]\s*(.*)$", line)
        if not match:
            continue
        key, val = match.group(1).strip(), match.group(2).strip()
        record_kv(table, frameworks, key, val, rel_path, line_no)


def _shiro_expr_requires_auth(expr: str) -> bool:
    tokens = [tok.strip().split("[", 1)[0].lower() for tok in expr.split(",") if tok.strip()]
    if not tokens:
        return False
    auth_tokens = _ft_attr("_SHIRO_AUTH_TOKENS", _SHIRO_AUTH_TOKENS)
    if any(tok in auth_tokens for tok in tokens):
        return True
    return "anon" not in tokens


def _extract_quoted_paths(arg_str: str) -> list[str]:
    quoted_re = _ft_attr("_JAVA_QUOTED_STR_RE", _JAVA_QUOTED_STR_RE)
    return [m.group(1).strip() for m in quoted_re.finditer(arg_str) if m.group(1).strip()]


def _parse_java_file(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    cleaned = _ft_attr("_strip_c_comments", _strip_c_comments)(text)
    line_of = _ft_attr("_line_of_offset", _line_of_offset)
    filter_rule_cls = _ft_attr("FilterRule", FilterRule)
    make_fact = _ft_attr("_make_config_fact", _make_config_fact)
    record_flag = _ft_attr("_record_feature_flag", _record_feature_flag)
    map_put_re = _ft_attr("_JAVA_MAP_PUT_RE", _JAVA_MAP_PUT_RE)
    extract_paths = _ft_attr("_extract_quoted_paths", _extract_quoted_paths)

    # Shiro filterChainDefinitionMap / addPathDefinition
    if "filterChainDefinitionMap" in cleaned or "ShiroFilterFactoryBean" in cleaned:
        frameworks.add("shiro")
        shiro_req_auth = _ft_attr("_shiro_expr_requires_auth", _shiro_expr_requires_auth)
        for match in map_put_re.finditer(cleaned):
            pattern, expr = match.group(1).strip(), match.group(2).strip()
            if not pattern.startswith("/"):
                continue
            auth_req = shiro_req_auth(expr)
            line_no = line_of(cleaned, match.start())
            table.filter_rules.append(
                filter_rule_cls(
                    pattern=pattern,
                    expression=expr,
                    auth_required=auth_req,
                    file_path=rel_path,
                    line_start=line_no,
                    framework="shiro",
                )
            )
            if not auth_req:
                table.anonymous_paths.append(pattern)

    # Spring Security SecurityFilterChain
    if (
        "SecurityFilterChain" in cleaned
        or "authorizeHttpRequests" in cleaned
        or "authorizeRequests" in cleaned
    ):
        frameworks.add("spring_security")
        for match in _ft_attr("_SPRING_MATCHER_RE", _SPRING_MATCHER_RE).finditer(cleaned):
            paths = extract_paths(match.group(1))
            action = match.group(2)
            auth_req = action != "permitAll"
            line_no = line_of(cleaned, match.start())
            for p in paths:
                if not p.startswith("/"):
                    continue
                table.filter_rules.append(
                    filter_rule_cls(
                        pattern=p,
                        expression=f"{action}()",
                        auth_required=auth_req,
                        file_path=rel_path,
                        line_start=line_no,
                        framework="spring_security",
                    )
                )
                if not auth_req:
                    table.anonymous_paths.append(p)
        for match in _ft_attr("_SPRING_ANY_REQ_RE", _SPRING_ANY_REQ_RE).finditer(cleaned):
            action = match.group(1)
            auth_req = action != "permitAll"
            table.filter_rules.append(
                filter_rule_cls(
                    pattern="/**",
                    expression=f"anyRequest().{action}()",
                    auth_required=auth_req,
                    file_path=rel_path,
                    line_start=line_of(cleaned, match.start()),
                    framework="spring_security",
                )
            )
        for match in _ft_attr("_SPRING_CSRF_DISABLE_RE", _SPRING_CSRF_DISABLE_RE).finditer(cleaned):
            line_no = line_of(cleaned, match.start())
            table.config_facts.append(
                make_fact(
                    key="spring_security.csrf.enabled",
                    raw_value=False,
                    file_path=rel_path,
                    line_start=line_no,
                    framework="spring_security",
                )
            )
            record_flag(
                table,
                "spring_security.csrf.enabled",
                False,
                file_path=rel_path,
                line_start=line_no,
                framework="spring_security",
                kind="defense",
            )

    # Druid StatViewServlet bean registration
    if "StatViewServlet" in cleaned:
        frameworks.add("druid")
        for match in _ft_attr("_SERVLET_REG_RE", _SERVLET_REG_RE).finditer(cleaned):
            table.notes.append(
                f"Druid StatViewServlet registered at {match.group(1)} ({rel_path}:{line_of(cleaned, match.start())})"
            )
        norm_fn = _ft_attr("_norm_key", _norm_key)
        for match in map_put_re.finditer(cleaned):
            param_key, param_val = match.group(1).strip(), match.group(2).strip()
            if norm_fn(param_key) in (
                "loginusername",
                "loginpassword",
                "allow",
                "deny",
                "resetenable",
            ):
                table.config_facts.append(
                    make_fact(
                        key=f"druid.statViewServlet.{param_key}",
                        raw_value=param_val,
                        file_path=rel_path,
                        line_start=line_of(cleaned, match.start()),
                        framework="druid",
                    )
                )

    # @Anonymous / @AnonymousAccess / @PermitAll controller endpoints
    anon_re = _ft_attr("_JAVA_ANON_RE", _JAVA_ANON_RE)
    if anon_re.search(cleaned):
        class_match = re.search(r"\bclass\s+\w+", cleaned)
        class_header = cleaned[: class_match.start()] if class_match else ""
        class_anon = bool(anon_re.search(class_header))
        class_prefixes: list[str] = [""]
        cm_match = _ft_attr("_JAVA_CLASS_MAPPING_RE", _JAVA_CLASS_MAPPING_RE).search(class_header)
        if cm_match:
            found_prefixes = extract_paths(cm_match.group(1))
            if found_prefixes:
                class_prefixes = found_prefixes

        join_paths = _ft_attr("_join_route_paths", _join_route_paths)
        mapping_val_re = _ft_attr("_JAVA_MAPPING_VALUE_RE", _JAVA_MAPPING_VALUE_RE)
        for match in _ft_attr("_JAVA_METHOD_ANNOT_RE", _JAVA_METHOD_ANNOT_RE).finditer(cleaned):
            annots = match.group(1)
            method_anon = bool(anon_re.search(annots))
            if not (class_anon or method_anon):
                continue
            line_no = line_of(cleaned, match.start())
            for map_match in mapping_val_re.finditer(annots):
                raw_args = map_match.group(1) or ""
                method_paths = extract_paths(raw_args) or [""]
                for prefix in class_prefixes:
                    for mp in method_paths:
                        full = join_paths(prefix, mp)
                        table.anonymous_paths.append(full)
                        table.filter_rules.append(
                            filter_rule_cls(
                                pattern=full,
                                expression="@Anonymous",
                                auth_required=False,
                                file_path=rel_path,
                                line_start=line_no,
                                framework="shiro" if "shiro" in frameworks else "spring_boot",
                            )
                        )


def _parse_mybatis_xml(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    if "<mapper" not in text and "mybatis.org" not in text:
        return
    frameworks.add("mybatis")
    cleaned = _ft_attr("_strip_xml_comments", _strip_xml_comments)(text)
    interp_re = _ft_attr("_MYBATIS_INTERP_RE", _MYBATIS_INTERP_RE)
    param_re = _ft_attr("_MYBATIS_PARAM_RE", _MYBATIS_PARAM_RE)
    max_chars = _ft_attr("_MAX_SNIPPET_CHARS", _MAX_SNIPPET_CHARS)
    site_cls = _ft_attr("SqlBindingSite", SqlBindingSite)
    for line_no, line in enumerate(cleaned.splitlines(), 1):
        has_interp = bool(interp_re.search(line))
        has_param = bool(param_re.search(line))
        if has_interp:
            table.sql_binding_sites.append(
                site_cls(
                    file_path=rel_path,
                    line_start=line_no,
                    kind="interpolated",
                    snippet=line.strip()[:max_chars],
                )
            )
        if has_param:
            table.sql_binding_sites.append(
                site_cls(
                    file_path=rel_path,
                    line_start=line_no,
                    kind="parameterized",
                    snippet=line.strip()[:max_chars],
                )
            )
