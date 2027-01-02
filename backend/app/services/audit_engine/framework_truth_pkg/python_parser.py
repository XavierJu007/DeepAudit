"""Python framework (Django, FastAPI, Flask, Jinja2) truth parser."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any

from . import _ft_attr
from .models import (
    _AUTH_MW_RE,
    FilterRule,
    FrameworkTruthTable,
    _make_config_fact,
    _record_feature_flag,
)


def _ast_literal_or_name(node: ast.AST) -> Any:
    lit_fn = _ft_attr("_ast_literal_or_name", _ast_literal_or_name)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return [lit_fn(el) for el in node.elts]
    if isinstance(node, ast.Dict):
        out: dict[str, Any] = {}
        for k, v in zip(node.keys, node.values, strict=False):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                out[k.value] = lit_fn(v)
        return out
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return ast.unparse(node)
    return None


def _parse_python_file(
    text: str, rel_path: str, table: FrameworkTruthTable, frameworks: set[str]
) -> None:
    try:
        tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        return

    file_name = Path(rel_path).name
    is_settings = "settings" in file_name.lower()
    imports_fastapi = "fastapi" in text
    imports_flask = "flask" in text
    imports_jinja = "jinja2" in text or "Jinja2Templates" in text

    lit_fn = _ft_attr("_ast_literal_or_name", _ast_literal_or_name)
    make_fact = _ft_attr("_make_config_fact", _make_config_fact)
    record_flag = _ft_attr("_record_feature_flag", _record_feature_flag)
    filter_rule_cls = _ft_attr("FilterRule", FilterRule)
    auth_mw_re = _ft_attr("_AUTH_MW_RE", _AUTH_MW_RE)

    if is_settings and any(
        k in text for k in ("INSTALLED_APPS", "MIDDLEWARE", "ROOT_URLCONF", "REST_FRAMEWORK")
    ):
        frameworks.add("django")
        for node in ast.walk(tree):
            if not isinstance(node, ast.Assign):
                continue
            for target in node.targets:
                if not isinstance(target, ast.Name):
                    continue
                name = target.id
                val = lit_fn(node.value)
                line_no = node.lineno
                if name in (
                    "DEBUG",
                    "CSRF_COOKIE_SECURE",
                    "CSRF_COOKIE_HTTPONLY",
                    "SESSION_COOKIE_SECURE",
                    "SESSION_COOKIE_HTTPONLY",
                    "SECRET_KEY",
                    "USE_X_FORWARDED_HOST",
                ):
                    fact_val = val if val is not None else ast.unparse(node.value)
                    fact = make_fact(
                        key=f"django.{name}",
                        raw_value=fact_val,
                        file_path=rel_path,
                        line_start=line_no,
                        framework="django",
                    )
                    table.config_facts.append(fact)
                    if name == "DEBUG" and isinstance(val, bool):
                        record_flag(
                            table,
                            "django.debug",
                            val,
                            file_path=rel_path,
                            line_start=line_no,
                            framework="django",
                            kind="feature",
                        )
                elif name == "MIDDLEWARE" and isinstance(val, list):
                    mw_strs = [s for s in val if isinstance(s, str)]
                    has_csrf = any("CsrfViewMiddleware" in s for s in mw_strs)
                    record_flag(
                        table,
                        "django.csrf_middleware",
                        has_csrf,
                        file_path=rel_path,
                        line_start=line_no,
                        framework="django",
                        kind="defense",
                    )
                    for mw in mw_strs:
                        if "CsrfViewMiddleware" in mw or "SecurityMiddleware" in mw:
                            table.filter_rules.append(
                                filter_rule_cls(
                                    pattern="/**",
                                    expression=mw,
                                    auth_required=False,
                                    file_path=rel_path,
                                    line_start=line_no,
                                    framework="django",
                                )
                            )
                        elif "LoginRequiredMiddleware" in mw:
                            table.filter_rules.append(
                                filter_rule_cls(
                                    pattern="/**",
                                    expression=mw,
                                    auth_required=True,
                                    file_path=rel_path,
                                    line_start=line_no,
                                    framework="django",
                                )
                            )
                elif name == "REST_FRAMEWORK" and isinstance(val, dict):
                    perms = val.get("DEFAULT_PERMISSION_CLASSES")
                    if isinstance(perms, list):
                        perm_strs = [p for p in perms if isinstance(p, str)]
                        for p in perm_strs:
                            auth_req = "AllowAny" not in p
                            table.filter_rules.append(
                                filter_rule_cls(
                                    pattern="/**",
                                    expression=p,
                                    auth_required=auth_req,
                                    file_path=rel_path,
                                    line_start=line_no,
                                    framework="django",
                                )
                            )
                elif name == "TEMPLATES" and isinstance(val, list):
                    for tpl in val:
                        if isinstance(tpl, dict):
                            opts = tpl.get("OPTIONS")
                            if isinstance(opts, dict) and isinstance(opts.get("autoescape"), bool):
                                record_flag(
                                    table,
                                    "jinja2.autoescape",
                                    opts["autoescape"],
                                    file_path=rel_path,
                                    line_start=line_no,
                                    framework="django",
                                    kind="defense",
                                )

    if not (imports_fastapi or imports_flask or imports_jinja):
        return

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func_name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
            )
            if imports_fastapi and func_name == "FastAPI":
                frameworks.add("fastapi")
                for kw in node.keywords:
                    if kw.arg == "dependencies" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        for elt in kw.value.elts:
                            if (
                                isinstance(elt, ast.Call)
                                and isinstance(elt.func, ast.Name)
                                and elt.func.id == "Depends"
                                and elt.args
                            ):
                                dep_expr = ast.unparse(elt.args[0])
                                table.filter_rules.append(
                                    filter_rule_cls(
                                        pattern="/**",
                                        expression=f"Depends({dep_expr})",
                                        auth_required=bool(auth_mw_re.search(dep_expr)),
                                        file_path=rel_path,
                                        line_start=elt.lineno,
                                        framework="fastapi",
                                    )
                                )
            elif imports_fastapi and func_name == "add_middleware" and node.args:
                mw_name = ast.unparse(node.args[0])
                frameworks.add("fastapi")
                kw_map = {kw.arg: lit_fn(kw.value) for kw in node.keywords if kw.arg}
                table.filter_rules.append(
                    filter_rule_cls(
                        pattern="/**",
                        expression=mw_name,
                        auth_required=bool(auth_mw_re.search(mw_name)),
                        file_path=rel_path,
                        line_start=node.lineno,
                        framework="fastapi",
                    )
                )
                if "CORSMiddleware" in mw_name:
                    origins = kw_map.get("allow_origins")
                    creds = kw_map.get("allow_credentials")
                    if origins is not None:
                        table.config_facts.append(
                            make_fact(
                                key="fastapi.cors.allow_origins",
                                raw_value=json.dumps(origins)
                                if isinstance(origins, list)
                                else origins,
                                file_path=rel_path,
                                line_start=node.lineno,
                                framework="fastapi",
                            )
                        )
                    if isinstance(creds, bool):
                        table.config_facts.append(
                            make_fact(
                                key="fastapi.cors.allow_credentials",
                                raw_value=creds,
                                file_path=rel_path,
                                line_start=node.lineno,
                                framework="fastapi",
                            )
                        )
                    record_flag(
                        table,
                        "fastapi.cors",
                        True,
                        file_path=rel_path,
                        line_start=node.lineno,
                        framework="fastapi",
                        kind="defense",
                    )
            elif imports_flask and func_name == "Flask":
                frameworks.add("flask")
            elif imports_flask and func_name in ("CSRFProtect", "CORS", "LoginManager"):
                frameworks.add("flask")
                table.filter_rules.append(
                    filter_rule_cls(
                        pattern="/**",
                        expression=func_name,
                        auth_required=func_name == "LoginManager",
                        file_path=rel_path,
                        line_start=node.lineno,
                        framework="flask",
                    )
                )
            elif imports_jinja and func_name == "Environment":
                frameworks.add("jinja2")
                autoescape_val: bool | None = None
                for kw in node.keywords:
                    if kw.arg == "autoescape":
                        raw = lit_fn(kw.value)
                        autoescape_val = raw if isinstance(raw, bool) else bool(raw)
                effective = False if autoescape_val is None else autoescape_val
                table.config_facts.append(
                    make_fact(
                        key="jinja2.autoescape",
                        raw_value=effective,
                        file_path=rel_path,
                        line_start=node.lineno,
                        framework="jinja2",
                    )
                )
                record_flag(
                    table,
                    "jinja2.autoescape",
                    effective,
                    file_path=rel_path,
                    line_start=node.lineno,
                    framework="jinja2",
                    kind="defense",
                )
        elif imports_flask and isinstance(node, ast.Assign):
            for target in node.targets:
                if (
                    isinstance(target, ast.Subscript)
                    and isinstance(target.value, ast.Attribute)
                    and target.value.attr == "config"
                    and isinstance(target.slice, ast.Constant)
                    and isinstance(target.slice.value, str)
                ):
                    frameworks.add("flask")
                    cfg_key = target.slice.value
                    val = lit_fn(node.value)
                    fact_val = val if val is not None else ast.unparse(node.value)
                    table.config_facts.append(
                        make_fact(
                            key=f"flask.{cfg_key}",
                            raw_value=fact_val,
                            file_path=rel_path,
                            line_start=node.lineno,
                            framework="flask",
                        )
                    )
                    if cfg_key == "DEBUG" and isinstance(val, bool):
                        record_flag(
                            table,
                            "flask.debug",
                            val,
                            file_path=rel_path,
                            line_start=node.lineno,
                            framework="flask",
                            kind="feature",
                        )
