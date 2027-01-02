"""Framework truth orchestrator, prompt digest formatter, and SAST signal emitter."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING

from . import _ft_attr
from .go_js_parsers import _parse_go_file, _parse_js_ts_file, _parse_package_json
from .java_parsers import (
    _parse_java_file,
    _parse_mybatis_xml,
    _parse_properties_file,
    _parse_yaml_file,
)
from .models import (
    _MAX_SNIPPET_CHARS,
    _MAX_SQL_SITES,
    FrameworkTruthTable,
    SqlBindingSite,
    _iter_repo_files,
    _normalize_path,
    _read_text_safe,
)
from .modern_parsers import (
    _is_appsettings_json,
    _parse_appsettings_json,
    _parse_cargo_toml,
    _parse_csharp_file,
    _parse_gemfile,
    _parse_nextjs_graphql_file,
    _parse_ruby_file,
    _parse_rust_file,
)
from .python_parser import _parse_python_file

if TYPE_CHECKING:
    from ..blackboard.models import SastSignal


def _cap_sql_sites(sites: list[SqlBindingSite]) -> list[SqlBindingSite]:
    max_sites = _ft_attr("_MAX_SQL_SITES", _MAX_SQL_SITES)
    interp = [s for s in sites if s.kind == "interpolated"]
    param = [s for s in sites if s.kind == "parameterized"]
    # Keep interpolated ${} sites prioritized so parameterized #{} cannot crowd them out.
    kept = interp[:max_sites]
    remaining = max_sites - len(kept)
    if remaining > 0:
        kept.extend(param[:remaining])
    return sorted(kept, key=lambda s: (s.file_path, s.line_start, s.kind))


def extract_framework_truth(repo_root: Path | str) -> FrameworkTruthTable:
    """Extract a deterministic, secret-redacted FrameworkTruthTable from ``repo_root``."""
    table = _ft_attr("FrameworkTruthTable", FrameworkTruthTable)()
    if not isinstance(repo_root, Path):
        repo_root = Path(repo_root)
    if not repo_root.exists() or not repo_root.is_dir():
        return table

    root_resolved = repo_root.resolve()
    frameworks: set[str] = set()

    iter_files = _ft_attr("_iter_repo_files", _iter_repo_files)
    read_safe = _ft_attr("_read_text_safe", _read_text_safe)
    parse_yaml = _ft_attr("_parse_yaml_file", _parse_yaml_file)
    parse_props = _ft_attr("_parse_properties_file", _parse_properties_file)
    parse_java = _ft_attr("_parse_java_file", _parse_java_file)
    parse_mybatis = _ft_attr("_parse_mybatis_xml", _parse_mybatis_xml)
    parse_py = _ft_attr("_parse_python_file", _parse_python_file)
    parse_go = _ft_attr("_parse_go_file", _parse_go_file)
    parse_pkg = _ft_attr("_parse_package_json", _parse_package_json)
    parse_js_ts = _ft_attr("_parse_js_ts_file", _parse_js_ts_file)
    parse_appsettings = _ft_attr("_parse_appsettings_json", _parse_appsettings_json)
    parse_cs = _ft_attr("_parse_csharp_file", _parse_csharp_file)
    parse_gemfile = _ft_attr("_parse_gemfile", _parse_gemfile)
    parse_rb = _ft_attr("_parse_ruby_file", _parse_ruby_file)
    parse_cargo = _ft_attr("_parse_cargo_toml", _parse_cargo_toml)
    parse_rs = _ft_attr("_parse_rust_file", _parse_rust_file)
    parse_next_gql = _ft_attr("_parse_nextjs_graphql_file", _parse_nextjs_graphql_file)
    norm_path = _ft_attr("_normalize_path", _normalize_path)
    cap_sql = _ft_attr("_cap_sql_sites", _cap_sql_sites)

    for full_path, rel_path in iter_files(repo_root):
        name_lower = full_path.name.lower()
        suffix = full_path.suffix.lower()
        if suffix == ".vue":
            frameworks.add("vue")
            continue
        is_gemfile = name_lower == "gemfile"
        is_cargo_toml = name_lower == "cargo.toml"
        is_appsettings = suffix == ".json" and _is_appsettings_json(name_lower)
        if not (is_gemfile or is_cargo_toml or is_appsettings) and suffix not in (
            ".yml",
            ".yaml",
            ".properties",
            ".java",
            ".xml",
            ".py",
            ".go",
            ".js",
            ".ts",
            ".mjs",
            ".cjs",
            ".jsx",
            ".tsx",
            ".json",
            ".cs",
            ".rb",
            ".rs",
        ):
            continue
        if suffix == ".json" and name_lower != "package.json" and not is_appsettings:
            continue
        text = read_safe(full_path, root_resolved)
        if text is None:
            continue

        if suffix in (".yml", ".yaml"):
            if (
                name_lower.startswith(("application", "bootstrap", "generator"))
                or "/resources/" in rel_path
                or rel_path.startswith("resources/")
            ):
                parse_yaml(text, rel_path, table, frameworks)
        elif suffix == ".properties":
            if (
                name_lower.startswith(("application", "bootstrap", "generator"))
                or "/resources/" in rel_path
                or rel_path.startswith("resources/")
            ):
                parse_props(text, rel_path, table, frameworks)
        elif suffix == ".java":
            parse_java(text, rel_path, table, frameworks)
        elif suffix == ".xml":
            parse_mybatis(text, rel_path, table, frameworks)
        elif suffix == ".py":
            parse_py(text, rel_path, table, frameworks)
        elif suffix == ".go":
            parse_go(text, rel_path, table, frameworks)
        elif suffix == ".json" and name_lower == "package.json":
            parse_pkg(text, frameworks)
        elif is_appsettings:
            parse_appsettings(text, rel_path, table, frameworks)
        elif suffix == ".cs":
            parse_cs(text, rel_path, table, frameworks)
        elif is_gemfile:
            parse_gemfile(text, rel_path, table, frameworks)
        elif suffix == ".rb":
            parse_rb(text, rel_path, table, frameworks)
        elif is_cargo_toml:
            parse_cargo(text, rel_path, table, frameworks)
        elif suffix == ".rs":
            parse_rs(text, rel_path, table, frameworks)
        elif suffix in (".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"):
            parse_js_ts(text, rel_path, table, frameworks)
            parse_next_gql(text, rel_path, table, frameworks)

    table.frameworks = sorted(frameworks)
    table.anonymous_paths = sorted({norm_path(p) for p in table.anonymous_paths if p})
    table.sql_binding_sites = cap_sql(table.sql_binding_sites)
    table.config_facts.sort(key=lambda f: (f.file_path, f.line_start, f.key))
    table.filter_rules.sort(key=lambda r: (r.file_path, r.line_start, r.pattern, r.expression))
    table.notes = sorted(set(table.notes))
    return table


def format_truth_prompt_digest(
    truth_table: FrameworkTruthTable | None,
    target_files: Iterable[str] | None = None,
    *,
    max_chars: int = 3500,
) -> str:
    """Format a compact, strictly secret-redacted ground-truth digest for agent prompts."""
    if truth_table is None or max_chars <= 0:
        return ""
    if not (
        truth_table.frameworks
        or truth_table.config_facts
        or truth_table.filter_rules
        or truth_table.anonymous_paths
        or truth_table.sql_binding_sites
        or truth_table.feature_flags
        or truth_table.notes
    ):
        return ""

    targets = {str(p).replace("\\", "/") for p in (target_files or ()) if p}

    def _priority(file_path: str) -> tuple[int, str]:
        return (0 if file_path in targets else 1, file_path)

    lines: list[str] = ["## Framework Ground-Truth"]
    if truth_table.frameworks:
        lines.append(f"Frameworks: {', '.join(truth_table.frameworks)}")

    if truth_table.config_facts:
        lines.append("Config Facts:")
        for fact in sorted(
            truth_table.config_facts, key=lambda f: (_priority(f.file_path), f.line_start, f.key)
        ):
            lines.append(
                f"- [{fact.framework}] {fact.key} = {fact.value_masked} "
                f"({fact.file_path}:{fact.line_start})"
            )

    if truth_table.filter_rules:
        lines.append("Auth Filter Rules:")
        for rule in sorted(
            truth_table.filter_rules,
            key=lambda r: (
                0 if r.pattern in ("/**", "/*", "*") else 1,
                _priority(r.file_path),
                r.line_start,
                r.pattern,
            ),
        ):
            lines.append(
                f"- [{rule.framework}] {rule.pattern} => {rule.expression} "
                f"(auth_required={rule.auth_required}) ({rule.file_path}:{rule.line_start})"
            )

    if truth_table.anonymous_paths:
        lines.append(f"Anonymous Paths: {', '.join(truth_table.anonymous_paths[:40])}")

    if truth_table.feature_flags:
        lines.append("Feature Flags:")
        for key, info in sorted(truth_table.feature_flags.items()):
            lines.append(
                f"- {key}: enabled={info.get('enabled')} kind={info.get('kind')} "
                f"({info.get('file_path')}:{info.get('line_start')})"
            )

    if truth_table.sql_binding_sites:
        interp_sites = [s for s in truth_table.sql_binding_sites if s.kind == "interpolated"]
        param_count = sum(1 for s in truth_table.sql_binding_sites if s.kind == "parameterized")
        lines.append(
            f"SQL Binding Sites: interpolated={len(interp_sites)}, parameterized={param_count}"
        )
        ordered_interp = sorted(interp_sites, key=lambda s: (_priority(s.file_path), s.line_start))
        for site in ordered_interp[:15]:
            snippet = site.snippet[:100]
            lines.append(f"- [interpolated] {site.file_path}:{site.line_start}: {snippet}")

    if truth_table.notes:
        lines.append("Notes:")
        for note in truth_table.notes[:10]:
            lines.append(f"- {note}")

    result_lines: list[str] = []
    used = 0
    trunc_marker = "... (truncated)"
    for line in lines:
        add_len = len(line) + (1 if result_lines else 0)
        if used + add_len > max_chars:
            if max_chars >= len(trunc_marker):
                while result_lines and used + 1 + len(trunc_marker) > max_chars:
                    removed = result_lines.pop()
                    used -= len(removed) + (1 if result_lines else 0)
                if result_lines:
                    result_lines.append(trunc_marker)
                else:
                    return trunc_marker[:max_chars]
            else:
                return line[:max_chars]
            break
        result_lines.append(line)
        used += add_len
    return "\n".join(result_lines)


def emit_truth_sast_signals(truth_table: FrameworkTruthTable | None) -> list[SastSignal]:
    """Emit deterministic high-confidence SastSignals from framework truth facts.

    Converts every enabled permissive default wildcard CORS feature flag
    (``*.cors.permissive_default``) into a ``CWE-942`` high-severity signal.
    Imports ``SastSignal`` lazily to preserve the zero-cycle import invariant.
    """
    if truth_table is None or not truth_table.feature_flags:
        return []

    from ..blackboard.models import SastSignal

    max_snippet = _ft_attr("_MAX_SNIPPET_CHARS", _MAX_SNIPPET_CHARS)
    signals: list[SastSignal] = []
    for flag_key, info in sorted(truth_table.feature_flags.items()):
        if not flag_key.endswith(".cors.permissive_default"):
            continue
        if not isinstance(info, dict) or not info.get("enabled"):
            continue
        file_path = str(info.get("file_path") or "").replace("\\", "/").strip()
        if not file_path:
            continue
        line_start = max(1, int(info.get("line_start") or 1))
        framework = str(info.get("framework") or flag_key.split(".", 1)[0]).strip()
        detail = str(info.get("detail") or "").strip()
        rule_id = f"truth-{flag_key}"
        digest = hashlib.sha256(
            f"framework_truth:{rule_id}:{file_path}:{line_start}".encode()
        ).hexdigest()[:16]
        detail_suffix = f" ({detail})" if detail else ""
        message = (
            f"Permissive default wildcard CORS misconfiguration ({flag_key}) enables "
            f"AllowOrigins=['*'] in {framework}{detail_suffix} (CWE-942). "
            "Restrict allowed origins to an explicit allowlist."
        )
        signals.append(
            SastSignal(
                signal_id=f"truth-{digest}",
                tool_name="framework_truth",
                rule_id=rule_id,
                cwe_id="CWE-942",
                severity="high",
                file_path=file_path,
                line_start=line_start,
                line_end=line_start,
                message=message,
                snippet=detail[:max_snippet],
                cluster_key=f"CWE-942:{file_path}",
            )
        )
    return signals
