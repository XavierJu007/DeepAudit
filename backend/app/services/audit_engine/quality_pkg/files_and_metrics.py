"""Source file discovery and complexity/structure finding emitters."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from app.services.audit_engine.ast_context import _detect_language

from .constants import (
    _COGNITIVE_THRESHOLD,
    _CYCLOMATIC_THRESHOLD,
    _DEEP_NESTING_THRESHOLD,
    _GENERATED_HEADER_RE,
    _GOD_CLASS_METHOD_THRESHOLD,
    _LONG_PARAM_THRESHOLD,
    _MAX_FILE_BYTES,
    _OVERSIZED_LOC_THRESHOLD,
    _SKIP_DIRS,
    _SKIP_FILE_RE,
    _SUPPORTED_LANGUAGES,
)
from .models import _AnalysisState, _make_finding, _qa_attr, _SourceFile

_EXTRA_QUALITY_SUFFIX_LANG: dict[str, str] = {
    ".cs": "csharp",
    ".rb": "ruby",
    ".rs": "rust",
    ".php": "php",
    ".phtml": "php",
}


def _detect_quality_language(rel_path: str) -> str:
    ext = Path(rel_path).suffix.lower()
    if ext in _EXTRA_QUALITY_SUFFIX_LANG:
        return _EXTRA_QUALITY_SUFFIX_LANG[ext]
    return _detect_language(rel_path)


def _should_skip_file(filename: str) -> bool:
    skip_file_re = _qa_attr("_SKIP_FILE_RE", _SKIP_FILE_RE)
    return bool(skip_file_re.search(filename))


def _is_minified_text(language: str, text: str) -> bool:
    if language not in {"javascript", "typescript", "tsx"}:
        return False
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        return False
    if len(lines) <= 5 and max(len(ln) for ln in lines) > 2000:
        return True
    avg_len = sum(len(ln) for ln in lines) / len(lines)
    return avg_len > 400


def _collect_source_files(root: Path, max_files: int) -> list[_SourceFile]:
    if max_files <= 0 or not root.is_dir():
        return []
    skip_dirs = _qa_attr("_SKIP_DIRS", _SKIP_DIRS)
    max_file_bytes = _qa_attr("_MAX_FILE_BYTES", _MAX_FILE_BYTES)
    supported_languages = _qa_attr("_SUPPORTED_LANGUAGES", _SUPPORTED_LANGUAGES)
    generated_header_re = _qa_attr("_GENERATED_HEADER_RE", _GENERATED_HEADER_RE)
    should_skip_file = _qa_attr("_should_skip_file", _should_skip_file)
    is_minified_text = _qa_attr("_is_minified_text", _is_minified_text)
    detect_language = _qa_attr("_detect_language", _detect_language)

    sources: list[_SourceFile] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current_dir = Path(dirpath)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d not in skip_dirs
            and not d.startswith(".")
            and not (current_dir / d).is_symlink()
        )
        for fname in sorted(filenames):
            if len(sources) >= max_files:
                return sources
            if should_skip_file(fname):
                continue
            fpath = current_dir / fname
            if fpath.is_symlink():
                continue
            try:
                st = fpath.lstat()
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_size == 0 or st.st_size > max_file_bytes:
                continue
            try:
                resolved = fpath.resolve()
                rel = resolved.relative_to(root).as_posix()
            except (OSError, ValueError):
                continue
            language = (
                _detect_quality_language(rel)
                if detect_language is _detect_language
                else detect_language(rel)
            )
            if language not in supported_languages:
                continue
            try:
                raw = fpath.read_bytes()
            except OSError:
                continue
            if b"\x00" in raw:
                continue
            text = raw.decode("utf-8", errors="replace")
            if generated_header_re.search(text[:500]) or is_minified_text(language, text):
                continue
            sources.append(
                _SourceFile(
                    rel_path=rel,
                    language=language,
                    text=text,
                    lines=text.splitlines(),
                )
            )
    return sources


def _count_code_lines(lines: list[str], start_line: int, end_line: int, language: str) -> int:
    comment_prefix = "#" if language == "python" else "//"
    count = 0
    in_block = False
    upper = min(len(lines), end_line)
    for idx in range(max(0, start_line - 1), upper):
        stripped = lines[idx].strip()
        if not stripped:
            continue
        if language != "python":
            if in_block:
                if "*/" in stripped:
                    in_block = False
                continue
            if stripped.startswith("/*"):
                if "*/" not in stripped[2:]:
                    in_block = True
                continue
        if stripped.startswith(comment_prefix):
            continue
        count += 1
    return count


def _emit_complexity_and_structure(
    state: _AnalysisState,
    *,
    file_path: str,
    symbol_name: str,
    start_line: int,
    end_line: int,
    cyclomatic: int,
    cognitive: int,
    loc: int,
    param_count: int,
    max_depth: int,
    deepest_line: int,
) -> None:
    cyc_threshold = _qa_attr("_CYCLOMATIC_THRESHOLD", _CYCLOMATIC_THRESHOLD)
    cog_threshold = _qa_attr("_COGNITIVE_THRESHOLD", _COGNITIVE_THRESHOLD)
    loc_threshold = _qa_attr("_OVERSIZED_LOC_THRESHOLD", _OVERSIZED_LOC_THRESHOLD)
    param_threshold = _qa_attr("_LONG_PARAM_THRESHOLD", _LONG_PARAM_THRESHOLD)
    depth_threshold = _qa_attr("_DEEP_NESTING_THRESHOLD", _DEEP_NESTING_THRESHOLD)
    make_finding = _qa_attr("_make_finding", _make_finding)

    state.record_complexity(cyclomatic, cognitive)
    span_lines = max(1, end_line - start_line + 1)

    if cyclomatic >= cyc_threshold:
        sev = "critical" if cyclomatic >= 30 else ("high" if cyclomatic >= 20 else "medium")
        state.findings.append(
            make_finding(
                rule_id="qual-high-cyclomatic",
                vulnerability_type="high_cyclomatic_complexity",
                category="complexity",
                severity=sev,
                title=f"High cyclomatic complexity in {symbol_name} ({cyclomatic})",
                title_zh=f"函数 {symbol_name} 圈复杂度过高 ({cyclomatic})",
                file_path=file_path,
                line_start=start_line,
                line_end=end_line,
                symbol_name=symbol_name,
                summary=(
                    f"Function `{symbol_name}` has cyclomatic complexity {cyclomatic} "
                    f"(threshold >= {cyc_threshold}), raising regression and testing cost."
                ),
                domain_metrics={"cyclomatic_complexity": cyclomatic, "loc": loc},
                remediation=(
                    "Extract cohesive helper functions, replace branching chains with lookup "
                    "tables or early returns, and cover each independent branch with unit tests."
                ),
            )
        )

    if cognitive >= cog_threshold:
        sev = "critical" if cognitive >= 40 else ("high" if cognitive >= 25 else "medium")
        state.findings.append(
            make_finding(
                rule_id="qual-high-cognitive",
                vulnerability_type="high_cognitive_complexity",
                category="complexity",
                severity=sev,
                title=f"High cognitive complexity in {symbol_name} ({cognitive})",
                title_zh=f"函数 {symbol_name} 认知复杂度过高 ({cognitive})",
                file_path=file_path,
                line_start=start_line,
                line_end=end_line,
                symbol_name=symbol_name,
                summary=(
                    f"Function `{symbol_name}` has cognitive complexity {cognitive} "
                    f"(threshold >= {cog_threshold}), driven by nested control flow."
                ),
                domain_metrics={"cognitive_complexity": cognitive, "loc": loc},
                remediation=(
                    "Flatten nested conditionals using guard clauses and decompose inner loops "
                    "or state transitions into clearly named sub-functions."
                ),
            )
        )

    if loc > loc_threshold:
        sev = "high" if loc > 150 else "medium"
        state.findings.append(
            make_finding(
                rule_id="qual-oversized-function",
                vulnerability_type="oversized_function",
                category="structure",
                severity=sev,
                title=f"Oversized function {symbol_name} ({loc} LOC)",
                title_zh=f"函数 {symbol_name} 过长 ({loc} 行)",
                file_path=file_path,
                line_start=start_line,
                line_end=end_line,
                symbol_name=symbol_name,
                summary=(
                    f"Function `{symbol_name}` spans {loc} non-trivial lines "
                    f"(threshold > {loc_threshold})."
                ),
                domain_metrics={"loc": loc, "span_lines": span_lines},
                remediation=(
                    "Split distinct responsibilities (validation, orchestration, persistence, "
                    "formatting) into smaller single-purpose functions."
                ),
            )
        )

    if param_count >= param_threshold:
        sev = "medium" if param_count >= 10 else "low"
        state.findings.append(
            make_finding(
                rule_id="qual-long-param-list",
                vulnerability_type="long_parameter_list",
                category="structure",
                severity=sev,
                title=f"Long parameter list in {symbol_name} ({param_count} params)",
                title_zh=f"函数 {symbol_name} 参数过多 ({param_count} 个)",
                file_path=file_path,
                line_start=start_line,
                line_end=start_line,
                symbol_name=symbol_name,
                summary=(
                    f"Function `{symbol_name}` declares {param_count} parameters "
                    f"(threshold >= {param_threshold})."
                ),
                domain_metrics={"param_count": param_count},
                remediation=(
                    "Group related parameters into a typed options/config object or dataclass "
                    "to reduce call-site errors and simplify evolution."
                ),
            )
        )

    if max_depth >= depth_threshold:
        sev = "high" if max_depth >= 7 else "medium"
        state.findings.append(
            make_finding(
                rule_id="qual-deep-nesting",
                vulnerability_type="deep_nesting",
                category="structure",
                severity=sev,
                title=f"Deep nesting in {symbol_name} (depth {max_depth})",
                title_zh=f"函数 {symbol_name} 嵌套过深 ({max_depth} 层)",
                file_path=file_path,
                line_start=deepest_line,
                line_end=deepest_line,
                symbol_name=symbol_name,
                summary=(
                    f"Function `{symbol_name}` reaches nesting depth {max_depth} "
                    f"(threshold >= {depth_threshold})."
                ),
                domain_metrics={"nesting_depth": max_depth},
                remediation=(
                    "Invert conditions to return/continue early and extract inner loop bodies "
                    "into helper functions to keep nesting shallow."
                ),
            )
        )


def _emit_god_class(
    state: _AnalysisState,
    *,
    file_path: str,
    class_name: str,
    start_line: int,
    end_line: int,
    method_count: int,
) -> None:
    method_threshold = _qa_attr("_GOD_CLASS_METHOD_THRESHOLD", _GOD_CLASS_METHOD_THRESHOLD)
    make_finding = _qa_attr("_make_finding", _make_finding)
    if method_count <= method_threshold:
        return
    sev = "high" if method_count > 25 else "medium"
    state.findings.append(
        make_finding(
            rule_id="qual-god-class",
            vulnerability_type="god_class",
            category="structure",
            severity=sev,
            title=f"God class {class_name} ({method_count} methods)",
            title_zh=f"类 {class_name} 职责过重 ({method_count} 个方法)",
            file_path=file_path,
            line_start=start_line,
            line_end=end_line,
            symbol_name=class_name,
            summary=(
                f"Class/type `{class_name}` defines {method_count} methods "
                f"(threshold > {method_threshold})."
            ),
            domain_metrics={"method_count": method_count},
            remediation=(
                "Decompose cohesive subsets of methods into focused collaborator classes "
                "or modules following the single-responsibility principle."
            ),
        )
    )
