"""Grounded repository & authorized cross-project variant sweeper."""

from __future__ import annotations

import json
import os
import posixpath
import re
import shutil
import subprocess
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from app.models.agent_task import AgentFinding

from .intelligence._detection import PENALTY_PATH, RISK_TERMS, TEST_PATH
from .intelligence.indexer import EXCLUDE_DIRS, MAX_FILE_BYTES
from .intelligence.languages import LANGUAGE_BY_SUFFIX
from .intelligence.search import AST_LANGUAGES

MAX_PATTERN_LENGTH = 256
MAX_SNIPPET_CHARS = 400
_SWEEP_DEADLINE_SECS = 5.0
_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[+*][^)]*\)[+*?{]|[+*]\s*[+*]")
_AST_METAVAR_RE = re.compile(r"\$\$\$|\$[A-Z_][A-Z0-9_]*")
_BRACE_QUANT_RE = re.compile(r"\{(\d*)(?:,(\d*))?\}")

_GENERIC_CALL_NAMES = frozenset(
    {
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "return",
        "def",
        "class",
        "function",
        "new",
        "print",
        "len",
        "str",
        "int",
        "float",
        "bool",
        "list",
        "dict",
        "set",
        "tuple",
        "get",
        "log",
        "debug",
        "info",
        "warn",
        "error",
        "format",
        "append",
        "push",
        "pop",
        "join",
        "split",
        "strip",
        "tostring",
    }
)

_HIGH_SIGNAL_SINK_EXTRACTOR = re.compile(
    r"\b("
    r"subprocess\.(?:Popen|run|call|check_output|check_call)"
    r"|os\.(?:system|popen|exec\w*)"
    r"|child_process\.(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)"
    r"|Runtime\.getRuntime\(\)\.exec|ProcessBuilder"
    r"|exec\.CommandContext|exec\.Command|syscall\.Exec"
    r"|shell_exec|passthru|proc_open|pcntl_exec"
    r"|pickle\.loads?|marshal\.loads|yaml\.(?:load|unsafe_load|full_load)"
    r"|ObjectInputStream|readObject|XMLDecoder|XStream\.fromXML|JSON\.parseObject|unserialize"
    r"|render_template_string|jinja2\.Template|Environment\.from_string"
    r"|SpelExpressionParser|parseExpression|Ognl\.getValue"
    r"|cursor\.execute|conn\.execute|db\.(?:execute|Exec|ExecContext|Query|QueryRow|Raw)"
    r"|mysqli_query|mysql_query|whereRaw|execQuery"
    r"|requests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen|http\.(?:Get|Post)"
    r"|send_file|send_from_directory|shutil\.unpack_archive|tarfile\.open"
    r"|dangerouslySetInnerHTML|innerHTML|document\.write"
    r"|eval|exec"
    r")\b"
)

_CALL_EXPR_RE = re.compile(r"\b([A-Za-z_][\w.]*\.[A-Za-z_]\w*|[A-Za-z_]\w*)\s*\(")

_VULN_TYPE_FALLBACK_PATTERNS: dict[str, str] = {
    "sql_injection": (
        r"\b(?:execute|executemany|raw|whereRaw|execQuery|mysqli_query|mysql_query)\s*\("
        r"|\b[A-Za-z_]\w*\.(?:Raw|Exec|ExecContext|Query|QueryRow)\s*\("
    ),
    "command_injection": (
        r"\b(?:subprocess\.(?:Popen|run|call|check_output|check_call)|os\.(?:system|popen)|"
        r"child_process\.(?:exec|execSync|spawn)|exec\.Command|ProcessBuilder|shell_exec)\s*\("
    ),
    "code_injection": r"\b(?:eval|exec|Function|ScriptEngine\.eval|GroovyShell\.evaluate)\s*\(",
    "deserialization": (
        r"\b(?:pickle\.loads?|yaml\.(?:load|unsafe_load)|unserialize|ObjectInputStream|"
        r"readObject|XMLDecoder|JSON\.parseObject)\s*\("
    ),
    "ssrf": (
        r"\b(?:requests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen|"
        r"httpx\.(?:get|post|request)|http\.(?:Get|Post)|fetch)\s*\("
    ),
    "path_traversal": r"\b(?:open|send_file|send_from_directory|os\.path\.join|ioutil\.ReadFile|os\.ReadFile)\s*\(",
    "xss": r"\b(?:innerHTML|dangerouslySetInnerHTML|document\.write|render_template_string)\b|v-html\s*=",
    "ssti": r"\b(?:render_template_string|jinja2\.Template|from_string|parseExpression)\s*\(",
    "xxe": r"\b(?:etree\.fromstring|xml\.etree|DocumentBuilderFactory|SAXParserFactory|simplexml_load_string)\b",
}

_TAINT_HINT_RE = re.compile(
    r"\b(?:request|req|params|query|body|args|form|input|user|payload|header|cookie|\$_GET|\$_POST)\b",
    re.I,
)


@dataclass(slots=True)
class VariantMatch:
    project_id: str
    project_name: str
    file_path: str
    line_start: int
    line_end: int
    snippet: str
    score: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "project_id": self.project_id,
            "project_name": self.project_name,
            "file_path": self.file_path,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "snippet": self.snippet,
            "score": self.score,
        }


def _sweep_quantifier_info(pattern: str, pos: int) -> tuple[bool | None, bool, int]:
    """Return (quant_multi, is_unbounded, next_pos) for a quantifier at pos."""
    n = len(pattern)
    if pos >= n:
        return None, False, pos
    ch = pattern[pos]
    if ch in {"*", "+"}:
        end = pos + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return True, True, end
    if ch == "?":
        end = pos + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return False, False, end
    if ch != "{":
        return None, False, pos
    bm = _BRACE_QUANT_RE.match(pattern, pos)
    if bm is None:
        return None, False, pos
    min_str, max_str = bm.group(1), bm.group(2)
    if not min_str and max_str is None:
        return None, False, pos
    min_rep = int(min_str) if min_str else 0
    is_unbounded = max_str == ""
    quant_multi = (max_str is not None and (max_str == "" or int(max_str) > 1)) or (
        max_str is None and min_rep > 1
    )
    end = bm.end()
    if end < n and pattern[end] in {"?", "+"}:
        end += 1
    return quant_multi, is_unbounded, end


def _has_unsafe_regex_nesting(pattern: str) -> bool:
    """Reject quantified groups with inner quantifiers/alternations, adjacent unbounded quantifiers, and unbalanced parens."""
    # Each frame tracks [has_quant, has_alt, prev_atom_unbounded]; stack[0] is the top-level pattern.
    stack: list[list[bool]] = [[False, False, False]]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            escaped = pattern[i + 1] if i + 1 < n else ""
            i += 2 if i + 1 < n else 1
            quant_multi, is_unbounded, i = _sweep_quantifier_info(pattern, i)
            if is_unbounded:
                if stack[-1][2]:
                    return True
                stack[-1][2] = True
            elif escaped not in {"b", "B", "A", "Z"}:
                stack[-1][2] = False
            if quant_multi is not None:
                stack[-1][0] = True
            continue
        if ch == "[":
            i += 1
            if i < n and pattern[i] == "^":
                i += 1
            if i < n and pattern[i] == "]":
                i += 1
            while i < n and pattern[i] != "]":
                i += 2 if pattern[i] == "\\" and i + 1 < n else 1
            if i < n:
                i += 1
            quant_multi, is_unbounded, i = _sweep_quantifier_info(pattern, i)
            if is_unbounded:
                if stack[-1][2]:
                    return True
                stack[-1][2] = True
            else:
                stack[-1][2] = False
            if quant_multi is not None:
                stack[-1][0] = True
            continue
        if ch == "(":
            stack.append([False, False, False])
            i += 1
            if i < n and pattern[i] == "?":
                i += 1
            continue
        if ch == "|":
            stack[-1][1] = True
            stack[-1][2] = False
            i += 1
            continue
        if ch == ")":
            if len(stack) <= 1:
                return True
            inner_quant, inner_alt, _ = stack.pop()
            i += 1
            outer_multi, outer_unbounded, i = _sweep_quantifier_info(pattern, i)
            if outer_multi and (inner_quant or inner_alt):
                return True
            if outer_unbounded and stack[-1][2]:
                return True
            stack[-1][2] = outer_unbounded
            if inner_quant or outer_multi is not None:
                stack[-1][0] = True
            if inner_alt:
                stack[-1][1] = True
            continue
        i += 1
        quant_multi, is_unbounded, i = _sweep_quantifier_info(pattern, i)
        if is_unbounded:
            if stack[-1][2]:
                return True
            stack[-1][2] = True
        elif ch not in {"^", "$"}:
            stack[-1][2] = False
        if quant_multi is not None:
            stack[-1][0] = True
    return len(stack) > 1


def validate_custom_pattern(pattern: str, *, allow_ast_grep: bool = True) -> tuple[str, bool]:
    """Validate a caller-supplied search pattern for length, syntax, and ReDoS safety.

    Returns (cleaned_pattern, is_ast_grep_pattern).
    """
    if not isinstance(pattern, str):
        raise ValueError("custom_pattern must be a string")
    cleaned = pattern.strip()
    if not cleaned:
        raise ValueError("custom_pattern must not be empty")
    if len(cleaned) > MAX_PATTERN_LENGTH:
        raise ValueError(f"custom_pattern exceeds {MAX_PATTERN_LENGTH} characters")
    if "\x00" in cleaned:
        raise ValueError("custom_pattern must not contain NUL bytes")

    if _NESTED_QUANTIFIER_RE.search(cleaned) or _has_unsafe_regex_nesting(cleaned):
        raise ValueError("custom_pattern contains unsafe nested quantifiers or syntax")

    if allow_ast_grep and _AST_METAVAR_RE.search(cleaned):
        return cleaned, True

    try:
        re.compile(cleaned)
    except re.error as exc:
        raise ValueError(f"Invalid regular expression in custom_pattern: {exc}") from exc

    return cleaned, False


def _finding_snippets(finding: AgentFinding) -> list[str]:
    snippets: list[str] = []
    chain = finding.evidence_chain if isinstance(finding.evidence_chain, list) else []
    for step in chain:
        if isinstance(step, dict) and step.get("role") == "sink" and step.get("code_snippet"):
            snippets.append(str(step["code_snippet"]))
    if finding.code_snippet:
        snippets.append(finding.code_snippet)
    if finding.sink:
        snippets.append(finding.sink)
    for step in chain:
        if isinstance(step, dict) and step.get("role") != "sink" and step.get("code_snippet"):
            snippets.append(str(step["code_snippet"]))
    return snippets


def derive_variant_pattern(
    finding: AgentFinding,
    custom_pattern: str | None = None,
) -> tuple[str, bool]:
    """Derive a grounded symbol/API variant pattern from a finding or validate custom_pattern."""
    if custom_pattern is not None and custom_pattern.strip():
        return validate_custom_pattern(custom_pattern)

    snippets = _finding_snippets(finding)
    for snippet in snippets:
        sink_hit = _HIGH_SIGNAL_SINK_EXTRACTOR.search(snippet)
        if sink_hit:
            token = sink_hit.group(1)
            if token in {"innerHTML", "dangerouslySetInnerHTML"}:
                return rf"\b{re.escape(token)}\b", False
            return rf"\b{re.escape(token)}\s*\(", False

    for snippet in snippets:
        for match in _CALL_EXPR_RE.finditer(snippet):
            expr = match.group(1)
            leaf = expr.rsplit(".", 1)[-1].lower()
            if len(leaf) < 3 or leaf in _GENERIC_CALL_NAMES:
                continue
            return rf"\b{re.escape(expr)}\s*\(", False

    if finding.matched_pattern and finding.matched_pattern.strip():
        try:
            return validate_custom_pattern(finding.matched_pattern)
        except ValueError:
            pass

    vuln_key = (finding.vulnerability_type or "").strip().lower()
    if vuln_key in _VULN_TYPE_FALLBACK_PATTERNS:
        return _VULN_TYPE_FALLBACK_PATTERNS[vuln_key], False

    if finding.function_name and finding.function_name.strip():
        fn = finding.function_name.strip()
        if fn.lower() not in _GENERIC_CALL_NAMES:
            return rf"\b{re.escape(fn)}\s*\(", False

    raise ValueError(
        "Unable to derive a grounded search pattern from this finding; provide custom_pattern"
    )


def _normalize_rel_path(path: str | None) -> str:
    if not path:
        return ""
    cleaned = path.strip().replace("\\", "/").removeprefix("/workspace/").removeprefix("./")
    return posixpath.normpath(cleaned) if cleaned else ""


def _is_excluded_rel_path(rel_path: str) -> bool:
    parts = PurePosixPath(rel_path).parts
    if any(part in EXCLUDE_DIRS for part in parts):
        return True
    name = parts[-1].lower() if parts else ""
    if name.endswith(".min.js"):
        return True
    if TEST_PATH.search(rel_path) or PENALTY_PATH.search(rel_path):
        return True
    return False


def _is_origin_duplicate(
    *,
    project_id: str,
    rel_path: str,
    line_no: int,
    origin_project_id: str,
    origin_file_path: str,
    origin_line_start: int | None,
    origin_line_end: int | None,
) -> bool:
    if project_id != origin_project_id or not origin_file_path:
        return False
    if rel_path != origin_file_path:
        return False
    if origin_line_start is None:
        return True
    start = max(1, origin_line_start - 1)
    end = (origin_line_end or origin_line_start) + 1
    return start <= line_no <= end


def _score_match(
    *,
    rel_path: str,
    line_text: str,
    origin_suffix: str,
    same_project: bool,
) -> float:
    score = 0.60
    suffix = PurePosixPath(rel_path).suffix.lower()
    if origin_suffix and suffix == origin_suffix:
        score += 0.15
    if same_project:
        score += 0.10
    if any(pattern.search(rel_path) for pattern in RISK_TERMS.values()):
        score += 0.08
    if _TAINT_HINT_RE.search(line_text):
        score += 0.06
    return round(min(0.99, score), 2)


def _iter_source_files(root: Path) -> list[tuple[str, Path]]:
    root_resolved = root.resolve(strict=True)
    collected: list[tuple[str, Path]] = []

    def walk(rel_dir: str) -> None:
        current = root_resolved / rel_dir if rel_dir else root_resolved
        try:
            entries = os.scandir(current)
        except OSError:
            return
        with entries:
            for entry in sorted(entries, key=lambda e: e.name):
                rel = posixpath.join(rel_dir, entry.name) if rel_dir else entry.name
                if entry.name in EXCLUDE_DIRS:
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if not TEST_PATH.search(rel + "/") and not PENALTY_PATH.search(rel + "/"):
                        walk(rel)
                elif entry.is_file(follow_symlinks=False):
                    if not _is_excluded_rel_path(rel):
                        collected.append((rel, Path(entry.path)))

    walk("")
    return collected


def _read_text_file(path: Path) -> list[str] | None:
    try:
        st = path.stat()
        if st.st_size == 0 or st.st_size > MAX_FILE_BYTES:
            return None
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("utf-8", errors="replace")
    return text.splitlines()


def _try_ast_grep_sweep(
    workspace_root: Path,
    *,
    pattern: str,
    language: str,
    project_id: str,
    project_name: str,
    origin_project_id: str,
    origin_file_path: str,
    origin_line_start: int | None,
    origin_line_end: int | None,
    origin_suffix: str,
    max_matches: int,
) -> list[VariantMatch] | None:
    ast_lang = AST_LANGUAGES.get(language.lower())
    ast_bin = shutil.which("ast-grep")
    if not ast_lang or not ast_bin:
        return None

    cmd = [ast_bin, "run", f"--pattern={pattern}", "--lang", ast_lang, "--json=stream", "--", "."]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(workspace_root),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode not in (0, 1):
        return None

    matches: list[VariantMatch] = []
    for raw_line in proc.stdout.splitlines():
        if not raw_line.strip():
            continue
        try:
            item = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        rel_path = _normalize_rel_path(item.get("file"))
        if not rel_path or _is_excluded_rel_path(rel_path):
            continue
        rng = item.get("range") or {}
        start = rng.get("start") or {}
        end = rng.get("end") or {}
        line_start = int(start.get("line", 0)) + 1
        line_end = max(line_start, int(end.get("line", line_start - 1)) + 1)
        if _is_origin_duplicate(
            project_id=project_id,
            rel_path=rel_path,
            line_no=line_start,
            origin_project_id=origin_project_id,
            origin_file_path=origin_file_path,
            origin_line_start=origin_line_start,
            origin_line_end=origin_line_end,
        ):
            continue
        snippet = str(item.get("text") or "").strip()[:MAX_SNIPPET_CHARS]
        matches.append(
            VariantMatch(
                project_id=project_id,
                project_name=project_name,
                file_path=rel_path,
                line_start=line_start,
                line_end=line_end,
                snippet=snippet,
                score=_score_match(
                    rel_path=rel_path,
                    line_text=snippet,
                    origin_suffix=origin_suffix,
                    same_project=project_id == origin_project_id,
                ),
            )
        )
        if len(matches) >= max_matches:
            break
    return matches


def sweep_workspace_variants(
    workspace_root: Path,
    *,
    pattern: str,
    is_ast_grep_pattern: bool,
    project_id: str,
    project_name: str,
    origin_project_id: str,
    origin_file_path: str | None,
    origin_line_start: int | None,
    origin_line_end: int | None,
    max_matches: int = 50,
) -> tuple[str, list[VariantMatch]]:
    """Sweep a single repository root for sibling vulnerability variants.

    Returns (engine_name, matches).
    """
    norm_origin = _normalize_rel_path(origin_file_path)
    origin_suffix = PurePosixPath(norm_origin).suffix.lower() if norm_origin else ""
    origin_lang = LANGUAGE_BY_SUFFIX.get(origin_suffix, "")
    source_files = _iter_source_files(workspace_root)

    if is_ast_grep_pattern:
        target_langs: list[str] = []
        if origin_lang and origin_lang.lower() in AST_LANGUAGES:
            target_langs = [origin_lang]
        elif not origin_lang:
            lang_counts: Counter[str] = Counter()
            for rel_path, _ in source_files:
                lang = LANGUAGE_BY_SUFFIX.get(PurePosixPath(rel_path).suffix.lower(), "")
                if lang and lang.lower() in AST_LANGUAGES:
                    lang_counts[lang] += 1
            target_langs = [lang for lang, _ in lang_counts.most_common(3)]
            if not target_langs:
                raise ValueError(
                    "ast-grep pattern requires an origin file language or supported source files"
                )
        if target_langs:
            agg_hits: list[VariantMatch] = []
            ran_ast = False
            for lang in target_langs:
                ast_hits = _try_ast_grep_sweep(
                    workspace_root,
                    pattern=pattern,
                    language=lang,
                    project_id=project_id,
                    project_name=project_name,
                    origin_project_id=origin_project_id,
                    origin_file_path=norm_origin,
                    origin_line_start=origin_line_start,
                    origin_line_end=origin_line_end,
                    origin_suffix=origin_suffix,
                    max_matches=max_matches,
                )
                if ast_hits is not None:
                    ran_ast = True
                    agg_hits.extend(ast_hits)
            if ran_ast:
                agg_hits.sort(
                    key=lambda m: (
                        -m.score,
                        m.project_id != origin_project_id,
                        m.file_path,
                        m.line_start,
                    )
                )
                return "ast_grep", agg_hits[:max_matches]

    regex_pattern = re.escape(pattern) if is_ast_grep_pattern else pattern
    compiled = re.compile(regex_pattern)
    deadline = time.monotonic() + _SWEEP_DEADLINE_SECS

    matches: list[VariantMatch] = []
    for rel_path, abs_path in source_files:
        if time.monotonic() > deadline:
            break
        lines = _read_text_file(abs_path)
        if not lines:
            continue
        for idx, line in enumerate(lines, start=1):
            if idx % 256 == 0 and time.monotonic() > deadline:
                break
            if not compiled.search(line):
                continue
            if _is_origin_duplicate(
                project_id=project_id,
                rel_path=rel_path,
                line_no=idx,
                origin_project_id=origin_project_id,
                origin_file_path=norm_origin,
                origin_line_start=origin_line_start,
                origin_line_end=origin_line_end,
            ):
                continue
            ctx_start = max(1, idx - 1)
            ctx_end = min(len(lines), idx + 1)
            snippet = "\n".join(lines[ctx_start - 1 : ctx_end]).strip()[:MAX_SNIPPET_CHARS]
            matches.append(
                VariantMatch(
                    project_id=project_id,
                    project_name=project_name,
                    file_path=rel_path,
                    line_start=idx,
                    line_end=idx,
                    snippet=snippet,
                    score=_score_match(
                        rel_path=rel_path,
                        line_text=line,
                        origin_suffix=origin_suffix,
                        same_project=project_id == origin_project_id,
                    ),
                )
            )
            if len(matches) >= max_matches * 2:
                break
        if len(matches) >= max_matches * 2:
            break

    matches.sort(
        key=lambda m: (
            -m.score,
            m.project_id != origin_project_id,
            m.file_path,
            m.line_start,
        )
    )
    return "regex_index", matches[:max_matches]
