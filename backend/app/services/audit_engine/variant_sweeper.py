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
_MAX_BACKTRACK_PATHS = 4096
_NESTED_QUANTIFIER_RE = re.compile(r"\([^)]*[+*][^)]*\)[+*?{]|[+*]\s*[+*]")
_AST_METAVAR_RE = re.compile(r"\$\$\$|\$[A-Z_][A-Z0-9_]*")
_BRACE_QUANT_RE = re.compile(r"\{([0-9]*)(?:,([0-9]*))?\}")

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


@dataclass
class _RegexGroupFrame:
    has_ambig: bool = False
    has_alt: bool = False
    is_zero_width: bool = False
    completed_nullable: bool = False
    completed_starts_unb: bool = False
    completed_ends_unb: bool = False
    completed_paths: int = 0
    branch_nullable: bool = True
    branch_starts_unb: bool = False
    branch_ends_unb: bool = False
    branch_paths: int = 1


def _skip_sweep_comments(pattern: str, pos: int) -> int:
    """Advance past consecutive (?#...) inline comments; return -1 if unterminated."""
    n = len(pattern)
    while pos + 2 < n and pattern[pos : pos + 3] == "(?#":
        pos += 3
        while pos < n and pattern[pos] != ")":
            pos += 2 if pattern[pos] == "\\" and pos + 1 < n else 1
        if pos >= n:
            return -1
        pos += 1
    return pos


def _sweep_quantifier_info(pattern: str, pos: int) -> tuple[bool, bool, bool, int, int, int] | None:
    """Return (can_rep, can_vary_or_rep, is_unbounded, min_rep, max_rep, next_pos), or None on bad comment."""
    pos = _skip_sweep_comments(pattern, pos)
    if pos == -1:
        return None
    n = len(pattern)
    if pos >= n:
        return False, False, False, 1, 1, pos
    ch = pattern[pos]
    if ch == "*":
        end = pos + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return True, True, True, 0, -1, end
    if ch == "+":
        end = pos + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return True, True, True, 1, -1, end
    if ch == "?":
        end = pos + 1
        if end < n and pattern[end] in {"?", "+"}:
            end += 1
        return False, True, False, 0, 1, end
    if ch != "{":
        return False, False, False, 1, 1, pos
    bm = _BRACE_QUANT_RE.match(pattern, pos)
    if bm is None:
        return False, False, False, 1, 1, pos
    min_str, max_str = bm.group(1), bm.group(2)
    if not min_str and (max_str is None or max_str == ""):
        return False, False, False, 1, 1, pos
    end = bm.end()
    if end < n and pattern[end] in {"?", "+"}:
        end += 1
    min_rep = int(min_str) if min_str else 0
    if max_str is None:
        can_rep = min_rep > 1
        return can_rep, can_rep, False, min_rep, min_rep, end
    if max_str == "":
        return True, True, True, min_rep, -1, end
    max_rep = int(max_str)
    can_rep = max_rep > 1
    can_vary_or_rep = can_rep or min_rep != max_rep
    return can_rep, can_vary_or_rep, False, min_rep, max_rep, end


def _apply_sweep_atom(
    frame: _RegexGroupFrame,
    *,
    nullable: bool,
    starts_unb: bool,
    ends_unb: bool,
    paths: int,
    ambig: bool,
    alt: bool = False,
) -> bool:
    if frame.branch_ends_unb and starts_unb:
        return True
    if frame.branch_nullable and starts_unb:
        frame.branch_starts_unb = True
    if ends_unb:
        frame.branch_ends_unb = True
    elif not nullable:
        frame.branch_ends_unb = False
    frame.branch_nullable = frame.branch_nullable and nullable
    frame.branch_paths *= paths
    if frame.branch_paths > _MAX_BACKTRACK_PATHS:
        return True
    if ambig:
        frame.has_ambig = True
    if alt:
        frame.has_alt = True
    return False


def _has_unsafe_regex_nesting(pattern: str) -> bool:
    """Reject ReDoS-prone regexes: nested/adjacent unbounded quantifiers, (?x), Cox chains, and unbalanced parens."""
    stack: list[_RegexGroupFrame] = [_RegexGroupFrame()]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            escaped = pattern[i + 1] if i + 1 < n else ""
            i += 2 if i + 1 < n else 1
            q = _sweep_quantifier_info(pattern, i)
            if q is None:
                return True
            _, can_vary, is_unbounded, q_min, q_max, i = q
            is_zero_width = escaped in {"b", "B", "A", "Z", "z"}
            nullable = is_zero_width or q_min == 0
            paths = 1 if is_unbounded else max(1, q_max - q_min + 1)
            if _apply_sweep_atom(
                stack[-1],
                nullable=nullable,
                starts_unb=is_unbounded,
                ends_unb=is_unbounded,
                paths=paths,
                ambig=can_vary,
            ):
                return True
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
            q = _sweep_quantifier_info(pattern, i)
            if q is None:
                return True
            _, can_vary, is_unbounded, q_min, q_max, i = q
            paths = 1 if is_unbounded else max(1, q_max - q_min + 1)
            if _apply_sweep_atom(
                stack[-1],
                nullable=q_min == 0,
                starts_unb=is_unbounded,
                ends_unb=is_unbounded,
                paths=paths,
                ambig=can_vary,
            ):
                return True
            continue
        if ch == "(":
            if pattern[i : i + 3] == "(?#":
                next_i = _skip_sweep_comments(pattern, i)
                if next_i == -1:
                    return True
                i = next_i
                continue
            frame = _RegexGroupFrame()
            stack.append(frame)
            i += 1
            if i < n and pattern[i] == "?":
                i += 1
                if i < n and pattern[i : i + 2] == "P<":
                    end = pattern.find(">", i + 2)
                    i = end + 1 if end != -1 else i
                elif i < n and pattern[i : i + 2] == "P=":
                    i += 2
                elif i < n and pattern[i] in {":", ">"}:
                    i += 1
                elif i < n and pattern[i] in {"=", "!"}:
                    frame.is_zero_width = True
                    i += 1
                elif i < n and pattern[i : i + 2] in {"<=", "<!"}:
                    frame.is_zero_width = True
                    i += 2
                elif i < n and pattern[i] == "(":
                    end = pattern.find(")", i + 1)
                    i = end + 1 if end != -1 else i + 1
                else:
                    flag_start = i
                    while i < n and pattern[i] in "aiLmsux-":
                        i += 1
                    flags = pattern[flag_start:i]
                    if "x" in flags.split("-", 1)[0]:
                        return True
                    if i < n and pattern[i] == ":":
                        i += 1
                    elif i < n and pattern[i] == ")":
                        frame.is_zero_width = True
            continue
        if ch == "|":
            cur = stack[-1]
            cur.has_alt = True
            cur.completed_nullable = cur.completed_nullable or cur.branch_nullable
            cur.completed_starts_unb = cur.completed_starts_unb or cur.branch_starts_unb
            cur.completed_ends_unb = cur.completed_ends_unb or cur.branch_ends_unb
            cur.completed_paths += cur.branch_paths
            if cur.completed_paths > _MAX_BACKTRACK_PATHS:
                return True
            cur.branch_nullable = True
            cur.branch_starts_unb = False
            cur.branch_ends_unb = False
            cur.branch_paths = 1
            i += 1
            continue
        if ch == ")":
            if len(stack) <= 1:
                return True
            inner = stack.pop()
            i += 1
            q = _sweep_quantifier_info(pattern, i)
            if q is None:
                return True
            outer_rep, outer_vary, outer_unbounded, outer_min, outer_max, i = q
            group_nullable = inner.completed_nullable or inner.branch_nullable
            group_starts_unb = inner.completed_starts_unb or inner.branch_starts_unb
            group_ends_unb = inner.completed_ends_unb or inner.branch_ends_unb
            group_paths = inner.completed_paths + inner.branch_paths
            if group_paths > _MAX_BACKTRACK_PATHS:
                return True
            if (inner.has_ambig or inner.has_alt or group_nullable) and outer_rep:
                return True
            if inner.is_zero_width or outer_max == 0:
                atom_nullable = True
                atom_starts_unb = False
                atom_ends_unb = False
                atom_paths = 1
            else:
                atom_nullable = group_nullable or outer_min == 0
                atom_starts_unb = outer_unbounded or group_starts_unb
                atom_ends_unb = outer_unbounded or group_ends_unb
                if outer_unbounded:
                    atom_paths = group_paths
                elif outer_min == 0 and outer_max == 1:
                    atom_paths = group_paths + 1
                else:
                    atom_paths = group_paths * max(1, outer_max - outer_min + 1)
            if atom_paths > _MAX_BACKTRACK_PATHS:
                return True
            if _apply_sweep_atom(
                stack[-1],
                nullable=atom_nullable,
                starts_unb=atom_starts_unb,
                ends_unb=atom_ends_unb,
                paths=atom_paths,
                ambig=inner.has_ambig or outer_vary,
                alt=inner.has_alt,
            ):
                return True
            continue
        i += 1
        q = _sweep_quantifier_info(pattern, i)
        if q is None:
            return True
        _, can_vary, is_unbounded, q_min, q_max, i = q
        nullable = ch in {"^", "$"} or q_min == 0
        paths = 1 if is_unbounded else max(1, q_max - q_min + 1)
        if _apply_sweep_atom(
            stack[-1],
            nullable=nullable,
            starts_unb=is_unbounded,
            ends_unb=is_unbounded,
            paths=paths,
            ambig=can_vary,
        ):
            return True
    if len(stack) > 1:
        return True
    root = stack[-1]
    return (root.completed_paths + root.branch_paths) > _MAX_BACKTRACK_PATHS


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
