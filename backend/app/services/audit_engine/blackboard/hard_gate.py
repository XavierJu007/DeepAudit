import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from difflib import SequenceMatcher
from functools import cached_property
from pathlib import Path
from typing import Any, NamedTuple

from pygments.lexer import Lexer
from pygments.lexers import get_lexer_for_filename
from pygments.lexers.html import HtmlLexer
from pygments.lexers.php import PhpLexer
from pygments.lexers.special import TextLexer
from pygments.token import Comment, String
from pygments.util import ClassNotFound

from ..intelligence.languages import LANGUAGE_BY_SUFFIX, SourceExtractor, SymbolRecord
from .models import CandidateFinding

_TOKEN = re.compile(r"[\w$]+|===|!==|==|!=|<=|>=|=>|->|::|&&|\|\||\.\.\.|[^\s]")
_LAYOUT = {"(", ")", "[", "]", "{", "}", ",", ";", "..."}
_CONFIG_SUFFIXES = {
    ".yml",
    ".yaml",
    ".env",
    ".toml",
    ".json",
    ".ini",
    ".cfg",
    ".conf",
    ".xml",
    ".properties",
}
_Lexeme = tuple[bool, str]


def _lex_lines(text: str, lexer: Lexer) -> list[list[_Lexeme]]:
    """Keep string contents distinct from executable tokens and preserve source line offsets."""
    rows: list[list[_Lexeme]] = [[]]
    for _, kind, value in lexer.get_tokens_unprocessed(text + "\n"):
        comment = (
            kind in Comment and kind not in Comment.Preproc and kind not in Comment.PreprocFile
        )
        for i, fragment in enumerate(value.split("\n")):
            if i:
                rows.append([])
            if not comment and fragment:
                if kind in String:
                    rows[-1].append((True, fragment))
                else:
                    rows[-1].extend((False, token) for token in _TOKEN.findall(fragment))
    return rows


@dataclass
class _Source:
    path: Path
    lines: list[str]
    lexer: Lexer
    tokens: list[list[_Lexeme]]

    @classmethod
    def read(cls, path: Path) -> "_Source":
        text = path.read_text(encoding="utf-8-sig")
        is_vue = path.suffix.lower() == ".vue"
        try:
            lexer = get_lexer_for_filename(path.name.lower() if is_vue else path.name)
            if isinstance(lexer, PhpLexer):
                lexer = PhpLexer(startinline=True)
        except ClassNotFound:
            lexer = HtmlLexer() if is_vue else TextLexer()
        lines = text.removesuffix("\n").split("\n") if text else []
        return cls(path, lines, lexer, _lex_lines(text, lexer))

    def lex_snippet(self, snippet: str) -> Iterator[list[list[_Lexeme]]]:
        yield _lex_lines(snippet, self.lexer)
        if self.path.suffix.lower() == ".vue":
            # Supply the missing context for a bare script statement or template attribute.
            for opening, closing in (("<script>", "</script>"), ("<div", ">")):
                rows = _lex_lines(f"{opening}\n{snippet}\n{closing}", self.lexer)
                yield rows[1 : 2 + snippet.count("\n")]

    @cached_property
    def symbols(self) -> list[SymbolRecord]:
        language = LANGUAGE_BY_SUFFIX.get(self.path.suffix.lower())
        if language is None:
            return []
        return (
            SourceExtractor()
            .extract(self.path.name, "\n".join(self.lines).encode(), language)
            .symbols
        )


class _Match(NamedTuple):
    line_start: int
    line_end: int
    code_snippet: str


def _match_snippet(snippet: str, source: _Source, start: int, end: int) -> _Match | None:
    if not snippet.strip():
        return None
    for rows in source.lex_snippet(snippet):
        expected = [token for row in rows for token in row]
        if matched := _match_tokens(snippet, source, start, end, expected):
            return matched
    return None


def _match_tokens(
    snippet: str, source: _Source, start: int, end: int, expected: list[_Lexeme]
) -> _Match | None:
    if not any(literal or value not in _LAYOUT for literal, value in expected):
        # An entire comment or delimiter has to be quoted as an actual source line.
        window = source.lines[start:end]
        quoted = [line.strip() for line in snippet.strip().splitlines()]
        for i in range(len(window) - len(quoted) + 1):
            original = window[i : i + len(quoted)]
            if [line.strip() for line in original] == quoted:
                return _Match(start + i + 1, start + i + len(original), "\n".join(original))
        return None
    actual = []
    line_numbers = []
    for number, tokens in enumerate(source.tokens[start:end], start):
        actual.extend(tokens)
        line_numbers.extend([number] * len(tokens))
    blocks = SequenceMatcher(None, expected, actual, autojunk=False).get_matching_blocks()[:-1]
    if not blocks:
        return None
    first, last = blocks[0].b, blocks[-1].b + blocks[-1].size
    matched = sum(block.size for block in blocks)
    if 2 * matched / (len(expected) + last - first) < 0.65:
        return None

    # Punctuation alone can give a fabricated call a high token score. Require
    # agreement on identifiers, literals and operators within the matched span.
    def significant(tokens: list[_Lexeme]) -> list[_Lexeme]:
        return [t for t in tokens if t[0] or t[1] not in _LAYOUT]

    meaningful = significant(expected)
    if not meaningful or meaningful != significant(actual[first:last]):
        return None
    start, end = line_numbers[first], line_numbers[last - 1] + 1
    return _Match(start + 1, end, "\n".join(source.lines[start:end]))


def _has_symbol(symbol: str, source: _Source, start: int, end: int) -> bool:
    bare = re.split(r"::|->|[.#/]", symbol.partition("(")[0])[-1].strip()
    if not re.fullmatch(r"(?:[^\W\d]|\$)[\w$]*", bare):
        return False
    if any((False, bare) in row for row in source.tokens[start - 1 : end]):
        return True
    return any(
        s.name == bare and s.line_start <= start and end <= s.line_end for s in source.symbols
    )


def _snippet_mismatch_hint(
    submitted: str, source_lines: list[str], start: int, end: int
) -> str:
    """Locate the first mismatch strictly inside the submitted snippet without echoing disk text."""
    submitted_norm = submitted.strip()
    if not submitted_norm:
        return "empty snippet; call read_code and copy verbatim"
    actual_norm = "\n".join(source_lines[start:end]).strip()
    limit = min(len(submitted_norm), len(actual_norm))
    idx = 0
    while idx < limit and submitted_norm[idx] == actual_norm[idx]:
        idx += 1
    win_start = max(0, idx - 12)
    win_end = min(len(submitted_norm), idx + 18)
    excerpt = submitted_norm[win_start:win_end].replace("\n", "\\n")
    return (
        f"first mismatch near char {idx + 1} of your snippet around {excerpt!r}; "
        "call read_code and copy verbatim"
    )


def _is_config_file(path: Path) -> bool:
    name = path.name.lower()
    return (
        path.suffix.lower() in _CONFIG_SUFFIXES
        or name in {"dockerfile", "makefile", "procfile", ".env"}
        or name.startswith((".env.", "dockerfile."))
    )


class HardGateValidator:
    def __init__(
        self,
        project_root: Path,
        *,
        framework_truth: Any = None,
        audit_domain: str = "security",
    ):
        self.project_root = Path(project_root).resolve(strict=True)
        if not self.project_root.is_dir():
            raise NotADirectoryError(self.project_root)
        self.framework_truth = framework_truth
        self.audit_domain = audit_domain or "security"

    def validate(self, finding: CandidateFinding) -> tuple[bool, list[str], dict[int, str]]:
        passed, errors, matches = self.validate_aligned(finding)
        return passed, errors, {key: match.code_snippet for key, match in matches.items()}

    def ground_and_validate(
        self, finding: CandidateFinding, *, context_lines: int = 5
    ) -> tuple[bool, list[str], dict[int, str]]:
        from ..grounding import anchor_finding_to_disk

        ground = None
        if finding.file_path:
            hint_snippet = next(
                (
                    s.code_snippet
                    for s in finding.evidence_chain
                    if s.file_path == finding.file_path and s.code_snippet.strip()
                ),
                None,
            )
            ground = anchor_finding_to_disk(
                self.project_root,
                finding.file_path,
                finding.line_start,
                finding.line_end,
                code_snippet=hint_snippet,
                symbol_name=finding.symbol_name,
                context_lines=context_lines,
            )
            if ground.grounding_status == "reanchored" and ground.line_start is not None:
                finding.line_start = ground.line_start
                finding.line_end = ground.line_end or ground.line_start
        passed, errors, matches = self.validate_aligned(finding)
        if ground is not None:
            if ground.code_context is not None:
                finding.code_context = ground.code_context
            if ground.grounding_status in {"reanchored", "ungrounded"}:
                finding.grounding_status = ground.grounding_status
            elif finding.grounding_status == "pending":
                finding.grounding_status = ground.grounding_status
        return passed, errors, {key: match.code_snippet for key, match in matches.items()}

    def validate_aligned(
        self, finding: CandidateFinding
    ) -> tuple[bool, list[str], dict[int, _Match]]:
        from ..audit_domain import classify_finding_domain, normalize_audit_domain
        from ..grounding import anchor_finding_to_disk

        hg_domain = normalize_audit_domain(self.audit_domain, "security")
        default_dom = hg_domain if hg_domain != "all" else "security"
        resolved_domain = classify_finding_domain(finding, default_domain=default_dom)
        if "issue_domain" not in finding.model_fields_set:
            finding.issue_domain = resolved_domain
        is_non_security = resolved_domain in {"quality", "performance"}
        errors: list[str] = []
        repairs: dict[int, _Match] = {}
        files: dict[Path, _Source] = {}
        primary_drifted = False

        def location(name: str | None, start: int | None, end: int | None) -> Path:
            if not name or not name.strip():
                raise ValueError("missing file path")
            path = Path(name.replace("\\", "/"))
            if path.is_relative_to("/workspace") and not path.is_relative_to(self.project_root):
                path = path.relative_to("/workspace")
            resolved = (self.project_root / path).resolve(strict=True)
            if not resolved.is_relative_to(self.project_root) or not resolved.is_file():
                raise ValueError(f"{name!r} is not a project file")
            if resolved not in files:
                files[resolved] = _Source.read(resolved)
            total = len(files[resolved].lines)
            if start is None or end is None or not 1 <= start <= end <= total:
                raise ValueError(f"line range {start}..{end} is outside 1..{total} in {name}")
            return resolved

        effective_end = (
            finding.line_start
            if is_non_security and finding.line_end is None
            else finding.line_end
        )
        primary = None
        try:
            primary = location(finding.file_path, finding.line_start, effective_end)
        except (OSError, ValueError, RuntimeError) as exc:
            errors.append(f"Primary location: {exc}")
        if is_non_security:
            if not (finding.summary or "").strip():
                errors.append(
                    f"Summary/diagnosis is required for {finding.issue_domain} findings"
                )
            if not (
                (finding.remediation_guide or "").strip() or (finding.fix_diff or "").strip()
            ):
                errors.append(
                    f"Concrete remediation_guide or fix_diff is required for {finding.issue_domain} findings"
                )
        elif not finding.evidence_chain:
            errors.append("Evidence chain is empty")
        primary_covered = False
        for step in finding.evidence_chain:
            label = f"Step {step.step} ({step.file_path}:{step.line_start})"
            try:
                path = location(step.file_path, step.line_start, step.line_end)
            except (OSError, ValueError, RuntimeError) as exc:
                errors.append(f"{label}: {exc}")
                continue
            source = files[path]
            config = _is_config_file(path)
            start, end = step.line_start - 1, step.line_end
            matched = _match_snippet(step.code_snippet, source, start, end)
            if matched is None and not config:
                matched = _match_snippet(step.code_snippet, source, max(0, start - 3), end + 3)
            if matched is None or (
                config and step.code_snippet.strip() not in matched.code_snippet
            ):
                hint = _snippet_mismatch_hint(step.code_snippet, source.lines, start, end)
                errors.append(f"{label}: snippet does not match the cited source ({hint})")
                continue
            if (
                path == primary
                and effective_end is not None
                and finding.line_start is not None
                and matched.line_start <= effective_end
                and matched.line_end >= finding.line_start
            ):
                primary_covered = True
                if matched.line_start != step.line_start or matched.line_end != step.line_end:
                    primary_drifted = True
            if matched != (step.line_start, step.line_end, step.code_snippet):
                repairs[step.step] = matched
            if (
                not config
                and step.symbol is not None
                and not _has_symbol(step.symbol, source, matched.line_start, matched.line_end)
            ):
                errors.append(
                    f"{label}: symbol {step.symbol!r} does not match the located evidence"
                )
        if not is_non_security and primary and finding.evidence_chain and not primary_covered:
            errors.append("Primary location is not covered by an evidence step")
        if primary is not None:
            rel_primary = primary.relative_to(self.project_root).as_posix()
            ground = anchor_finding_to_disk(
                self.project_root,
                rel_primary,
                finding.line_start,
                effective_end,
                code_snippet=None,
                symbol_name=finding.symbol_name,
                context_lines=5,
            )
            finding.code_context = ground.code_context
            finding.grounding_status = (
                "reanchored"
                if primary_drifted and ground.grounding_status == "grounded"
                else ground.grounding_status
            )
        else:
            finding.code_context = None
            finding.grounding_status = "ungrounded"
        if not is_non_security and self.framework_truth is not None:
            expected_mod = (
                f"{__package__.rsplit('.', 1)[0]}.framework_truth"
                if __package__ and "." in __package__
                else "framework_truth"
            )
            check_finding_against_truth: Callable[[Any, Any], list[Any]] | None
            try:
                from ..framework_truth import check_finding_against_truth as _check_truth
            except ModuleNotFoundError as exc:
                if exc.name not in {expected_mod, "framework_truth"}:
                    raise
                check_finding_against_truth = None
            else:
                check_finding_against_truth = _check_truth
            if check_finding_against_truth is not None:
                for conflict in check_finding_against_truth(finding, self.framework_truth):
                    errors.append(
                        f"Framework truth conflict ({conflict.file_path}:{conflict.line_start}) "
                        f"[{conflict.code}]: {conflict.message}"
                    )
        finding.hard_gate_passed = not errors
        finding.hard_gate_errors = errors.copy()
        return finding.hard_gate_passed, errors, repairs
