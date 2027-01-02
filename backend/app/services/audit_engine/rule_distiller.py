"""Distill human-triaged findings into isolated private-pack YAML rules."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from .impact_cone import _canonical_cwe_or_type, _clean_rel_path
from .project_security_memory import _clean_triage_text

_VALID_VERDICTS: frozenset[str] = frozenset({"confirmed", "false_positive"})
_SAFE_SLUG_RE = re.compile(r"^[a-z0-9_-]+$")
_NON_SLUG_RE = re.compile(r"[^a-z0-9_-]+")
_IDENT_CHAIN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_MAX_PATTERN_CHARS = 200
_MAX_TEXT_CHARS = 500

_EXT_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
    ".java": "java",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".rs": "rust",
    ".c": "c",
    ".h": "c",
    ".cc": "cpp",
    ".cpp": "cpp",
    ".cxx": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".scala": "scala",
    ".swift": "swift",
    ".vue": "html",
    ".html": "html",
    ".htm": "html",
    ".xml": "xml",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".sql": "sql",
    ".sh": "bash",
}

_PRIVATE_REL_DIR = Path("packs") / "private" / "distilled_rules"
_GITIGNORE_REMINDER = (
    "Add 'packs/private/' to .gitignore before committing to keep distilled rules private."
)
_PASSING_OR_SKIPPED_VERDICTS: frozenset[str] = frozenset(
    {"live_reproduced", "live_confirmed", "verified", "passed", "skipped"}
)
_EXTRA_HEADER_TOKEN_RE = re.compile(
    r"(?im)(\b(?:x-csrf-token|x-xsrf-token|x-auth-token|x-session-token|x-api-key|x-access-token)\s*:\s*)([^\r\n]+)"
)
_COOKIE_KV_RE = re.compile(
    r"(?i)(\b(?:sessionid|phpsessid|jsessionid|connect\.sid|csrftoken|xsrf-token|_csrf|auth_token|session|sid)\s*=\s*)([^;\s\"'&,}]+)"
)
_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|api_key|apikey|sig|signature|csrf|csrf_token|auth|session)=)([^&\s\"'<>#]+)"
)
_WS_NORM_RE = re.compile(r"\s+")
_LESSONS_FILENAME = "repro_failure_lessons.json"

_LESSON_TEMPLATES: dict[str, tuple[list[str], list[str]]] = {
    "env_error_502": (
        [
            "Verify target service health and upstream readiness before marking live repro as failed or downgrading finding.",
            "Confirm reverse proxy upstream port and startup migrations completed cleanly.",
        ],
        [
            "Retry against a healthy endpoint probe (e.g. GET /health) before running the PoC.",
            "Capture target HTTP status and upstream error shape without claiming unverified FP.",
        ],
    ),
    "missing_session_cookie": (
        [
            "Check whether the route requires an authenticated session cookie or Bearer credential before claiming unauthenticated exploitability.",
            "Map auth middleware/decorators on the endpoint during static review.",
        ],
        [
            "Include Cookie: <SESSION_COOKIE> or Authorization: Bearer <ROLE_TOKEN> placeholder in the PoC template.",
            "Record the exact login/bootstrap step needed to obtain an isolated test session.",
        ],
    ),
    "csrf_token_required": (
        [
            "Check whether state-changing handlers enforce CSRF middleware/token verification before reporting bare cross-origin exploitability.",
            "Verify SameSite cookie attributes and CSRF exemption decorators.",
        ],
        [
            "Fetch a fresh CSRF token from the form/endpoint and pass header X-CSRF-Token: <CSRF_TOKEN> with the session cookie.",
            "If form-encoded, include hidden field csrf_token=<CSRF_TOKEN> alongside the payload.",
        ],
    ),
    "payload_waf_or_content_type": (
        [
            "Confirm expected request Content-Type and body schema from the handler signature before emitting a PoC.",
            "Check whether input parsing/schema validation or WAF rules reject malformed payloads.",
        ],
        [
            "Set explicit Content-Type matching the endpoint contract (e.g. application/json) and wrap fields in valid JSON.",
            "Test minimal benign control payload first to separate schema/Content-Type mismatch from security filtering.",
        ],
    ),
    "route_prefix_mismatch": (
        [
            "Reconcile router mount prefixes (e.g. /api/v1, blueprint url_prefix, servlet context path) and HTTP method before reporting live reachability.",
            "Cross-check static route definitions against the live OpenAPI/route matrix.",
        ],
        [
            "Include full mounted path prefix and exact HTTP method in the PoC request line.",
            "Probe OPTIONS/405 vs 404 to disambiguate wrong method from wrong route prefix.",
        ],
    ),
    "report_incomplete": (
        [
            "Ensure every high/live claim specifies concrete observable effect (response body marker, side effect, or diff), not bare HTTP 200.",
            "Verify required parameters, IDs, and preconditions are documented in the finding.",
        ],
        [
            "Document exact prerequisite state, parameter names, and expected observable response marker in reproduction steps.",
            "Include a baseline negative request next to the exploit request for differential verification.",
        ],
    ),
    "guard_blocked_fake_or_real": (
        [
            "Inspect the blocking guard with sanitizer_semantics to determine whether it is genuinely strong or bypassable (e.g. single replace, prefix without separator, unanchored regex).",
            "Do not assume a 403/rejection means fixed without verifying alternate encodings or canonicalization gaps.",
        ],
        [
            "Record the exact rejection status/message and test a clean benign input vs boundary bypass variants (e.g. nested traversal, alternate case, trailing newline).",
            "Keep PoC parameters properly typed and aligned with upstream schema validation.",
        ],
    ),
    "canary_no_hit": (
        [
            "Check outbound network/egress policy in the target sandbox before attributing missed OAST/canary callbacks to a false positive.",
            "Verify the code path actually invokes the sink with attacker-controlled input.",
        ],
        [
            "Use an in-sandbox/same-origin canary URL shape (http://<CANARY_HOST>/<CANARY_ID>) and verify callback reachability.",
            "Prefer observable in-band side effects when the runtime environment blocks egress.",
        ],
    ),
    "patch_apply_error": (
        [
            "Re-read target file lines and line endings before generating unified diffs so hunk context matches HEAD.",
            "Confirm patch touches only existing files at repo-relative POSIX paths.",
        ],
        [
            "Anchor patch context with 3 unchanged surrounding lines matching exact repository indentation.",
            "Verify patch applies cleanly with dry-run check before claiming fix verification.",
        ],
    ),
    "other_repro_failure": (
        [
            "Review runtime logs and route preconditions before promoting the finding to live-verified or dismissing as FP.",
        ],
        [
            "Capture sanitized request method, Content-Type, header names, and response status for manual triage.",
        ],
    ),
}


def _redact_text(raw: Any, *, max_len: int = _MAX_TEXT_CHARS) -> str:
    return _clean_triage_text(raw, max_len=max_len)


def _normalize_verdict(verdict: str) -> str:
    norm = str(verdict or "").replace("\x00", "").strip().lower()
    if norm not in _VALID_VERDICTS:
        raise ValueError(f"Invalid verdict {verdict!r}; expected one of {sorted(_VALID_VERDICTS)}")
    return norm


def _reject_traversal_tokens(raw: Any, *, field_name: str) -> str:
    text = str(raw or "")
    if "\x00" in text:
        raise ValueError(f"{field_name} contains null byte")
    if ".." in text or "/" in text or "\\" in text:
        raise ValueError(f"{field_name} contains unsafe path characters")
    return text.strip()


def _slugify(raw: str, *, fallback: str = "finding", max_len: int = 32) -> str:
    cleaned = _NON_SLUG_RE.sub("-", raw.casefold()).strip("-_")
    if not cleaned:
        return fallback
    return cleaned[:max_len].strip("-_") or fallback


def _extract_snippet(finding: Mapping[str, Any]) -> str:
    direct = finding.get("code_snippet")
    if isinstance(direct, str) and direct.strip():
        return direct
    chain = finding.get("evidence_chain")
    if isinstance(chain, list):
        for step in reversed(chain):
            if isinstance(step, Mapping):
                snippet = step.get("code_snippet")
                if isinstance(snippet, str) and snippet.strip():
                    return snippet
    context = finding.get("code_context")
    if isinstance(context, str) and context.strip():
        return context
    return ""


def _infer_language(finding: Mapping[str, Any], file_path: str) -> str:
    explicit = str(finding.get("language") or "").replace("\x00", "").strip().lower()
    if explicit and _SAFE_SLUG_RE.fullmatch(explicit):
        return explicit
    suffix = Path(file_path).suffix.lower() if file_path else ""
    return _EXT_TO_LANGUAGE.get(suffix, "python")


def _map_severity(raw: Any) -> str:
    sev = str(raw or "").strip().lower()
    if sev in {"critical", "high", "error"}:
        return "error"
    if sev in {"low", "info", "informational", "hint"}:
        return "info"
    return "warning"


def _build_ast_pattern(snippet: str, symbol_name: str) -> str:
    redacted = _redact_text(snippet, max_len=2000)
    for line in redacted.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        if stripped != "[REDACTED]":
            return stripped[:_MAX_PATTERN_CHARS]
    cleaned_sym = symbol_name.split("(", 1)[0].strip().replace("::", ".").replace("#", ".")
    if cleaned_sym and _IDENT_CHAIN_RE.fullmatch(cleaned_sym):
        return f"{cleaned_sym}($$$)"
    return "$EXPR"


def _build_rule_id(
    verdict: str,
    cwe_or_type: str,
    finding: Mapping[str, Any],
    *,
    file_path: str,
    symbol_name: str,
    pattern_or_sig: str,
) -> str:
    raw_explicit = finding.get("rule_id")
    if raw_explicit is not None and str(raw_explicit).strip():
        explicit = _reject_traversal_tokens(raw_explicit, field_name="rule_id")
        slug = _slugify(explicit, fallback="", max_len=64)
        if not slug or not _SAFE_SLUG_RE.fullmatch(slug):
            raise ValueError(f"Invalid rule_id slug: {raw_explicit!r}")
        return slug

    raw_finding_id = finding.get("finding_id")
    if raw_finding_id is not None and str(raw_finding_id).strip():
        _reject_traversal_tokens(raw_finding_id, field_name="finding_id")

    prefix = "tp" if verdict == "confirmed" else "fp"
    cwe_slug = _slugify(cwe_or_type, fallback="finding", max_len=24)
    fp = str(finding.get("fingerprint") or "").replace("\x00", "").strip()
    digest_input = "|".join((verdict, cwe_or_type, file_path, symbol_name, fp, pattern_or_sig))
    digest = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:10]
    rule_id = f"distilled-{prefix}-{cwe_slug}-{digest}"
    if not _SAFE_SLUG_RE.fullmatch(rule_id):
        raise ValueError(f"Generated unsafe rule_id: {rule_id!r}")
    return rule_id


def _is_private_pack_gitignored(repo_root: Path) -> bool:
    gitignore_path = repo_root / ".gitignore"
    if not gitignore_path.is_file() or gitignore_path.is_symlink():
        return False
    accepted = {
        "packs",
        "packs/",
        "packs/*",
        "packs/**",
        "packs/private",
        "packs/private/",
        "packs/private/*",
        "packs/private/**",
        "packs/private/distilled_rules",
        "packs/private/distilled_rules/",
        "packs/private/distilled_rules/*",
        "packs/private/distilled_rules/**",
    }
    try:
        lines = gitignore_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        normalized = line.lstrip("/")
        if normalized in accepted:
            return True
    return False


def _resolve_private_target_path(repo_root: Path, rule_id: str) -> tuple[Path, Path]:
    if not _SAFE_SLUG_RE.fullmatch(rule_id):
        raise ValueError(f"Unsafe rule_id: {rule_id!r}")
    raw_root = str(repo_root)
    if "\x00" in raw_root:
        raise ValueError("repo_root contains null byte")
    root_resolved = Path(repo_root).resolve(strict=False)

    # Walk each segment under repo_root and refuse any symlink component.
    cursor = root_resolved
    for part in _PRIVATE_REL_DIR.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ValueError(f"Refusing symlink inside private pack path: {part}")

    base_dir_candidate = cursor.resolve(strict=False)
    try:
        base_dir_candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError("Distilled rules directory escapes repo_root") from exc

    base_dir_candidate.mkdir(parents=True, exist_ok=True)
    if base_dir_candidate.is_symlink():
        raise ValueError("Refusing symlink distilled rules directory")
    base_dir_resolved = base_dir_candidate.resolve(strict=True)
    try:
        base_dir_resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError("Distilled rules directory escapes repo_root") from exc

    filename = f"{rule_id}.yml"
    target = base_dir_resolved / filename
    if target.is_symlink():
        raise ValueError(f"Refusing to follow symlink target: {filename}")
    target_resolved = target.resolve(strict=False)
    if target_resolved.parent != base_dir_resolved:
        raise ValueError("Distilled rule target escapes private distilled_rules directory")
    try:
        target_resolved.relative_to(base_dir_resolved)
    except ValueError as exc:
        raise ValueError("Distilled rule target escapes private distilled_rules directory") from exc
    return root_resolved, target_resolved


def _validate_yaml(yaml_text: str, *, rule_kind: str) -> dict[str, Any]:
    try:
        parsed = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"Distilled rule YAML failed to parse: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Distilled rule YAML must decode to a mapping")
    if rule_kind == "ast_grep":
        if not all(parsed.get(key) for key in ("id", "language", "rule")):
            raise ValueError("Distilled ast_grep YAML requires id, language, and rule")
    elif not all(parsed.get(key) for key in ("id", "kind", "verdict", "match", "action")):
        raise ValueError("Distilled defense_suppression YAML missing required fields")
    return parsed


def _write_no_follow(target: Path, content: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(target, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def distill_finding_to_private_pack(
    finding: Mapping[str, Any],
    *,
    verdict: str,
    triage_reason: str = "",
    repo_root: Path,
) -> dict[str, Any]:
    """Distill a triaged finding into an isolated YAML rule under packs/private/distilled_rules/."""
    if not isinstance(finding, Mapping):
        raise TypeError("finding must be a mapping")
    norm_verdict = _normalize_verdict(verdict)
    raw_file_path = finding.get("file_path")
    if raw_file_path is not None and "\x00" in str(raw_file_path):
        raise ValueError("file_path contains null byte")
    safe_file_path = _clean_rel_path(str(raw_file_path or ""))
    raw_symbol = str(finding.get("symbol_name") or finding.get("symbol") or "")
    if "\x00" in raw_symbol:
        raise ValueError("symbol_name contains null byte")
    safe_symbol = _redact_text(raw_symbol, max_len=160)
    cwe_or_type = _canonical_cwe_or_type(finding) or "finding"
    redacted_reason = _redact_text(triage_reason, max_len=_MAX_TEXT_CHARS)
    redacted_note = _redact_text(
        finding.get("note") or finding.get("triage_note") or "",
        max_len=_MAX_TEXT_CHARS,
    )
    redacted_title = _redact_text(finding.get("title") or cwe_or_type, max_len=200)
    snippet = _extract_snippet(finding)
    safe_fp = _redact_text(finding.get("fingerprint") or "", max_len=128)

    if norm_verdict == "confirmed":
        rule_kind = "ast_grep"
        language = _infer_language(finding, safe_file_path)
        pattern = _build_ast_pattern(snippet, safe_symbol)
        rule_id = _build_rule_id(
            norm_verdict,
            cwe_or_type,
            finding,
            file_path=safe_file_path,
            symbol_name=safe_symbol,
            pattern_or_sig=pattern,
        )
        message = f"Potential {cwe_or_type}: {redacted_title}"
        if redacted_reason:
            message = f"{message} ({redacted_reason})"
        document: dict[str, Any] = {
            "id": rule_id,
            "language": language,
            "severity": _map_severity(finding.get("severity")),
            "message": _redact_text(message, max_len=_MAX_TEXT_CHARS),
            "metadata": {
                "source": "shadowlens_hitl_distill",
                "verdict": norm_verdict,
                "cwe": cwe_or_type,
                "triage_reason": redacted_reason,
                "file_path": safe_file_path,
                "symbol_name": safe_symbol,
                "note": redacted_note,
            },
            "rule": {"pattern": pattern},
        }
    else:
        rule_kind = "defense_suppression"
        redacted_sig = " ".join(_redact_text(snippet, max_len=240).split())
        rule_id = _build_rule_id(
            norm_verdict,
            cwe_or_type,
            finding,
            file_path=safe_file_path,
            symbol_name=safe_symbol,
            pattern_or_sig=redacted_sig,
        )
        document = {
            "id": rule_id,
            "kind": "defense_suppression",
            "verdict": norm_verdict,
            "cwe": cwe_or_type,
            "match": {
                "fingerprint": safe_fp,
                "file_path": safe_file_path,
                "symbol_name": safe_symbol,
                "code_signature": redacted_sig,
            },
            "triage_reason": redacted_reason,
            "note": redacted_note,
            "action": "suppress_in_critic",
            "metadata": {
                "source": "shadowlens_hitl_distill",
                "private_pack_only": True,
            },
        }

    yaml_text = yaml.safe_dump(document, sort_keys=False, allow_unicode=True)
    _validate_yaml(yaml_text, rule_kind=rule_kind)

    root_resolved, target_path = _resolve_private_target_path(repo_root, rule_id)
    _write_no_follow(target_path, yaml_text)

    relative_path = f"{_PRIVATE_REL_DIR.as_posix()}/{rule_id}.yml"
    gitignored_reminder = (
        None if _is_private_pack_gitignored(root_resolved) else _GITIGNORE_REMINDER
    )
    return {
        "rule_id": rule_id,
        "rule_kind": rule_kind,
        "relative_path": relative_path,
        "verdict": norm_verdict,
        "triage_reason": redacted_reason,
        "yaml_preview": yaml_text,
        "private_pack_isolated": True,
        "gitignored_reminder": gitignored_reminder,
    }


def _default_repro_lessons_path() -> Path:
    configured = (
        os.getenv("SHADOWLENS_PROJECT_MEMORY_DIR", "").strip()
        or os.getenv("SHADOWLENS_SEMANTIC_CACHE_DIR", "").strip()
    )
    base = Path(configured) if configured else (Path(__file__).resolve().parents[4] / "data")
    return base / _LESSONS_FILENAME


def _redact_lesson_text(raw: Any, *, max_len: int = _MAX_TEXT_CHARS) -> str:
    cleaned = _redact_text(raw, max_len=max_len * 2)
    cleaned = _EXTRA_HEADER_TOKEN_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _COOKIE_KV_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", cleaned)
    return cleaned[:max_len]


def _coerce_repro_dict(item: Any) -> dict[str, Any] | None:
    if isinstance(item, Mapping):
        return dict(item)
    if hasattr(item, "to_public_dict") and callable(item.to_public_dict):
        data = item.to_public_dict()
        return dict(data) if isinstance(data, Mapping) else None
    if hasattr(item, "model_dump") and callable(item.model_dump):
        data = item.model_dump()
        return dict(data) if isinstance(data, Mapping) else None
    return None


def _extract_status_codes(record: Mapping[str, Any]) -> list[int]:
    codes: list[int] = []
    for key in ("status_code", "http_status"):
        val = record.get(key)
        if isinstance(val, int):
            codes.append(val)
    transcript = record.get("http_transcript")
    if isinstance(transcript, list):
        for entry in transcript:
            if not isinstance(entry, Mapping):
                continue
            for key in ("status_code", "status", "response_status"):
                val = entry.get(key)
                if isinstance(val, int):
                    codes.append(val)
                    break
            resp = entry.get("response")
            if isinstance(resp, Mapping):
                val = resp.get("status_code") or resp.get("status")
                if isinstance(val, int):
                    codes.append(val)
    return codes


def _classify_failure_category(record: Mapping[str, Any], combined_text: str, status_codes: list[int]) -> str:
    verdict = str(record.get("verdict") or "").strip().lower()
    low = combined_text.lower()
    last_status = status_codes[-1] if status_codes else None

    if record.get("patch_error") or re.search(
        r"\b(?:patch\s+apply|git\s+apply|hunk\s*#|failed\s+to\s+apply|patch\s+failed|"
        r"malformed\s+patch|does\s+not\s+apply|context\s+mismatch)\b",
        low,
    ):
        return "patch_apply_error"
    if (
        verdict == "env_error"
        or any(code in {502, 503, 504} for code in status_codes)
        or re.search(
            r"\b(?:502|503|504|bad\s+gateway|service\s+unavailable|gateway\s+timeout|"
            r"connection\s+refused|connection\s+reset|econnrefused|unreachable|timed\s+out|timeout)\b",
            low,
        )
    ):
        return "env_error_502"
    if re.search(r"\b(?:csrf|xsrf|authenticity_token|x-csrf-token|x-xsrf-token)\b", low):
        return "csrf_token_required"
    if (
        last_status == 401
        or re.search(
            r"\b(?:missing\s+session|session\s+cookie|no\s+cookie|unauthenticated|"
            r"login\s+required|unauthorized|missing\s+auth|bearer\s+token|jwt\s+required)\b",
            low,
        )
    ):
        return "missing_session_cookie"
    if (
        last_status in {404, 405}
        or re.search(
            r"\b(?:route\s+prefix|path\s+prefix|endpoint\s+not\s+found|no\s+route|"
            r"method\s+not\s+allowed|404\s+not\s+found|405\s+method)\b",
            low,
        )
    ):
        return "route_prefix_mismatch"
    if (
        last_status in {415, 422, 406, 429}
        or re.search(
            r"\b(?:unsupported\s+media\s+type|content[-_ ]type|waf|modsecurity|"
            r"cloudflare|invalid\s+json|json\s+expected|schema\s+validation|"
            r"validation\s+error|bad\s+request|415|422)\b",
            low,
        )
    ):
        return "payload_waf_or_content_type"
    if re.search(
        r"\b(?:canary|oast|interactsh|dnslog|no\s+callback|no\s+hit|never\s+triggered|oob)\b",
        low,
    ):
        return "canary_no_hit"
    if (
        last_status == 403
        or re.search(
            r"\b(?:guard|blocked|forbidden|sanitiz|escaped|allowlist|denylist|"
            r"traversal\s+detected|invalid\s+character|rejected|filtered)\b",
            low,
        )
    ):
        return "guard_blocked_fake_or_real"
    if verdict == "report_incomplete" or re.search(
        r"\b(?:report_incomplete|incomplete|does\s+not\s+match\s+concrete\s+observable|"
        r"step\s+budget\s+exhausted|missing\s+steps|insufficient)\b",
        low,
    ):
        return "report_incomplete"
    return "other_repro_failure"


def _extract_transcript_poc_hints(record: Mapping[str, Any]) -> list[str]:
    hints: list[str] = []
    transcript = record.get("http_transcript")
    if not isinstance(transcript, list):
        return hints
    content_types: set[str] = set()
    header_names: set[str] = set()
    json_keys: set[str] = set()
    has_cookie = False
    for entry in transcript:
        if not isinstance(entry, Mapping):
            continue
        raw_req = entry.get("request")
        req = raw_req if isinstance(raw_req, Mapping) else entry
        headers = req.get("headers")
        if isinstance(headers, Mapping):
            for k, v in headers.items():
                hk = str(k or "").strip()
                hk_low = hk.lower()
                if hk_low == "content-type" and isinstance(v, str) and v.strip():
                    media_type = v.split(";", 1)[0].strip()[:64]
                    if media_type:
                        content_types.add(media_type)
                elif hk_low == "cookie":
                    has_cookie = True
                elif hk_low in {"x-csrf-token", "x-xsrf-token", "authorization", "x-api-key"}:
                    header_names.add(hk)
        body = req.get("body") or req.get("json")
        parsed_body: Any = body if isinstance(body, Mapping) else None
        if parsed_body is None and isinstance(body, str) and body.lstrip().startswith("{"):
            try:
                loaded = json.loads(body)
            except (TypeError, ValueError):
                loaded = None
            if isinstance(loaded, Mapping):
                parsed_body = loaded
        if isinstance(parsed_body, Mapping):
            for key in list(parsed_body.keys())[:8]:
                safe_key = re.sub(r"[^A-Za-z0-9_.-]", "", str(key))
                if safe_key:
                    json_keys.add(safe_key)
    for ct in sorted(content_types):
        hints.append(_redact_lesson_text(f"Content-Type: {ct}"))
    if has_cookie:
        hints.append("Cookie: <SESSION_COOKIE>")
    for hk in sorted(header_names):
        hints.append(f"Header: {hk}: <REDACTED>")
    if json_keys:
        hints.append(f"JSON wrapper keys: {', '.join(sorted(json_keys)[:8])}")
    return hints


def _normalize_hint(raw: str) -> str:
    cleaned = _redact_lesson_text(raw, max_len=200)
    cleaned = _WS_NORM_RE.sub(" ", cleaned).strip().lower()
    cleaned = re.sub(r"\b\d{4,}\b", "<id>", cleaned)
    return cleaned[:160]


def _atomic_write_json(target: Path, payload: Any) -> None:
    if target.is_symlink():
        raise ValueError(f"Refusing to follow symlink target: {target.name}")
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=False, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=target.parent)
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def load_repro_lessons(storage_path: Path | str | None = None) -> list[dict[str, Any]]:
    """Load persisted deduplicated live-repro failure lessons from JSON disk storage."""
    target = Path(storage_path) if storage_path is not None else _default_repro_lessons_path()
    if target.is_symlink():
        raise ValueError(f"Refusing to follow symlink lessons file: {target.name}")
    if not target.is_file():
        return []
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if isinstance(data, Mapping) and isinstance(data.get("lessons"), list):
        return [dict(item) for item in data["lessons"] if isinstance(item, Mapping)]
    if isinstance(data, list):
        return [dict(item) for item in data if isinstance(item, Mapping)]
    return []


def distill_repro_failure_lessons(
    repro_results: Sequence[Any],
    *,
    storage_path: Path | str | None = None,
) -> dict[str, Any]:
    """Distill failed live-repro records into deduplicated static pre-checks and PoC hints."""
    target = Path(storage_path) if storage_path is not None else _default_repro_lessons_path()
    existing = load_repro_lessons(target)
    index: dict[tuple[str, str, str], dict[str, Any]] = {}
    for lesson in existing:
        key = (
            str(lesson.get("vuln_class") or "generic"),
            str(lesson.get("failure_category") or "other_repro_failure"),
            str(lesson.get("normalized_hint") or ""),
        )
        index[key] = lesson

    now_iso = datetime.now(UTC).isoformat()
    processed = 0
    added = 0
    updated = 0

    for item in repro_results or ():
        record = _coerce_repro_dict(item)
        if record is None:
            continue
        verdict = str(record.get("verdict") or "").strip().lower()
        if verdict in _PASSING_OR_SKIPPED_VERDICTS:
            continue
        has_failure_signal = bool(
            verdict
            or record.get("error")
            or record.get("patch_error")
            or record.get("downgrade_reason")
            or record.get("missing_info")
        )
        if not has_failure_signal:
            continue

        processed += 1
        raw_vuln = (
            record.get("vuln_class")
            or record.get("vulnerability_type")
            or _canonical_cwe_or_type(record)
            or "generic"
        )
        vuln_class = _slugify(str(raw_vuln), fallback="generic", max_len=48)
        missing_info = record.get("missing_info")
        missing_text = (
            " ".join(str(x) for x in missing_info)
            if isinstance(missing_info, list)
            else str(missing_info or "")
        )
        combined = " | ".join(
            part
            for part in (
                str(record.get("patch_error") or ""),
                str(record.get("error") or ""),
                str(record.get("downgrade_reason") or ""),
                str(record.get("evidence_summary") or ""),
                missing_text,
            )
            if part.strip()
        )
        status_codes = _extract_status_codes(record)
        category = _classify_failure_category(record, combined, status_codes)
        base_prechecks, base_poc_hints = _LESSON_TEMPLATES[category]
        transcript_hints = _extract_transcript_poc_hints(record)
        poc_hints = list(dict.fromkeys([*base_poc_hints, *transcript_hints]))
        raw_hint = combined or f"{category}:{verdict or 'failure'}"
        redacted_hint = _redact_lesson_text(raw_hint, max_len=240)
        norm_hint = _normalize_hint(raw_hint)
        dedup_key = (vuln_class, category, norm_hint)

        if dedup_key in index:
            entry = index[dedup_key]
            entry["hit_count"] = int(entry.get("hit_count") or 1) + 1
            entry["last_seen_at"] = now_iso
            entry["static_prechecks"] = list(
                dict.fromkeys([*(entry.get("static_prechecks") or []), *base_prechecks])
            )
            entry["poc_template_hints"] = list(
                dict.fromkeys([*(entry.get("poc_template_hints") or []), *poc_hints])
            )
            if verdict and verdict not in (entry.get("source_verdicts") or []):
                entry.setdefault("source_verdicts", []).append(verdict)
            updated += 1
        else:
            entry = {
                "vuln_class": vuln_class,
                "failure_category": category,
                "normalized_hint": norm_hint,
                "summary": redacted_hint,
                "hit_count": 1,
                "static_prechecks": list(base_prechecks),
                "poc_template_hints": poc_hints,
                "source_verdicts": [verdict] if verdict else [],
                "first_seen_at": now_iso,
                "last_seen_at": now_iso,
            }
            index[dedup_key] = entry
            added += 1

    lessons = sorted(
        index.values(),
        key=lambda row: (
            -int(row.get("hit_count") or 1),
            str(row.get("vuln_class") or ""),
            str(row.get("failure_category") or ""),
            str(row.get("normalized_hint") or ""),
        ),
    )
    if processed > 0 or not target.exists():
        _atomic_write_json(target, {"version": 1, "lessons": lessons})

    return {
        "storage_path": str(target),
        "processed_failures": processed,
        "added": added,
        "updated": updated,
        "total_lessons": len(lessons),
        "lessons": lessons,
    }


__all__ = [
    "distill_finding_to_private_pack",
    "distill_repro_failure_lessons",
    "load_repro_lessons",
]
