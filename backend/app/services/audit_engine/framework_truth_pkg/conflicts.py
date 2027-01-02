"""Deterministic finding-vs-ground-truth conflict detection."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from . import _ft_attr
from .models import (
    _HIGH_SEVERITIES,
    ConfigFact,
    FrameworkTruthTable,
    TruthConflict,
    _norm_key,
    _normalize_path,
    _path_matches_pattern,
)

# Conflict-detection regexes
_UNAUTH_CLAIM_RE = re.compile(
    r"(?:\bunauthenticated\b|\bwithout\s+auth(?:entication)?\b|\bno\s+auth(?:entication)?\b|"
    r"\bpre-?auth\b|\banonymous\s+access\b|\bnot\s+authenticated\b|"
    r"无需登录|未授权|免登录|无需认证|匿名访问)",
    re.IGNORECASE,
)
_DEFAULT_DISABLED_ACK_RE = re.compile(
    r"(?:\bdisabled\s+by\s+default\b|\bdefault(?:s|\s+is)?\s+(?:to\s+)?disabled\b|"
    r"\brequires?\s+enabling\b|\boff\s+by\s+default\b|\bwhen\s+enabled\b|"
    r"默认关闭|默认禁用|需手动开启|开启后才)",
    re.IGNORECASE,
)
_CRED_CUE_RE = re.compile(
    r"(?:\bcredential|\bdefault\s+pass|\bhardcoded\s+pass|\bweak\s+pass|\bpassword\b|"
    r"\blogin\b|\baccount\b|\badmin\b|\bdruid\b|\bstatview|\bauth\b|"
    r"凭据|口令|密码|账号|默认|弱口令|登录)",
    re.IGNORECASE,
)
_CRED_PAIR_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])([A-Za-z0-9_.-]{2,32})\s*[:/]\s*([A-Za-z0-9_!@#$%^&*+=.-]{2,48})"
    r"(?![A-Za-z0-9_./-])"
)
_EXPLICIT_PWD_RE = re.compile(
    r"\b(?:login[-_]?password|password|passwd|pwd|cipher[-_]?key)\b['\"`]?"
    r"\s*(?:=|:|is)\s*['\"`]?([^\s'\"`,;)\]}]{2,64})['\"`]?",
    re.IGNORECASE,
)
_URL_PATH_RE = re.compile(r"(?<![A-Za-z0-9_:])(/[A-Za-z0-9_./*{}-]{1,120})")
_NON_CRED_SEGMENTS = frozenset(
    {
        "api",
        "v1",
        "v2",
        "v3",
        "http",
        "https",
        "index",
        "html",
        "json",
        "xml",
        "yml",
        "yaml",
        "java",
        "src",
        "main",
        "resources",
        "com",
        "org",
        "app",
        "backend",
        "frontend",
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "true",
        "false",
        "null",
        "none",
        "utf",
        "application",
        "text",
        "content",
        "type",
        "druid",
        "login",
    }
)
_STATIC_EXT_RE = re.compile(r"\.(?:java|py|go|js|ts|jsx|tsx|vue|yml|yaml|xml|properties|json|md)$")
_PLACEHOLDER_CRED_RE = re.compile(
    r"^(?:\$\{.*\}|<.*>|\*+|\.{2,}|redacted|xxx+|placeholder|changeme|your_.*)$",
    re.IGNORECASE,
)


def _get_field(finding: Any, name: str, default: Any = None) -> Any:
    if isinstance(finding, dict):
        return finding.get(name, default)
    return getattr(finding, name, default)


def _extract_finding_claim_text(finding: Any) -> str:
    """Concatenate claim fields only (excluding remediation_guide/fix_diff)."""
    get_field = _ft_attr("_get_field", _get_field)
    parts: list[str] = []
    for field_name in (
        "title",
        "vulnerability_type",
        "summary",
        "expected_observation",
        "poc_script",
    ):
        val = get_field(finding, field_name)
        if isinstance(val, str) and val.strip():
            parts.append(val)
    preconds = get_field(finding, "attack_preconditions")
    if isinstance(preconds, str) and preconds.strip():
        parts.append(preconds)
    elif isinstance(preconds, list):
        parts.extend(str(item) for item in preconds if item)
    steps = get_field(finding, "reproduction_steps")
    if isinstance(steps, list):
        parts.extend(str(step) for step in steps if step)
    chain = get_field(finding, "evidence_chain")
    if isinstance(chain, list):
        for step in chain:
            for attr in ("explanation", "code_snippet"):
                val = get_field(step, attr)
                if isinstance(val, str) and val.strip():
                    parts.append(val)
    return "\n".join(parts)


def _scope_of_cred_key(key: str) -> tuple[str, str | None]:
    norm = key.lower()
    for suffix, role in (
        ("loginusername", "user"),
        ("login_username", "user"),
        ("login-username", "user"),
        ("username", "user"),
        ("loginpassword", "pass"),
        ("login_password", "pass"),
        ("login-password", "pass"),
        ("password", "pass"),
        ("passwd", "pass"),
    ):
        if norm.endswith(suffix):
            scope = key[: len(key) - len(suffix)].rstrip("._-")
            return scope, role
    return key, None


def _norm_repo_rel_path(raw: str) -> str:
    norm = raw.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _unique_config_basenames(table: FrameworkTruthTable) -> frozenset[str]:
    norm_rel = _ft_attr("_norm_repo_rel_path", _norm_repo_rel_path)
    files_by_name: dict[str, set[str]] = {}
    for fact in table.config_facts:
        norm = norm_rel(fact.file_path)
        if not norm:
            continue
        files_by_name.setdefault(Path(norm).name, set()).add(norm)
    return frozenset(name for name, paths in files_by_name.items() if len(paths) == 1)


def _is_scope_relevant(
    scope: str,
    file_path: str,
    finding_file: str,
    claim_lower: str,
    unique_basenames: frozenset[str] = frozenset(),
) -> bool:
    norm_rel = _ft_attr("_norm_repo_rel_path", _norm_repo_rel_path)
    norm_finding = norm_rel(finding_file)
    norm_file = norm_rel(file_path)
    if norm_finding and norm_file:
        basename = Path(norm_file).name
        if norm_finding == norm_file or (
            basename in unique_basenames
            and (norm_finding == basename or norm_finding.endswith(f"/{basename}"))
        ):
            return True
    tokens = [tok for tok in re.split(r"[._-]+", scope.lower()) if len(tok) >= 4]
    generic = {"spring", "datasource", "server", "config", "default", "auth", "user", "login"}
    specific = [t for t in tokens if t not in generic]
    if not specific:
        if "datasource" in tokens:
            return any(kw in claim_lower for kw in ("datasource", "jdbc", "database"))
        return False
    return any(tok in claim_lower for tok in specific)


def _check_credential_conflicts(
    claim_text: str,
    claim_lower: str,
    finding_file: str,
    table: FrameworkTruthTable,
) -> list[TruthConflict]:
    conflicts: list[TruthConflict] = []
    if not claim_text:
        return conflicts

    scope_fn = _ft_attr("_scope_of_cred_key", _scope_of_cred_key)
    cred_cue_re = _ft_attr("_CRED_CUE_RE", _CRED_CUE_RE)
    cred_pair_re = _ft_attr("_CRED_PAIR_RE", _CRED_PAIR_RE)
    non_cred_segments = _ft_attr("_NON_CRED_SEGMENTS", _NON_CRED_SEGMENTS)
    placeholder_re = _ft_attr("_PLACEHOLDER_CRED_RE", _PLACEHOLDER_CRED_RE)
    explicit_pwd_re = _ft_attr("_EXPLICIT_PWD_RE", _EXPLICIT_PWD_RE)
    conflict_cls = _ft_attr("TruthConflict", TruthConflict)
    norm_key_fn = _ft_attr("_norm_key", _norm_key)

    # Group username/password pairs by (file_path, scope).
    pairs: dict[tuple[str, str], dict[str, ConfigFact]] = {}
    for fact in table.config_facts:
        scope, role = scope_fn(fact.key)
        if role is not None:
            pairs.setdefault((fact.file_path, scope), {})[role] = fact

    has_cred_cue = bool(cred_cue_re.search(claim_text))
    candidate_pairs: list[tuple[str, str]] = []
    if has_cred_cue:
        for match in cred_pair_re.finditer(claim_text):
            u, p = match.group(1), match.group(2)
            if u.lower() in non_cred_segments or p.lower() in non_cred_segments:
                continue
            if placeholder_re.match(u) or placeholder_re.match(p):
                continue
            start = max(0, match.start() - 48)
            end = min(len(claim_text), match.end() + 48)
            if cred_cue_re.search(claim_text[start:end]):
                candidate_pairs.append((u, p))

    explicit_pwds = [
        m.group(1)
        for m in explicit_pwd_re.finditer(claim_text)
        if not placeholder_re.match(m.group(1))
    ]

    unique_basenames = _ft_attr("_unique_config_basenames", _unique_config_basenames)(table)
    is_relevant_fn = _ft_attr("_is_scope_relevant", _is_scope_relevant)
    for (file_path, scope), group in pairs.items():
        pwd_fact = group.get("pass")
        user_fact = group.get("user")
        if pwd_fact is None or not pwd_fact.is_secret:
            continue
        scope_label = scope or pwd_fact.key
        relevant = is_relevant_fn(
            scope_label, file_path, finding_file, claim_lower, unique_basenames
        )

        for u, p in candidate_pairs:
            user_matches = user_fact.matches_value(u) if user_fact is not None else False
            pwd_matches = pwd_fact.matches_value(p) or (
                p.endswith(".") and pwd_fact.matches_value(p[:-1])
            )
            if relevant and user_matches and not pwd_matches:
                user_hint = (
                    f"{user_fact.key}={user_fact.value_masked}, "
                    if user_fact is not None and not user_fact.is_secret
                    else ""
                )
                conflicts.append(
                    conflict_cls(
                        code="credential_mismatch",
                        severity="high",
                        message=(
                            f"Claimed credential pair contradicts configured credentials for "
                            f"{scope_label} in {file_path}:{pwd_fact.line_start}."
                        ),
                        file_path=file_path,
                        line_start=pwd_fact.line_start,
                        expected_summary=(
                            f"{user_hint}{pwd_fact.key}={pwd_fact.value_masked} "
                            f"({file_path}:{pwd_fact.line_start})"
                        ),
                    )
                )
                break
            if relevant and user_fact is not None and not (user_matches and pwd_matches):
                user_hint = (
                    f"{user_fact.key}={user_fact.value_masked}, " if not user_fact.is_secret else ""
                )
                conflicts.append(
                    conflict_cls(
                        code="credential_mismatch",
                        severity="high",
                        message=(
                            f"Claimed credential pair does not match configured credentials for "
                            f"{scope_label} in {file_path}:{pwd_fact.line_start}."
                        ),
                        file_path=file_path,
                        line_start=pwd_fact.line_start,
                        expected_summary=(
                            f"{user_hint}{pwd_fact.key}={pwd_fact.value_masked} "
                            f"({file_path}:{pwd_fact.line_start})"
                        ),
                    )
                )
                break

        if relevant and explicit_pwds:
            for claimed in explicit_pwds:
                if not (
                    pwd_fact.matches_value(claimed)
                    or (claimed.endswith(".") and pwd_fact.matches_value(claimed[:-1]))
                ):
                    conflicts.append(
                        conflict_cls(
                            code="credential_mismatch",
                            severity="high",
                            message=(
                                f"Claimed password value contradicts configured {pwd_fact.key} "
                                f"in {file_path}:{pwd_fact.line_start}."
                            ),
                            file_path=file_path,
                            line_start=pwd_fact.line_start,
                            expected_summary=(
                                f"{pwd_fact.key}={pwd_fact.value_masked} "
                                f"({file_path}:{pwd_fact.line_start})"
                            ),
                        )
                    )
                    break

    # Standalone secret facts such as shiro.cookie.cipherKey.
    for fact in table.config_facts:
        if not fact.is_secret or "cipherkey" not in norm_key_fn(fact.key):
            continue
        if "cipher" not in claim_lower:
            continue
        for claimed in explicit_pwds:
            if not fact.matches_value(claimed):
                conflicts.append(
                    conflict_cls(
                        code="credential_mismatch",
                        severity="high",
                        message=(
                            f"Claimed cipherKey does not match configured {fact.key} "
                            f"in {fact.file_path}:{fact.line_start}."
                        ),
                        file_path=fact.file_path,
                        line_start=fact.line_start,
                        expected_summary=(
                            f"{fact.key}={fact.value_masked} ({fact.file_path}:{fact.line_start})"
                        ),
                    )
                )
                break

    return conflicts


def _check_config_value_conflicts(
    claim_text: str, table: FrameworkTruthTable
) -> list[TruthConflict]:
    conflicts: list[TruthConflict] = []
    conflict_cls = _ft_attr("TruthConflict", TruthConflict)
    for fact in table.config_facts:
        if fact.raw_bool is None:
            continue
        parts = [p for p in fact.key.split(".") if p]
        leaf = parts[-1] if parts else fact.key
        if len(leaf) < 4:
            continue
        if leaf.lower() == "enabled" and len(parts) >= 2:
            parent_variant = re.sub(r"([a-z0-9])([A-Z])", r"\1[-_]?\2", parts[-2])
            key_expr = rf"{parent_variant}[.\s_-]+enabled"
        else:
            key_expr = re.sub(r"([a-z0-9])([A-Z])", r"\1[-_]?\2", leaf)
        pattern = re.compile(
            rf"\b{key_expr}\b\s*(?:=|:|\bis\b)\s*(true|false|enabled|disabled)\b",
            re.IGNORECASE,
        )
        for match in pattern.finditer(claim_text):
            raw_tok = match.group(1).lower()
            claimed_bool = raw_tok in ("true", "enabled")
            if claimed_bool != fact.raw_bool:
                conflicts.append(
                    conflict_cls(
                        code="config_value_mismatch",
                        severity="medium",
                        message=(
                            f"Finding claims {fact.key}={claimed_bool}, contradicting "
                            f"{fact.file_path}:{fact.line_start}."
                        ),
                        file_path=fact.file_path,
                        line_start=fact.line_start,
                        expected_summary=(
                            f"{fact.key}={fact.value_masked} ({fact.file_path}:{fact.line_start})"
                        ),
                    )
                )
                break
    return conflicts


def _extract_claimed_paths(claim_text: str) -> list[str]:
    static_ext_re = _ft_attr("_STATIC_EXT_RE", _STATIC_EXT_RE)
    norm_path = _ft_attr("_normalize_path", _normalize_path)
    paths: list[str] = []
    for match in _ft_attr("_URL_PATH_RE", _URL_PATH_RE).finditer(claim_text):
        p = match.group(1).rstrip(".,;:)]}'\"")
        if len(p) < 2 or p.startswith("//"):
            continue
        if static_ext_re.search(p.lower()):
            continue
        if p.startswith(("/Users/", "/home/", "/etc/", "/var/", "/tmp/", "/usr/")):
            continue
        paths.append(norm_path(p))
    return sorted(set(paths))


def _check_catch_all_auth_conflicts(
    claim_text: str, table: FrameworkTruthTable
) -> list[TruthConflict]:
    if not _ft_attr("_UNAUTH_CLAIM_RE", _UNAUTH_CLAIM_RE).search(claim_text):
        return []
    catch_all_rules = [
        rule
        for rule in table.filter_rules
        if rule.auth_required and rule.pattern.strip() in ("/**", "/*", "*")
    ]
    if not catch_all_rules:
        return []

    anon_patterns = list(table.anonymous_paths) + [
        r.pattern for r in table.filter_rules if not r.auth_required
    ]
    claimed_paths = _ft_attr("_extract_claimed_paths", _extract_claimed_paths)(claim_text)
    if not claimed_paths:
        return []

    path_matches = _ft_attr("_path_matches_pattern", _path_matches_pattern)
    conflict_cls = _ft_attr("TruthConflict", TruthConflict)
    conflicts: list[TruthConflict] = []
    primary_rule = catch_all_rules[0]
    for path in claimed_paths:
        if any(path_matches(path, anon) for anon in anon_patterns):
            continue
        # Prefer a more specific auth-required rule if one matches.
        covering = next(
            (
                r
                for r in table.filter_rules
                if r.auth_required
                and r.pattern not in ("/**", "/*", "*")
                and path_matches(path, r.pattern)
            ),
            primary_rule,
        )
        conflicts.append(
            conflict_cls(
                code="catch_all_auth_contradiction",
                severity="high",
                message=(
                    f"Unauthenticated access claim for {path} is contradicted by auth filter "
                    f"{covering.pattern} = {covering.expression} in "
                    f"{covering.file_path}:{covering.line_start}."
                ),
                file_path=covering.file_path,
                line_start=covering.line_start,
                expected_summary=(
                    f"{covering.pattern} = {covering.expression} (auth_required=True); "
                    f"{path} is not in anonymous_paths"
                ),
            )
        )
        break
    return conflicts


def _check_default_disabled_conflicts(
    finding: Any,
    claim_text: str,
    claim_lower: str,
    table: FrameworkTruthTable,
) -> list[TruthConflict]:
    severity = str(_ft_attr("_get_field", _get_field)(finding, "severity", "") or "").lower()
    if severity not in _ft_attr("_HIGH_SEVERITIES", _HIGH_SEVERITIES):
        return []
    if _ft_attr("_DEFAULT_DISABLED_ACK_RE", _DEFAULT_DISABLED_ACK_RE).search(claim_text):
        return []

    norm_key_fn = _ft_attr("_norm_key", _norm_key)
    conflict_cls = _ft_attr("TruthConflict", TruthConflict)
    conflicts: list[TruthConflict] = []
    for flag_key, info in sorted(table.feature_flags.items()):
        if info.get("kind") != "feature" or info.get("enabled") is not False:
            continue
        parts = [p for p in flag_key.split(".") if p]
        leaf = parts[-1] if parts else flag_key
        if leaf.lower() == "enabled" and len(parts) >= 2:
            leaf = parts[-2]
        norm_leaf = norm_key_fn(leaf)
        matched = False
        if norm_leaf == "debug":
            matched = bool(re.search(r"\bdebug(?:\s+mode)?\b", claim_lower))
        elif len(norm_leaf) >= 6:
            matched = norm_leaf in norm_key_fn(claim_lower)
        if not matched:
            continue
        conflicts.append(
            conflict_cls(
                code="default_disabled_high_claim",
                severity="high",
                message=(
                    f"Finding claims {severity} severity for feature {flag_key}, which is "
                    f"disabled by default in {info['file_path']}:{info['line_start']}."
                ),
                file_path=str(info["file_path"]),
                line_start=int(info["line_start"]),
                expected_summary=(f"{flag_key}=false ({info['file_path']}:{info['line_start']})"),
            )
        )
    return conflicts


def check_finding_against_truth(
    finding: Any, truth_table: FrameworkTruthTable | None
) -> list[TruthConflict]:
    """Check a CandidateFinding or dict against deterministic repository ground truth."""
    if truth_table is None:
        return []

    claim_text = _ft_attr("_extract_finding_claim_text", _extract_finding_claim_text)(finding)
    claim_lower = claim_text.lower()
    finding_file = str(
        _ft_attr("_get_field", _get_field)(finding, "file_path", "") or ""
    ).replace("\\", "/")

    raw_conflicts: list[TruthConflict] = []
    raw_conflicts.extend(
        _ft_attr("_check_credential_conflicts", _check_credential_conflicts)(
            claim_text, claim_lower, finding_file, truth_table
        )
    )
    raw_conflicts.extend(
        _ft_attr("_check_config_value_conflicts", _check_config_value_conflicts)(
            claim_text, truth_table
        )
    )
    raw_conflicts.extend(
        _ft_attr("_check_catch_all_auth_conflicts", _check_catch_all_auth_conflicts)(
            claim_text, truth_table
        )
    )
    raw_conflicts.extend(
        _ft_attr("_check_default_disabled_conflicts", _check_default_disabled_conflicts)(
            finding, claim_text, claim_lower, truth_table
        )
    )

    seen: set[tuple[str, str, int, str]] = set()
    deduped: list[TruthConflict] = []
    for conflict in raw_conflicts:
        sig = (conflict.code, conflict.file_path, conflict.line_start, conflict.expected_summary)
        if sig not in seen:
            seen.add(sig)
            deduped.append(conflict)
    return deduped
