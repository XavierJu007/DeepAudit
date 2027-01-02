"""PR/MR inline review planner, unified-diff suggestion converter, and SSRF-safe publisher."""

from __future__ import annotations

import asyncio
import logging
import os
import re
from collections.abc import Iterable, Mapping
from typing import Any, Literal
from urllib.parse import quote, urlsplit

import httpx

from app.services.audit_engine.audit_domain import ISSUE_DOMAINS, classify_finding_domain
from app.services.finding_diff import (
    SEVERITIES,
    compute_finding_fingerprint,
    get_field,
    normalize_rel_path,
    normalize_severity,
)
from app.services.outbound_notify import (
    ResolverFn,
    build_pinned_public_transport,
    validate_outbound_webhook_url,
)
from app.services.webhook_service import _validate_repo_segments, normalize_commit_sha
from app.utils.redaction import redact_secrets

logger = logging.getLogger(__name__)

PRProvider = Literal["github", "gitlab"]
_SUPPRESSED_STATUSES = frozenset({"false_positive", "accepted_risk", "wont_fix"})
_SEVERITY_ORDER = {sev: idx for idx, sev in enumerate(SEVERITIES)}
_DOMAIN_ORDER = {dom: idx for idx, dom in enumerate(ISSUE_DOMAINS)}
_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_DEFAULT_API_BASES: dict[str, str] = {
    "github": "https://api.github.com",
    "gitlab": "https://gitlab.com/api/v4",
}
_REVIEW_TIMEOUT_SECONDS = 10.0


def _strip_diff_prefix(raw_path: str) -> str:
    cleaned = raw_path.strip().split("\t", 1)[0].strip()
    if cleaned.startswith(("a/", "b/")):
        cleaned = cleaned[2:]
    return cleaned


def unified_diff_to_suggestion(
    fix_diff: str | None, target_file: str | None
) -> tuple[int, int, str] | None:
    """Parse a single-file, single-hunk unified diff into (start_line, end_line, replacement).

    Returns None for multi-file diffs, multi-hunk diffs, file creation/deletion,
    target file mismatches, or unparseable input.
    """
    if not isinstance(fix_diff, str) or not isinstance(target_file, str):
        return None
    norm_target = normalize_rel_path(target_file)
    if not norm_target or not fix_diff.strip():
        return None

    lines = fix_diff.splitlines()
    file_headers = 0
    old_path: str | None = None
    new_path: str | None = None
    hunk_indices: list[int] = []

    for idx, line in enumerate(lines):
        if line.startswith("--- "):
            file_headers += 1
            old_path = line[4:].strip()
        elif line.startswith("+++ "):
            new_path = line[4:].strip()
        elif line.startswith("@@ "):
            hunk_indices.append(idx)

    if file_headers != 1 or len(hunk_indices) != 1 or old_path is None or new_path is None:
        return None
    if old_path.split("\t", 1)[0] == "/dev/null" or new_path.split("\t", 1)[0] == "/dev/null":
        return None

    norm_old = normalize_rel_path(_strip_diff_prefix(old_path))
    norm_new = normalize_rel_path(_strip_diff_prefix(new_path))
    if norm_old != norm_target or norm_new != norm_target:
        return None

    hunk_idx = hunk_indices[0]
    header_match = _HUNK_HEADER_RE.match(lines[hunk_idx])
    if header_match is None:
        return None
    old_start = int(header_match.group(1))
    if old_start < 1:
        return None

    entries: list[tuple[str, str]] = []
    for line in lines[hunk_idx + 1 :]:
        if line.startswith("\\ No newline at end of file"):
            continue
        if line.startswith((" ", "-", "+")):
            entries.append((line[0], line[1:]))
        elif line == "":
            # Tolerate trailing blank line at EOF of diff text.
            continue
        else:
            return None

    change_indices = [i for i, (kind, _) in enumerate(entries) if kind in ("-", "+")]
    if not change_indices:
        return None

    start_idx = change_indices[0]
    end_idx = change_indices[-1]
    window = entries[start_idx : end_idx + 1]
    if sum(1 for kind, _ in window if kind in (" ", "-")) == 0:
        # Pure insertion: anchor onto one neighboring context line.
        if start_idx > 0 and entries[start_idx - 1][0] == " ":
            start_idx -= 1
        elif end_idx + 1 < len(entries) and entries[end_idx + 1][0] == " ":
            end_idx += 1
        else:
            return None
        window = entries[start_idx : end_idx + 1]

    leading_old = sum(1 for kind, _ in entries[:start_idx] if kind in (" ", "-"))
    old_count = sum(1 for kind, _ in window if kind in (" ", "-"))
    start_line = old_start + leading_old
    end_line = start_line + old_count - 1
    if start_line < 1 or end_line < start_line:
        return None

    replacement = "\n".join(text for kind, text in window if kind in (" ", "+"))
    return start_line, end_line, replacement


def _markdown_fence(content: str) -> str:
    longest = 0
    for match in re.finditer(r"`+", content):
        longest = max(longest, len(match.group(0)))
    return "`" * max(3, longest + 1)


def _extract_issue_domain(finding: Any) -> str:
    direct = get_field(finding, "issue_domain")
    meta = get_field(finding, "finding_metadata")
    meta_domain = meta.get("issue_domain") if isinstance(meta, Mapping) else None
    vuln_type = get_field(finding, "vulnerability_type") or get_field(finding, "category") or ""
    return classify_finding_domain(
        {
            "issue_domain": direct if direct is not None else meta_domain,
            "vulnerability_type": vuln_type,
        }
    )


def _normalize_pr_api_base(url: str) -> tuple[str, int, str] | None:
    raw = str(url or "").strip()
    if not raw or "?" in raw or "#" in raw or "\\" in raw:
        return None
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in raw):
        return None
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return None
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if parsed.query or parsed.fragment:
        return None
    try:
        raw_port = parsed.port
    except ValueError:
        return None
    if raw_port is not None and raw_port == 0:
        return None
    port = raw_port if raw_port is not None else 443
    host = parsed.hostname.lower().rstrip(".")
    if not host:
        return None
    raw_path = parsed.path or ""
    if "//" in raw_path:
        return None
    if raw_path:
        segments = [seg for seg in raw_path.split("/") if seg]
        if any(seg in (".", "..") for seg in segments):
            return None
        norm_path = "/" + "/".join(segments) if segments else ""
    else:
        norm_path = ""
    return (host, port, norm_path)


def is_trusted_pr_api_base(api_base: str, provider: str) -> bool:
    """Return True when ``api_base`` matches the provider default or operator allowlist."""
    norm_provider = str(provider).strip().lower()
    default_base = _DEFAULT_API_BASES.get(norm_provider)
    if not default_base:
        return False
    raw = str(api_base or "").strip()
    if not raw:
        return True
    candidate = _normalize_pr_api_base(raw)
    if candidate is None:
        return False
    allowed: set[tuple[str, int, str]] = set()
    norm_default = _normalize_pr_api_base(default_base)
    if norm_default is not None:
        allowed.add(norm_default)
    extra_raw = os.getenv("SHADOWLENS_TRUSTED_PR_API_BASES", "")
    for entry in extra_raw.split(","):
        norm_entry = _normalize_pr_api_base(entry)
        if norm_entry is not None:
            allowed.add(norm_entry)
    return candidate in allowed


def _is_finding_suppressed(
    finding: Any,
    fingerprint: str,
    suppressed_set: set[str],
) -> bool:
    status = str(get_field(finding, "status") or "").strip().lower()
    if status in _SUPPRESSED_STATUSES:
        return True
    raw_verdict = get_field(finding, "critic_verdict")
    verdict = str(getattr(raw_verdict, "value", raw_verdict) or "").strip().lower()
    if verdict == "rejected_fp":
        return True
    finding_id = get_field(finding, "id")
    if fingerprint and fingerprint in suppressed_set:
        return True
    if finding_id and str(finding_id) in suppressed_set:
        return True
    return False


def _is_safe_inline_location(file_path: str, line_start: Any) -> tuple[str, int] | None:
    if not isinstance(file_path, str) or not file_path.strip():
        return None
    raw = file_path.strip().replace("\\", "/")
    if raw.startswith("/") or ".." in raw.split("/"):
        return None
    rel = normalize_rel_path(raw)
    if not rel or rel.startswith(".."):
        return None
    if type(line_start) is not int or line_start < 1:
        return None
    return rel, line_start


def _format_inline_comment_body(
    *,
    severity: str,
    issue_domain: str,
    title: str,
    fix_summary: str,
    suggestion_block: str | None,
) -> str:
    lines = [f"**[{severity.upper()}] [{issue_domain.upper()}] {title}**"]
    if fix_summary:
        lines.extend(["", fix_summary])
    if suggestion_block is not None:
        fence = _markdown_fence(suggestion_block)
        lines.extend(["", f"{fence}suggestion", suggestion_block, fence])
    return "\n".join(lines)


def _build_grouped_summary(
    active_findings: list[dict[str, Any]],
    *,
    suppressed_count: int,
    baseline_filtered_count: int,
    inline_comments_count: int,
    truncated_count: int,
) -> str:
    lines = ["## ShadowLens PR Review Summary", ""]
    lines.append(
        f"- **Active findings**: `{len(active_findings)}` "
        f"(suppressed filtered: `{suppressed_count}`, baseline filtered: `{baseline_filtered_count}`)"
    )
    lines.append(
        f"- **Inline comments**: `{inline_comments_count}`"
        + (
            f" (`{truncated_count}` additional finding(s) omitted from inline comments)"
            if truncated_count
            else ""
        )
    )
    if not active_findings:
        lines.extend(["", "No active findings to report."])
        return "\n".join(lines)

    for domain in ISSUE_DOMAINS:
        bucket = [item for item in active_findings if item["issue_domain"] == domain]
        if not bucket:
            continue
        lines.extend(["", f"### {domain.title()} ({len(bucket)})", ""])
        for item in bucket:
            loc = ""
            if item["file_path"]:
                loc = (
                    f" (`{item['file_path']}:{item['line_start']}`)"
                    if item["line_start"]
                    else f" (`{item['file_path']}`)"
                )
            lines.append(f"- **[{item['severity'].upper()}]** {item['title']}{loc}")
    return "\n".join(lines)


def build_pr_review_plan(
    findings: Iterable[Any],
    *,
    baseline_fingerprints: Iterable[str] | None = None,
    suppressed_fingerprints: Iterable[str] | None = None,
    only_new: bool = True,
    max_inline_comments: int = 20,
    commit_sha: str | None = None,
) -> dict[str, Any]:
    """Build a filtered, domain-grouped PR/MR review plan with inline suggestions."""
    all_findings = list(findings)
    suppressed_set = {str(x) for x in (suppressed_fingerprints or ()) if x}
    baseline_set = (
        {str(x) for x in baseline_fingerprints if x} if baseline_fingerprints is not None else None
    )
    cap = max(0, int(max_inline_comments))

    suppressed_count = 0
    baseline_filtered_count = 0
    active_findings: list[dict[str, Any]] = []

    for finding in all_findings:
        fp = compute_finding_fingerprint(finding)
        if _is_finding_suppressed(finding, fp, suppressed_set):
            suppressed_count += 1
            continue
        if only_new and baseline_set is not None and fp in baseline_set:
            baseline_filtered_count += 1
            continue

        severity = normalize_severity(get_field(finding, "severity"))
        issue_domain = _extract_issue_domain(finding)
        title = redact_secrets(
            str(
                get_field(finding, "title") or get_field(finding, "vulnerability_type") or "Finding"
            ).strip()
        )
        raw_file = str(get_field(finding, "file_path") or "")
        line_start = get_field(finding, "line_start")
        rel_file = normalize_rel_path(raw_file) if raw_file else ""
        raw_fix_summary = (
            get_field(finding, "suggestion")
            or get_field(finding, "fix_description")
            or get_field(finding, "description")
            or ""
        )
        fix_summary = redact_secrets(str(raw_fix_summary).strip())[:600]
        raw_diff = get_field(finding, "fix_diff") or get_field(finding, "fix_code")
        fix_diff = (
            redact_secrets(raw_diff) if isinstance(raw_diff, str) and raw_diff.strip() else None
        )

        active_findings.append(
            {
                "id": get_field(finding, "id"),
                "fingerprint": fp,
                "severity": severity,
                "issue_domain": issue_domain,
                "title": title,
                "file_path": rel_file,
                "raw_file_path": raw_file,
                "line_start": line_start if type(line_start) is int and line_start >= 1 else None,
                "fix_summary": fix_summary,
                "fix_diff": fix_diff,
            }
        )

    active_findings.sort(
        key=lambda item: (
            _SEVERITY_ORDER.get(item["severity"], 99),
            _DOMAIN_ORDER.get(item["issue_domain"], 99),
            item["file_path"],
            item["line_start"] or 0,
        )
    )

    inline_comments: list[dict[str, Any]] = []
    eligible_inline_count = 0
    for item in active_findings:
        loc = _is_safe_inline_location(item["raw_file_path"], item["line_start"])
        if loc is None:
            continue
        eligible_inline_count += 1
        if len(inline_comments) >= cap:
            continue
        rel_path, line_num = loc
        suggestion = (
            unified_diff_to_suggestion(item["fix_diff"], rel_path) if item["fix_diff"] else None
        )
        if suggestion is not None:
            start_line, end_line, replacement = suggestion
            body = _format_inline_comment_body(
                severity=item["severity"],
                issue_domain=item["issue_domain"],
                title=item["title"],
                fix_summary=item["fix_summary"],
                suggestion_block=replacement,
            )
            inline_comments.append(
                {
                    "path": rel_path,
                    "start_line": start_line if start_line < end_line else None,
                    "line": end_line,
                    "side": "RIGHT",
                    "body": body,
                    "has_suggestion": True,
                    "issue_domain": item["issue_domain"],
                    "severity": item["severity"],
                    "fingerprint": item["fingerprint"],
                }
            )
        else:
            body = _format_inline_comment_body(
                severity=item["severity"],
                issue_domain=item["issue_domain"],
                title=item["title"],
                fix_summary=item["fix_summary"],
                suggestion_block=None,
            )
            inline_comments.append(
                {
                    "path": rel_path,
                    "start_line": None,
                    "line": line_num,
                    "side": "RIGHT",
                    "body": body,
                    "has_suggestion": False,
                    "issue_domain": item["issue_domain"],
                    "severity": item["severity"],
                    "fingerprint": item["fingerprint"],
                }
            )

    domain_counts = dict.fromkeys(ISSUE_DOMAINS, 0)
    severity_counts = dict.fromkeys(SEVERITIES, 0)
    for item in active_findings:
        domain_counts[item["issue_domain"]] += 1
        severity_counts[item["severity"]] += 1

    blocking_count = severity_counts["critical"] + severity_counts["high"]
    commit_status = "failure" if blocking_count > 0 else "success"
    commit_status_description = (
        f"{blocking_count} critical/high active finding(s)"
        if blocking_count > 0
        else "No critical/high active findings"
    )
    truncated_count = max(0, eligible_inline_count - len(inline_comments))
    summary_markdown = _build_grouped_summary(
        active_findings,
        suppressed_count=suppressed_count,
        baseline_filtered_count=baseline_filtered_count,
        inline_comments_count=len(inline_comments),
        truncated_count=truncated_count,
    )

    return {
        "commit_sha": normalize_commit_sha(commit_sha),
        "only_new": only_new,
        "total_input": len(all_findings),
        "suppressed_count": suppressed_count,
        "baseline_filtered_count": baseline_filtered_count,
        "active_count": len(active_findings),
        "inline_comments_count": len(inline_comments),
        "inline_comments_truncated": truncated_count,
        "domain_counts": domain_counts,
        "severity_counts": severity_counts,
        "commit_status": commit_status,
        "commit_status_description": commit_status_description,
        "summary_markdown": summary_markdown,
        "inline_comments": inline_comments,
        "active_findings": active_findings,
    }


def _build_requests(
    plan: Mapping[str, Any],
    *,
    provider: PRProvider,
    repo_parts: list[str],
    pr_number: int,
    api_base: str,
    post_commit_status: bool,
    secret_to_redact: str | None,
) -> tuple[str, list[dict[str, Any]]]:
    summary_md = redact_secrets(str(plan.get("summary_markdown") or ""), secret_to_redact)
    commit_sha = normalize_commit_sha(plan.get("commit_sha"))
    raw_comments = plan.get("inline_comments") or []
    status_state = str(plan.get("commit_status") or "success")
    status_desc = redact_secrets(
        str(plan.get("commit_status_description") or "ShadowLens audit completed")[:140],
        secret_to_redact,
    )

    requests: list[dict[str, Any]] = []
    if provider == "github":
        repo_id = f"{quote(repo_parts[0], safe='')}/{quote(repo_parts[1], safe='')}"
        gh_comments: list[dict[str, Any]] = []
        for comment in raw_comments:
            entry: dict[str, Any] = {
                "path": redact_secrets(str(comment["path"]), secret_to_redact),
                "line": int(comment["line"]),
                "side": "RIGHT",
                "body": redact_secrets(str(comment["body"]), secret_to_redact),
            }
            start_line = comment.get("start_line")
            if type(start_line) is int and 1 <= start_line < entry["line"]:
                entry["start_line"] = start_line
                entry["start_side"] = "RIGHT"
            gh_comments.append(entry)

        review_payload: dict[str, Any] = {
            "body": summary_md,
            "event": "COMMENT",
            "comments": gh_comments,
        }
        if commit_sha:
            review_payload["commit_id"] = commit_sha
        requests.append(
            {
                "kind": "review",
                "method": "POST",
                "url": f"{api_base}/repos/{repo_id}/pulls/{pr_number}/reviews",
                "json": review_payload,
            }
        )
        if post_commit_status and commit_sha:
            requests.append(
                {
                    "kind": "commit_status",
                    "method": "POST",
                    "url": f"{api_base}/repos/{repo_id}/statuses/{commit_sha}",
                    "json": {
                        "state": "failure" if status_state == "failure" else "success",
                        "context": "shadowlens/audit",
                        "description": status_desc,
                    },
                }
            )
        return summary_md, requests

    encoded_repo = quote("/".join(repo_parts), safe="")
    discussions_url = f"{api_base}/projects/{encoded_repo}/merge_requests/{pr_number}/discussions"
    requests.append(
        {
            "kind": "summary_discussion",
            "method": "POST",
            "url": discussions_url,
            "json": {"body": summary_md},
        }
    )
    for comment in raw_comments:
        position: dict[str, Any] = {
            "position_type": "text",
            "new_path": redact_secrets(str(comment["path"]), secret_to_redact),
            "new_line": int(comment["line"]),
        }
        if commit_sha:
            position["head_sha"] = commit_sha
        requests.append(
            {
                "kind": "inline_discussion",
                "method": "POST",
                "url": discussions_url,
                "json": {
                    "body": redact_secrets(str(comment["body"]), secret_to_redact),
                    "position": position,
                },
            }
        )
    if post_commit_status and commit_sha:
        requests.append(
            {
                "kind": "commit_status",
                "method": "POST",
                "url": f"{api_base}/projects/{encoded_repo}/statuses/{commit_sha}",
                "json": {
                    "state": "failed" if status_state == "failure" else "success",
                    "name": "shadowlens/audit",
                    "description": status_desc,
                },
            }
        )
    return summary_md, requests


async def publish_pr_review(
    plan: Mapping[str, Any],
    *,
    provider: PRProvider,
    repo: str,
    pr_number: int,
    token: str | None = None,
    api_base: str | None = None,
    dry_run: bool = True,
    post_commit_status: bool = False,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: ResolverFn | None = None,
) -> dict[str, Any]:
    """Preview (dry_run=True) or publish PR/MR review comments and optional commit status."""
    norm_provider_str = str(provider).strip().lower()
    if norm_provider_str == "github":
        norm_provider: PRProvider = "github"
    elif norm_provider_str == "gitlab":
        norm_provider = "gitlab"
    else:
        raise ValueError(f"Unsupported PR review provider: {provider!r}")
    if type(pr_number) is not int or pr_number <= 0:
        raise ValueError("pr_number must be a positive integer")
    if not isinstance(repo, str) or not repo.strip():
        raise ValueError("repo is required")

    repo_parts = (
        _validate_repo_segments(repo, min_parts=2, max_parts=2)
        if norm_provider == "github"
        else _validate_repo_segments(repo, min_parts=2)
    )
    repo_clean = "/".join(repo_parts)
    raw_api_base = (api_base or _DEFAULT_API_BASES[norm_provider]).strip()
    if "?" in raw_api_base or "#" in raw_api_base:
        raise ValueError("PR/MR API base URL must not contain query or fragment")
    if dry_run:
        resolved_api_base = validate_outbound_webhook_url(
            raw_api_base,
            resolver=resolver,
            resolve_dns=False,
        ).rstrip("/")
    else:
        if not is_trusted_pr_api_base(raw_api_base, norm_provider):
            raise ValueError("Custom PR/MR API base URL is not in the trusted allowlist")
        resolved_api_base = (
            await asyncio.to_thread(
                validate_outbound_webhook_url,
                raw_api_base,
                resolver=resolver,
                resolve_dns=True,
            )
        ).rstrip("/")

    clean_token = token.strip() if isinstance(token, str) and token.strip() else None
    if not dry_run and not clean_token:
        raise ValueError("PR/MR access token is required when dry_run=False")

    summary_md, requests = _build_requests(
        plan,
        provider=norm_provider,
        repo_parts=repo_parts,
        pr_number=pr_number,
        api_base=resolved_api_base,
        post_commit_status=post_commit_status,
        secret_to_redact=clean_token,
    )
    inline_count = len(plan.get("inline_comments") or [])

    if dry_run:
        return {
            "dry_run": True,
            "posted": False,
            "provider": norm_provider,
            "repo": repo_clean,
            "pr_number": pr_number,
            "api_base": resolved_api_base,
            "commit_status": str(plan.get("commit_status") or "success"),
            "inline_comments_count": inline_count,
            "summary_markdown": summary_md,
            "requests": requests,
        }

    assert clean_token is not None
    if norm_provider == "github":
        headers = {
            "Authorization": f"Bearer {clean_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
    else:
        headers = {"PRIVATE-TOKEN": clean_token}

    responses: list[dict[str, Any]] = []
    active_transport = (
        transport if transport is not None else build_pinned_public_transport(resolver=resolver)
    )
    async with httpx.AsyncClient(
        timeout=_REVIEW_TIMEOUT_SECONDS,
        follow_redirects=False,
        trust_env=False,
        transport=active_transport,
    ) as client:
        gitlab_diff_refs: dict[str, str] | None = None
        if norm_provider == "gitlab" and any(r["kind"] == "inline_discussion" for r in requests):
            encoded_repo = quote("/".join(repo_parts), safe="")
            mr_url = f"{resolved_api_base}/projects/{encoded_repo}/merge_requests/{pr_number}"
            try:
                mr_resp = await client.get(mr_url, headers=headers)
                if 200 <= mr_resp.status_code < 300:
                    raw_refs = (mr_resp.json() or {}).get("diff_refs") or {}
                    base_sha = str(raw_refs.get("base_sha") or "").strip()
                    start_sha = str(raw_refs.get("start_sha") or "").strip()
                    head_sha = str(raw_refs.get("head_sha") or "").strip()
                    if base_sha and start_sha and head_sha:
                        gitlab_diff_refs = {
                            "base_sha": base_sha,
                            "start_sha": start_sha,
                            "head_sha": head_sha,
                        }
            except (httpx.HTTPError, ValueError):
                gitlab_diff_refs = None
        for req in requests:
            payload_json = req["json"]
            if norm_provider == "gitlab" and req["kind"] == "inline_discussion":
                if gitlab_diff_refs is not None:
                    pos = dict(payload_json.get("position") or {})
                    pos.update(gitlab_diff_refs)
                    pos.setdefault("old_path", pos.get("new_path"))
                    payload_json = {**payload_json, "position": pos}
                else:
                    # Gracefully downgrade to regular MR discussion when diff_refs are unavailable.
                    payload_json = {"body": payload_json.get("body", "")}
            try:
                resp = await client.post(req["url"], headers=headers, json=payload_json)
            except httpx.HTTPError as exc:
                safe_msg = redact_secrets(str(exc), clean_token)
                raise RuntimeError(
                    f"Failed to publish {norm_provider} {req['kind']}: {safe_msg}"
                ) from None
            if resp.status_code >= 400:
                snippet = redact_secrets((resp.text or "")[:240], clean_token)
                raise RuntimeError(
                    f"{norm_provider} {req['kind']} returned HTTP {resp.status_code}: {snippet}"
                )
            responses.append(
                {
                    "kind": req["kind"],
                    "url": redact_secrets(req["url"], clean_token),
                    "status_code": resp.status_code,
                }
            )
            if resp.status_code < 200 or resp.status_code >= 300:
                break

    posted = bool(responses) and all(200 <= int(item["status_code"]) < 300 for item in responses)
    return {
        "dry_run": False,
        "posted": posted,
        "provider": norm_provider,
        "repo": repo_clean,
        "pr_number": pr_number,
        "api_base": resolved_api_base,
        "commit_status": str(plan.get("commit_status") or "success"),
        "inline_comments_count": inline_count,
        "summary_markdown": summary_md,
        "responses": responses,
    }


__all__ = [
    "PRProvider",
    "build_pr_review_plan",
    "is_trusted_pr_api_base",
    "publish_pr_review",
    "unified_diff_to_suggestion",
]
