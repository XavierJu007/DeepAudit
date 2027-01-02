"""CI/CD webhook verification, PR payload parsing, and SSRF-safe review comments."""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from app.core.config import settings
from app.core.encryption import decrypt_sensitive_data, encryption_service
from app.services.outbound_notify import get_automation_domain
from app.utils.redaction import redact_secrets
from app.utils.repo_utils import parse_repository_url, trusted_repository_origin

_GITHUB_ACTIONS = frozenset({"opened", "synchronize", "reopened"})
_GITLAB_ACTIONS = frozenset({"open", "update", "reopen"})
_GITHUB_API_ORIGIN = "https://api.github.com"
_MAX_INLINE_COMMENTS = 50
_REPO_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")


@dataclass(frozen=True)
class ParsedPREvent:
    """Normalized pull/merge request webhook event."""

    provider: str
    action: str
    pr_number: int
    base_ref: str
    head_sha: str | None
    branch: str
    repo_full_name: str | None
    repo_url: str | None


def verify_github_signature(secret: str, body: bytes, signature_header: str | None) -> bool:
    """Verify GitHub X-Hub-Signature-256 HMAC-SHA256 header in constant time."""
    if not isinstance(secret, str) or not secret or not isinstance(signature_header, str):
        return False
    provided = signature_header.strip()
    if not provided.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))


def verify_gitlab_token(secret: str, token_header: str | None) -> bool:
    """Verify GitLab X-Gitlab-Token header in constant time."""
    if not isinstance(secret, str) or not secret or not isinstance(token_header, str):
        return False
    if not token_header:
        return False
    return hmac.compare_digest(secret.encode("utf-8"), token_header.encode("utf-8"))


def normalize_commit_sha(value: str | None) -> str | None:
    """Return a validated commit SHA string, or None when absent/invalid."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped if _COMMIT_SHA_RE.fullmatch(stripped) else None


def decrypt_webhook_credential(encrypted_value: str | None) -> str | None:
    """Decrypt a stored webhook secret/token without accepting undecryptable ciphertext."""
    if not encrypted_value:
        return None
    if encrypted_value.startswith("gAAAAA") and not encryption_service.is_encrypted(
        encrypted_value
    ):
        return None
    plaintext = decrypt_sensitive_data(encrypted_value)
    return plaintext if plaintext else None


def mask_webhook_credential(encrypted_value: str | None) -> str | None:
    """Return a non-sensitive masked preview for API responses."""
    if not encrypted_value:
        return None
    plaintext = decrypt_webhook_credential(encrypted_value)
    if not plaintext:
        return "••••"
    if len(plaintext) >= 16:
        return f"••••{plaintext[-4:]}"
    return "••••"


def parse_pr_webhook_payload(
    provider: str, event_header: str | None, payload: dict[str, Any]
) -> ParsedPREvent | None:
    """Extract normalized PR/MR details for supported GitHub and GitLab webhook events."""
    normalized_provider = (provider or "").strip().lower()
    normalized_event = (event_header or "").strip().lower()
    if not isinstance(payload, dict):
        return None

    if normalized_provider == "github":
        if normalized_event != "pull_request":
            return None
        action = payload.get("action")
        if action not in _GITHUB_ACTIONS:
            return None
        pr = payload.get("pull_request")
        if not isinstance(pr, dict):
            return None
        pr_number = pr.get("number")
        if type(pr_number) is not int or pr_number <= 0:
            return None
        base = pr.get("base")
        head = pr.get("head")
        if not isinstance(base, dict) or not isinstance(head, dict):
            return None
        base_ref = base.get("ref")
        branch = head.get("ref")
        if not isinstance(base_ref, str) or not base_ref.strip():
            return None
        if not isinstance(branch, str) or not branch.strip():
            return None
        raw_sha = head.get("sha")
        head_sha = raw_sha.strip() if isinstance(raw_sha, str) and raw_sha.strip() else None
        raw_repo = payload.get("repository")
        repo: dict[str, Any] = raw_repo if isinstance(raw_repo, dict) else {}
        repo_full_name = repo.get("full_name") if isinstance(repo.get("full_name"), str) else None
        repo_url = repo.get("html_url") if isinstance(repo.get("html_url"), str) else None
        return ParsedPREvent(
            provider="github",
            action=action,
            pr_number=pr_number,
            base_ref=base_ref.strip(),
            head_sha=head_sha,
            branch=branch.strip(),
            repo_full_name=repo_full_name.strip() if repo_full_name else None,
            repo_url=repo_url.strip() if repo_url else None,
        )

    if normalized_provider == "gitlab":
        if normalized_event != "merge request hook":
            return None
        attrs = payload.get("object_attributes")
        if not isinstance(attrs, dict):
            return None
        action = attrs.get("action")
        if action not in _GITLAB_ACTIONS:
            return None
        pr_number = attrs.get("iid")
        if type(pr_number) is not int or pr_number <= 0:
            return None
        base_ref = attrs.get("target_branch")
        branch = attrs.get("source_branch")
        if not isinstance(base_ref, str) or not base_ref.strip():
            return None
        if not isinstance(branch, str) or not branch.strip():
            return None
        last_commit = attrs.get("last_commit")
        raw_sha = last_commit.get("id") if isinstance(last_commit, dict) else None
        head_sha = raw_sha.strip() if isinstance(raw_sha, str) and raw_sha.strip() else None
        raw_project = payload.get("project")
        project: dict[str, Any] = raw_project if isinstance(raw_project, dict) else {}
        repo_full_name = (
            project.get("path_with_namespace")
            if isinstance(project.get("path_with_namespace"), str)
            else None
        )
        repo_url = project.get("web_url") if isinstance(project.get("web_url"), str) else None
        return ParsedPREvent(
            provider="gitlab",
            action=action,
            pr_number=pr_number,
            base_ref=base_ref.strip(),
            head_sha=head_sha,
            branch=branch.strip(),
            repo_full_name=repo_full_name.strip() if repo_full_name else None,
            repo_url=repo_url.strip() if repo_url else None,
        )

    return None


def _validate_repo_segments(
    repo_full_name: str, *, min_parts: int = 2, max_parts: int | None = None
) -> list[str]:
    parts = repo_full_name.strip("/").split("/")
    if len(parts) < min_parts or (max_parts is not None and len(parts) > max_parts):
        raise ValueError("Invalid repository path")
    for part in parts:
        if part in ("", ".", "..") or not _REPO_SEGMENT_RE.fullmatch(part):
            raise ValueError("Invalid repository path segment")
    return parts


def _resolve_target_endpoint(provider: str, pr_event: ParsedPREvent) -> tuple[str, str]:
    """Return (api_base, repo_identifier) restricted to configured trusted origins."""
    normalized = (provider or "").strip().lower()
    if normalized == "github":
        if pr_event.repo_full_name:
            owner, repo = _validate_repo_segments(pr_event.repo_full_name, min_parts=2, max_parts=2)
        elif pr_event.repo_url:
            parsed = parse_repository_url(pr_event.repo_url, "github")
            owner, repo = parsed["owner"], parsed["repo"]
            _validate_repo_segments(f"{owner}/{repo}", min_parts=2, max_parts=2)
        else:
            raise ValueError("Missing GitHub repository identifier")
        return _GITHUB_API_ORIGIN, f"{quote(owner, safe='')}/{quote(repo, safe='')}"

    if normalized == "gitlab":
        origin = trusted_repository_origin(settings.GITLAB_ORIGIN, "gitlab")
        if pr_event.repo_full_name:
            parts = _validate_repo_segments(pr_event.repo_full_name, min_parts=2)
            project_path = "/".join(parts)
        elif pr_event.repo_url:
            parsed = parse_repository_url(pr_event.repo_url, "gitlab")
            project_path = parsed["project_path"]
            _validate_repo_segments(project_path, min_parts=2)
        else:
            raise ValueError("Missing GitLab repository identifier")
        return f"{origin}/api/v4", quote(project_path, safe="")

    raise ValueError(f"Unsupported webhook provider: {provider}")


def _format_finding_markdown(finding: dict[str, Any], token: str) -> str:
    severity = redact_secrets(str(finding.get("severity") or "info").upper(), token)
    title = redact_secrets(str(finding.get("title") or "Security finding"), token)
    lines = [f"**[{severity}] {title}**"]
    description = finding.get("description")
    if isinstance(description, str) and description.strip():
        lines.append("")
        lines.append(redact_secrets(description.strip(), token))
    suggestion = finding.get("suggestion")
    if isinstance(suggestion, str) and suggestion.strip():
        lines.append("")
        lines.append(f"**Suggestion:** {redact_secrets(suggestion.strip(), token)}")
    return "\n".join(lines)


def _build_summary_markdown(findings: list[dict[str, Any]], token: str, summary_text: str) -> str:
    parts: list[str] = []
    if summary_text.strip():
        parts.append(redact_secrets(summary_text.strip(), token))
    else:
        parts.append(f"## ShadowLens Security Audit\n\nFound **{len(findings)}** issue(s).")
    if findings:
        bullets: list[str] = []
        for finding in findings:
            severity = redact_secrets(str(finding.get("severity") or "info").upper(), token)
            title = redact_secrets(str(finding.get("title") or "Security finding"), token)
            file_path = finding.get("file_path")
            line_start = finding.get("line_start")
            location = ""
            if isinstance(file_path, str) and file_path.strip():
                safe_path = redact_secrets(file_path.strip(), token)
                if type(line_start) is int and line_start > 0:
                    location = f" (`{safe_path}:{line_start}`)"
                else:
                    location = f" (`{safe_path}`)"
            bullets.append(f"- **[{severity}]** {title}{location}")
        parts.append("\n".join(bullets))
    return redact_secrets("\n\n".join(parts), token)


def build_webhook_task_audit_plan(webhook: Any) -> dict[str, str]:
    """Return the AgentTask.audit_plan dict carrying the webhook's audit_domain."""
    return {"audit_domain": get_automation_domain(webhook.project_id, "webhooks", webhook.id)}


async def post_pr_review_comments(
    provider: str,
    pr_event: ParsedPREvent,
    token: str,
    findings: list[dict[str, Any]],
    *,
    summary_text: str = "",
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Post redacted Markdown summary and inline PR/MR comments to the trusted provider API."""
    if not isinstance(token, str) or not token.strip():
        raise ValueError("PR access token is required")
    clean_token = token.strip()
    api_base, repo_id = _resolve_target_endpoint(provider, pr_event)
    summary_body = _build_summary_markdown(findings, clean_token, summary_text)

    inline_comments: list[dict[str, Any]] = []
    for finding in findings:
        file_path = finding.get("file_path")
        line_start = finding.get("line_start")
        if (
            isinstance(file_path, str)
            and file_path.strip()
            and type(line_start) is int
            and line_start > 0
            and len(inline_comments) < _MAX_INLINE_COMMENTS
        ):
            inline_comments.append(
                {
                    "path": redact_secrets(file_path.strip(), clean_token),
                    "line": line_start,
                    "body": _format_finding_markdown(finding, clean_token),
                }
            )

    normalized = provider.strip().lower()
    head_sha = normalize_commit_sha(pr_event.head_sha)
    if normalized == "github":
        headers = {
            "Authorization": f"Bearer {clean_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if head_sha and inline_comments:
            url = f"{api_base}/repos/{repo_id}/pulls/{pr_event.pr_number}/reviews"
            payload: dict[str, Any] = {
                "commit_id": head_sha,
                "body": summary_body,
                "event": "COMMENT",
                "comments": inline_comments,
            }
            comment_count = len(inline_comments)
        else:
            url = f"{api_base}/repos/{repo_id}/issues/{pr_event.pr_number}/comments"
            payload = {"body": summary_body}
            comment_count = 0
    else:
        headers = {"PRIVATE-TOKEN": clean_token}
        url = f"{api_base}/projects/{repo_id}/merge_requests/{pr_event.pr_number}/notes"
        payload = {"body": summary_body}
        comment_count = 0

    async def _send(client: httpx.AsyncClient) -> httpx.Response:
        return await client.post(url, headers=headers, json=payload)

    if http_client is not None:
        response = await _send(http_client)
    else:
        async with httpx.AsyncClient(
            timeout=15.0, follow_redirects=False, trust_env=False
        ) as client:
            response = await _send(client)

    response.raise_for_status()
    return {
        "posted": True,
        "provider": normalized,
        "url": url,
        "inline_comments_count": comment_count,
        "status_code": response.status_code,
    }


async def maybe_post_pr_review_comments(
    webhook: Any,
    pr_event: ParsedPREvent,
    findings: list[dict[str, Any]],
    *,
    summary_text: str = "",
    http_client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Post PR comments only when webhook.auto_comment_pr is explicitly True."""
    if getattr(webhook, "auto_comment_pr", False) is not True:
        return {"posted": False, "reason": "auto_comment_disabled"}
    token = decrypt_webhook_credential(getattr(webhook, "encrypted_pr_token", None))
    if not token:
        return {"posted": False, "reason": "missing_pr_token"}
    return await post_pr_review_comments(
        webhook.provider,
        pr_event,
        token,
        findings,
        summary_text=summary_text,
        http_client=http_client,
    )
