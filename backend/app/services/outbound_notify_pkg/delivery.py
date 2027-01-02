"""Channel matching, provider payload formatting/signing, and async alert dispatch."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import time
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx

from app.services.audit_engine.audit_domain import normalize_audit_domain
from app.utils.redaction import redact_secrets

from . import _on_attr
from .constants import (
    _MAX_ERROR_BODY_CHARS,
    _OUTBOUND_TIMEOUT_SECONDS,
    _SEVERITY_RANK,
    VALID_ALERT_SEVERITIES,
    ResolverFn,
    logger,
)
from .redaction import (
    _decrypt_channel_secret,
    _extract_url_query_secrets,
    _redact_summary_payload,
    mask_webhook_url,
)
from .ssrf import build_pinned_public_transport, validate_outbound_webhook_url
from .storage import list_alert_channels


def _highest_severity(task_summary: dict[str, Any]) -> str | None:
    explicit = task_summary.get("highest_severity")
    if isinstance(explicit, str):
        norm = explicit.strip().lower()
        if norm in _SEVERITY_RANK:
            return norm

    sev_counts = task_summary.get("severity_counts")
    if isinstance(sev_counts, dict):
        for sev in VALID_ALERT_SEVERITIES:
            try:
                if int(sev_counts.get(sev) or 0) > 0:
                    return sev
            except (TypeError, ValueError):
                continue

    for sev in VALID_ALERT_SEVERITIES:
        raw_count = task_summary.get(f"{sev}_count")
        try:
            if raw_count is not None and int(raw_count) > 0:
                return sev
        except (TypeError, ValueError):
            continue

    findings = task_summary.get("findings")
    if isinstance(findings, list):
        best: str | None = None
        for item in findings:
            if isinstance(item, dict):
                raw_sev = str(item.get("severity") or "").strip().lower()
                if raw_sev in _SEVERITY_RANK and (
                    best is None or _SEVERITY_RANK[raw_sev] > _SEVERITY_RANK[best]
                ):
                    best = raw_sev
        if best is not None:
            return best
    return None


def _channel_matches(
    channel: dict[str, Any],
    task_summary: dict[str, Any],
    event: str,
) -> bool:
    if not channel.get("enabled", True):
        return False
    events = channel.get("events") or ["audit_completed"]
    if event not in events:
        return False

    task_domain = normalize_audit_domain(task_summary.get("audit_domain"), "security")
    ch_domains = channel.get("domains") or ["all"]
    if "all" not in ch_domains and task_domain != "all" and task_domain not in ch_domains:
        return False

    if event == "audit_failed":
        return True

    if channel.get("only_if_new_findings"):
        raw_new = task_summary.get("new_findings_count")
        if raw_new is None:
            raw_new = task_summary.get("new_count")
        try:
            if int(raw_new or 0) <= 0:
                return False
        except (TypeError, ValueError):
            return False

    min_sev = str(channel.get("min_severity") or "high").strip().lower()
    min_rank = _SEVERITY_RANK.get(min_sev, _SEVERITY_RANK["high"])
    highest_fn = _on_attr("_highest_severity", _highest_severity)
    highest = highest_fn(task_summary)
    if highest is None:
        return False
    return _SEVERITY_RANK[highest] >= min_rank


def _format_alert_message(
    project_id: str,
    event: str,
    redacted_summary: dict[str, Any],
) -> tuple[str, str, str]:
    task_name = str(
        redacted_summary.get("task_name") or redacted_summary.get("name") or "Audit Task"
    )
    task_id = str(redacted_summary.get("task_id") or "")
    status = str(redacted_summary.get("status") or event)
    audit_domain = normalize_audit_domain(redacted_summary.get("audit_domain"), "security")
    findings_count = redacted_summary.get("findings_count", 0)
    critical = redacted_summary.get("critical_count", 0)
    high = redacted_summary.get("high_count", 0)
    medium = redacted_summary.get("medium_count", 0)
    low = redacted_summary.get("low_count", 0)

    if event == "audit_failed" or (isinstance(critical, int) and critical > 0):
        color = "red"
    elif isinstance(high, int) and high > 0:
        color = "orange"
    else:
        color = "blue"

    title = f"[ShadowLens] {event}: {task_name}"
    lines = [
        f"- **Project**: `{project_id}`",
        f"- **Status**: `{status}` | **Domain**: `{audit_domain}`",
    ]
    if task_id:
        lines.append(f"- **Task**: `{task_id}`")
    lines.append(
        f"- **Findings**: total `{findings_count}` "
        f"(critical `{critical}`, high `{high}`, medium `{medium}`, low `{low}`)"
    )
    new_count = redacted_summary.get("new_findings_count", redacted_summary.get("new_count"))
    if new_count is not None:
        lines.append(f"- **New Findings**: `{new_count}`")
    error_message = redacted_summary.get("error_message")
    if isinstance(error_message, str) and error_message.strip():
        lines.append(f"- **Error**: {error_message.strip()[:300]}")
    return title, "\n".join(lines), color


def _build_signed_request(
    provider: str,
    url: str,
    secret: str | None,
    *,
    project_id: str,
    event: str,
    title: str,
    body_md: str,
    color: str,
    redacted_summary: dict[str, Any],
) -> tuple[str, bytes, dict[str, str]]:
    time_mod = _on_attr("time", time)
    headers = {"Content-Type": "application/json"}
    request_url = url

    if provider == "feishu":
        payload: dict[str, Any] = {
            "msg_type": "interactive",
            "card": {
                "header": {
                    "title": {"tag": "plain_text", "content": title},
                    "template": color,
                },
                "elements": [{"tag": "markdown", "content": body_md}],
            },
        }
        if secret:
            timestamp = str(int(time_mod.time()))
            string_to_sign = f"{timestamp}\n{secret}".encode()
            sign = base64.b64encode(
                hmac.new(string_to_sign, b"", digestmod=hashlib.sha256).digest()
            ).decode("utf-8")
            payload["timestamp"] = timestamp
            payload["sign"] = sign
        raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return request_url, raw_body, headers

    if provider == "dingtalk":
        payload = {
            "msgtype": "markdown",
            "markdown": {"title": title, "text": f"### {title}\n{body_md}"},
        }
        if secret:
            timestamp = str(int(time_mod.time() * 1000))
            string_to_sign = f"{timestamp}\n{secret}".encode()
            sign = base64.b64encode(
                hmac.new(secret.encode("utf-8"), string_to_sign, digestmod=hashlib.sha256).digest()
            ).decode("utf-8")
            parts = urlsplit(request_url)
            params = parse_qsl(parts.query, keep_blank_values=True)
            params.append(("timestamp", timestamp))
            params.append(("sign", sign))
            request_url = urlunsplit(
                (parts.scheme, parts.netloc, parts.path, urlencode(params), "")
            )
        raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return request_url, raw_body, headers

    if provider == "slack":
        payload = {"text": f"*{title}*\n{body_md}"}
        raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return request_url, raw_body, headers

    if provider == "wecom":
        payload = {"msgtype": "markdown", "markdown": {"content": f"### {title}\n{body_md}"}}
        raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        return request_url, raw_body, headers

    # generic
    payload = {
        "event": event,
        "project_id": project_id,
        "title": title,
        "summary": body_md,
        "task": redacted_summary,
        "timestamp": int(time_mod.time()),
    }
    raw_body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if secret:
        sig = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        headers["X-ShadowLens-Signature-256"] = sig
    return request_url, raw_body, headers


async def send_alert_channel(
    channel: dict[str, Any],
    task_summary: dict[str, Any],
    *,
    event: str = "audit_completed",
    project_id: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: ResolverFn | None = None,
) -> dict[str, Any]:
    """Send a single alert message with strict SSRF validation and secret redaction."""
    decrypt_secret_fn = _on_attr("_decrypt_channel_secret", _decrypt_channel_secret)
    extract_secrets_fn = _on_attr("_extract_url_query_secrets", _extract_url_query_secrets)
    validate_url_fn = _on_attr("validate_outbound_webhook_url", validate_outbound_webhook_url)
    redact_summary_fn = _on_attr("_redact_summary_payload", _redact_summary_payload)
    format_msg_fn = _on_attr("_format_alert_message", _format_alert_message)
    redact_fn = _on_attr("redact_secrets", redact_secrets)
    build_req_fn = _on_attr("_build_signed_request", _build_signed_request)
    build_transport_fn = _on_attr("build_pinned_public_transport", build_pinned_public_transport)
    mask_url_fn = _on_attr("mask_webhook_url", mask_webhook_url)
    httpx_mod = _on_attr("httpx", httpx)
    timeout_s = _on_attr("_OUTBOUND_TIMEOUT_SECONDS", _OUTBOUND_TIMEOUT_SECONDS)

    ch_id = str(channel.get("id") or "")
    provider = str(channel.get("provider") or "generic").strip().lower()
    raw_url = str(channel.get("url") or "")
    resolved_project_id = str(project_id or channel.get("project_id") or "")
    secret = decrypt_secret_fn(channel.get("encrypted_secret"))
    redact_tokens = (secret, raw_url, *extract_secrets_fn(raw_url))

    try:
        validated_url = await asyncio.to_thread(validate_url_fn, raw_url, resolver=resolver)
        redacted_summary = redact_summary_fn(task_summary, *redact_tokens)
        title, body_md, color = format_msg_fn(resolved_project_id, event, redacted_summary)
        title = redact_fn(title, *redact_tokens)
        body_md = redact_fn(body_md, *redact_tokens)
        request_url, raw_body, headers = build_req_fn(
            provider,
            validated_url,
            secret,
            project_id=resolved_project_id,
            event=event,
            title=title,
            body_md=body_md,
            color=color,
            redacted_summary=redacted_summary,
        )
        active_transport = (
            transport if transport is not None else build_transport_fn(resolver=resolver)
        )
        async with httpx_mod.AsyncClient(
            timeout=timeout_s,
            follow_redirects=False,
            trust_env=False,
            transport=active_transport,
        ) as client:
            response = await client.post(request_url, content=raw_body, headers=headers)
        ok = 200 <= response.status_code < 300
        error: str | None = None
        if not ok:
            snippet = (response.text or "")[:_MAX_ERROR_BODY_CHARS]
            error = redact_fn(f"HTTP {response.status_code}: {snippet}".strip(), *redact_tokens)
        return {
            "channel_id": ch_id,
            "provider": provider,
            "sent": ok,
            "status_code": response.status_code,
            "url_masked": mask_url_fn(raw_url),
            "error": error,
        }
    except Exception as exc:
        safe_error = redact_fn(str(exc), *redact_tokens)
        logger.warning(
            "Outbound alert channel %s (%s) delivery failed: %s",
            ch_id,
            provider,
            safe_error,
        )
        return {
            "channel_id": ch_id,
            "provider": provider,
            "sent": False,
            "status_code": None,
            "url_masked": mask_url_fn(raw_url),
            "error": safe_error,
        }


async def dispatch_task_alerts(
    project_id: str,
    task_summary: dict[str, Any],
    *,
    event: str = "audit_completed",
    transport: httpx.AsyncBaseTransport | None = None,
    resolver: ResolverFn | None = None,
) -> dict[str, Any]:
    """Match enabled alert channels for a project and send concurrently without raising."""
    list_channels_fn = _on_attr("list_alert_channels", list_alert_channels)
    channel_matches_fn = _on_attr("_channel_matches", _channel_matches)
    send_channel_fn = _on_attr("send_alert_channel", send_alert_channel)
    mask_url_fn = _on_attr("mask_webhook_url", mask_webhook_url)
    redact_fn = _on_attr("redact_secrets", redact_secrets)

    try:
        channels = list_channels_fn(project_id)
    except Exception as exc:
        safe_err = redact_fn(str(exc))
        logger.warning("Failed to load alert channels for %s: %s", project_id, safe_err)
        return {
            "project_id": project_id,
            "event": event,
            "matched": 0,
            "sent": 0,
            "failed": 0,
            "results": [],
            "error": safe_err,
        }

    matched = [ch for ch in channels if channel_matches_fn(ch, task_summary, event)]
    if not matched:
        return {
            "project_id": project_id,
            "event": event,
            "matched": 0,
            "sent": 0,
            "failed": 0,
            "results": [],
        }

    raw_results = await asyncio.gather(
        *(
            send_channel_fn(
                ch,
                task_summary,
                event=event,
                project_id=project_id,
                transport=transport,
                resolver=resolver,
            )
            for ch in matched
        ),
        return_exceptions=True,
    )
    results: list[dict[str, Any]] = []
    sent_count = 0
    failed_count = 0
    for ch, res in zip(matched, raw_results, strict=True):
        if isinstance(res, BaseException):
            failed_count += 1
            results.append(
                {
                    "channel_id": str(ch.get("id") or ""),
                    "provider": str(ch.get("provider") or "generic"),
                    "sent": False,
                    "status_code": None,
                    "url_masked": mask_url_fn(str(ch.get("url") or "")),
                    "error": redact_fn(str(res)),
                }
            )
        else:
            results.append(res)
            if res.get("sent"):
                sent_count += 1
            else:
                failed_count += 1

    return {
        "project_id": project_id,
        "event": event,
        "matched": len(matched),
        "sent": sent_count,
        "failed": failed_count,
        "results": results,
    }


__all__ = [
    "_build_signed_request",
    "_channel_matches",
    "_format_alert_message",
    "_highest_severity",
    "dispatch_task_alerts",
    "send_alert_channel",
]
