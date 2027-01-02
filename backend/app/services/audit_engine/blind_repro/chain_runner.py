"""Composite multi-step attack chain verification and single-finding lifecycle runner."""

from __future__ import annotations

import asyncio
import json
import re
import secrets
import shlex
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from copy import deepcopy
from pathlib import Path
from typing import Any

from app.models.agent_task import VerificationTier
from app.utils.redaction import redact_secrets

from ..blackboard.models import CandidateFinding
from ..sandbox import ManagedLiveStack, detect_stack_blueprint
from . import _br_attr
from .config_and_redaction import (
    _MAX_BODY_PREVIEW_CHARS,
    LiveVerificationConfig,
    _extract_attr,
    _redact_mapping,
    _redact_text_secrets,
    build_blind_finding_brief,
    logger,
    redact_transcript_entry,
)
from .session_runner import (
    _apply_session_to_request,
    _collect_session_secrets,
    _infer_suggested_role,
    _is_managed_stack_transport,
    _resolve_session_roles,
    _run_single_blind_attempt,
    run_blind_reproduction_for_finding,
)
from .transports import (
    ExternalStagingHttpTransport,
    ManagedStackHttpTransport,
    _ChainStateTransport,
    _dispatch_chain_http,
    _extract_json_dot_path,
    _extract_runtime_state,
    _merge_chain_state_into_request,
    _substitute_chain_state,
    _update_chain_state,
)
from .verdict_and_enrichment import BlindReproResult, validate_live_repro_verdict

_CHAIN_HTTP_LINE_RE = re.compile(
    r"^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)",
    re.IGNORECASE,
)


_CHAIN_CURL_METHOD_RE = re.compile(r"(?:-X|--request)\s+([A-Za-z]+)")


_CHAIN_CURL_URL_RE = re.compile(r"""https?://[^\s'"]+|/[A-Za-z0-9_./?=&%+-]+""")


_CHAIN_CURL_HEADER_RE = re.compile(r"""(?:-H|--header)\s+(['"])([^'"]+)\1""")


_CHAIN_CURL_DATA_RE = re.compile(r"""(?:-d|--data|--data-raw|--data-binary)\s+(['"])(.*?)\1""")

_CURL_METHOD_FLAGS = frozenset({"-X", "--request"})
_CURL_HEADER_FLAGS = frozenset({"-H", "--header"})
_CURL_DATA_FLAGS = frozenset({"-d", "--data", "--data-raw", "--data-binary"})
_CURL_URL_FLAGS = frozenset({"--url"})
_CURL_SKIP_VALUE_FLAGS = frozenset(
    {
        "-u",
        "--user",
        "-b",
        "--cookie",
        "-c",
        "--cookie-jar",
        "-A",
        "--user-agent",
        "-e",
        "--referer",
        "-o",
        "--output",
        "-F",
        "--form",
        "-x",
        "--proxy",
        "-w",
        "--write-out",
        "-m",
        "--max-time",
        "--connect-timeout",
        "--resolve",
        "--cert",
        "--key",
        "--cacert",
        "-T",
        "--upload-file",
        "-D",
        "--dump-header",
        "-K",
        "--config",
        "-E",
    }
)


def _parse_curl_command(text: str) -> dict[str, Any] | None:
    """Parse a curl command line with shell tokenization and option-argument awareness."""
    try:
        tokens = shlex.split(text, posix=True)
    except ValueError:
        return None
    if len(tokens) < 2:
        return None

    explicit_method: str | None = None
    target: str | None = None
    hdrs: dict[str, str] = {}
    raw_data: str | None = None
    end_of_opts = False
    i = 1
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        if not end_of_opts and tok == "--":
            end_of_opts = True
            continue
        if not end_of_opts and tok.startswith("-"):
            flag = tok
            inline_val: str | None = None
            if tok.startswith("--") and "=" in tok:
                flag, inline_val = tok.split("=", 1)
            elif len(tok) > 2 and tok[:2] in {"-X", "-H", "-d"}:
                flag, inline_val = tok[:2], tok[2:]

            if flag in _CURL_METHOD_FLAGS:
                val = inline_val
                if val is None and i < len(tokens):
                    val = tokens[i]
                    i += 1
                if val:
                    explicit_method = val.upper()
                continue
            if flag in _CURL_HEADER_FLAGS:
                val = inline_val
                if val is None and i < len(tokens):
                    val = tokens[i]
                    i += 1
                if val and ":" in val:
                    hk, hv = val.split(":", 1)
                    hdrs[hk.strip()] = hv.strip()
                continue
            if flag in _CURL_DATA_FLAGS:
                val = inline_val
                if val is None and i < len(tokens):
                    val = tokens[i]
                    i += 1
                if val is not None and raw_data is None:
                    raw_data = val
                continue
            if flag in _CURL_URL_FLAGS:
                val = inline_val
                if val is None and i < len(tokens):
                    val = tokens[i]
                    i += 1
                if val and target is None:
                    target = val
                continue
            if flag in _CURL_SKIP_VALUE_FLAGS:
                if inline_val is None and i < len(tokens):
                    i += 1
                continue
            continue

        if target is None and tok.startswith(("http://", "https://", "/")):
            target = tok

    if not target:
        return None
    if target.startswith(("http://", "https://")):
        parsed_url = urllib.parse.urlsplit(target)
        target = parsed_url.path or "/"
        if parsed_url.query:
            target = f"{target}?{parsed_url.query}"
    body: Any = None
    if raw_data is not None:
        try:
            body = json.loads(raw_data)
        except ValueError:
            body = raw_data
    method = explicit_method or ("POST" if body is not None else "GET")
    return {
        "method": method,
        "path": target,
        "headers": hdrs or None,
        "params": None,
        "body": body,
        "cookies": None,
    }


def _parse_deterministic_step_request(
    step: Mapping[str, Any],
    finding: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Extract a concrete HTTP request dict from a chain step or finding without shell execution."""
    for source in (step, finding):
        req = source.get("request") or source.get("http_request")
        if isinstance(req, Mapping) and str(req.get("path") or req.get("url") or "").strip():
            return {
                "method": str(req.get("method") or "GET").strip().upper(),
                "path": str(req.get("path") or req.get("url")).strip(),
                "headers": dict(req.get("headers") or {})
                if isinstance(req.get("headers"), Mapping)
                else None,
                "params": dict(req.get("params") or {})
                if isinstance(req.get("params"), Mapping)
                else None,
                "body": req.get("body") if "body" in req else req.get("json_body"),
                "cookies": dict(req.get("cookies") or {})
                if isinstance(req.get("cookies"), Mapping)
                else None,
            }
        if str(source.get("method") or "").strip() and str(source.get("path") or "").strip():
            return {
                "method": str(source["method"]).strip().upper(),
                "path": str(source["path"]).strip(),
                "headers": dict(source.get("headers") or {})
                if isinstance(source.get("headers"), Mapping)
                else None,
                "params": dict(source.get("params") or {})
                if isinstance(source.get("params"), Mapping)
                else None,
                "body": source.get("body") if "body" in source else source.get("json_body"),
                "cookies": dict(source.get("cookies") or {})
                if isinstance(source.get("cookies"), Mapping)
                else None,
            }

    for raw_text in (
        step.get("poc_script"),
        finding.get("poc_script"),
        finding.get("poc_code"),
    ):
        text = str(raw_text or "").strip()
        if not text:
            continue
        if text.lower().startswith("curl "):
            parsed_curl = _parse_curl_command(text)
            if parsed_curl is None:
                continue
            return parsed_curl
        line_match = _CHAIN_HTTP_LINE_RE.match(text.splitlines()[0])
        if line_match:
            return {
                "method": line_match.group(1).upper(),
                "path": line_match.group(2).strip(),
                "headers": None,
                "params": None,
                "body": None,
                "cookies": None,
            }
    return None


def _scrub_chain_evidence(obj: Any, extra_secrets: Sequence[str]) -> Any:
    if isinstance(obj, dict):
        return _redact_mapping(obj, extra_secrets)
    if isinstance(obj, list):
        return [_scrub_chain_evidence(item, extra_secrets) for item in obj]
    if isinstance(obj, str):
        return _redact_text_secrets(obj, extra_secrets)
    return obj


async def run_composite_chain_live_verification(
    chain: Mapping[str, Any],
    findings_by_id: Mapping[str, Mapping[str, Any]],
    transport: Any,
    *,
    sessions: Any = None,
    llm_service: Any = None,
    max_steps: int = 5,
) -> dict[str, Any]:
    """Execute a composite multi-step attack chain dynamically with in-memory state threading.

    Promotes a returned copy of ``chain`` to ``verification_status='confirmed'``,
    ``live_verified=True``, and ``confidence='confirmed'`` ONLY when ALL required steps
    succeed dynamically with positive proof. Never mutates input ``chain`` and scrubs all
    session/captured secrets from ``live_chain_evidence``.
    """
    started = time.monotonic()
    result = deepcopy(dict(chain))
    raw_steps = list(result.get("steps") or [])
    effective_max_steps = max(1, int(max_steps))

    extra_secrets: list[str] = list(_collect_session_secrets(sessions))
    chain_state: dict[str, Any] = {"cookies": {}, "headers": {}, "values": {}}
    propagated_keys: set[str] = set()
    step_results: list[dict[str, Any]] = []
    saw_unreproducible = False
    http_steps_verified = 0
    all_required_verified = bool(raw_steps) and len(raw_steps) <= effective_max_steps

    if not raw_steps or len(raw_steps) > effective_max_steps:
        reason = (
            "Chain has no steps to verify"
            if not raw_steps
            else f"Chain has {len(raw_steps)} steps exceeding max_steps={effective_max_steps}"
        )
        result["verification_status"] = "static_hypothesis"
        result["live_verified"] = False
        result["confidence"] = "hypothesis"
        result["live_chain_evidence"] = {
            "target_origin": getattr(transport, "base_url", None),
            "steps_total": len(raw_steps),
            "steps_verified": 0,
            "propagated_keys": [],
            "step_results": [],
            "reason": reason,
            "duration_ms": int((time.monotonic() - started) * 1000),
        }
        return result

    available_roles = _resolve_session_roles(sessions)
    last_role: str | None = None

    for idx, step in enumerate(raw_steps, 1):
        step_dict = dict(step) if isinstance(step, Mapping) else {}
        fid = str(step_dict.get("finding_id") or "").strip()
        is_required = step_dict.get("required", True) is not False
        finding = findings_by_id.get(fid)
        extract_spec = (
            step_dict.get("extract") if isinstance(step_dict.get("extract"), Mapping) else None
        )
        if (
            extract_spec is None
            and isinstance(finding, Mapping)
            and isinstance(finding.get("chain_extract"), Mapping)
        ):
            extract_spec = finding["chain_extract"]
        extract_regex = (
            step_dict.get("extract_regex")
            if isinstance(step_dict.get("extract_regex"), Mapping)
            else None
        )
        if (
            extract_regex is None
            and isinstance(finding, Mapping)
            and isinstance(finding.get("chain_extract_regex"), Mapping)
        ):
            extract_regex = finding["chain_extract_regex"]

        # Optional offline JWT forging step strictly for ManagedStackHttpTransport.
        forge_spec = (
            step_dict.get("forge_jwt")
            if isinstance(step_dict.get("forge_jwt"), Mapping)
            else (step_dict if str(step_dict.get("action") or "").strip() == "forge_jwt" else None)
        )
        if forge_spec is not None:
            if not _is_managed_stack_transport(transport):
                step_results.append(
                    {
                        "step": idx,
                        "finding_id": fid,
                        "role": step_dict.get("role"),
                        "verified": False,
                        "verdict": "env_error",
                        "evidence_summary": "forge_jwt step refused outside ManagedStackHttpTransport",
                        "downgrade_reason": None,
                        "extracted_keys": [],
                        "http_transcript": [],
                    }
                )
                if is_required:
                    all_required_verified = False
                    break
                continue
            from ..jwt_forge import (
                decode_jwt_unverified,
                forge_alg_none_jwt,
                forge_hs256_jwt,
                require_managed_target_context,
            )

            require_managed_target_context(True)
            vals = chain_state["values"]
            sub_spec = _substitute_chain_state(dict(forge_spec), vals)
            variant = str(sub_spec.get("variant") or "alg_none").strip().lower()
            claims = (
                dict(sub_spec.get("claims") or {})
                if isinstance(sub_spec.get("claims"), Mapping)
                else {}
            )
            sample_tok = str(sub_spec.get("sample_token") or "").strip()
            if not claims and sample_tok:
                try:
                    claims = dict(decode_jwt_unverified(sample_tok)["payload"])
                except ValueError as exc:
                    step_results.append(
                        {
                            "step": idx,
                            "finding_id": fid,
                            "role": step_dict.get("role"),
                            "verified": False,
                            "verdict": "report_incomplete",
                            "evidence_summary": f"forge_jwt could not decode sample_token: {exc}",
                            "downgrade_reason": None,
                            "extracted_keys": [],
                            "http_transcript": [],
                        }
                    )
                    if is_required:
                        all_required_verified = False
                        break
                    continue
            header_extra = (
                dict(sub_spec.get("header_extra") or {})
                if isinstance(sub_spec.get("header_extra"), Mapping)
                else None
            )
            try:
                if variant == "alg_none":
                    forged = forge_alg_none_jwt(
                        claims,
                        header_extra=header_extra,
                        alg=str(sub_spec.get("alg") or "none"),
                    )
                elif variant in {"hs256", "rs256_to_hs256"}:
                    if sub_spec.get("secret") is None:
                        raise ValueError("secret is required for hs256/rs256_to_hs256 variant")
                    forged = forge_hs256_jwt(
                        claims,
                        str(sub_spec["secret"]),
                        header_extra=header_extra,
                    )
                else:
                    raise ValueError(f"Unsupported forge_jwt variant: {variant!r}")
            except (ValueError, TypeError) as exc:
                step_results.append(
                    {
                        "step": idx,
                        "finding_id": fid,
                        "role": step_dict.get("role"),
                        "verified": False,
                        "verdict": "report_incomplete",
                        "evidence_summary": f"forge_jwt failed: {exc}",
                        "downgrade_reason": None,
                        "extracted_keys": [],
                        "http_transcript": [],
                    }
                )
                if is_required:
                    all_required_verified = False
                    break
                continue
            output_var = str(sub_spec.get("output_var") or "forged_jwt").strip() or "forged_jwt"
            chain_state["values"][output_var] = forged
            if sub_spec.get("set_auth_header", True):
                chain_state["headers"]["Authorization"] = f"Bearer {forged}"
            if forged not in extra_secrets:
                extra_secrets.append(forged)
            propagated_keys.add(output_var)
            step_results.append(
                {
                    "step": idx,
                    "finding_id": fid,
                    "role": step_dict.get("role"),
                    "verified": True,
                    "verdict": "offline_prepared",
                    "evidence_summary": f"Forged test JWT ({variant}) into chain state key {output_var!r}",
                    "downgrade_reason": None,
                    "extracted_keys": [output_var],
                    "http_transcript": [],
                }
            )
            continue

        if finding is None:
            step_results.append(
                {
                    "step": idx,
                    "finding_id": fid,
                    "role": step_dict.get("role"),
                    "verified": False,
                    "verdict": "report_incomplete",
                    "evidence_summary": f"Finding {fid!r} not found for chain step {idx}",
                    "downgrade_reason": None,
                    "extracted_keys": [],
                    "http_transcript": [],
                }
            )
            if is_required:
                all_required_verified = False
                break
            continue

        explicit_role = (
            step_dict["role"].strip()
            if isinstance(step_dict.get("role"), str) and step_dict["role"].strip()
            else None
        )
        step_role = explicit_role or _infer_suggested_role(finding, available_roles)
        vuln_type = str(_extract_attr(finding, "vulnerability_type", default="other"))
        is_unauth_step = explicit_role == "unauth" or (
            explicit_role is None and step_role == "unauth"
        )
        is_role_switch = bool(
            explicit_role
            and explicit_role != "unauth"
            and explicit_role != last_role
            and (sessions is not None or last_role is not None)
        )
        if is_role_switch:
            chain_state["cookies"].clear()
            chain_state["headers"].clear()
        allow_chain_auth = not is_unauth_step

        if llm_service is not None:
            proxy = _ChainStateTransport(
                transport,
                chain_state,
                extra_secrets,
                extract_spec=extract_spec,
                extract_regex=extract_regex,
                allow_chain_auth=allow_chain_auth,
                step_role=step_role,
                has_sessions=sessions is not None,
            )
            prior_keys = sorted(
                set(chain_state["values"])
                if not allow_chain_auth
                else (
                    set(chain_state["cookies"])
                    | set(chain_state["headers"])
                    | set(chain_state["values"])
                )
            )
            notes = (
                "Prior chain step state keys are attached automatically server-side and may also be "
                f"referenced via {{{{key}}}} placeholders: {prior_keys}."
                if prior_keys
                else None
            )
            brief = build_blind_finding_brief(finding)
            canary = str(step_dict.get("canary_token") or f"sl_canary_{secrets.token_hex(6)}")
            (
                verdict,
                ev_summary,
                _missing,
                downgrade_reason,
                transcript,
            ) = await _br_attr("_run_single_blind_attempt", _run_single_blind_attempt)(
                blind_brief=brief,
                transport=proxy,
                llm_service=llm_service,
                max_steps=effective_max_steps,
                canary_token=canary,
                runtime_notes=notes,
                vulnerability_type=vuln_type,
                sessions=sessions,
                session_secrets=extra_secrets,
                suggested_role=step_role,
            )
            extracted_keys = proxy.extracted_keys
            verified = verdict == "live_reproduced"
            if verdict == "unreproducible_likely_fp":
                saw_unreproducible = True
        else:
            parsed_req = _parse_deterministic_step_request(step_dict, finding)
            if parsed_req is None:
                step_results.append(
                    {
                        "step": idx,
                        "finding_id": fid,
                        "role": step_role,
                        "verified": False,
                        "verdict": "report_incomplete",
                        "evidence_summary": f"No executable HTTP request found for step {idx} ({fid})",
                        "downgrade_reason": None,
                        "extracted_keys": [],
                        "http_transcript": [],
                    }
                )
                if is_required:
                    all_required_verified = False
                    break
                continue

            sub_path, m_headers, sub_params, sub_body, m_cookies = _merge_chain_state_into_request(
                chain_state,
                path=parsed_req["path"],
                headers=parsed_req["headers"],
                params=parsed_req["params"],
                body=parsed_req["body"],
                cookies=parsed_req["cookies"],
                include_auth=allow_chain_auth,
            )
            if is_unauth_step:
                dispatch_headers, dispatch_cookies = m_headers, m_cookies
            elif explicit_role and sessions is not None:
                dispatch_headers, dispatch_cookies = _apply_session_to_request(
                    sessions, explicit_role, m_headers, m_cookies
                )
            else:
                dispatch_headers, dispatch_cookies = _apply_session_to_request(
                    sessions, step_role, m_headers, m_cookies
                )
            resp = await _dispatch_chain_http(
                transport,
                method=parsed_req["method"],
                path=sub_path,
                headers=dispatch_headers,
                params=sub_params,
                body=sub_body,
                cookies=dispatch_cookies,
                timeout=10.0,
            )
            status_code = int(resp.get("status_code") or 0)
            extracted_keys = (
                _update_chain_state(
                    chain_state,
                    resp,
                    extra_secrets,
                    extract_spec=extract_spec,
                    extract_regex=extract_regex,
                )
                if status_code > 0 and not resp.get("error")
                else []
            )
            transcript = [
                {
                    "step": idx,
                    "request": {
                        "method": parsed_req["method"],
                        "path": sub_path,
                        "headers": dict(parsed_req["headers"] or {}),
                        "params": dict(sub_params or {}),
                        "body": sub_body,
                        "cookies": dict(parsed_req["cookies"] or {}),
                        **({"role": step_role} if step_role else {}),
                    },
                    "status_code": status_code,
                    "headers": dict(resp.get("headers") or {}),
                    "set_cookies": list(resp.get("set_cookies") or []),
                    "body_preview": str(resp.get("body_preview") or "")[:_MAX_BODY_PREVIEW_CHARS],
                    "duration_ms": int(resp.get("duration_ms") or 0),
                    "error": resp.get("error"),
                }
            ]
            step_canary = step_dict.get("canary_token") or finding.get("canary_token")
            expected_obs = str(
                step_dict.get("expected_observation") or finding.get("expected_observation") or ""
            ).strip()
            if status_code in {401, 403, 404} and not resp.get("error"):
                verdict = "unreproducible_likely_fp"
                ev_summary = f"HTTP {status_code} blocked or missing target endpoint on step {idx}"
                downgrade_reason = None
                saw_unreproducible = True
            elif status_code <= 0 or resp.get("error"):
                verdict = "env_error"
                ev_summary = str(resp.get("error") or f"Transport failure on step {idx}")
                downgrade_reason = None
            else:
                if expected_obs:
                    candidate_summary = f"HTTP {status_code} response returned: {expected_obs}"
                elif extracted_keys and 200 <= status_code < 400:
                    candidate_summary = f"HTTP {status_code} returned dynamic state keys: {', '.join(extracted_keys)}"
                else:
                    candidate_summary = ""
                verdict, downgrade_reason = _br_attr(
                    "validate_live_repro_verdict", validate_live_repro_verdict
                )(
                    "live_reproduced",
                    transcript,
                    candidate_summary,
                    canary_token=str(step_canary) if step_canary else None,
                    vulnerability_type=vuln_type,
                )
                ev_summary = candidate_summary or f"HTTP {status_code} lacked positive proof"
            verified = verdict == "live_reproduced"

        if verified:
            http_steps_verified += 1
        last_role = explicit_role if explicit_role is not None else step_role
        propagated_keys.update(extracted_keys)
        redacted_transcript = [
            redact_transcript_entry(entry, extra_secrets=extra_secrets) for entry in transcript
        ]
        step_results.append(
            {
                "step": idx,
                "finding_id": fid,
                "role": step_role,
                "verified": verified,
                "verdict": verdict,
                "evidence_summary": _redact_text_secrets(ev_summary, extra_secrets),
                "downgrade_reason": _redact_text_secrets(downgrade_reason, extra_secrets)
                if downgrade_reason
                else None,
                "extracted_keys": sorted(extracted_keys),
                "http_transcript": redacted_transcript,
            }
        )
        if not verified and is_required:
            all_required_verified = False
            break

    steps_verified = sum(1 for sr in step_results if sr["verified"])
    required_count = sum(
        1 for s in raw_steps if not isinstance(s, Mapping) or s.get("required", True) is not False
    )
    if all_required_verified and http_steps_verified >= 1 and steps_verified >= required_count:
        result["verification_status"] = "confirmed"
        result["live_verified"] = True
        result["confidence"] = "confirmed"
    elif saw_unreproducible:
        result["verification_status"] = "unreproducible"
        result["live_verified"] = False
        result["confidence"] = "hypothesis"
    else:
        result["verification_status"] = "static_hypothesis"
        result["live_verified"] = False
        result["confidence"] = "hypothesis"

    raw_evidence = {
        "target_origin": getattr(transport, "base_url", None),
        "steps_total": len(raw_steps),
        "steps_verified": steps_verified,
        "propagated_keys": sorted(propagated_keys),
        "step_results": step_results,
        "duration_ms": int((time.monotonic() - started) * 1000),
    }
    result["live_chain_evidence"] = _scrub_chain_evidence(raw_evidence, extra_secrets)
    return result


async def run_single_finding_blind_reproduction(
    finding: CandidateFinding | dict[str, Any] | Any,
    *,
    config: LiveVerificationConfig,
    llm_service: Any,
    task_id: str,
    project_root: Path | None = None,
    output_language: str | None = None,
    resolver: Callable[..., list[Any]] | None = None,
    sessions: Any = None,
    fallback_llm_service: Any = None,
) -> BlindReproResult:
    """High-level entry point managing stack/transport lifecycle for one finding."""
    prev_tier = str(
        _extract_attr(finding, "verification_tier", default=VerificationTier.UNVERIFIED)
    )

    if config.mode == "disabled":
        return BlindReproResult(
            verdict="skipped",
            mode="disabled",
            error="Live verification mode is disabled",
            previous_verification_tier=prev_tier,
            resulting_verification_tier=prev_tier,
        )

    if config.mode == "external_staging":
        if not config.staging_url:
            return BlindReproResult(
                verdict="env_error",
                mode="external_staging",
                error="staging_url is required for external_staging mode",
                previous_verification_tier=prev_tier,
                resulting_verification_tier=prev_tier,
            )
        try:
            transport = _br_attr("ExternalStagingHttpTransport", ExternalStagingHttpTransport)(
                config.staging_url,
                allow_private_staging=config.allow_private_staging,
                resolver=resolver,
            )
        except Exception as exc:
            return BlindReproResult(
                verdict="env_error",
                mode="external_staging",
                error=f"Invalid staging target: {exc}",
                previous_verification_tier=prev_tier,
                resulting_verification_tier=prev_tier,
            )
        async with transport:
            active_sessions = sessions
            if active_sessions is None and config.role_credentials:
                try:
                    from ..live_authz_prober import (
                        LoopBoundStackAdapter,
                        provision_multirole_sessions,
                    )

                    adapter = LoopBoundStackAdapter(transport, asyncio.get_running_loop())
                    active_sessions = await asyncio.to_thread(
                        provision_multirole_sessions,
                        adapter,
                        None,
                        None,
                        seed_accounts=False,
                        role_credentials=config.role_credentials,
                    )
                except Exception as exc:
                    logger.warning(
                        "Role credential session provisioning skipped for external_staging: %s",
                        redact_secrets(str(exc)),
                    )
                    active_sessions = None
            ext_result: BlindReproResult = await _br_attr(
                "run_blind_reproduction_for_finding", run_blind_reproduction_for_finding
            )(
                finding,
                transport=transport,
                llm_service=llm_service,
                config=config,
                project_root=project_root,
                output_language=output_language,
                sessions=active_sessions,
                fallback_llm_service=fallback_llm_service,
            )
            return ext_result

    # managed_stack mode
    if project_root is None or not Path(project_root).is_dir():
        return BlindReproResult(
            verdict="env_error",
            mode="managed_stack",
            error="Project workspace directory is unavailable for managed_stack deployment",
            previous_verification_tier=prev_tier,
            resulting_verification_tier=prev_tier,
        )

    blueprint = await asyncio.to_thread(
        _br_attr("detect_stack_blueprint", detect_stack_blueprint), Path(project_root)
    )
    if blueprint is None:
        return BlindReproResult(
            verdict="env_error",
            mode="managed_stack",
            error="Could not detect a supported runnable application stack blueprint",
            previous_verification_tier=prev_tier,
            resulting_verification_tier=prev_tier,
        )

    stack = _br_attr("ManagedLiveStack", ManagedLiveStack)(
        blueprint,
        Path(project_root),
        task_id=task_id,
        allow_dependency_cache=config.allow_dependency_cache,
    )
    try:
        await stack.start()
        transport_managed = _br_attr("ManagedStackHttpTransport", ManagedStackHttpTransport)(stack)
        active_sessions = sessions
        if active_sessions is None:
            try:
                from ..live_authz_prober import provision_multirole_sessions

                route_matrix: Any = None
                try:
                    from ..route_matrix import extract_route_matrix

                    route_matrix = await asyncio.to_thread(extract_route_matrix, Path(project_root))
                except Exception:
                    route_matrix = None
                active_sessions = await asyncio.to_thread(
                    provision_multirole_sessions,
                    stack,
                    None,
                    route_matrix,
                    project_root=Path(project_root),
                    role_credentials=config.role_credentials,
                )
            except Exception as exc:
                logger.warning(
                    "Multi-role session provisioning skipped during blind repro: %s",
                    redact_secrets(str(exc)),
                )
                active_sessions = None
        managed_result: BlindReproResult = await _br_attr(
            "run_blind_reproduction_for_finding", run_blind_reproduction_for_finding
        )(
            finding,
            transport=transport_managed,
            llm_service=llm_service,
            config=config,
            project_root=Path(project_root),
            runtime_credentials=stack.runtime_credentials,
            runtime_notes=stack.runtime_notes,
            output_language=output_language,
            sessions=active_sessions,
            fallback_llm_service=fallback_llm_service,
        )
        return managed_result
    except Exception as exc:
        return BlindReproResult(
            verdict="env_error",
            mode="managed_stack",
            error=redact_secrets(f"ManagedLiveStack startup/execution failed: {exc}"),
            previous_verification_tier=prev_tier,
            resulting_verification_tier=prev_tier,
        )
    finally:
        cleanup = asyncio.create_task(stack.close())
        try:
            await asyncio.shield(cleanup)
        finally:
            await cleanup


__all__ = [
    "_CHAIN_CURL_DATA_RE",
    "_CHAIN_CURL_HEADER_RE",
    "_CHAIN_CURL_METHOD_RE",
    "_CHAIN_CURL_URL_RE",
    "_CHAIN_HTTP_LINE_RE",
    "_dispatch_chain_http",
    "_extract_json_dot_path",
    "_extract_runtime_state",
    "_merge_chain_state_into_request",
    "_parse_deterministic_step_request",
    "_scrub_chain_evidence",
    "_substitute_chain_state",
    "_update_chain_state",
    "run_composite_chain_live_verification",
    "run_single_finding_blind_reproduction",
]
