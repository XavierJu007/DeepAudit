"""Deterministic static verification template synthesis and artifact provenance helpers.

Produces grounded verification request templates (curl + raw HTTP/1.1 Burp Repeater blocks)
for findings with an evidenced HTTP endpoint, or code-level verification steps for non-HTTP
findings, while never fabricating execution output, routes, or credentials.

Implementation lives in ``poc_template_pkg/``; this module is a thin backward-compatible
facade re-exporting the public API and internal helpers alongside the main synthesizer.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .agents.prompts import is_chinese_output as is_chinese_output
from .auth_poc_harness import (
    build_authenticated_poc_steps as build_authenticated_poc_steps,
)
from .auth_poc_harness import (
    detect_auth_bootstrap as detect_auth_bootstrap,
)
from .blackboard.models import CandidateFinding
from .poc_template_pkg.artifact_parser import (
    build_verification_artifact as build_verification_artifact,
)
from .poc_template_pkg.artifact_parser import (
    classify_poc_format as classify_poc_format,
)
from .poc_template_pkg.artifact_parser import (
    extract_curl_and_http as extract_curl_and_http,
)
from .poc_template_pkg.common import (
    _CURL_START_RE as _CURL_START_RE,
)
from .poc_template_pkg.common import (
    _EXPLICIT_HTTP_VERB_PATH_RE as _EXPLICIT_HTTP_VERB_PATH_RE,
)
from .poc_template_pkg.common import (
    _FS_PATH_PREFIXES as _FS_PATH_PREFIXES,
)
from .poc_template_pkg.common import (
    _GO_ROUTE_RE as _GO_ROUTE_RE,
)
from .poc_template_pkg.common import (
    _HTTP_REQUEST_LINE_RE as _HTTP_REQUEST_LINE_RE,
)
from .poc_template_pkg.common import (
    _JAXRS_METHOD_RE as _JAXRS_METHOD_RE,
)
from .poc_template_pkg.common import (
    _JAXRS_PATH_RE as _JAXRS_PATH_RE,
)
from .poc_template_pkg.common import (
    _JS_ROUTE_RE as _JS_ROUTE_RE,
)
from .poc_template_pkg.common import (
    _JSON_BODY_HINT_RE as _JSON_BODY_HINT_RE,
)
from .poc_template_pkg.common import (
    _NEST_CTRL_RE as _NEST_CTRL_RE,
)
from .poc_template_pkg.common import (
    _NEST_METHOD_RE as _NEST_METHOD_RE,
)
from .poc_template_pkg.common import (
    _NON_HTTP_LIFECYCLE_RE as _NON_HTTP_LIFECYCLE_RE,
)
from .poc_template_pkg.common import (
    _PARAM_PATTERNS as _PARAM_PATTERNS,
)
from .poc_template_pkg.common import (
    _PATH_PARAM_RE as _PATH_PARAM_RE,
)
from .poc_template_pkg.common import (
    _PHP_LARAVEL_RE as _PHP_LARAVEL_RE,
)
from .poc_template_pkg.common import (
    _PHP_SYMFONY_RE as _PHP_SYMFONY_RE,
)
from .poc_template_pkg.common import (
    _PY_DECORATOR_RE as _PY_DECORATOR_RE,
)
from .poc_template_pkg.common import (
    _PY_ROUTE_RE as _PY_ROUTE_RE,
)
from .poc_template_pkg.common import (
    _QUOTED_PATH_RE as _QUOTED_PATH_RE,
)
from .poc_template_pkg.common import (
    _RUBY_ROUTE_RE as _RUBY_ROUTE_RE,
)
from .poc_template_pkg.common import (
    _SCRIPT_INDICATOR_RE as _SCRIPT_INDICATOR_RE,
)
from .poc_template_pkg.common import (
    _SPRING_METHOD_ANN_RE as _SPRING_METHOD_ANN_RE,
)
from .poc_template_pkg.common import (
    _SPRING_METHOD_MAP as _SPRING_METHOD_MAP,
)
from .poc_template_pkg.common import (
    _SPRING_REQ_MAP_RE as _SPRING_REQ_MAP_RE,
)
from .poc_template_pkg.common import (
    _SPRING_REQ_METHOD_RE as _SPRING_REQ_METHOD_RE,
)
from .poc_template_pkg.common import (
    _WEB_SERVLET_RE as _WEB_SERVLET_RE,
)
from .poc_template_pkg.common import (
    _collect_evidence_refs as _collect_evidence_refs,
)
from .poc_template_pkg.common import (
    _extract_spring_path as _extract_spring_path,
)
from .poc_template_pkg.common import (
    _GroundedEndpoint as _GroundedEndpoint,
)
from .poc_template_pkg.common import (
    _is_non_http_lifecycle_finding as _is_non_http_lifecycle_finding,
)
from .poc_template_pkg.common import (
    _join_route_paths as _join_route_paths,
)
from .poc_template_pkg.common import (
    _looks_like_fs_path as _looks_like_fs_path,
)
from .poc_template_pkg.common import (
    _norm_path as _norm_path,
)
from .poc_template_pkg.common import (
    _symbol_matches as _symbol_matches,
)
from .poc_template_pkg.endpoint_extractor import (
    _extract_endpoint_from_evidence as _extract_endpoint_from_evidence,
)
from .poc_template_pkg.endpoint_extractor import (
    _extract_params_and_body_hint as _extract_params_and_body_hint,
)
from .poc_template_pkg.endpoint_extractor import (
    _match_route_matrix as _match_route_matrix,
)
from .poc_template_pkg.endpoint_extractor import (
    _normalize_route_matrix_item as _normalize_route_matrix_item,
)
from .poc_template_pkg.template_renderer import (
    _build_reproduction_steps as _build_reproduction_steps,
)
from .poc_template_pkg.template_renderer import (
    _expected_observation_for_finding as _expected_observation_for_finding,
)
from .poc_template_pkg.template_renderer import (
    _prepare_request_parts as _prepare_request_parts,
)
from .poc_template_pkg.template_renderer import (
    _render_http_template as _render_http_template,
)


def synthesize_static_verification_template(
    finding: CandidateFinding,
    *,
    route_matrix: list[dict[str, Any]] | None = None,
    output_language: str | None = None,
    project_root: Path | None = None,
    recon_model: dict[str, Any] | None = None,
    auth_bootstrap: dict[str, Any] | None = None,
) -> tuple[str | None, list[str], str | None, dict[str, Any]]:
    """Deterministically synthesize a grounded static verification template when missing.

    Returns ``(poc_script, reproduction_steps, expected_observation, verification_artifact)``.
    Never fabricates dynamic execution output, routes, or credentials.
    """
    if finding.critic_verdict == "rejected_fp":
        artifact = build_verification_artifact(finding, not_executed=True, sandbox_provenance=None)
        return None, [], None, artifact

    zh = is_chinese_output(output_language)
    existing_poc = (finding.poc_script or "").strip() or None
    existing_steps = [s.strip() for s in (finding.reproduction_steps or []) if s and s.strip()]
    existing_obs = (finding.expected_observation or "").strip() or None

    params, prefer_json = _extract_params_and_body_hint(finding)
    endpoint: _GroundedEndpoint | None = None
    if not _is_non_http_lifecycle_finding(finding):
        endpoint = _match_route_matrix(finding, route_matrix, params, prefer_json)
        if endpoint is None:
            endpoint = _extract_endpoint_from_evidence(finding, params, prefer_json)

    effective_auth: dict[str, Any] | None = None
    if endpoint is not None:
        if isinstance(auth_bootstrap, dict):
            effective_auth = auth_bootstrap if auth_bootstrap.get("requires_auth") is True else None
        else:
            detected = detect_auth_bootstrap(
                project_root,
                recon_model=recon_model,
                finding=finding,
                route_entry=endpoint.route_entry,
            )
            if isinstance(detected, dict) and detected.get("requires_auth") is True:
                effective_auth = detected

    poc_script = existing_poc
    auth_steps: list[str] | None = None
    if poc_script is None and endpoint is not None:
        poc_script, auth_steps = _render_http_template(
            endpoint,
            auth_bootstrap=effective_auth,
            zh=zh,
        )

    reproduction_steps = existing_steps or _build_reproduction_steps(
        finding, endpoint, zh=zh, auth_steps=auth_steps
    )
    expected_observation = existing_obs or _expected_observation_for_finding(
        finding, has_http=bool(endpoint or poc_script), zh=zh
    )

    preview = finding.model_copy(
        update={
            "poc_script": poc_script,
            "reproduction_steps": reproduction_steps,
            "expected_observation": expected_observation,
        }
    )
    artifact = build_verification_artifact(
        preview,
        not_executed=True,
        sandbox_provenance=None,
        auth_bootstrap=effective_auth,
    )
    return poc_script, reproduction_steps, expected_observation, artifact


__all__ = [
    "build_verification_artifact",
    "classify_poc_format",
    "extract_curl_and_http",
    "synthesize_static_verification_template",
]
