"""Offline interactive single-file HTML report generator (v2/v3) facade."""

from __future__ import annotations

import html as html
import json as json
import re as re
from collections import Counter as Counter
from collections.abc import Mapping as Mapping
from collections.abc import Sequence as Sequence
from datetime import UTC as UTC
from datetime import datetime as datetime
from typing import Any as Any

from pygments import lex as lex
from pygments.lexers import DiffLexer as DiffLexer
from pygments.token import Token as Token

from app.services.audit_engine.audit_domain import ISSUE_DOMAINS as ISSUE_DOMAINS
from app.services.audit_engine.audit_domain import (
    classify_finding_domain as classify_finding_domain,
)
from app.services.audit_engine.audit_domain import (
    normalize_audit_domain as normalize_audit_domain,
)
from app.services.audit_engine.audit_domain import (
    normalize_issue_domain as normalize_issue_domain,
)
from app.services.audit_engine.poc_template_synthesizer import (
    extract_curl_and_http as extract_curl_and_http,
)
from app.services.finding_localization_service import (
    apply_translation_overlay as apply_translation_overlay,
)
from app.utils.redaction import redact_secrets as redact_secrets

from .html_report import _hr_attr as _hr_attr
from .html_report.diff_and_charts import _edge_style as _edge_style
from .html_report.diff_and_charts import _render_attack_path_svg as _render_attack_path_svg
from .html_report.diff_and_charts import _render_call_chain_dag as _render_call_chain_dag
from .html_report.diff_and_charts import _render_evidence_chain_dag as _render_evidence_chain_dag
from .html_report.diff_and_charts import _render_redos_sparkline_svg as _render_redos_sparkline_svg
from .html_report.diff_and_charts import highlight_diff_pygments as highlight_diff_pygments
from .html_report.diff_and_charts import render_horizontal_bars_svg as render_horizontal_bars_svg
from .html_report.diff_and_charts import render_score_gauge_svg as render_score_gauge_svg
from .html_report.diff_and_charts import render_severity_domain_svg as render_severity_domain_svg
from .html_report.diff_and_charts import (
    render_shadowlens_emblem_svg as render_shadowlens_emblem_svg,
)
from .html_report.diff_and_charts import render_side_by_side_diff as render_side_by_side_diff
from .html_report.proof_cards import _extract_browser_live_proof as _extract_browser_live_proof
from .html_report.proof_cards import (
    _extract_external_verification as _extract_external_verification,
)
from .html_report.proof_cards import _extract_native_proof as _extract_native_proof
from .html_report.proof_cards import _extract_oast_proof as _extract_oast_proof
from .html_report.proof_cards import _extract_optional_count as _extract_optional_count
from .html_report.proof_cards import _extract_proof_mapping as _extract_proof_mapping
from .html_report.proof_cards import _extract_regression_summary as _extract_regression_summary
from .html_report.proof_cards import _extract_sanitizer_proof as _extract_sanitizer_proof
from .html_report.proof_cards import _extract_symbolic_proof as _extract_symbolic_proof
from .html_report.proof_cards import _normalize_finding_record as _normalize_finding_record
from .html_report.proof_cards import _parse_chain_steps as _parse_chain_steps
from .html_report.proof_cards import _render_finding_card as _render_finding_card
from .html_report.renderer import (
    generate_interactive_html_report as generate_interactive_html_report,
)
from .html_report.styles_and_scripts import _CANONICAL_TIER_FILTERS as _CANONICAL_TIER_FILTERS
from .html_report.styles_and_scripts import _CWE_RE as _CWE_RE
from .html_report.styles_and_scripts import _CWE_TO_OWASP as _CWE_TO_OWASP
from .html_report.styles_and_scripts import _DOMAIN_LABELS_EN as _DOMAIN_LABELS_EN
from .html_report.styles_and_scripts import _DOMAIN_LABELS_ZH as _DOMAIN_LABELS_ZH
from .html_report.styles_and_scripts import _DOMAIN_TITLES as _DOMAIN_TITLES
from .html_report.styles_and_scripts import _EDGE_COLORS as _EDGE_COLORS
from .html_report.styles_and_scripts import _SCORE_HEX as _SCORE_HEX
from .html_report.styles_and_scripts import _SEVERITY_RANK as _SEVERITY_RANK
from .html_report.styles_and_scripts import _UNCATEGORIZED_OWASP as _UNCATEGORIZED_OWASP
from .html_report.styles_and_scripts import _UNIFIED_HUNK_RE as _UNIFIED_HUNK_RE
from .html_report.styles_and_scripts import _VULN_TYPE_TO_CWE as _VULN_TYPE_TO_CWE
from .html_report.styles_and_scripts import CWE_TOP_25_2024 as CWE_TOP_25_2024
from .html_report.styles_and_scripts import HTML_REPORT_CSP as HTML_REPORT_CSP
from .html_report.styles_and_scripts import OWASP_2021_CATEGORIES as OWASP_2021_CATEGORIES
from .html_report.styles_and_scripts import REPORT_CSS as REPORT_CSS
from .html_report.styles_and_scripts import REPORT_JS as REPORT_JS
from .html_report.styles_and_scripts import SEVERITY_ORDER as SEVERITY_ORDER
from .html_report.styles_and_scripts import _build_dual_proof_index as _build_dual_proof_index
from .html_report.styles_and_scripts import (
    _build_patch_verification_index as _build_patch_verification_index,
)
from .html_report.styles_and_scripts import _esc as _esc
from .html_report.styles_and_scripts import (
    _extract_dual_proof_outcome as _extract_dual_proof_outcome,
)
from .html_report.styles_and_scripts import _extract_reachability as _extract_reachability
from .html_report.styles_and_scripts import (
    _extract_verification_status as _extract_verification_status,
)
from .html_report.styles_and_scripts import _i18n as _i18n
from .html_report.styles_and_scripts import _parse_json_list as _parse_json_list
from .html_report.styles_and_scripts import _patch_status_badge_class as _patch_status_badge_class
from .html_report.styles_and_scripts import _register_owasp as _register_owasp
from .html_report.styles_and_scripts import _truncate as _truncate
from .html_report.styles_and_scripts import build_compliance_matrix as build_compliance_matrix
from .html_report.styles_and_scripts import (
    build_domain_severity_matrix as build_domain_severity_matrix,
)
from .html_report.styles_and_scripts import build_remediation_roadmap as build_remediation_roadmap
from .html_report.styles_and_scripts import domain_display_title as domain_display_title
from .html_report.styles_and_scripts import domain_label as domain_label
from .html_report.styles_and_scripts import extract_domain_metrics as extract_domain_metrics
from .html_report.styles_and_scripts import extract_hotspots_data as extract_hotspots_data
from .html_report.styles_and_scripts import extract_issue_domain as extract_issue_domain
from .html_report.styles_and_scripts import extract_patch_status as extract_patch_status
from .html_report.styles_and_scripts import extract_poc_commands as extract_poc_commands
from .html_report.styles_and_scripts import (
    extract_reachable_sca_summary as extract_reachable_sca_summary,
)
from .html_report.styles_and_scripts import extract_score_value as extract_score_value
from .html_report.styles_and_scripts import extract_suppression_info as extract_suppression_info
from .html_report.styles_and_scripts import infer_cwe as infer_cwe
from .html_report.styles_and_scripts import is_english_locale as is_english_locale
from .html_report.styles_and_scripts import map_cwe_to_owasp as map_cwe_to_owasp
from .html_report.styles_and_scripts import norm_severity as norm_severity
from .html_report.styles_and_scripts import normalize_cwe_id as normalize_cwe_id
from .html_report.styles_and_scripts import resolve_finding_priority as resolve_finding_priority
from .html_report.styles_and_scripts import (
    resolve_generated_timestamp as resolve_generated_timestamp,
)
from .html_report.styles_and_scripts import safe_json_for_script as safe_json_for_script
from .html_report.styles_and_scripts import safe_redact as safe_redact

__all__ = [
    "CWE_TOP_25_2024",
    "HTML_REPORT_CSP",
    "OWASP_2021_CATEGORIES",
    "REPORT_CSS",
    "REPORT_JS",
    "SEVERITY_ORDER",
    "_hr_attr",
    "build_compliance_matrix",
    "build_domain_severity_matrix",
    "build_remediation_roadmap",
    "domain_display_title",
    "domain_label",
    "extract_domain_metrics",
    "extract_hotspots_data",
    "extract_issue_domain",
    "extract_patch_status",
    "extract_poc_commands",
    "extract_reachable_sca_summary",
    "extract_score_value",
    "extract_suppression_info",
    "generate_interactive_html_report",
    "highlight_diff_pygments",
    "infer_cwe",
    "is_english_locale",
    "map_cwe_to_owasp",
    "norm_severity",
    "normalize_cwe_id",
    "render_horizontal_bars_svg",
    "render_score_gauge_svg",
    "render_severity_domain_svg",
    "render_shadowlens_emblem_svg",
    "render_side_by_side_diff",
    "resolve_finding_priority",
    "resolve_generated_timestamp",
    "safe_json_for_script",
    "safe_redact",
]
