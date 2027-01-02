"""Constants, OWASP/CWE mappings, locale/i18n helpers, CSS/JS assets, and core escaping.

Implementation lives in ``assets_pkg/``; this module is a thin backward-compatible
facade re-exporting public and internal symbols.
"""

from __future__ import annotations

import html as html
import json as json
import re as re
from collections import defaultdict as defaultdict
from collections.abc import Callable as Callable
from collections.abc import Mapping as Mapping
from collections.abc import Sequence as Sequence
from datetime import UTC as UTC
from datetime import datetime as datetime
from functools import lru_cache as lru_cache
from typing import Any as Any
from typing import TypedDict as TypedDict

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
from app.utils.redaction import redact_secrets as redact_secrets

from . import _hr_attr as _hr_attr
from .assets_pkg import _resolve_asset_attr as _resolve_asset_attr
from .assets_pkg import _ss_attr as _ss_attr
from .assets_pkg.constants import (
    _CANONICAL_TIER_FILTERS as _CANONICAL_TIER_FILTERS,
)
from .assets_pkg.constants import _CWE_RE as _CWE_RE
from .assets_pkg.constants import _CWE_TO_OWASP as _CWE_TO_OWASP
from .assets_pkg.constants import _DOMAIN_LABELS_EN as _DOMAIN_LABELS_EN
from .assets_pkg.constants import _DOMAIN_LABELS_ZH as _DOMAIN_LABELS_ZH
from .assets_pkg.constants import _DOMAIN_TITLES as _DOMAIN_TITLES
from .assets_pkg.constants import _EDGE_COLORS as _EDGE_COLORS
from .assets_pkg.constants import _SCORE_HEX as _SCORE_HEX
from .assets_pkg.constants import _SEVERITY_RANK as _SEVERITY_RANK
from .assets_pkg.constants import _UNCATEGORIZED_OWASP as _UNCATEGORIZED_OWASP
from .assets_pkg.constants import _UNIFIED_HUNK_RE as _UNIFIED_HUNK_RE
from .assets_pkg.constants import (
    _VULN_TYPE_PLURAL_TOKENS as _VULN_TYPE_PLURAL_TOKENS,
)
from .assets_pkg.constants import (
    _VULN_TYPE_PREFIX_TOKENS as _VULN_TYPE_PREFIX_TOKENS,
)
from .assets_pkg.constants import _VULN_TYPE_TO_CWE as _VULN_TYPE_TO_CWE
from .assets_pkg.constants import CWE_TOP_25_2024 as CWE_TOP_25_2024
from .assets_pkg.constants import HTML_REPORT_CSP as HTML_REPORT_CSP
from .assets_pkg.constants import OWASP_2021_CATEGORIES as OWASP_2021_CATEGORIES
from .assets_pkg.constants import SEVERITY_ORDER as SEVERITY_ORDER
from .assets_pkg.constants import _register_owasp as _register_owasp
from .assets_pkg.css_assets import REPORT_CSS as REPORT_CSS
from .assets_pkg.cwe_and_domains import (
    _extract_reachability as _extract_reachability,
)
from .assets_pkg.cwe_and_domains import (
    _extract_verification_status as _extract_verification_status,
)
from .assets_pkg.cwe_and_domains import _vuln_token_pattern as _vuln_token_pattern
from .assets_pkg.cwe_and_domains import (
    build_domain_severity_matrix as build_domain_severity_matrix,
)
from .assets_pkg.cwe_and_domains import (
    build_remediation_roadmap as build_remediation_roadmap,
)
from .assets_pkg.cwe_and_domains import (
    extract_domain_metrics as extract_domain_metrics,
)
from .assets_pkg.cwe_and_domains import (
    extract_issue_domain as extract_issue_domain,
)
from .assets_pkg.cwe_and_domains import (
    extract_score_value as extract_score_value,
)
from .assets_pkg.cwe_and_domains import (
    extract_suppression_info as extract_suppression_info,
)
from .assets_pkg.cwe_and_domains import infer_cwe as infer_cwe
from .assets_pkg.cwe_and_domains import map_cwe_to_owasp as map_cwe_to_owasp
from .assets_pkg.cwe_and_domains import norm_severity as norm_severity
from .assets_pkg.cwe_and_domains import normalize_cwe_id as normalize_cwe_id
from .assets_pkg.cwe_and_domains import (
    resolve_finding_priority as resolve_finding_priority,
)
from .assets_pkg.cwe_and_domains import (
    resolve_generated_timestamp as resolve_generated_timestamp,
)
from .assets_pkg.escaping_and_i18n import _esc as _esc
from .assets_pkg.escaping_and_i18n import _i18n as _i18n
from .assets_pkg.escaping_and_i18n import _parse_json_list as _parse_json_list
from .assets_pkg.escaping_and_i18n import _truncate as _truncate
from .assets_pkg.escaping_and_i18n import (
    domain_display_title as domain_display_title,
)
from .assets_pkg.escaping_and_i18n import domain_label as domain_label
from .assets_pkg.escaping_and_i18n import is_english_locale as is_english_locale
from .assets_pkg.escaping_and_i18n import (
    safe_json_for_script as safe_json_for_script,
)
from .assets_pkg.escaping_and_i18n import safe_redact as safe_redact
from .assets_pkg.extractors_and_compliance import (
    _build_dual_proof_index as _build_dual_proof_index,
)
from .assets_pkg.extractors_and_compliance import (
    _build_patch_verification_index as _build_patch_verification_index,
)
from .assets_pkg.extractors_and_compliance import _CweTop25Hit as _CweTop25Hit
from .assets_pkg.extractors_and_compliance import (
    _extract_dual_proof_outcome as _extract_dual_proof_outcome,
)
from .assets_pkg.extractors_and_compliance import (
    _patch_status_badge_class as _patch_status_badge_class,
)
from .assets_pkg.extractors_and_compliance import (
    build_compliance_matrix as build_compliance_matrix,
)
from .assets_pkg.extractors_and_compliance import (
    extract_hotspots_data as extract_hotspots_data,
)
from .assets_pkg.extractors_and_compliance import (
    extract_patch_status as extract_patch_status,
)
from .assets_pkg.extractors_and_compliance import (
    extract_poc_commands as extract_poc_commands,
)
from .assets_pkg.extractors_and_compliance import (
    extract_reachable_sca_summary as extract_reachable_sca_summary,
)
from .assets_pkg.js_assets import REPORT_JS as REPORT_JS
