"""CSP, OWASP Top 10 (2021), MITRE CWE Top 25 (2024), severity, and display constants."""

from __future__ import annotations

import re
from collections.abc import Sequence

from . import _resolve_asset_attr

HTML_REPORT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "img-src data:; font-src data:;"
)

_CANONICAL_TIER_FILTERS: tuple[str, ...] = (
    "tier_a_live_verified",
    "nornelle_verified",
    "browser_live_proof",
    "patch_verified",
    "unverified",
)
_UNIFIED_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")

# Official OWASP Top 10 (2021) category names
OWASP_2021_CATEGORIES: dict[str, str] = {
    "A01:2021": "Broken Access Control",
    "A02:2021": "Cryptographic Failures",
    "A03:2021": "Injection",
    "A04:2021": "Insecure Design",
    "A05:2021": "Security Misconfiguration",
    "A06:2021": "Vulnerable and Outdated Components",
    "A07:2021": "Identification and Authentication Failures",
    "A08:2021": "Software and Data Integrity Failures",
    "A09:2021": "Security Logging and Monitoring Failures",
    "A10:2021": "Server-Side Request Forgery",
}

_UNCATEGORIZED_OWASP = ("A00:2021", "Uncategorized")

_CWE_TO_OWASP: dict[str, tuple[str, str]] = {}


def _register_owasp(category_id: str, cwe_numbers: Sequence[int]) -> None:
    owasp_categories = _resolve_asset_attr("OWASP_2021_CATEGORIES", OWASP_2021_CATEGORIES)
    cwe_to_owasp = _resolve_asset_attr("_CWE_TO_OWASP", _CWE_TO_OWASP)
    entry = (category_id, owasp_categories[category_id])
    for num in cwe_numbers:
        cwe_to_owasp[f"CWE-{num}"] = entry


_register_owasp(
    "A01:2021",
    (
        22,
        23,
        35,
        36,
        59,
        73,
        200,
        201,
        219,
        264,
        275,
        276,
        284,
        285,
        352,
        359,
        377,
        402,
        425,
        441,
        497,
        538,
        540,
        548,
        552,
        566,
        601,
        639,
        651,
        668,
        706,
        732,
        862,
        863,
        913,
        922,
        1275,
    ),
)
_register_owasp(
    "A02:2021",
    (
        261,
        296,
        310,
        311,
        312,
        319,
        321,
        322,
        323,
        324,
        325,
        326,
        327,
        328,
        329,
        330,
        331,
        335,
        336,
        337,
        338,
        340,
        523,
        720,
        757,
        759,
        760,
        780,
        818,
        916,
    ),
)
_register_owasp(
    "A03:2021",
    (
        20,
        74,
        75,
        77,
        78,
        79,
        80,
        83,
        87,
        88,
        89,
        90,
        91,
        93,
        94,
        95,
        96,
        97,
        98,
        99,
        100,
        113,
        116,
        134,
        138,
        184,
        470,
        471,
        564,
        610,
        617,
        643,
        644,
        652,
        917,
        1236,
        1321,
        1336,
    ),
)
_register_owasp(
    "A04:2021",
    (
        119,
        120,
        125,
        183,
        190,
        209,
        213,
        235,
        256,
        257,
        266,
        269,
        313,
        316,
        362,
        367,
        400,
        416,
        419,
        434,
        444,
        451,
        472,
        476,
        501,
        522,
        525,
        539,
        579,
        598,
        602,
        642,
        646,
        650,
        653,
        656,
        657,
        770,
        787,
        789,
        799,
        807,
        840,
        841,
        927,
        1021,
        1173,
        1333,
    ),
)
_register_owasp(
    "A05:2021",
    (
        2,
        11,
        13,
        15,
        16,
        260,
        315,
        520,
        526,
        537,
        541,
        547,
        611,
        614,
        756,
        776,
        942,
        1004,
        1032,
        1174,
        1188,
    ),
)
_register_owasp("A06:2021", (937, 1035, 1104))
_register_owasp(
    "A07:2021",
    (
        255,
        259,
        287,
        288,
        290,
        294,
        295,
        297,
        300,
        302,
        304,
        306,
        307,
        346,
        384,
        521,
        613,
        620,
        640,
        798,
        940,
        1216,
    ),
)
_register_owasp("A08:2021", (345, 347, 353, 426, 427, 494, 502, 565, 784, 829, 830, 915))
_register_owasp("A09:2021", (117, 223, 532, 778))
_register_owasp("A10:2021", (918,))

# Official MITRE CWE Top 25 Most Dangerous Software Weaknesses (2024)
CWE_TOP_25_2024: dict[str, tuple[int, str]] = {
    "CWE-79": (1, "Cross-site Scripting (XSS)"),
    "CWE-787": (2, "Out-of-bounds Write"),
    "CWE-89": (3, "SQL Injection"),
    "CWE-352": (4, "Cross-Site Request Forgery (CSRF)"),
    "CWE-22": (5, "Path Traversal"),
    "CWE-125": (6, "Out-of-bounds Read"),
    "CWE-78": (7, "OS Command Injection"),
    "CWE-416": (8, "Use After Free"),
    "CWE-862": (9, "Missing Authorization"),
    "CWE-434": (10, "Unrestricted Upload of File with Dangerous Type"),
    "CWE-94": (11, "Code Injection"),
    "CWE-20": (12, "Improper Input Validation"),
    "CWE-77": (13, "Command Injection"),
    "CWE-287": (14, "Improper Authentication"),
    "CWE-269": (15, "Improper Privilege Management"),
    "CWE-502": (16, "Deserialization of Untrusted Data"),
    "CWE-200": (17, "Exposure of Sensitive Information"),
    "CWE-863": (18, "Incorrect Authorization"),
    "CWE-918": (19, "Server-Side Request Forgery (SSRF)"),
    "CWE-119": (20, "Improper Restriction of Operations within Memory Buffer"),
    "CWE-476": (21, "NULL Pointer Dereference"),
    "CWE-798": (22, "Use of Hard-coded Credentials"),
    "CWE-190": (23, "Integer Overflow or Wraparound"),
    "CWE-400": (24, "Uncontrolled Resource Consumption"),
    "CWE-306": (25, "Missing Authentication for Critical Function"),
}

_CWE_RE = re.compile(r"(?:cwe[-\s]*)?0*(\d+)", re.IGNORECASE)

_VULN_TYPE_TO_CWE: tuple[tuple[str, str], ...] = (
    ("sql_injection", "CWE-89"),
    ("sqli", "CWE-89"),
    ("command_injection", "CWE-78"),
    ("cmd_injection", "CWE-78"),
    ("os_command", "CWE-78"),
    ("rce", "CWE-94"),
    ("code_injection", "CWE-94"),
    ("xss", "CWE-79"),
    ("cross_site_scripting", "CWE-79"),
    ("path_traversal", "CWE-22"),
    ("lfi", "CWE-22"),
    ("directory_traversal", "CWE-22"),
    ("ssrf", "CWE-918"),
    ("csrf", "CWE-352"),
    ("xxe", "CWE-611"),
    ("deserial", "CWE-502"),
    ("pickle", "CWE-502"),
    ("upload", "CWE-434"),
    ("idor", "CWE-639"),
    ("broken_access", "CWE-862"),
    ("missing_authz", "CWE-862"),
    ("missing_auth", "CWE-306"),
    ("auth_bypass", "CWE-287"),
    ("hardcoded", "CWE-798"),
    ("secret", "CWE-798"),
    ("credential", "CWE-798"),
    ("prototype_pollution", "CWE-1321"),
    ("mass_assignment", "CWE-915"),
    ("open_redirect", "CWE-601"),
    ("race_condition", "CWE-362"),
    ("cors", "CWE-942"),
    ("jwt", "CWE-347"),
    ("crypto", "CWE-327"),
    ("weak_hash", "CWE-328"),
    ("md5", "CWE-328"),
    ("sha1", "CWE-328"),
    ("buffer_overflow", "CWE-120"),
    ("use_after_free", "CWE-416"),
    ("null_pointer", "CWE-476"),
    ("integer_overflow", "CWE-190"),
)

_VULN_TYPE_PREFIX_TOKENS: frozenset[str] = frozenset({"deserial", "crypto"})
_VULN_TYPE_PLURAL_TOKENS: frozenset[str] = frozenset({"secret", "credential"})

SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK = {sev: idx for idx, sev in enumerate(SEVERITY_ORDER)}

_EDGE_COLORS: dict[str, tuple[str, bool]] = {
    "entrypoint": ("#c2410c", False),
    "source": ("#c2410c", False),
    "direct": ("#78716c", False),
    "propagator": ("#78716c", False),
    "polymorphic_impl": ("#7c3aed", False),
    "polymorphic": ("#7c3aed", False),
    "di_binding": ("#0284c7", False),
    "di": ("#0284c7", False),
    "middleware": ("#b45309", False),
    "event_topic": ("#047857", False),
    "async_task": ("#047857", False),
    "async": ("#047857", False),
    "callback": ("#047857", False),
    "sanitizer_bypass": ("#d97706", False),
    "ambiguous_candidate": ("#64748b", True),
    "sink": ("#be123c", False),
}

_DOMAIN_TITLES: dict[str, dict[str, tuple[str, str]]] = {
    "html": {
        "security": ("ShadowLens 安全审计报告", "ShadowLens Security Audit Report"),
        "quality": ("ShadowLens 代码质量审计报告", "ShadowLens Code Quality Audit Report"),
        "performance": ("ShadowLens 性能审计报告", "ShadowLens Performance Audit Report"),
        "all": ("ShadowLens 全维度代码审计报告", "ShadowLens Full-Spectrum Audit Report"),
    },
    "pdf": {
        "security": ("Agent 白盒安全审计报告", "Agent White-Box Security Audit Report"),
        "quality": ("Agent 代码质量审计报告", "Agent Code Quality Audit Report"),
        "performance": ("Agent 性能瓶颈审计报告", "Agent Performance Audit Report"),
        "all": ("Agent 全维度代码审计报告", "Agent Full-Spectrum Audit Report"),
    },
    "slides": {
        "security": ("安全审计高层简报", "Security Audit Executive Brief"),
        "quality": ("代码质量高层简报", "Code Quality Executive Brief"),
        "performance": ("性能审计高层简报", "Performance Audit Executive Brief"),
        "all": ("全维度代码审计高层简报", "Full-Spectrum Audit Executive Brief"),
    },
}

_DOMAIN_LABELS_EN = {"security": "Security", "quality": "Quality", "performance": "Performance"}
_DOMAIN_LABELS_ZH = {"security": "安全", "quality": "质量", "performance": "性能"}

_SCORE_HEX = {
    "good": "#15803d",
    "fair": "#a16207",
    "warn": "#c2410c",
    "bad": "#b42318",
    "empty": "#a8a29e",
}
