"""Stats, search, and knowledge-card matching queries for OfflineVulnDbStore."""

from __future__ import annotations

from typing import Any

from . import _store_attr
from .constants import _SEVERITY_RANK
from .normalizer import _canonical_ecosystem


def compute_stats(
    patterns: list[dict[str, Any]],
    cves: list[dict[str, Any]],
    bundles: list[dict[str, Any]],
) -> dict[str, Any]:
    """Return sanitized aggregate DB stats with zero host filesystem paths."""
    languages = sorted(
        {lang for pattern in patterns for lang in pattern.get("languages", []) if lang}
    )
    categories = sorted(
        {pattern.get("category", "") for pattern in patterns if pattern.get("category")}
    )
    ecosystems = sorted({cve.get("ecosystem", "") for cve in cves if cve.get("ecosystem")})
    builtin_patterns = sum(1 for p in patterns if p.get("source") == "builtin")
    pack_patterns = sum(1 for p in patterns if p.get("source") == "pack")
    builtin_cves = sum(1 for c in cves if c.get("source") == "builtin")
    imported_cves = sum(1 for c in cves if c.get("source") == "imported")
    return {
        "total_patterns": len(patterns),
        "builtin_patterns": builtin_patterns,
        "pack_patterns": pack_patterns,
        "total_cves": len(cves),
        "builtin_cves": builtin_cves,
        "imported_cves": imported_cves,
        "languages": languages,
        "ecosystems": ecosystems,
        "categories": categories,
        "bundles": list(bundles),
    }


def search_patterns(
    patterns: list[dict[str, Any]],
    *,
    q: str = "",
    language: str = "",
    cwe: str = "",
    severity: str = "",
    category: str = "",
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    ql = q.strip().lower()
    lang_l = language.strip().lower()
    cwe_l = cwe.strip().lower()
    sev_l = severity.strip().lower()
    cat_l = category.strip().lower()

    matched: list[dict[str, Any]] = []
    for pattern in patterns:
        if lang_l and lang_l not in {item.lower() for item in pattern.get("languages", [])}:
            continue
        if cwe_l and cwe_l not in pattern.get("cwe_id", "").lower():
            continue
        if sev_l and pattern.get("severity", "").lower() != sev_l:
            continue
        if cat_l and pattern.get("category", "").lower() != cat_l:
            continue
        if ql:
            haystack = " ".join(
                [
                    pattern.get("id", ""),
                    pattern.get("title", ""),
                    pattern.get("title_zh", ""),
                    pattern.get("cwe_id", ""),
                    pattern.get("category", ""),
                    pattern.get("remediation", ""),
                    " ".join(pattern.get("frameworks", [])),
                    " ".join(pattern.get("languages", [])),
                ]
            ).lower()
            if ql not in haystack:
                continue
        matched.append(pattern)

    bounded_limit = max(1, min(limit, 500))
    bounded_offset = max(0, offset)
    return {
        "total": len(matched),
        "items": matched[bounded_offset : bounded_offset + bounded_limit],
    }


def search_cves(
    cves: list[dict[str, Any]],
    *,
    q: str = "",
    ecosystem: str = "",
    package: str = "",
    severity: str = "",
    limit: int = 50,
    offset: int = 0,
) -> dict[str, Any]:
    canon_eco = _store_attr("_canonical_ecosystem", _canonical_ecosystem)
    ql = q.strip().lower()
    eco_l = canon_eco(ecosystem).lower() if ecosystem.strip() else ""
    pkg_l = package.strip().lower()
    sev_l = severity.strip().lower()

    matched: list[dict[str, Any]] = []
    for cve in cves:
        if eco_l and cve.get("ecosystem", "").lower() != eco_l:
            continue
        if pkg_l and pkg_l not in cve.get("package", "").lower():
            continue
        if sev_l and cve.get("severity", "").lower() != sev_l:
            continue
        if ql:
            haystack = " ".join(
                [
                    cve.get("id", ""),
                    " ".join(cve.get("aliases", [])),
                    cve.get("package", ""),
                    cve.get("summary", ""),
                    cve.get("remediation", ""),
                    " ".join(cve.get("cwe_ids", [])),
                ]
            ).lower()
            if ql not in haystack:
                continue
        matched.append(cve)

    bounded_limit = max(1, min(limit, 500))
    bounded_offset = max(0, offset)
    return {
        "total": len(matched),
        "items": matched[bounded_offset : bounded_offset + bounded_limit],
    }


def match_knowledge_cards(
    patterns: list[dict[str, Any]],
    *,
    languages: tuple[str, ...] | list[str] = (),
    frameworks: tuple[str, ...] | list[str] = (),
    cwes: tuple[str, ...] | list[str] = (),
    limit: int = 12,
) -> list[dict[str, Any]]:
    """Return compact vulnerability KB cards prioritized for prompts and recon modeling."""
    lang_set = {item.strip().lower() for item in languages if item and item.strip()}
    fw_set = {item.strip().lower() for item in frameworks if item and item.strip()}
    cwe_set = {item.strip().upper() for item in cwes if item and item.strip()}
    if not (lang_set or fw_set or cwe_set):
        return []

    sev_rank = _store_attr("_SEVERITY_RANK", _SEVERITY_RANK)
    scored: list[tuple[tuple[int, int, str], dict[str, Any]]] = []
    for pattern in patterns:
        p_langs = {item.lower() for item in pattern.get("languages", [])}
        p_fws = {item.lower() for item in pattern.get("frameworks", [])}
        p_cwe = pattern.get("cwe_id", "").upper()

        score = 0
        if cwe_set and p_cwe in cwe_set:
            score += 6
        if fw_set and (p_fws & fw_set):
            score += 3 * len(p_fws & fw_set)
        if lang_set and (p_langs & lang_set):
            score += 2
        if (lang_set or fw_set or cwe_set) and score == 0:
            continue

        card = {
            "id": pattern["id"],
            "title": pattern["title"],
            "title_zh": pattern.get("title_zh", ""),
            "cwe_id": pattern["cwe_id"],
            "severity": pattern["severity"],
            "category": pattern.get("category", ""),
            "languages": list(pattern.get("languages", [])),
            "frameworks": list(pattern.get("frameworks", [])),
            "sinks": list(pattern.get("sinks", []))[:4],
            "bypass_techniques": list(pattern.get("bypass_techniques", []))[:3],
            "effective_defenses": list(pattern.get("effective_defenses", []))[:3],
            "remediation": pattern.get("remediation", ""),
        }
        scored.append(((score, sev_rank.get(pattern["severity"], 0), pattern["id"]), card))

    scored.sort(key=lambda item: (-item[0][0], -item[0][1], item[0][2]))
    return [card for _, card in scored[: max(1, limit)]]
