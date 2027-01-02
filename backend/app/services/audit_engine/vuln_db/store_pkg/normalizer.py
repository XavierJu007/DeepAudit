"""Advisory and code-pattern normalization helpers for the offline vulnerability DB."""

from __future__ import annotations

import re
from typing import Any

from pydantic import ValidationError

from ..schemas import (
    AffectedRange,
    CodePatternRecord,
    CveAdvisoryRecord,
    RecordSource,
    SeverityLevel,
)
from . import _store_attr
from .constants import _ECOSYSTEM_CANONICAL, _SEVERITY_MAP, logger


def _canonical_ecosystem(raw: str) -> str:
    cleaned = raw.strip()
    eco_map: dict[str, str] = _store_attr("_ECOSYSTEM_CANONICAL", _ECOSYSTEM_CANONICAL)
    return eco_map.get(cleaned.lower(), cleaned)


def _normalize_severity(raw: Any) -> SeverityLevel:
    if isinstance(raw, str):
        sev_map: dict[str, SeverityLevel] = _store_attr("_SEVERITY_MAP", _SEVERITY_MAP)
        mapped = sev_map.get(raw.strip().lower())
        if mapped is not None:
            return mapped
    return "medium"


def _extract_cvss(raw: dict[str, Any]) -> float | None:
    candidate = raw.get("cvss")
    if isinstance(candidate, (int, float)) and not isinstance(candidate, bool):
        val = float(candidate)
        if 0.0 <= val <= 10.0:
            return round(val, 1)
    return None


def _extract_cwe_ids(raw: dict[str, Any]) -> list[str]:
    found: list[str] = []
    sources: list[Any] = [raw.get("cwe_ids")]
    db_specific = raw.get("database_specific")
    if isinstance(db_specific, dict):
        sources.append(db_specific.get("cwe_ids"))
    for src in sources:
        if isinstance(src, list):
            for item in src:
                text = str(item).strip()
                if text and text not in found:
                    found.append(text)
        elif isinstance(src, str) and src.strip():
            text = src.strip()
            if text not in found:
                found.append(text)
    return found


def _parse_osv_ranges(raw_ranges: Any) -> tuple[list[AffectedRange], str]:
    ranges: list[AffectedRange] = []
    fixed_version = ""
    if not isinstance(raw_ranges, list):
        return ranges, fixed_version
    for item in raw_ranges:
        if not isinstance(item, dict):
            continue
        if "events" in item and isinstance(item["events"], list):
            introduced = "0"
            has_open_intro = False
            for event in item["events"]:
                if not isinstance(event, dict):
                    continue
                if "introduced" in event and event["introduced"] is not None:
                    introduced = str(event["introduced"]).strip() or "0"
                    has_open_intro = True
                elif "fixed" in event and event["fixed"] is not None:
                    fixed = str(event["fixed"]).strip()
                    if fixed:
                        ranges.append(AffectedRange(introduced=introduced, fixed=fixed))
                        if not fixed_version:
                            fixed_version = fixed
                    has_open_intro = False
                elif "last_affected" in event and event["last_affected"] is not None:
                    last_aff = str(event["last_affected"]).strip()
                    if last_aff:
                        ranges.append(AffectedRange(introduced=introduced, last_affected=last_aff))
                    has_open_intro = False
            if has_open_intro:
                ranges.append(AffectedRange(introduced=introduced))
        elif "introduced" in item or "fixed" in item or "last_affected" in item:
            introduced = str(item.get("introduced") or "0").strip() or "0"
            fixed_opt = str(item["fixed"]).strip() if item.get("fixed") else None
            last_aff_opt = str(item["last_affected"]).strip() if item.get("last_affected") else None
            ranges.append(
                AffectedRange(introduced=introduced, fixed=fixed_opt, last_affected=last_aff_opt)
            )
            if fixed_opt and not fixed_version:
                fixed_version = fixed_opt
    return ranges, fixed_version


def normalize_advisory_entry(
    raw: Any,
    *,
    source: RecordSource,
) -> tuple[list[dict[str, Any]], int]:
    """Normalize either a ShadowLens seed record or a native OSV JSON advisory."""
    if not isinstance(raw, dict):
        return [], 1
    vuln_id = str(raw.get("id") or "").strip()
    if not vuln_id:
        return [], 1

    norm_sev = _store_attr("_normalize_severity", _normalize_severity)
    extract_cvss = _store_attr("_extract_cvss", _extract_cvss)
    extract_cwes = _store_attr("_extract_cwe_ids", _extract_cwe_ids)
    canon_eco = _store_attr("_canonical_ecosystem", _canonical_ecosystem)
    parse_ranges = _store_attr("_parse_osv_ranges", _parse_osv_ranges)

    aliases = [str(a).strip() for a in (raw.get("aliases") or []) if str(a).strip()]
    raw_db_specific = raw.get("database_specific")
    db_specific: dict[str, Any] = raw_db_specific if isinstance(raw_db_specific, dict) else {}
    severity = norm_sev(
        raw.get("severity") if isinstance(raw.get("severity"), str) else db_specific.get("severity")
    )
    cvss = extract_cvss(raw)
    cwe_ids = extract_cwes(raw)
    summary = str(raw.get("summary") or raw.get("details") or "").strip()[:1000]
    remediation = str(raw.get("remediation") or "").strip()[:1000]

    # Simplified ShadowLens record format
    if raw.get("ecosystem") and raw.get("package"):
        ecosystem = canon_eco(str(raw["ecosystem"]))
        package = str(raw["package"]).strip()
        ranges, inferred_fixed = parse_ranges(raw.get("affected_ranges"))
        fixed_version = str(raw.get("fixed_version") or inferred_fixed or "").strip()
        if not ranges and fixed_version:
            ranges = [AffectedRange(introduced="0", fixed=fixed_version)]
        try:
            record = CveAdvisoryRecord(
                id=vuln_id,
                aliases=aliases,
                ecosystem=ecosystem,
                package=package,
                affected_ranges=ranges,
                fixed_version=fixed_version,
                severity=severity,
                cvss=cvss,
                cwe_ids=cwe_ids,
                summary=summary,
                remediation=remediation
                or (f"Upgrade {package} to {fixed_version} or later." if fixed_version else ""),
                source=source,
            )
        except ValidationError:
            return [], 1
        return [record.model_dump()], 0

    # Native OSV JSON format with affected[]
    affected = raw.get("affected")
    if not isinstance(affected, list) or not affected:
        return [], 1

    results: list[dict[str, Any]] = []
    skipped = 0
    for aff in affected:
        if not isinstance(aff, dict):
            skipped += 1
            continue
        pkg = aff.get("package")
        if not isinstance(pkg, dict):
            skipped += 1
            continue
        eco_raw = str(pkg.get("ecosystem") or "").strip()
        pkg_name = str(pkg.get("name") or "").strip()
        if not eco_raw or not pkg_name:
            skipped += 1
            continue
        eco = canon_eco(eco_raw)
        ranges, inferred_fixed = parse_ranges(aff.get("ranges"))
        eco_specific = aff.get("ecosystem_specific")
        aff_severity = severity
        if isinstance(eco_specific, dict) and eco_specific.get("severity"):
            aff_severity = norm_sev(eco_specific["severity"])
        fixed_version = inferred_fixed
        if not ranges and isinstance(aff.get("versions"), list) and aff["versions"]:
            # Represent explicit version list entries safely as closed single-point ranges
            for ver in aff["versions"][:50]:
                ver_s = str(ver).strip()
                if ver_s:
                    ranges.append(AffectedRange(introduced=ver_s, last_affected=ver_s))
        try:
            record = CveAdvisoryRecord(
                id=vuln_id,
                aliases=aliases,
                ecosystem=eco,
                package=pkg_name,
                affected_ranges=ranges,
                fixed_version=fixed_version,
                severity=aff_severity,
                cvss=cvss,
                cwe_ids=cwe_ids,
                summary=summary,
                remediation=remediation
                or (f"Upgrade {pkg_name} to {fixed_version} or later." if fixed_version else ""),
                source=source,
            )
        except ValidationError:
            skipped += 1
            continue
        results.append(record.model_dump())

    return results, skipped


def _extract_raw_advisories_from_json(doc: Any) -> list[Any]:
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict):
        for key in ("advisories", "vulns", "items"):
            candidate = doc.get(key)
            if isinstance(candidate, list):
                return candidate
        if doc.get("id"):
            return [doc]
    raise ValueError("Unsupported JSON advisory structure")


def _load_pattern_list(raw_items: list[Any], *, source: RecordSource) -> list[dict[str, Any]]:
    loaded: list[dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        candidate = {**item, "source": source}
        try:
            record = CodePatternRecord.model_validate(candidate)
        except ValidationError as exc:
            logger.warning("Skipping invalid %s vuln_db pattern: %s", source, exc.error_count())
            continue
        valid_sinks: list[str] = []
        for sink in record.sinks:
            try:
                re.compile(sink)
                valid_sinks.append(sink)
            except re.error:
                logger.warning("Skipping invalid regex in pattern %s", record.id)
        if not valid_sinks and record.sinks:
            continue
        dumped = record.model_dump()
        dumped["sinks"] = valid_sinks
        loaded.append(dumped)
    return loaded
