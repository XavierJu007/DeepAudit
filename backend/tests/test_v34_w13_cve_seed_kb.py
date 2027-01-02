"""Tests for ShadowLens v34.0 Wave 13 expanded CVE seed KB and ecosystem normalization."""

from __future__ import annotations

import collections
import json
from pathlib import Path

import pytest

from app.services.audit_engine.vuln_db import (
    DEFAULT_BUILTIN_DIR,
    OfflineVulnDbStore,
    is_version_affected,
)
from app.services.audit_engine.vuln_db.schemas import CveAdvisoryRecord
from app.services.audit_engine.vuln_db.store import (
    _ECOSYSTEM_CANONICAL,
    normalize_advisory_entry,
)

# Five multi-package CVEs preserved verbatim from base commit 370ee90 (227 advisories).
_PREEXISTING_MULTI_PACKAGE_IDS: frozenset[str] = frozenset(
    {
        "CVE-2023-48795",  # Go + PyPI (Terrapin)
        "CVE-2023-44487",  # Go x2 + Maven (HTTP/2 Rapid Reset)
        "CVE-2024-28180",  # Go + npm (JWE amplification)
        "CVE-2024-36129",  # Go confighttp + configgrpc
        "CVE-2024-27304",  # Go pgx/v5 + pgx/v4
    }
)


def _load_seed_advisories() -> list[dict[str, object]]:
    raw = json.loads((DEFAULT_BUILTIN_DIR / "cve_seed.json").read_text(encoding="utf-8"))
    assert isinstance(raw, dict)
    advisories = raw["advisories"]
    assert isinstance(advisories, list)
    return advisories


def test_cve_seed_counts_schema_and_uniqueness(tmp_path: Path) -> None:
    advisories = _load_seed_advisories()
    assert len(advisories) >= 360

    counts_by_eco: collections.Counter[str] = collections.Counter()
    seen_keys: set[tuple[str, str, str]] = set()
    id_counts: collections.Counter[str] = collections.Counter()
    new_ids: set[str] = set()

    for idx, entry in enumerate(advisories):
        record = CveAdvisoryRecord.model_validate({**entry, "source": "builtin"})
        counts_by_eco[record.ecosystem] += 1
        uid = record.id.upper()
        key = (uid, record.ecosystem.lower(), record.package.lower())
        assert key not in seen_keys, f"Duplicate advisory key: {key}"
        seen_keys.add(key)
        id_counts[uid] += 1
        assert record.affected_ranges, f"Missing affected_ranges for {record.id}"

        if idx >= 227:
            assert uid not in new_ids, f"Duplicate newly added advisory id: {record.id}"
            new_ids.add(uid)

    # All pre-existing advisories (0..226) stay intact; only the 5 original multi-pkg CVEs repeat.
    base_ids = {str(entry["id"]).upper() for entry in advisories[:227]}
    assert new_ids.isdisjoint(base_ids), (
        f"New advisories collide with base IDs: {new_ids & base_ids}"
    )
    repeated_ids = {cve_id for cve_id, count in id_counts.items() if count > 1}
    assert repeated_ids == _PREEXISTING_MULTI_PACKAGE_IDS

    # Minimum ecosystem totals (227 base + Wave 13 targets).
    assert counts_by_eco["NuGet"] >= 30
    assert counts_by_eco["RubyGems"] >= 25
    assert counts_by_eco["Maven"] >= 58
    assert counts_by_eco["npm"] >= 69
    assert counts_by_eco["PyPI"] >= 64
    assert counts_by_eco["Go"] >= 48
    assert counts_by_eco["Packagist"] >= 36
    assert counts_by_eco["crates.io"] >= 32

    store = OfflineVulnDbStore(data_dir=tmp_path / "empty_store")
    stats = store.stats()
    assert stats["total_cves"] == len(advisories)
    assert stats["builtin_cves"] == len(advisories)
    assert stats["imported_cves"] == 0
    assert {"NuGet", "RubyGems", "Maven", "npm", "PyPI", "Go", "Packagist", "crates.io"}.issubset(
        set(stats["ecosystems"])
    )


@pytest.mark.parametrize(
    ("raw_ecosystem", "expected"),
    [
        ("nuget", "NuGet"),
        ("NuGet", "NuGet"),
        ("dotnet", "NuGet"),
        ("DOTNET", "NuGet"),
        ("rubygems", "RubyGems"),
        ("RubyGems", "RubyGems"),
        ("ruby", "RubyGems"),
        ("gem", "RubyGems"),
        ("golang", "Go"),
        ("cargo", "crates.io"),
        ("rust", "crates.io"),
    ],
)
def test_ecosystem_canonical_mapping_and_normalization(raw_ecosystem: str, expected: str) -> None:
    assert _ECOSYSTEM_CANONICAL[raw_ecosystem.lower()] == expected

    normalized, skipped = normalize_advisory_entry(
        {
            "id": "CVE-2024-99999",
            "ecosystem": raw_ecosystem,
            "package": "sample-pkg",
            "affected_ranges": [{"introduced": "0", "fixed": "1.2.3"}],
            "fixed_version": "1.2.3",
            "severity": "high",
            "cvss": 7.5,
            "summary": "Test normalization advisory.",
        },
        source="builtin",
    )
    assert skipped == 0
    assert len(normalized) == 1
    assert normalized[0]["ecosystem"] == expected

    osv_normalized, osv_skipped = normalize_advisory_entry(
        {
            "id": "GHSA-0000-0000-0001",
            "affected": [
                {
                    "package": {"ecosystem": raw_ecosystem, "name": "sample-pkg"},
                    "ranges": [
                        {
                            "type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": "2.0.0"}],
                        }
                    ],
                }
            ],
            "database_specific": {"severity": "HIGH"},
        },
        source="imported",
    )
    assert osv_skipped == 0
    assert len(osv_normalized) == 1
    assert osv_normalized[0]["ecosystem"] == expected


def test_store_search_cves_normalizes_ecosystem_aliases(tmp_path: Path) -> None:
    store = OfflineVulnDbStore(data_dir=tmp_path / "empty_store")

    nuget_res = store.search_cves(ecosystem="NuGet", limit=100)
    assert nuget_res["total"] >= 30
    assert store.search_cves(ecosystem="nuget", limit=100)["total"] == nuget_res["total"]
    assert store.search_cves(ecosystem="dotnet", limit=100)["total"] == nuget_res["total"]
    assert store.search_cves(ecosystem="dotnet", package="Newtonsoft.Json")["total"] >= 1
    assert store.search_cves(ecosystem="NuGet", package="SixLabors.ImageSharp")["total"] >= 3

    ruby_res = store.search_cves(ecosystem="RubyGems", limit=100)
    assert ruby_res["total"] >= 25
    assert store.search_cves(ecosystem="rubygems", limit=100)["total"] == ruby_res["total"]
    assert store.search_cves(ecosystem="ruby", limit=100)["total"] == ruby_res["total"]
    assert store.search_cves(ecosystem="gem", limit=100)["total"] == ruby_res["total"]
    assert store.search_cves(ecosystem="ruby", package="actionpack")["total"] >= 4
    assert store.search_cves(ecosystem="gem", package="nokogiri")["total"] >= 2

    # Ensure pre-existing alias ecosystems also search seamlessly.
    assert (
        store.search_cves(ecosystem="golang", limit=100)["total"]
        == store.search_cves(ecosystem="Go", limit=100)["total"]
    )
    assert (
        store.search_cves(ecosystem="cargo", limit=100)["total"]
        == store.search_cves(ecosystem="crates.io", limit=100)["total"]
    )


@pytest.mark.parametrize(
    ("ecosystem", "cve_id", "package", "vuln_version", "patched_version"),
    [
        # NuGet (including multi-branch and last_affected)
        ("NuGet", "CVE-2024-21907", "Newtonsoft.Json", "12.0.3", "13.0.1"),
        ("NuGet", "CVE-2024-43485", "System.Text.Json", "8.0.4", "8.0.5"),
        ("NuGet", "CVE-2024-43485", "System.Text.Json", "6.0.9", "6.0.10"),
        ("NuGet", "CVE-2024-0056", "Microsoft.Data.SqlClient", "5.1.2", "5.1.3"),
        ("NuGet", "CVE-2024-48510", "DotNetZip", "1.16.0", "1.16.1"),
        ("NuGet", "CVE-2024-32655", "Npgsql", "8.0.2", "8.0.3"),
        ("NuGet", "CVE-2025-55315", "Microsoft.AspNetCore.Server.Kestrel.Core", "8.0.20", "8.0.21"),
        ("NuGet", "CVE-2024-45302", "RestSharp", "111.4.1", "112.0.0"),
        ("NuGet", "CVE-2021-46703", "RazorEngine", "3.10.0", "3.10.1"),
        # RubyGems
        ("RubyGems", "CVE-2024-41128", "actionpack", "7.1.4.0", "7.1.4.1"),
        ("RubyGems", "CVE-2022-32224", "activerecord", "6.1.6.0", "6.1.6.1"),
        ("RubyGems", "CVE-2024-26141", "rack", "3.0.9.0", "3.0.9.1"),
        ("RubyGems", "CVE-2024-25062", "nokogiri", "1.15.5", "1.15.6"),
        ("RubyGems", "CVE-2024-45614", "puma", "6.4.2", "6.4.3"),
        ("RubyGems", "CVE-2025-27407", "graphql", "2.3.20", "2.3.21"),
        ("RubyGems", "CVE-2024-49761", "rexml", "3.3.8", "3.3.9"),
        ("RubyGems", "CVE-2020-14001", "kramdown", "2.2.1", "2.3.0"),
        # Maven (including .RELEASE and -jre)
        ("Maven", "CVE-2023-50164", "org.apache.struts:struts2-core", "6.3.0.1", "6.3.0.2"),
        ("Maven", "CVE-2023-46604", "org.apache.activemq:activemq-client", "5.18.2", "5.18.3"),
        (
            "Maven",
            "CVE-2018-1273",
            "org.springframework.data:spring-data-commons",
            "2.0.5.RELEASE",
            "2.0.6.RELEASE",
        ),
        ("Maven", "CVE-2023-2976", "com.google.guava:guava", "32.0.0-jre", "32.0.1-jre"),
        (
            "Maven",
            "CVE-2024-38821",
            "org.springframework.security:spring-security-web",
            "6.3.3",
            "6.3.4",
        ),
        # npm
        ("npm", "CVE-2023-46233", "crypto-js", "4.1.1", "4.2.0"),
        ("npm", "CVE-2024-45812", "vite", "5.4.5", "5.4.6"),
        ("npm", "CVE-2025-24010", "vite", "6.0.8", "6.0.9"),
        ("npm", "CVE-2023-36665", "protobufjs", "7.2.4", "7.2.5"),
        ("npm", "CVE-2022-37601", "loader-utils", "2.0.2", "2.0.3"),
        # PyPI
        ("PyPI", "CVE-2024-22423", "yt-dlp", "2024.03.09", "2024.03.10"),
        ("PyPI", "CVE-2024-53908", "django", "5.1.3", "5.1.4"),
        ("PyPI", "CVE-2023-30798", "starlette", "0.24.0", "0.25.0"),
        ("PyPI", "CVE-2024-49767", "werkzeug", "3.0.5", "3.0.6"),
        ("PyPI", "CVE-2024-26130", "cryptography", "42.0.3", "42.0.4"),
        # Go
        ("Go", "CVE-2024-24790", "stdlib", "v1.22.3", "v1.22.4"),
        ("Go", "CVE-2024-34156", "stdlib", "1.23.0", "1.23.1"),
        ("Go", "CVE-2025-21613", "github.com/go-git/go-git/v5", "v5.12.0", "v5.13.0"),
        ("Go", "CVE-2024-3817", "github.com/hashicorp/go-getter", "v1.7.3", "v1.7.4"),
        # Packagist
        ("Packagist", "CVE-2024-52301", "laravel/framework", "11.30.0", "11.31.0"),
        ("Packagist", "CVE-2018-7600", "drupal/core", "8.5.0", "8.5.1"),
        ("Packagist", "CVE-2024-50340", "symfony/runtime", "7.1.6", "7.1.7"),
        ("Packagist", "CVE-2022-31091", "guzzlehttp/guzzle", "6.5.7", "6.5.8"),
        # crates.io (existing baseline coverage)
        ("crates.io", "CVE-2024-32650", "rustls", "0.23.4", "0.23.5"),
        ("crates.io", "CVE-2021-45710", "tokio", "1.13.0", "1.13.1"),
    ],
)
def test_is_version_affected_positive_and_negative_across_all_ecosystems(
    tmp_path: Path,
    ecosystem: str,
    cve_id: str,
    package: str,
    vuln_version: str,
    patched_version: str,
) -> None:
    store = OfflineVulnDbStore(data_dir=tmp_path / "empty_store")
    res = store.search_cves(q=cve_id, ecosystem=ecosystem, package=package)
    matches = [
        item
        for item in res["items"]
        if item["id"] == cve_id and item["package"].lower() == package.lower()
    ]
    assert len(matches) == 1, f"Expected exact advisory for {ecosystem}/{package}/{cve_id}"
    ranges = matches[0]["affected_ranges"]

    assert is_version_affected(vuln_version, ranges) is True, (
        f"Expected {package}@{vuln_version} vulnerable to {cve_id} ({ranges})"
    )
    assert is_version_affected(patched_version, ranges) is False, (
        f"Expected {package}@{patched_version} patched for {cve_id} ({ranges})"
    )
