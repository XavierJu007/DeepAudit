"""Tests for eval.golden_v2_manifest_schema."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from eval.golden_v2_manifest_schema import (
    GOLDEN_V2_VERSION,
    GoldenV2CaseMeta,
    GoldenV2Manifest,
    assemble_golden_v2_manifest,
    load_golden_v2_manifest,
)

ALL_LANGUAGES = (
    "java",
    "python",
    "typescript",
    "go",
    "php",
    "csharp",
    "ruby",
    "rust",
    "graphql",
    "iac",
    "c",
    "polyglot",
)


def _make_case(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "case_id": "java_spring_di_spel_rce",
        "kind": "true_positive",
        "language": "java",
        "framework": "spring",
        "category": "spel_rce",
        "expected_cwes": ["CWE-94", "CWE-917"],
        "expected_rule_prefixes": ["v34-", "sem-", "ast-"],
        "requires_call_chain": True,
        "min_chain_hops": 3,
        "entrypoint_hint": "ReportController.evaluate",
        "sink_hint": "Expression.getValue",
        "description": "Spring controller routes input through DI service into SpEL evaluator.",
    }
    data.update(overrides)
    return data


def _make_negative_control(**overrides: Any) -> dict[str, Any]:
    base = _make_case(
        case_id="java_spring_safe_control",
        kind="negative_control",
        category="safe_control",
        expected_cwes=[],
        expected_rule_prefixes=[],
        requires_call_chain=False,
        min_chain_hops=0,
        entrypoint_hint="",
        sink_hint="",
        description="",
    )
    base.update(overrides)
    return base


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


@pytest.mark.parametrize("language", ALL_LANGUAGES)
def test_valid_case_accepts_all_supported_languages(language: str) -> None:
    case = GoldenV2CaseMeta.model_validate(
        _make_case(case_id=f"{language}_case_01", language=language)
    )
    assert case.language == language
    assert case.kind == "true_positive"


@pytest.mark.parametrize("case_id", ["a1", "0-b_c", "a" * 96])
def test_valid_case_id_boundaries(case_id: str) -> None:
    case = GoldenV2CaseMeta.model_validate(_make_case(case_id=case_id))
    assert case.case_id == case_id


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "a",
        "a" * 97,
        "..",
        "../escape",
        "foo/bar",
        "/abs_path",
        "foo\\bar",
        "foo.bar",
        "-leading_dash",
        "_leading_underscore",
        "Upper_Case",
        "has space",
        "valid_id\n",
    ],
)
def test_invalid_case_id_rejected(bad_id: str) -> None:
    with pytest.raises(ValidationError):
        GoldenV2CaseMeta.model_validate(_make_case(case_id=bad_id))


def test_negative_control_allows_empty_or_non_empty_valid_cwes() -> None:
    empty_nc = GoldenV2CaseMeta.model_validate(_make_negative_control())
    assert empty_nc.expected_cwes == []
    assert empty_nc.min_chain_hops == 0
    assert empty_nc.requires_call_chain is False

    targeted_nc = GoldenV2CaseMeta.model_validate(_make_negative_control(expected_cwes=["CWE-89"]))
    assert targeted_nc.expected_cwes == ["CWE-89"]


def test_true_positive_requires_non_empty_expected_cwes() -> None:
    with pytest.raises(ValidationError, match="expected CWE"):
        GoldenV2CaseMeta.model_validate(_make_case(expected_cwes=[]))


@pytest.mark.parametrize(
    "bad_cwe",
    ["cwe-89", "CWE-", "CWE-89a", "89", " CWE-89", "CWE-89\n", ""],
)
def test_invalid_cwe_format_rejected(bad_cwe: str) -> None:
    with pytest.raises(ValidationError):
        GoldenV2CaseMeta.model_validate(_make_case(expected_cwes=[bad_cwe]))


@pytest.mark.parametrize("bad_kind", ["tp", "false_positive", ""])
def test_invalid_kind_rejected(bad_kind: str) -> None:
    with pytest.raises(ValidationError):
        GoldenV2CaseMeta.model_validate(_make_case(kind=bad_kind))


@pytest.mark.parametrize("bad_language", ["kotlin", "swift", "unknown", ""])
def test_invalid_language_rejected(bad_language: str) -> None:
    with pytest.raises(ValidationError):
        GoldenV2CaseMeta.model_validate(_make_case(language=bad_language))


@pytest.mark.parametrize("bad_hops", [-1, True, False, "2", 1.5])
def test_invalid_min_chain_hops_rejected(bad_hops: object) -> None:
    with pytest.raises(ValidationError):
        GoldenV2CaseMeta.model_validate(_make_case(min_chain_hops=bad_hops))


@pytest.mark.parametrize("bad_prefix", ["", "   "])
def test_blank_rule_prefix_rejected(bad_prefix: str) -> None:
    with pytest.raises(ValidationError, match="non-empty"):
        GoldenV2CaseMeta.model_validate(_make_case(expected_rule_prefixes=["v34-", bad_prefix]))


@pytest.mark.parametrize("field", ["framework", "category"])
def test_blank_required_metadata_rejected(field: str) -> None:
    with pytest.raises(ValidationError):
        GoldenV2CaseMeta.model_validate(_make_case(**{field: ""}))


def test_extra_fields_forbidden_on_case_and_manifest() -> None:
    with pytest.raises(ValidationError):
        GoldenV2CaseMeta.model_validate(_make_case(unexpected="nope"))
    with pytest.raises(ValidationError):
        GoldenV2Manifest.model_validate({"cases": [], "extra": True})


def test_manifest_defaults_version_and_rejects_bad_version() -> None:
    manifest = GoldenV2Manifest.model_validate({"cases": [_make_case()]})
    assert manifest.version == GOLDEN_V2_VERSION
    assert manifest.version == "v34.0-golden-v2"

    with pytest.raises(ValidationError):
        GoldenV2Manifest.model_validate({"version": "v1", "cases": []})

    with pytest.raises(ValidationError):
        GoldenV2Manifest.model_validate({"version": GOLDEN_V2_VERSION})


def test_manifest_rejects_duplicate_case_ids() -> None:
    with pytest.raises(ValidationError, match="dup_case"):
        GoldenV2Manifest.model_validate(
            {
                "cases": [
                    _make_case(case_id="dup_case"),
                    _make_negative_control(case_id="dup_case"),
                ]
            }
        )


def test_load_golden_v2_manifest_round_trip_and_errors(tmp_path: Path) -> None:
    manifest_path = tmp_path / "manifest.json"
    expected = GoldenV2Manifest(
        cases=[
            GoldenV2CaseMeta.model_validate(_make_case()),
            GoldenV2CaseMeta.model_validate(_make_negative_control()),
        ]
    )
    _write_json(manifest_path, expected.model_dump(mode="json"))

    loaded = load_golden_v2_manifest(manifest_path)
    assert loaded == expected

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(json.JSONDecodeError):
        load_golden_v2_manifest(bad_json)

    list_json = tmp_path / "list.json"
    _write_json(list_json, [])
    with pytest.raises(ValidationError):
        load_golden_v2_manifest(list_json)

    with pytest.raises(FileNotFoundError):
        load_golden_v2_manifest(tmp_path / "missing.json")


def test_assemble_golden_v2_manifest_sorts_and_skips_non_case_entries(tmp_path: Path) -> None:
    fixtures_dir = tmp_path / "golden_v2"
    fixtures_dir.mkdir()
    _write_json(fixtures_dir / "manifest.json", {"ignored": True})
    (fixtures_dir / "empty_subdir").mkdir()

    _write_json(fixtures_dir / "z_case" / "case.json", _make_case(case_id="z_case"))
    _write_json(
        fixtures_dir / "a_case" / "case.json",
        _make_negative_control(case_id="a_case", language="python"),
    )
    _write_json(
        fixtures_dir / "m_case" / "case.json",
        _make_case(case_id="m_case", language="go", expected_cwes=["CWE-78"]),
    )

    manifest = assemble_golden_v2_manifest(fixtures_dir)
    assert manifest.version == "v34.0-golden-v2"
    assert [case.case_id for case in manifest.cases] == ["a_case", "m_case", "z_case"]


def test_assemble_golden_v2_manifest_rejects_invalid_duplicate_and_missing_dir(
    tmp_path: Path,
) -> None:
    with pytest.raises(FileNotFoundError):
        assemble_golden_v2_manifest(tmp_path / "does_not_exist")

    not_a_dir = tmp_path / "file.json"
    not_a_dir.write_text("{}", encoding="utf-8")
    with pytest.raises(FileNotFoundError):
        assemble_golden_v2_manifest(not_a_dir)

    empty_dir = tmp_path / "empty_fixtures"
    empty_dir.mkdir()
    assert assemble_golden_v2_manifest(empty_dir).cases == []

    bad_dir = tmp_path / "bad_fixtures"
    _write_json(bad_dir / "bad_case" / "case.json", _make_case(case_id="bad/id"))
    with pytest.raises(ValidationError):
        assemble_golden_v2_manifest(bad_dir)

    dup_dir = tmp_path / "dup_fixtures"
    _write_json(dup_dir / "dir_one" / "case.json", _make_case(case_id="same_id"))
    _write_json(dup_dir / "dir_two" / "case.json", _make_negative_control(case_id="same_id"))
    with pytest.raises(ValidationError, match="same_id"):
        assemble_golden_v2_manifest(dup_dir)
