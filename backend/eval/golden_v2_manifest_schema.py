"""Pydantic v2 schema and loader helpers for the Golden v2 benchmark manifest."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

GOLDEN_V2_VERSION = "v34.0-golden-v2"
CASE_ID_PATTERN = r"^[a-z0-9][a-z0-9_-]{1,95}$"
CWE_PATTERN = r"^CWE-\d+$"

GoldenV2Kind = Literal["true_positive", "negative_control"]
GoldenV2Language = Literal[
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
]
CweId = Annotated[str, Field(pattern=CWE_PATTERN)]


class GoldenV2CaseMeta(BaseModel):
    """Metadata describing a single Golden Complex-Chain Benchmark v2 case."""

    model_config = ConfigDict(extra="forbid")

    case_id: str = Field(pattern=CASE_ID_PATTERN)
    kind: GoldenV2Kind
    language: GoldenV2Language
    framework: str = Field(min_length=1)
    category: str = Field(min_length=1)
    expected_cwes: list[CweId]
    expected_rule_prefixes: list[str]
    requires_call_chain: bool
    min_chain_hops: int = Field(ge=0, strict=True)
    entrypoint_hint: str
    sink_hint: str
    description: str

    @field_validator("expected_rule_prefixes")
    @classmethod
    def validate_rule_prefixes(cls, value: list[str]) -> list[str]:
        for prefix in value:
            if not prefix.strip():
                raise ValueError("expected_rule_prefixes entries must be non-empty")
        return value

    @model_validator(mode="after")
    def validate_expected_cwes_for_kind(self) -> Self:
        if self.kind == "true_positive" and not self.expected_cwes:
            raise ValueError("true_positive cases must specify at least one expected CWE")
        return self


class GoldenV2Manifest(BaseModel):
    """Top-level manifest for the Golden Complex-Chain Benchmark v2 suite."""

    model_config = ConfigDict(extra="forbid")

    version: Literal["v34.0-golden-v2"] = "v34.0-golden-v2"
    cases: list[GoldenV2CaseMeta]

    @model_validator(mode="after")
    def validate_unique_case_ids(self) -> Self:
        seen: set[str] = set()
        duplicates: list[str] = []
        for case in self.cases:
            if case.case_id in seen and case.case_id not in duplicates:
                duplicates.append(case.case_id)
            seen.add(case.case_id)
        if duplicates:
            dup_str = ", ".join(duplicates)
            raise ValueError(f"Duplicate case_id values in manifest: {dup_str}")
        return self


def load_golden_v2_manifest(path: Path) -> GoldenV2Manifest:
    """Load and validate a Golden v2 manifest JSON file."""
    payload: object = json.loads(path.read_text(encoding="utf-8"))
    return GoldenV2Manifest.model_validate(payload)


def assemble_golden_v2_manifest(fixtures_dir: Path) -> GoldenV2Manifest:
    """Assemble and validate a Golden v2 manifest from sorted ``*/case.json`` files."""
    if not fixtures_dir.is_dir():
        raise FileNotFoundError(f"Fixtures directory does not exist: {fixtures_dir}")
    cases: list[GoldenV2CaseMeta] = []
    for entry in sorted(fixtures_dir.iterdir(), key=lambda p: p.name):
        if not entry.is_dir():
            continue
        case_file = entry / "case.json"
        if not case_file.is_file():
            continue
        payload: object = json.loads(case_file.read_text(encoding="utf-8"))
        cases.append(GoldenV2CaseMeta.model_validate(payload))
    return GoldenV2Manifest(cases=cases)


__all__ = [
    "CASE_ID_PATTERN",
    "CWE_PATTERN",
    "CweId",
    "GOLDEN_V2_VERSION",
    "GoldenV2CaseMeta",
    "GoldenV2Kind",
    "GoldenV2Language",
    "GoldenV2Manifest",
    "assemble_golden_v2_manifest",
    "load_golden_v2_manifest",
]
