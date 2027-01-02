"""Pydantic schemas for ShadowLens built-in offline vulnerability knowledge base."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

SeverityLevel = Literal["critical", "high", "medium", "low"]
RecordSource = Literal["builtin", "pack", "imported"]


class AffectedRange(BaseModel):
    introduced: str = "0"
    fixed: str | None = None
    last_affected: str | None = None


class CodePatternRecord(BaseModel):
    id: str = Field(..., min_length=1, max_length=128)
    title: str = Field(..., min_length=1, max_length=256)
    title_zh: str = Field(default="", max_length=256)
    cwe_id: str = Field(..., min_length=1, max_length=32)
    owasp: str = Field(default="", max_length=64)
    severity: SeverityLevel = "medium"
    languages: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    category: str = Field(default="general", max_length=64)
    sinks: list[str] = Field(default_factory=list)
    sources: list[str] = Field(default_factory=list)
    bypass_techniques: list[str] = Field(default_factory=list)
    effective_defenses: list[str] = Field(default_factory=list)
    remediation: str = ""
    fix_example: str = ""
    references: list[str] = Field(default_factory=list)
    knowledge_only: bool = False
    source: RecordSource = "builtin"


class CveAdvisoryRecord(BaseModel):
    id: str = Field(..., min_length=1, max_length=128)
    aliases: list[str] = Field(default_factory=list)
    ecosystem: str = Field(..., min_length=1, max_length=64)
    package: str = Field(..., min_length=1, max_length=256)
    affected_ranges: list[AffectedRange] = Field(default_factory=list)
    fixed_version: str = Field(default="", max_length=128)
    severity: SeverityLevel = "medium"
    cvss: float | None = Field(default=None, ge=0.0, le=10.0)
    cwe_ids: list[str] = Field(default_factory=list)
    summary: str = ""
    remediation: str = ""
    source: RecordSource = "builtin"


class VulnBundleManifest(BaseModel):
    id: str
    filename: str
    sha256: str
    entry_count: int
    imported_at: str
