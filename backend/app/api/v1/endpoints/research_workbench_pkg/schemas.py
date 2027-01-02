"""Request and response schemas for the interactive researcher workbench endpoints."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class SourceFileLineResponse(BaseModel):
    line_no: int
    text: str
    highlighted: bool = False


class SourceFileFindingRefResponse(BaseModel):
    finding_id: str
    title: str
    severity: str
    line_start: int
    line_end: int | None = None


class SourceFileResponse(BaseModel):
    file_path: str
    language: str
    total_lines: int
    start_line: int
    end_line: int
    lines: list[SourceFileLineResponse] = Field(default_factory=list)
    finding_refs: list[SourceFileFindingRefResponse] = Field(default_factory=list)


class CopilotAskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=4000)
    finding_id: str | None = Field(default=None, max_length=64)
    file_path: str | None = Field(default=None, max_length=500)
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    allow_sandbox: bool = True
    promote_findings: bool = True
    thread_id: str | None = Field(default=None, max_length=64)


class CopilotToolCallSummary(BaseModel):
    name: str
    summary: str


class CopilotCitedLocation(BaseModel):
    file_path: str
    line_start: int | None = None
    line_end: int | None = None


class CopilotPromotedFinding(BaseModel):
    id: str
    title: str
    severity: str
    file_path: str
    line_start: int | None = None
    line_end: int | None = None


class CopilotAskResponse(BaseModel):
    thread_id: str
    answer: str
    tool_calls: list[CopilotToolCallSummary] = Field(default_factory=list)
    cited_locations: list[CopilotCitedLocation] = Field(default_factory=list)
    promoted_findings: list[CopilotPromotedFinding] = Field(default_factory=list)
    created_at: str


class CopilotHistoryResponse(BaseModel):
    task_id: str
    thread_id: str | None = None
    messages: list[dict[str, Any]] = Field(default_factory=list)


class VariantSweepRequest(BaseModel):
    include_sibling_projects: bool = False
    custom_pattern: str | None = Field(default=None, max_length=256)
    max_matches: int = Field(default=50, ge=1, le=200)


class VariantSweepMatchResponse(BaseModel):
    project_id: str
    project_name: str
    file_path: str
    line_start: int
    line_end: int
    snippet: str
    score: float


class VariantSweepResponse(BaseModel):
    pattern_used: str
    engine: Literal["ast_grep", "regex_index"]
    matches: list[VariantSweepMatchResponse] = Field(default_factory=list)
    promoted_count: int = 0


class FindingReplayRequest(BaseModel):
    mode: Literal["sandbox", "http_target"]
    script_content: str | None = Field(default=None, max_length=512_000)
    script_language: str = Field(default="python", max_length=32)
    method: str = Field(default="GET", max_length=16)
    url: str | None = Field(default=None, max_length=4096)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = Field(default=None, max_length=512_000)
    baseline_body: str | None = Field(default=None, max_length=512_000)
    follow_redirects: bool = False


class RegressionPackRequest(BaseModel):
    verify_in_sandbox: bool = False


class RegressionPackResponse(BaseModel):
    finding_id: str
    language: str
    test_filename: str
    test_code: str
    fix_diff: str
    pr_markdown: str
    dual_proof_result: dict[str, Any] | None = None
    dual_proof_skipped_reason: str | None = None


__all__ = [
    "CopilotAskRequest",
    "CopilotAskResponse",
    "CopilotCitedLocation",
    "CopilotHistoryResponse",
    "CopilotPromotedFinding",
    "CopilotToolCallSummary",
    "FindingReplayRequest",
    "RegressionPackRequest",
    "RegressionPackResponse",
    "SourceFileFindingRefResponse",
    "SourceFileLineResponse",
    "SourceFileResponse",
    "VariantSweepMatchResponse",
    "VariantSweepRequest",
    "VariantSweepResponse",
]
