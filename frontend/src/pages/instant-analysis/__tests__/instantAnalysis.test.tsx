import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import InstantAnalysis from "@/pages/InstantAnalysis";
import type { InstantAnalysisApiResult } from "@/shared/api/database";
import { apiClient } from "@/shared/api/serverClient";
import { api } from "@/shared/config/database";
import {
  buildUnifiedFindings,
  detectLanguageFromFilename,
  filterUnifiedFindings,
} from "../instantAnalysisUtils";

const SAMPLE_RESULT: InstantAnalysisApiResult = {
  analysis_id: "ia-42",
  analysis_time: 1.25,
  audit_domain: "all",
  quality_score: 68.5,
  summary: {
    total_issues: 2,
    critical_issues: 1,
    high_issues: 1,
    medium_issues: 0,
    low_issues: 0,
  },
  metrics: { complexity: 60, maintainability: 70, security: 50, performance: 80 },
  deterministic_findings: [
    {
      rule_id: "sec-eval-01",
      issue_domain: "security",
      category: "code_injection",
      severity: "critical",
      title: "Unsafe eval invocation",
      title_zh: "不安全的 eval 调用",
      description: "Dynamic evaluation executes untrusted code.",
      file_path: "snippet.js",
      line: 5,
      line_start: 5,
      line_end: 6,
      remediation: "Avoid eval and use structured parsing.",
      engine: "semantic",
      cwe_id: "CWE-95",
      code_snippet: "eval(userInput);",
    },
  ],
  issues: [
    {
      type: "performance",
      severity: "high",
      title: "Quadratic nested loop",
      description: "Nested iteration over same array.",
      suggestion: "Use a Map or Set for O(n) lookup.",
      line: 10,
      column: 4,
      code_snippet: "for (var j = 0; j < items.length; j++)",
      ai_explanation: "O(n^2) complexity degrades on large inputs.",
    },
  ],
};

beforeEach(async () => {
  await act(() => i18n.changeLanguage("en-US"));
});

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  await act(() => i18n.changeLanguage("en-US"));
});

describe("instantAnalysisUtils", () => {
  it("detects language from known file extensions", () => {
    expect(detectLanguageFromFilename("app.tsx")).toBe("typescript");
    expect(detectLanguageFromFilename("worker.PY")).toBe("python");
    expect(detectLanguageFromFilename("README.md")).toBeUndefined();
  });

  it("builds sorted unified findings with locale-aware deterministic title and filters them", () => {
    const enItems = buildUnifiedFindings(SAMPLE_RESULT, false, i18n.t.bind(i18n));
    expect(enItems).toHaveLength(2);
    expect(enItems[0]).toMatchObject({
      source: "deterministic",
      severity: "critical",
      title: "Unsafe eval invocation",
      lineStart: 5,
      lineEnd: 6,
      cweId: "CWE-95",
    });
    expect(enItems[1]).toMatchObject({
      source: "llm",
      severity: "high",
      title: "Quadratic nested loop",
      lineStart: 10,
      column: 4,
    });

    const zhItems = buildUnifiedFindings(SAMPLE_RESULT, true, i18n.t.bind(i18n));
    expect(zhItems[0]?.title).toBe("不安全的 eval 调用");

    expect(filterUnifiedFindings(enItems, "deterministic")).toHaveLength(1);
    expect(filterUnifiedFindings(enItems, "high")).toHaveLength(1);
    expect(filterUnifiedFindings(enItems, "medium")).toHaveLength(0);
  });
});

describe("InstantAnalysis decomposed page flows", () => {
  it("filters deterministic and severity findings and clears analysis state", async () => {
    const user = userEvent.setup();
    vi.spyOn(apiClient, "get").mockResolvedValue({ data: { items: [] } });
    vi.spyOn(api, "runInstantAnalysis").mockResolvedValue(SAMPLE_RESULT);

    render(<InstantAnalysis />);

    await user.click(screen.getByRole("button", { name: "Javascript" }));
    await user.click(screen.getByRole("button", { name: "Start analysis" }));

    const results = await screen.findByRole("region", { name: "Analysis results" });
    expect(results.querySelectorAll("li[data-finding-source]")).toHaveLength(2);
    expect(
      results.querySelector('li[data-finding-source="deterministic"][data-finding-domain="security"]'),
    ).not.toBeNull();
    expect(
      results.querySelector('li[data-finding-source="llm"][data-finding-domain="performance"]'),
    ).not.toBeNull();

    await user.click(within(results).getByRole("button", { name: /AST \/ Semantic/i }));
    expect(results.querySelectorAll("li[data-finding-source]")).toHaveLength(1);
    expect(within(results).getByText("Unsafe eval invocation")).toBeVisible();
    expect(within(results).queryByText("Quadratic nested loop")).toBeNull();

    await user.click(within(results).getByRole("button", { name: /High/i }));
    expect(results.querySelectorAll("li[data-finding-source]")).toHaveLength(1);
    expect(within(results).getByText("Quadratic nested loop")).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Analyze again" }));
    expect(screen.queryByRole("region", { name: "Analysis results" })).toBeNull();
  });

  it("loads, views, and deletes history records from the history drawer", async () => {
    const user = userEvent.setup();
    vi.spyOn(apiClient, "get").mockResolvedValue({ data: { items: [] } });
    vi.spyOn(api, "getInstantAnalyses").mockResolvedValue([
      {
        id: "hist-1",
        user_id: "u-1",
        language: "python",
        code_content: "print(1)",
        analysis_result: JSON.stringify(SAMPLE_RESULT),
        issues_count: 2,
        quality_score: 68.5,
        analysis_time: 1.25,
        created_at: "2026-12-30T10:00:00Z",
      },
    ]);
    const deleteSpy = vi.spyOn(api, "deleteInstantAnalysis").mockResolvedValue(undefined);

    render(<InstantAnalysis />);

    await user.click(screen.getByRole("button", { name: "History" }));
    const historyRow = await screen.findByText("python");
    fireEvent.click(historyRow);

    const results = await screen.findByRole("region", { name: "Analysis results" });
    expect(within(results).getByText("Unsafe eval invocation")).toBeVisible();

    await user.click(screen.getByRole("button", { name: "History" }));
    const deleteBtn = await screen.findByRole("button", { name: /delete/i });
    await user.click(deleteBtn);

    await waitFor(() => {
      expect(deleteSpy).toHaveBeenCalledWith("hist-1");
    });
    expect(screen.queryByRole("region", { name: "Analysis results" })).toBeNull();
  });
});
