import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import enAgent from "@/i18n/locales/en/agent";
import zhAgent from "@/i18n/locales/zh/agent";
import * as agentTasksApi from "@/shared/api/agentTasks";
import type { AgentFinding } from "@/shared/api/agentTasks";
import { apiClient } from "@/shared/api/serverClient";
import { FindingsPanel } from "../components/FindingsPanel";
import { localizeFinding, needsFindingLocalization } from "../workbench";

function makeFinding(overrides: Partial<AgentFinding> = {}): AgentFinding {
  return {
    id: "f-1",
    task_id: "task-1",
    vulnerability_type: "sql_injection",
    severity: "high",
    title: "SQLi in user search endpoint",
    description: "Untrusted input flows directly into cursor.execute without parameterization.",
    file_path: "app/db.py",
    line_start: 12,
    line_end: 12,
    code_snippet: "cursor.execute(f'SELECT * FROM users WHERE name={q}')",
    status: "new",
    is_verified: false,
    has_poc: false,
    poc_code: null,
    suggestion: "Use parameterized SQL queries.",
    fix_code: null,
    ai_explanation: null,
    ai_confidence: null,
    cwe_id: "CWE-89",
    original_severity: "high",
    evidence_chain: [
      {
        step: 1,
        role: "source",
        file_path: "app/api.py",
        line_start: 5,
        line_end: 5,
        code_snippet: "q = request.args.get('q')",
        explanation: "User input enters handler.",
      },
    ],
    hard_gate_passed: true,
    critic_verdict: "accepted",
    critic_confidence: 0.9,
    critic_reasoning: "No parameter binding found.",
    counter_evidence: null,
    attack_preconditions: "Attacker controls query parameter q.",
    verification_tier: "tier_c_static",
    poc_output: null,
    poc_steps: null,
    slice_id: null,
    signal_id: null,
    fix_description: "Use parameterized SQL queries.",
    created_at: "2026-12-24T00:00:00Z",
    ...overrides,
  };
}

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  await act(() => i18n.changeLanguage("zh"));
});

describe("finding localization", () => {
  it("keeps EN and ZH localization keys in parity", () => {
    const keys = [
      "translateFindingsToZh",
      "translateFindingsToEn",
      "translatingFindings",
      "findingsTranslated",
      "findingsTranslateFailed",
      "findingsAlreadyLocalized",
    ] as const;
    for (const key of keys) {
      expect(enAgent[key]).toBeTruthy();
      expect(zhAgent[key]).toBeTruthy();
    }
  });

  it("overlays cached translations without modifying code, path, or CWE metadata", () => {
    const base = makeFinding({
      translations: {
        zh: {
          title: "用户搜索接口存在 SQLi 注入",
          description: "不可信输入直接流入 cursor.execute。",
          suggestion: "使用参数化 SQL 查询。",
          evidence_explanations: ["用户输入进入处理器。"],
        },
      },
    });
    expect(needsFindingLocalization(base, "zh")).toBe(false);
    expect(needsFindingLocalization(makeFinding(), "zh")).toBe(true);

    const zhView = localizeFinding(base, "zh");
    expect(zhView.title).toBe("用户搜索接口存在 SQLi 注入");
    expect(zhView.description).toBe("不可信输入直接流入 cursor.execute。");
    expect(zhView.suggestion).toBe("使用参数化 SQL 查询。");
    expect(zhView.evidence_chain?.[0].explanation).toBe("用户输入进入处理器。");
    expect(zhView.code_snippet).toBe(base.code_snippet);
    expect(zhView.file_path).toBe("app/db.py");
    expect(zhView.cwe_id).toBe("CWE-89");
  });

  it("renders cached Chinese text in CN mode and switches back to English in EN mode", async () => {
    const finding = makeFinding({
      translations: {
        zh: {
          title: "用户搜索接口存在 SQLi 注入",
          description: "不可信输入直接流入 cursor.execute。",
        },
      },
    });
    await act(() => i18n.changeLanguage("zh"));
    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <FindingsPanel findings={[finding]} legacy={false} canTriage focusId={null} refresh={vi.fn()} />
      </MemoryRouter>
    );
    expect(screen.getByText("用户搜索接口存在 SQLi 注入")).toBeVisible();
    expect(screen.getByText("不可信输入直接流入 cursor.execute。")).toBeVisible();
    expect(screen.queryByRole("button", { name: "译为中文" })).toBeNull();

    await act(() => i18n.changeLanguage("en"));
    expect(screen.getByText("SQLi in user search endpoint")).toBeVisible();
    expect(
      screen.getByText("Untrusted input flows directly into cursor.execute without parameterization.")
    ).toBeVisible();
  });

  it("shows translate button for untranslated English findings in CN mode and updates on click", async () => {
    const untranslated = makeFinding();
    const translated = makeFinding({
      translations: {
        zh: {
          title: "用户搜索接口存在 SQLi 注入",
          description: "不可信输入未经参数化直接流入 cursor.execute。",
        },
      },
    });
    const spy = vi.spyOn(agentTasksApi, "localizeAgentFindings").mockResolvedValue({
      locale: "zh-CN",
      translated_count: 1,
      skipped_count: 0,
      findings: [translated],
    });
    const refresh = vi.fn();
    await act(() => i18n.changeLanguage("zh"));
    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <FindingsPanel findings={[untranslated]} legacy={false} canTriage focusId={null} refresh={refresh} />
      </MemoryRouter>
    );
    const user = userEvent.setup();
    const btn = screen.getByRole("button", { name: "译为中文" });
    await user.click(btn);
    await waitFor(() => expect(spy).toHaveBeenCalledWith("task-1", { locale: "zh-CN" }));
    expect(await screen.findByText("用户搜索接口存在 SQLi 注入")).toBeVisible();
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("attaches Accept-Language header matching UI locale in serverClient interceptor", async () => {
    await act(() => i18n.changeLanguage("zh"));
    const handlers = (apiClient.interceptors.request as unknown as {
      handlers: Array<{ fulfilled: (cfg: { headers: Record<string, string> }) => { headers: Record<string, string> } }>;
    }).handlers;
    const reqHandler = handlers[0];
    const outZh = reqHandler.fulfilled({ headers: {} });
    expect(outZh.headers["Accept-Language"]).toBe("zh-CN");

    await act(() => i18n.changeLanguage("en"));
    const outEn = reqHandler.fulfilled({ headers: {} });
    expect(outEn.headers["Accept-Language"]).toBe("en-US");
  });
});
