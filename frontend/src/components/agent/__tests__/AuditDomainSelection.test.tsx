import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import enAgent from "@/i18n/locales/en/agent";
import zhAgent from "@/i18n/locales/zh/agent";
import AuditDomainSelector, { inferAuditDomainFromTemplate } from "@/components/agent/AuditDomainSelector";
import CreateAgentTaskDialog from "@/components/agent/CreateAgentTaskDialog";
import { FindingsPanel } from "@/pages/AgentAudit/components/FindingsPanel";
import { DomainHotspotsSection, StageHuntingView } from "@/pages/AgentAudit/components/StageExecutionViews";
import * as promptsApi from "@/shared/api/prompts";
import type { PromptTemplate } from "@/shared/api/prompts";
import { api } from "@/shared/config/database";
import { apiClient } from "@/shared/api/serverClient";
import type { Project } from "@/shared/types";
import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import * as zip from "@/shared/utils/zipStorage";

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => ({ user: { id: "owner", role: "member" } }),
}));

const TEMPLATES: PromptTemplate[] = [
  {
    id: "tpl-default",
    name: "默认代码审计",
    description: "全面的代码审计提示词，涵盖安全、性能、代码质量等多个维度",
    template_type: "system",
    variables: {},
    is_default: true,
    is_system: true,
    is_active: true,
    sort_order: 0,
    created_at: "",
  },
  {
    id: "tpl-security",
    name: "安全专项审计",
    description: "专注于安全漏洞检测的提示词模板",
    template_type: "system",
    variables: {},
    is_default: false,
    is_system: true,
    is_active: true,
    sort_order: 1,
    created_at: "",
  },
  {
    id: "tpl-quality",
    name: "代码质量审计",
    description: "专注于代码质量和可维护性的提示词模板",
    template_type: "system",
    variables: {},
    is_default: false,
    is_system: true,
    is_active: true,
    sort_order: 2,
    created_at: "",
  },
  {
    id: "tpl-perf",
    name: "性能优化审计",
    description: "专注于性能问题检测的提示词模板",
    template_type: "system",
    variables: {},
    is_default: false,
    is_system: true,
    is_active: true,
    sort_order: 3,
    created_at: "",
  },
];

const REPO_PROJECT: Project = {
  id: "proj-1",
  name: "Demo Repo",
  source_type: "repository",
  default_branch: "main",
  owner_id: "owner",
  repository_url: "https://example.test/demo",
  programming_languages: "TypeScript",
  is_active: true,
  created_at: "",
  updated_at: "",
};

function makeFinding(overrides: Partial<AgentFinding> = {}): AgentFinding {
  return {
    id: "f-base",
    task_id: "task-1",
    vulnerability_type: "sql_injection",
    severity: "high",
    title: "SQL Injection in search",
    description: "User input flows directly into SQL query.",
    file_path: "src/repo.py",
    line_start: 42,
    line_end: 45,
    code_snippet: "cursor.execute(f'SELECT * FROM t WHERE a={q}')",
    status: "new",
    is_verified: false,
    has_poc: false,
    poc_code: null,
    suggestion: "Use parameterized query.",
    fix_code: null,
    ai_explanation: null,
    ai_confidence: 0.9,
    cwe_id: "CWE-89",
    original_severity: "high",
    evidence_chain: [],
    hard_gate_passed: true,
    critic_verdict: "accepted",
    critic_confidence: 0.9,
    critic_reasoning: "Direct interpolation confirmed.",
    counter_evidence: null,
    attack_preconditions: null,
    verification_tier: "tier_a_live_verified",
    verification_status: "live_confirmed",
    poc_output: null,
    poc_steps: null,
    slice_id: "slice-1",
    signal_id: null,
    fix_description: "Use parameterized query.",
    created_at: "2026-01-01T00:00:00Z",
    ...overrides,
  };
}

function makeTask(overrides: Partial<AgentTask> = {}): AgentTask {
  return {
    id: "task-1",
    project_id: "proj-1",
    name: "Audit",
    description: null,
    task_type: "agent_audit",
    status: "completed",
    current_phase: "reporting",
    current_step: null,
    engine_version: "v2",
    engine_mode: "standard",
    audit_profile: "standard",
    max_concurrency: 2,
    repo_stats: null,
    attack_surface_summary: null,
    slices_total: 4,
    slices_completed: 4,
    signals_total: 0,
    signals_triaged: 0,
    findings_rejected_fp: 0,
    tokens_prompt: 0,
    tokens_completion: 0,
    tokens_cached: 0,
    estimated_cost_usd: null,
    total_files: 20,
    indexed_files: 20,
    analyzed_files: 20,
    files_with_findings: 2,
    total_chunks: 40,
    findings_count: 3,
    verified_count: 1,
    false_positive_count: 0,
    total_iterations: 5,
    tool_calls_count: 12,
    tokens_used: 1000,
    critical_count: 0,
    high_count: 1,
    medium_count: 1,
    low_count: 1,
    quality_score: 80,
    security_score: 75,
    created_at: "2026-01-01T00:00:00Z",
    started_at: "2026-01-01T00:00:00Z",
    completed_at: "2026-01-01T00:01:00Z",
    progress_percentage: 100,
    audit_scope: null,
    target_vulnerabilities: null,
    verification_level: null,
    exclude_patterns: null,
    target_files: null,
    error_message: null,
    ...overrides,
  };
}

function extractPlaceholders(template: string): string[] {
  return [...new Set(template.match(/\{\{[^}]+\}\}/g) ?? [])].sort();
}

beforeEach(async () => {
  await act(() => i18n.changeLanguage("zh"));
  vi.spyOn(promptsApi, "getPromptTemplates").mockResolvedValue({ items: TEMPLATES, total: TEMPLATES.length });
  vi.spyOn(api, "getProjects").mockResolvedValue([REPO_PROJECT]);
  vi.spyOn(api, "getAllProjects").mockResolvedValue([REPO_PROJECT]);
  vi.spyOn(api, "getProjectBranches").mockResolvedValue({ branches: ["main"], default_branch: "main" });
  vi.spyOn(zip, "getZipFileInfo").mockResolvedValue({ has_file: false });
  vi.spyOn(apiClient, "get").mockResolvedValue({ data: { items: [], total: 0 } });
});

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  await act(() => i18n.changeLanguage("zh"));
});

describe("AuditDomainSelector & template inference", () => {
  it("infers domains for CN and EN preset templates", () => {
    expect(inferAuditDomainFromTemplate("代码质量审计")).toBe("quality");
    expect(inferAuditDomainFromTemplate("Code Quality Review")).toBe("quality");
    expect(inferAuditDomainFromTemplate("性能优化审计")).toBe("performance");
    expect(inferAuditDomainFromTemplate("Performance Optimization Audit")).toBe("performance");
    expect(inferAuditDomainFromTemplate("安全专项审计")).toBe("security");
    expect(inferAuditDomainFromTemplate("Security Audit Preset")).toBe("security");
    expect(inferAuditDomainFromTemplate("默认代码审计", "涵盖安全、性能、代码质量")).toBe("all");
    expect(inferAuditDomainFromTemplate("Custom Unknown")).toBeNull();
  });

  it("renders all 4 domain choices with subtitles in ZH and EN", async () => {
    const onChange = vi.fn();
    render(<AuditDomainSelector value="security" onChange={onChange} />);

    expect(screen.getByRole("radio", { name: /^安全审计/ })).toBeChecked();
    expect(screen.getByRole("radio", { name: /^代码质量/ })).toBeVisible();
    expect(screen.getByRole("radio", { name: /^运行效率/ })).toBeVisible();
    expect(screen.getByRole("radio", { name: /^综合全维度/ })).toBeVisible();

    await userEvent.setup().click(screen.getByRole("radio", { name: /^运行效率/ }));
    expect(onChange).toHaveBeenCalledWith("performance");

    await act(() => i18n.changeLanguage("en"));
    expect(screen.getByRole("radio", { name: /^Security Audit/ })).toBeVisible();
    expect(screen.getByRole("radio", { name: /^Code Quality/ })).toBeVisible();
    expect(screen.getByRole("radio", { name: /^Performance/ })).toBeVisible();
    expect(screen.getByRole("radio", { name: /^Full-Spectrum/ })).toBeVisible();
  });

  it("maintains full ZH/EN key and placeholder parity", () => {
    const zh = zhAgent as Record<string, string>;
    const en = enAgent as Record<string, string>;
    expect(Object.keys(en).sort()).toEqual(Object.keys(zh).sort());
    for (const key of Object.keys(zh)) {
      expect(extractPlaceholders(en[key]), key).toEqual(extractPlaceholders(zh[key]));
    }
  });
});

describe("CreateAgentTaskDialog — audit domain smart-link & static-only toggle", () => {
  it("auto-links template selection, hides live verification on quality/performance, and submits audit_domain", async () => {
    const save = vi.fn().mockResolvedValue({ id: "task-quality" });
    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog open onOpenChange={vi.fn()} createStaticTask={save} initialProjectId="proj-1" />
      </MemoryRouter>,
    );
    const user = userEvent.setup();
    await screen.findByText("main");

    // Default template "默认代码审计" auto-links to "all" with live verification visible
    const trigger = await screen.findByRole("combobox", { name: "预设提示词模板" });
    expect(screen.getByRole("radio", { name: /^综合全维度/ })).toBeChecked();
    expect(document.querySelector("[data-live-verification-section]")).not.toBeNull();

    // Arm live verification while on "all", then switch template to "代码质量审计"
    const liveSection = document.querySelector("[data-live-verification-section]") as HTMLDetailsElement;
    await user.click(within(liveSection).getByText("实境盲测验证"));
    await user.click(within(liveSection).getByRole("combobox", { name: "验证模式" }));
    await user.click(await screen.findByRole("option", { name: "自动托管栈（隔离 Docker）" }));

    await user.click(trigger);
    await user.click(await screen.findByRole("option", { name: /代码质量审计/ }));

    expect(screen.getByRole("radio", { name: /^代码质量/ })).toBeChecked();
    expect(document.querySelector("[data-live-verification-section]")).toBeNull();
    expect(document.querySelector("[data-static-only-domain-note]")).toHaveTextContent("纯静态深度分析");

    // Switching template to "性能优化审计" keeps static-only note and updates domain to "performance"
    await user.click(trigger);
    await user.click(await screen.findByRole("option", { name: /性能优化审计/ }));
    expect(screen.getByRole("radio", { name: /^运行效率/ })).toBeChecked();
    expect(document.querySelector("[data-live-verification-section]")).toBeNull();

    await user.click(screen.getByRole("button", { name: "创建并启动审计" }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
    expect(save.mock.calls[0][0]).toEqual(
      expect.objectContaining({
        project_id: "proj-1",
        audit_domain: "performance",
        prompt_template_id: "tpl-perf",
      }),
    );
    expect(save.mock.calls[0][0]).not.toHaveProperty("live_verification");
  });

  it("allows manual domain override that resists subsequent template changes", async () => {
    const save = vi.fn().mockResolvedValue({ id: "task-override" });
    render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <CreateAgentTaskDialog open onOpenChange={vi.fn()} createStaticTask={save} initialProjectId="proj-1" />
      </MemoryRouter>,
    );
    const user = userEvent.setup();
    await screen.findByText("main");
    const trigger = await screen.findByRole("combobox", { name: "预设提示词模板" });

    // Manually choose "安全审计"
    await user.click(screen.getByRole("radio", { name: /^安全审计/ }));
    expect(screen.getByRole("radio", { name: /^安全审计/ })).toBeChecked();

    // Switching template to "代码质量审计" must NOT override user's manual selection
    await user.click(trigger);
    await user.click(await screen.findByRole("option", { name: /代码质量审计/ }));
    expect(screen.getByRole("radio", { name: /^安全审计/ })).toBeChecked();
    expect(document.querySelector("[data-live-verification-section]")).not.toBeNull();

    await user.click(screen.getByRole("button", { name: "创建并启动审计" }));
    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
    expect(save.mock.calls[0][0]).toEqual(
      expect.objectContaining({
        audit_domain: "security",
        prompt_template_id: "tpl-quality",
      }),
    );
  });
});

describe("FindingsPanel — domain tabs, metrics & hiding PoC badges", () => {
  it("stays unchanged on pure security runs (no domain filter tabs or indicators)", () => {
    const secFinding = makeFinding({ id: "f-sec-only" });
    const { container } = render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <FindingsPanel
          findings={[secFinding]}
          legacy={false}
          canTriage={false}
          focusId={null}
          refresh={vi.fn()}
          auditDomain="security"
        />
      </MemoryRouter>,
    );

    expect(container.querySelector("[data-domain-filter-tabs]")).toBeNull();
    expect(container.querySelector("[data-issue-domain]")).toBeNull();
    expect(screen.getAllByText(/实弹盲测/).length).toBeGreaterThan(0);
  });

  it("renders domain filter tabs with counts, domain metrics, and hides PoC/live-repro badges on quality & performance", async () => {
    const secFinding = makeFinding({
      id: "f-sec",
      issue_domain: "security",
      title: "SQL Injection in search",
      verification_tier: "tier_a_live_verified",
      verification_status: "live_confirmed",
      has_poc: true,
      poc_code: "curl https://target.test/search?q=1",
    });
    const qualFinding = makeFinding({
      id: "f-qual",
      issue_domain: "quality",
      vulnerability_type: "high_cyclomatic_complexity",
      severity: "medium",
      title: "Overly complex order handler",
      cwe_id: null,
      verification_tier: "tier_c_static",
      verification_status: null,
      has_poc: false,
      domain_metrics: {
        cyclomatic_complexity: 18,
        cognitive_complexity: 24,
        nesting_depth: 5,
        loc: 112,
        clone_lines: 20,
        peer_locations: ["src/a.py:10-30", "src/b.py:15-35"],
        cycle_path: ["orders/service.py", "billing/calc.py", "orders/service.py"],
      },
    });
    const perfFinding = makeFinding({
      id: "f-perf",
      issue_domain: "performance",
      vulnerability_type: "n_plus_one_query",
      severity: "high",
      title: "N+1 query inside order loop",
      cwe_id: null,
      verification_tier: "tier_c_static",
      verification_status: null,
      has_poc: false,
      domain_metrics: {
        bottleneck_kind: "n_plus_one_query",
        complexity_before: "O(N) DB round-trips",
        complexity_after: "O(1) batched query",
        expected_gain: "10x-50x lower latency",
      },
    });

    const user = userEvent.setup();
    const { container } = render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <FindingsPanel
          findings={[secFinding, qualFinding, perfFinding]}
          legacy={false}
          canTriage={false}
          focusId={null}
          refresh={vi.fn()}
          taskId="task-1"
          auditDomain="all"
        />
      </MemoryRouter>,
    );

    const tabs = container.querySelector("[data-domain-filter-tabs]") as HTMLElement;
    expect(tabs).not.toBeNull();
    expect(within(tabs).getByRole("button", { name: /全部\s*3/ })).toBeVisible();
    expect(within(tabs).getByRole("button", { name: /安全\s*1/ })).toBeVisible();
    expect(within(tabs).getByRole("button", { name: /代码质量\s*1/ })).toBeVisible();
    expect(within(tabs).getByRole("button", { name: /运行效率\s*1/ })).toBeVisible();

    // Filter to quality
    await user.click(within(tabs).getByRole("button", { name: /代码质量\s*1/ }));
    expect(screen.getByText("Overly complex order handler")).toBeVisible();
    expect(screen.queryByText("SQL Injection in search")).toBeNull();

    const qualMetrics = container.querySelector('[data-domain-metrics="quality"]') as HTMLElement;
    expect(qualMetrics).toHaveTextContent("CC 18");
    expect(qualMetrics).toHaveTextContent("Cog 24");
    expect(qualMetrics).toHaveTextContent("嵌套 5");
    expect(qualMetrics).toHaveTextContent("112 行");
    expect(qualMetrics).toHaveTextContent("重复 20 行");
    expect(qualMetrics).toHaveTextContent("2 处相似");
    expect(qualMetrics).toHaveTextContent("orders/service.py → billing/calc.py → orders/service.py");

    // Ensure PoC / live reproduction badges and VerificationPacketCard are hidden on quality finding
    expect(screen.queryByText(/实弹盲测/)).toBeNull();
    expect(screen.queryByText(/Tier C/)).toBeNull();
    expect(container.querySelector("[data-confirmation-state]")).toBeNull();
    expect(screen.queryByRole("button", { name: /盲测复现/ })).toBeNull();
    expect(container.querySelector('[data-domain-metrics-detail="quality"]')).toHaveTextContent("src/a.py:10-30");

    // Filter to performance
    await user.click(within(tabs).getByRole("button", { name: /运行效率\s*1/ }));
    expect(screen.getByText("N+1 query inside order loop")).toBeVisible();
    const perfMetrics = container.querySelector('[data-domain-metrics="performance"]') as HTMLElement;
    expect(perfMetrics).toHaveTextContent("瓶颈: n_plus_one_query");
    expect(perfMetrics).toHaveTextContent("O(N) DB round-trips → O(1) batched query");
    expect(perfMetrics).toHaveTextContent("预期收益: 10x-50x lower latency");
    expect(screen.queryByText(/实弹盲测/)).toBeNull();
    expect(container.querySelector("[data-confirmation-state]")).toBeNull();

    // Filter back to security — security rendering stays intact
    await user.click(within(tabs).getByRole("button", { name: /安全\s*1/ }));
    expect(screen.getByText("SQL Injection in search")).toBeVisible();
    expect(screen.getAllByText(/实弹盲测/).length).toBeGreaterThan(0);
    expect(container.querySelector("[data-confirmation-state]")).not.toBeNull();
  });
});

describe("StageExecutionViews — Phase 0 quality & performance hotspots", () => {
  it("hides Phase 0 hotspot section cleanly on pure security runs", () => {
    const { container } = render(
      <DomainHotspotsSection task={makeTask({ repo_stats: null, attack_surface_summary: null })} />,
    );
    expect(container.querySelector("[data-phase0-domain-hotspots]")).toBeNull();
  });

  it("renders compact quality and performance hotspot files and key counts inside StageHuntingView", async () => {
    const hotspotTask = makeTask({
      repo_stats: {
        quality_hotspots: {
          hotspots: {
            "backend/app/orders.py": 88.5,
            "backend/app/billing.py": 64.0,
          },
          metrics_summary: {
            files_scanned: 120,
            total_findings: 9,
            max_cyclomatic_complexity: 22,
            max_cognitive_complexity: 31,
            clone_cluster_count: 3,
            circular_dependency_count: 2,
          },
        },
        performance_hotspots: {
          hotspots: {
            "backend/app/api/list.py": 91.2,
          },
          metrics_summary: {
            files_scanned: 120,
            total_findings: 5,
            n_plus_one_count: 3,
            blocking_async_count: 1,
            redos_count: 1,
            quadratic_count: 0,
          },
        },
      },
    });

    const { container } = render(
      <StageHuntingView task={hotspotTask} slices={[]} treeNodes={[]} notes={[]} />,
    );

    const section = container.querySelector("[data-phase0-domain-hotspots]") as HTMLElement;
    expect(section).not.toBeNull();
    const qualGroup = section.querySelector('[data-domain-hotspots="quality"]') as HTMLElement;
    expect(qualGroup).toHaveTextContent("backend/app/orders.py");
    expect(qualGroup).toHaveTextContent("88.5");
    expect(qualGroup).toHaveTextContent("最大 CC 22");
    expect(qualGroup).toHaveTextContent("克隆簇 3");
    expect(qualGroup).toHaveTextContent("循环依赖 2");

    const perfGroup = section.querySelector('[data-domain-hotspots="performance"]') as HTMLElement;
    expect(perfGroup).toHaveTextContent("backend/app/api/list.py");
    expect(perfGroup).toHaveTextContent("91.2");
    expect(perfGroup).toHaveTextContent("N+1 3");
    expect(perfGroup).toHaveTextContent("异步阻塞 1");
    expect(perfGroup).toHaveTextContent("ReDoS 1");
  });
});
