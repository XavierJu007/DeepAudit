import { act, cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactElement } from "react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import type { AgentFinding } from "@/shared/api/agentTasks";
import { FindingCard } from "../components/findings-panel/FindingCard";
import { FindingsToolbar } from "../components/findings-panel/FindingsToolbar";
import { emptyFilters, type FindingsTabGroup } from "../components/findings-panel/helpers";
import { finding } from "./fixtures";

function renderWithRouter(ui: ReactElement) {
  return render(
    <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>{ui}</MemoryRouter>,
  );
}

function emptyGroups(): Record<FindingsTabGroup, AgentFinding[]> {
  return {
    confirmed: [],
    review: [],
    rejected: [],
    suppressed: [],
  };
}

function renderCard(item: AgentFinding, options?: { open?: boolean; showDomainUI?: boolean }) {
  const onToggleOpen = vi.fn();
  const rendered = renderWithRouter(
    <FindingCard
      item={item}
      open={options?.open ?? false}
      onToggleOpen={onToggleOpen}
      legacy={false}
      canTriage={false}
      showDomainUI={options?.showDomainUI ?? true}
      revokingRuleId={null}
      onRevokeSuppression={vi.fn()}
      refresh={vi.fn()}
    />,
  );
  return { ...rendered, onToggleOpen };
}

beforeEach(async () => {
  await act(() => i18n.changeLanguage("en-US"));
});

afterEach(() => {
  cleanup();
  document.documentElement.removeAttribute("data-theme");
  vi.restoreAllMocks();
});

describe("v34 FindingCard domain badges and metadata chips", () => {
  it("renders crisp theme-token domain badges for security, quality, and performance", () => {
    const cases = [
      {
        domain: "security" as const,
        label: "Security",
        expectedClass: "text-muted-foreground",
      },
      {
        domain: "quality" as const,
        label: "Code Quality",
        expectedClass: "text-primary",
      },
      {
        domain: "performance" as const,
        label: "Performance",
        expectedClass: "text-warning",
      },
    ];

    for (const entry of cases) {
      const { container, unmount } = renderCard(
        finding({ id: `f-${entry.domain}`, issue_domain: entry.domain, title: `Item ${entry.domain}` }),
      );
      const badge = container.querySelector(`[data-issue-domain="${entry.domain}"]`) as HTMLElement;
      expect(badge).not.toBeNull();
      expect(badge).toHaveTextContent(entry.label);
      expect(badge.className).toContain("rounded-[var(--radius-pill)]");
      expect(badge.className).toContain("border");
      expect(badge.className).toContain(entry.expectedClass);
      unmount();
    }
  });

  it("hides domain badge when showDomainUI is false", () => {
    const { container } = renderCard(
      finding({ id: "f-sec-quiet", issue_domain: "security", title: "Plain security issue" }),
      { showDomainUI: false },
    );
    expect(container.querySelector("[data-issue-domain]")).toBeNull();
  });

  it("renders single non-duplicated metadata chips on performance findings", () => {
    const { container } = renderCard(
      finding({
        id: "f-perf-1",
        issue_domain: "performance",
        title: "N+1 invoice query",
        cwe_id: null,
        domain_metrics: {
          bottleneck_kind: "n_plus_one_query",
          complexity_before: "O(N) DB round-trips",
          complexity_after: "O(1) batched query",
          expected_gain: "10x-50x lower latency",
        },
      }),
    );

    const metrics = container.querySelector('[data-domain-metrics="performance"]') as HTMLElement;
    expect(metrics).not.toBeNull();
    const kindChip = within(metrics).getByText("Bottleneck: n_plus_one_query");
    const complexityChip = within(metrics).getByText("O(N) DB round-trips → O(1) batched query");
    const gainChip = within(metrics).getByText("Gain: 10x-50x lower latency");

    expect(kindChip.getAttribute("data-domain-metric-chip")).toBe("bottleneck_kind");
    expect(kindChip.className).toContain("border-warning/35");
    expect(complexityChip.getAttribute("data-domain-metric-chip")).toBe("complexity");
    expect(complexityChip.className).toContain("bg-surface-raised");
    expect(gainChip.getAttribute("data-domain-metric-chip")).toBe("expected_gain");
    expect(gainChip.className).toContain("border-success/35");

    expect(screen.getAllByText("Bottleneck: n_plus_one_query")).toHaveLength(1);
    expect(screen.getAllByText("O(N) DB round-trips → O(1) batched query")).toHaveLength(1);
    expect(screen.getAllByText("Gain: 10x-50x lower latency")).toHaveLength(1);
  });

  it("handles partial complexity_before / complexity_after without stray arrows and omits empty metrics", () => {
    const beforeOnly = renderCard(
      finding({
        id: "f-perf-before",
        issue_domain: "performance",
        domain_metrics: { complexity_before: "O(N^2)" },
      }),
    );
    const beforeChip = beforeOnly.container.querySelector('[data-domain-metric-chip="complexity"]');
    expect(beforeChip).toHaveTextContent("O(N^2)");
    expect(beforeChip).not.toHaveTextContent("→");
    beforeOnly.unmount();

    const afterOnly = renderCard(
      finding({
        id: "f-perf-after",
        issue_domain: "performance",
        domain_metrics: { complexity_after: "O(N)" },
      }),
    );
    const afterChip = afterOnly.container.querySelector('[data-domain-metric-chip="complexity"]');
    expect(afterChip).toHaveTextContent("O(N)");
    expect(afterChip).not.toHaveTextContent("→");
    afterOnly.unmount();

    const empty = renderCard(
      finding({
        id: "f-perf-empty",
        issue_domain: "performance",
        domain_metrics: { bottleneck_kind: "   ", expected_gain: "" },
      }),
    );
    expect(empty.container.querySelector('[data-domain-metrics="performance"]')).toBeNull();
    expect(empty.container.querySelector("[data-domain-metric-chip]")).toBeNull();
  });

  it("renders metadata chips alongside DomainMetricsSummary for quality findings and never on security", () => {
    const qual = renderCard(
      finding({
        id: "f-qual-1",
        issue_domain: "quality",
        title: "Deeply nested dispatcher",
        cwe_id: null,
        domain_metrics: {
          cyclomatic_complexity: 22,
          bottleneck_kind: "god_function",
          complexity_before: "CC 22",
          complexity_after: "CC <= 10",
          expected_gain: "Lower review & defect risk",
        },
      }),
    );

    expect(qual.container.querySelector('[data-domain-metrics="quality"]')).toHaveTextContent("CC 22");
    const qualChips = qual.container.querySelector('[data-domain-metric-chips="quality"]') as HTMLElement;
    expect(qualChips).not.toBeNull();
    expect(within(qualChips).getByText("Bottleneck: god_function")).toBeVisible();
    expect(within(qualChips).getByText("CC 22 → CC <= 10")).toBeVisible();
    expect(within(qualChips).getByText("Gain: Lower review & defect risk")).toBeVisible();
    qual.unmount();

    const sec = renderCard(
      finding({
        id: "f-sec-no-chips",
        issue_domain: "security",
        title: "SQLi",
        domain_metrics: {
          bottleneck_kind: "should_not_render",
          complexity_before: "O(N^2)",
          complexity_after: "O(N)",
          expected_gain: "hidden_on_security",
        },
      }),
    );
    expect(sec.container.querySelector("[data-domain-metrics]")).toBeNull();
    expect(sec.container.querySelector("[data-domain-metric-chips]")).toBeNull();
    expect(sec.container.querySelector("[data-domain-metric-chip]")).toBeNull();
    expect(screen.queryByText(/should_not_render/)).toBeNull();
    expect(screen.queryByText(/hidden_on_security/)).toBeNull();
  });

  it("renders performance details when expanded and uses theme-neutral tokens across all 4 themes", async () => {
    await act(() => i18n.changeLanguage("zh-CN"));
    for (const theme of ["nixie", "tactical", "arcade", "daylight"] as const) {
      document.documentElement.setAttribute("data-theme", theme);
      const { container, unmount } = renderCard(
        finding({
          id: `f-perf-${theme}`,
          issue_domain: "performance",
          title: `阻塞异步 IO (${theme})`,
          domain_metrics: {
            bottleneck_kind: "event_loop_blocking",
            complexity_before: "O(N)",
            complexity_after: "O(1)",
            expected_gain: "更低 p99",
          },
        }),
        { open: true },
      );

      expect(container.querySelector('[data-issue-domain="performance"]')).toHaveTextContent("运行效率");
      expect(container.querySelector('[data-domain-metrics="performance"]')).toHaveTextContent(
        "瓶颈: event_loop_blocking",
      );
      expect(container.querySelector('[data-domain-metrics-detail="performance"]')).toHaveTextContent(
        "O(N) → O(1)",
      );
      unmount();
    }
  });
});

describe("v34 FindingsToolbar optional domain filter pills", () => {
  it("stays backward compatible when domain props are omitted", () => {
    const { container } = renderWithRouter(
      <FindingsToolbar
        focusId={null}
        focused={undefined}
        refresh={vi.fn()}
        available={["confirmed", "review"]}
        group="confirmed"
        groups={emptyGroups()}
        legacy={false}
        onSelectGroup={vi.fn()}
        filters={emptyFilters}
        onChangeFilter={vi.fn()}
        vulnerabilityTypes={[]}
        hasFilters={false}
        onClearFilters={vi.fn()}
        canTriage={false}
        activeLang="en"
        untranslatedCount={0}
        translating={false}
        onLocalizeFindings={vi.fn()}
        exportingPatch={false}
        onExportPatch={vi.fn()}
        onOpenPrModal={vi.fn()}
        diffOpen={false}
        onToggleDiff={vi.fn()}
      />,
    );

    expect(container.querySelector("[data-domain-filter-tabs]")).toBeNull();
    expect(screen.getByRole("searchbox", { name: "Search findings or CWE…" })).toBeVisible();
  });

  it("renders domain filter pills with default 'all' selection and fires onChangeDomainFilter", async () => {
    const user = userEvent.setup();
    const onChangeDomainFilter = vi.fn();
    const { container } = renderWithRouter(
      <FindingsToolbar
        focusId={null}
        focused={undefined}
        refresh={vi.fn()}
        showDomainUI
        domainCounts={{ all: 6, security: 2, quality: 3, performance: 1 }}
        onChangeDomainFilter={onChangeDomainFilter}
        available={["confirmed", "review"]}
        group="confirmed"
        groups={emptyGroups()}
        legacy={false}
        onSelectGroup={vi.fn()}
        filters={emptyFilters}
        onChangeFilter={vi.fn()}
        vulnerabilityTypes={[]}
        hasFilters={false}
        onClearFilters={vi.fn()}
        canTriage={false}
        activeLang="en"
        untranslatedCount={0}
        translating={false}
        onLocalizeFindings={vi.fn()}
        exportingPatch={false}
        onExportPatch={vi.fn()}
        onOpenPrModal={vi.fn()}
        diffOpen={false}
        onToggleDiff={vi.fn()}
      />,
    );

    const group = container.querySelector("[data-domain-filter-tabs]") as HTMLElement;
    expect(group).not.toBeNull();

    const allPill = within(group).getByRole("button", { name: /All\s*6/ });
    const secPill = within(group).getByRole("button", { name: /Security\s*2/ });
    const qualPill = within(group).getByRole("button", { name: /Code Quality\s*3/ });
    const perfPill = within(group).getByRole("button", { name: /Performance\s*1/ });

    expect(allPill).toHaveAttribute("aria-pressed", "true");
    expect(secPill).toHaveAttribute("aria-pressed", "false");
    expect(qualPill.className).toContain("rounded-[var(--radius-pill)]");
    expect(perfPill.className).toContain("rounded-[var(--radius-pill)]");

    await user.click(qualPill);
    expect(onChangeDomainFilter).toHaveBeenLastCalledWith("quality");

    await user.click(perfPill);
    expect(onChangeDomainFilter).toHaveBeenLastCalledWith("performance");

    await user.click(secPill);
    expect(onChangeDomainFilter).toHaveBeenLastCalledWith("security");
  });

  it("does not render dead domain filter buttons when domainCounts or handler is missing", () => {
    const { container } = renderWithRouter(
      <FindingsToolbar
        focusId={null}
        focused={undefined}
        refresh={vi.fn()}
        showDomainUI
        available={["confirmed", "review"]}
        group="confirmed"
        groups={emptyGroups()}
        legacy={false}
        onSelectGroup={vi.fn()}
        filters={emptyFilters}
        onChangeFilter={vi.fn()}
        vulnerabilityTypes={[]}
        hasFilters={false}
        onClearFilters={vi.fn()}
        canTriage={false}
        activeLang="en"
        untranslatedCount={0}
        translating={false}
        onLocalizeFindings={vi.fn()}
        exportingPatch={false}
        onExportPatch={vi.fn()}
        onOpenPrModal={vi.fn()}
        diffOpen={false}
        onToggleDiff={vi.fn()}
      />,
    );

    expect(container.querySelector("[data-domain-filter-tabs]")).toBeNull();
  });
});
