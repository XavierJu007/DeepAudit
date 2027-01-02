import { act, cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import type { AgentFinding } from "@/shared/api/agentTasks";
import {
  collectRoleActivityGroups,
  compactPath,
  formatRailTime,
  LiveActivityRail,
  resolveAgentRole,
  translateToolCall,
  translateTraceEventRow,
  type LiveActivityRailProps,
  type RailActivityItem,
  type RailRoleGroup,
  type RailRoleKey,
} from "../components/LiveActivityRail";
import { emptyTrace, reduceTrace } from "../trace";
import { finding, task, treeNodes } from "./fixtures";

function makeTraceHook(events: Array<Record<string, unknown>>): LiveActivityRailProps["trace"] {
  const snapshot = reduceTrace(emptyTrace(), events);
  return {
    journal: {
      subscribe: () => () => {},
      getSnapshot: () => snapshot,
      reset: vi.fn(),
      append: vi.fn(),
      prepend: vi.fn(),
      setState: vi.fn(),
    },
    loading: false,
    hasMore: false,
    loadMore: vi.fn(),
    reset: vi.fn(),
  } as unknown as LiveActivityRailProps["trace"];
}

afterEach(async () => {
  cleanup();
  await act(() => i18n.changeLanguage("zh"));
});

describe("v33 LiveActivityRail per-agent sub-groups", () => {
  it("preserves all exported types and helper functions", () => {
    const role: RailRoleKey = resolveAgentRole("hunter", "hunter-1", "Auth Hunter");
    expect(role).toBe("hunter");
    expect(compactPath("a/b/c/Auth.java", 2)).toBe("c/Auth.java");
    expect(formatRailTime("2026-01-01T14:30:00Z")).toMatch(/^\d{2}:\d{2}$/);
    expect(formatRailTime(null)).toBe("");
    expect(
      translateToolCall({ name: "read_code", input: '{"file_path":"src/app.ts"}', output: "" }),
    ).toContain("src/app.ts");

    const sampleItem: RailActivityItem = {
      id: "i1",
      role,
      agentLabel: "Auth Hunter",
      text: "读 src/app.ts",
      time: "14:30",
      timestampMs: 0,
    };
    const sampleGroup: RailRoleGroup = {
      role,
      items: [sampleItem],
      agentGroups: [],
      latestOrder: 1,
      hasRunning: false,
    };
    expect(sampleGroup.items).toHaveLength(1);

    const state = reduceTrace(emptyTrace(), [
      {
        id: "ev-1",
        event_type: "finding_new",
        agent_id: "hunter-1",
        finding_id: "f-1",
        sequence: 1,
        timestamp: "2026-01-01T14:30:00Z",
      },
    ]);
    const findingsMap = new Map<string, AgentFinding>([
      ["f-1", finding({ id: "f-1", title: "SQL Injection" })],
    ]);
    const row = state.rows[0];
    expect(row.kind).toBe("event");
    if (row.kind === "event") {
      expect(translateTraceEventRow(row, findingsMap)).toContain("SQL Injection");
    }
  });

  it("splits parallel hunters into distinct T1/T2/T3 sub-groups ordered by latest activity while preserving agentLabel and agent_id", () => {
    const traceHook = makeTraceHook([
      {
        id: "h1-r1",
        event_type: "tool_result",
        agent_id: "hunter-2",
        tool_name: "read_code",
        tool_input: { file_path: "src/auth/Login.java", start_line: 1, end_line: 50 },
        sequence: 1,
        timestamp: "2026-01-01T14:01:00Z",
      },
      {
        id: "h2-r1",
        event_type: "tool_result",
        agent_id: "hunter-3",
        tool_name: "code_search",
        tool_input: { query: "createQuery" },
        tool_output: { total: 4 },
        sequence: 2,
        timestamp: "2026-01-01T14:02:00Z",
      },
      {
        id: "h10-r1",
        event_type: "tool_call",
        agent_id: "hunter-10",
        tool_name: "read_code",
        tool_input: { file_path: "src/job/QuartzJob.java", start_line: 10, end_line: 40 },
        sequence: 3,
        timestamp: "2026-01-01T14:03:00Z",
      },
      {
        id: "h2-r2",
        event_type: "tool_result",
        agent_id: "hunter-3",
        tool_name: "read_code",
        tool_input: { file_path: "src/dao/UserDao.java" },
        sequence: 4,
        timestamp: "2026-01-01T14:04:00Z",
      },
    ]);

    const nodes = treeNodes([
      { agent_id: "hunter-10", agent_name: "Quartz Slice", role: "hunter", status: "running" },
      { agent_id: "hunter-2", agent_name: "Auth Slice", role: "hunter", status: "completed" },
      { agent_id: "hunter-3", agent_name: "SQLi Slice", role: "hunter", status: "completed" },
    ]);

    render(
      <LiveActivityRail
        task={task({ status: "running", current_phase: "hunting", tool_calls_count: 4 })}
        findings={[]}
        trace={traceHook}
        treeNodes={nodes}
        isRunning
        onSelectFinding={vi.fn()}
        onOpenDebugTrace={vi.fn()}
      />,
    );

    const activitySection = screen.getByRole("region", { name: "按角色分组的实时动态" });
    expect(within(activitySection).getByText("狩猎员")).toBeVisible();
    expect(within(activitySection).getByText("1/3 运行中")).toBeVisible();

    // Natural ID order assigns hunter-2 -> T1, hunter-3 -> T2, hunter-10 -> T3.
    // Display order follows latest activity: T2 (seq 4), T3 (seq 3), T1 (seq 1).
    const groups = within(activitySection).getAllByRole("group");
    expect(groups.map((el) => el.getAttribute("data-agent-id"))).toEqual([
      "hunter-3",
      "hunter-10",
      "hunter-2",
    ]);
    expect(groups.map((el) => el.getAttribute("data-agent-slot"))).toEqual(["T2", "T3", "T1"]);
    expect(groups.map((el) => el.getAttribute("aria-label"))).toEqual([
      "狩猎员 T2",
      "狩猎员 T3",
      "狩猎员 T1",
    ]);

    // Preserves agentLabel + agent_id inside each sub-group.
    expect(within(groups[0]).getByText("SQLi Slice · hunter-3")).toBeVisible();
    expect(within(groups[1]).getByText("Quartz Slice · hunter-10")).toBeVisible();
    expect(within(groups[2]).getByText("Auth Slice · hunter-2")).toBeVisible();

    // Running indicator only lights up for running hunter T3.
    expect(groups[0]).toHaveAttribute("data-running", "false");
    expect(groups[1]).toHaveAttribute("data-running", "true");
    expect(groups[2]).toHaveAttribute("data-running", "false");
  });

  it("groups file-read, search, tool, and event items per agent and counts scanned events beyond item cap", async () => {
    const user = userEvent.setup();
    const onSelectFinding = vi.fn();
    const events: Array<Record<string, unknown>> = [];
    for (let i = 1; i <= 5; i++) {
      events.push({
        id: `read-${i}`,
        event_type: "tool_result",
        agent_id: "hunter-1",
        tool_name: "read_code",
        tool_input: { file_path: `src/pkg/File${i}.java` },
        sequence: i,
        timestamp: `2026-01-01T14:0${i}:00Z`,
      });
    }
    events.push({
      id: "search-1",
      event_type: "tool_result",
      agent_id: "hunter-1",
      tool_name: "code_search",
      tool_input: { query: "Runtime.exec" },
      tool_output: { matches: ["a", "b"] },
      sequence: 6,
      timestamp: "2026-01-01T14:06:00Z",
    });
    events.push({
      id: "tool-1",
      event_type: "tool_result",
      agent_id: "hunter-1",
      tool_name: "sandbox_exec",
      tool_input: { test_path: "tests/poc_cmd.py" },
      sequence: 7,
      timestamp: "2026-01-01T14:07:00Z",
    });
    events.push({
      id: "ev-finding",
      event_type: "finding_new",
      agent_id: "hunter-1",
      finding_id: "f-cmd",
      sequence: 8,
      timestamp: "2026-01-01T14:08:00Z",
    });

    const nodes = treeNodes([{ agent_id: "hunter-1", agent_name: "Cmd Hunter", role: "hunter" }]);
    const cmdFinding = finding({ id: "f-cmd", title: "Command Injection" });

    render(
      <LiveActivityRail
        task={task({ status: "running", current_phase: "hunting", tool_calls_count: 8 })}
        findings={[cmdFinding]}
        trace={makeTraceHook(events)}
        treeNodes={nodes}
        isRunning
        onSelectFinding={onSelectFinding}
        onOpenDebugTrace={vi.fn()}
      />,
    );

    const group = screen.getByRole("group", { name: "狩猎员 T1" });
    // Header counts reflect ALL scanned events (5 reads, 1 search, 1 tool) even though visible items cap at 6.
    expect(within(group).getByText("读5")).toBeVisible();
    expect(within(group).getByText("搜1")).toBeVisible();
    expect(within(group).getByText("工1")).toBeVisible();

    expect(group.querySelector('[data-activity-kind="read"]')).not.toBeNull();
    expect(group.querySelector('[data-activity-kind="search"]')).not.toBeNull();
    expect(group.querySelector('[data-activity-kind="tool"]')).not.toBeNull();
    expect(group.querySelector('[data-activity-kind="event"]')).not.toBeNull();

    // Finding event row inside the sub-group jumps to the finding.
    await user.click(within(group).getByRole("button", { name: /Command Injection/ }));
    expect(onSelectFinding).toHaveBeenCalledWith("f-cmd");
  });

  it("preserves explicit slot tokens, resolves collisions, and never merges duplicate agent_name nodes", () => {
    const state = reduceTrace(emptyTrace(), [
      {
        id: "e1",
        event_type: "tool_result",
        agent_id: "hunter-t2",
        tool_name: "read_code",
        tool_input: { file_path: "src/a.ts" },
        sequence: 1,
      },
      {
        id: "e2",
        event_type: "tool_result",
        agent_id: "hunter-misc",
        tool_name: "read_code",
        tool_input: { file_path: "src/b.ts" },
        sequence: 2,
      },
      {
        id: "e3",
        event_type: "tool_result",
        agent_id: "critic-a",
        tool_name: "read_code",
        tool_input: { file_path: "src/c.ts" },
        sequence: 3,
      },
      {
        id: "e4",
        event_type: "tool_result",
        agent_id: "critic-b",
        tool_name: "read_code",
        tool_input: { file_path: "src/d.ts" },
        sequence: 4,
      },
    ]);

    const nodes = treeNodes([
      { agent_id: "hunter-t2", agent_name: "Auth Slice", role: "hunter" },
      { agent_id: "hunter-misc", agent_name: "Auth Slice", role: "hunter" },
      { agent_id: "critic-a", agent_name: "Review T1", role: "critic" },
      { agent_id: "critic-b", agent_name: "Second Review T1", role: "critic" },
    ]);

    const roleGroups = collectRoleActivityGroups(state, nodes, new Map());
    const hunterGroup = roleGroups.find((g) => g.role === "hunter");
    expect(hunterGroup?.agentGroups).toHaveLength(2);
    expect(hunterGroup?.agentGroups.map((a) => [a.agentId, a.slotLabel])).toEqual([
      ["hunter-misc", "T1"],
      ["hunter-t2", "T2"],
    ]);

    const criticGroup = roleGroups.find((g) => g.role === "critic");
    expect(criticGroup?.agentGroups).toHaveLength(2);
    // Colliding explicit T1 tokens fall back cleanly to unique sequential T1, T2.
    expect(criticGroup?.agentGroups.map((a) => a.slotLabel).sort()).toEqual(["T1", "T2"]);
  });

  it("surfaces zero-event running agents while running and suppresses stale running state when finished", () => {
    const nodes = treeNodes([
      { agent_id: "hunter-1", agent_name: "Active Slice", role: "hunter", status: "running" },
      { agent_id: "hunter-2", agent_name: "Queued Slice", role: "hunter", status: "running" },
    ]);
    const traceHook = makeTraceHook([
      {
        id: "c1",
        event_type: "tool_call",
        agent_id: "hunter-1",
        tool_name: "read_code",
        tool_input: { file_path: "src/index.ts" },
        sequence: 1,
      },
    ]);

    const { rerender } = render(
      <LiveActivityRail
        task={task({ status: "running", current_phase: "hunting", tool_calls_count: 1 })}
        findings={[]}
        trace={traceHook}
        treeNodes={nodes}
        isRunning
        onSelectFinding={vi.fn()}
        onOpenDebugTrace={vi.fn()}
      />,
    );

    const waitingGroup = screen.getByRole("group", { name: "狩猎员 T2" });
    expect(waitingGroup).toHaveAttribute("data-running", "true");
    expect(within(waitingGroup).getByText("等待执行动作…")).toBeVisible();

    rerender(
      <LiveActivityRail
        task={task({ status: "completed", current_phase: "reporting", tool_calls_count: 1 })}
        findings={[]}
        trace={traceHook}
        treeNodes={nodes}
        isRunning={false}
        onSelectFinding={vi.fn()}
        onOpenDebugTrace={vi.fn()}
      />,
    );

    const finishedGroup = screen.getByRole("group", { name: "狩猎员 T1" });
    expect(finishedGroup).toHaveAttribute("data-running", "false");
    expect(screen.queryByRole("group", { name: "狩猎员 T2" })).toBeNull();
  });

  it("renders English sub-group headers, categories, and parallel counters cleanly across themes", async () => {
    await act(() => i18n.changeLanguage("en"));
    const traceHook = makeTraceHook([
      {
        id: "v1",
        event_type: "tool_result",
        agent_id: "verifier-1",
        tool_name: "read_code",
        tool_input: { file_path: "src/poc1.py" },
        sequence: 1,
      },
      {
        id: "v2",
        event_type: "tool_result",
        agent_id: "verifier-2",
        tool_name: "code_search",
        tool_input: { query: "verifyToken" },
        tool_output: { total: 2 },
        sequence: 2,
      },
    ]);
    const nodes = treeNodes([
      { agent_id: "verifier-1", agent_name: "PoC Runner A", role: "verifier", status: "completed" },
      { agent_id: "verifier-2", agent_name: "PoC Runner B", role: "verifier", status: "failed" },
    ]);

    for (const theme of ["daylight", "nixie", "tactical", "arcade"] as const) {
      document.documentElement.dataset.theme = theme;
      const { unmount } = render(
        <LiveActivityRail
          task={task({ status: "completed", current_phase: "verification", tool_calls_count: 2 })}
          findings={[]}
          trace={traceHook}
          treeNodes={nodes}
          isRunning={false}
          onSelectFinding={vi.fn()}
          onOpenDebugTrace={vi.fn()}
        />,
      );

      expect(screen.getByText("Verifier")).toBeVisible();
      expect(screen.getByText("2 agents")).toBeVisible();
      const t1 = screen.getByRole("group", { name: "Verifier T1" });
      const t2 = screen.getByRole("group", { name: "Verifier T2" });
      expect(within(t1).getByText("File reads")).toBeVisible();
      expect(within(t1).getByText("R1")).toBeVisible();
      expect(within(t2).getByText("Searches")).toBeVisible();
      expect(within(t2).getByText("S1")).toBeVisible();
      unmount();
    }
  });
});
