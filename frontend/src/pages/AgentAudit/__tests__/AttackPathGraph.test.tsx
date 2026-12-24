import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { AttackPathGraph, type CallChainItem } from "../components/AttackPathGraph";
import { SurfacePanel } from "../components/SurfacePanel";
import { task } from "./fixtures";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const SAMPLE_CHAINS: CallChainItem[] = [
  {
    chain_id: "chain-1",
    entrypoint_label: "POST /api/exec",
    entrypoint_file: "src/routes.ts",
    sink_label: "child_process.exec",
    sink_file: "src/runner.ts",
    sink_line: 42,
    hop_count: 4,
    severity: "high",
    cwe_id: "CWE-78",
    pattern_id: "cmd_exec",
    edge_kinds: ["middleware", "di_binding", "polymorphic_impl"],
    hops: [
      { symbol_id: "s1", symbol: "execRoute", file_path: "src/routes.ts", line: 10, edge_kind: "entrypoint" },
      { symbol_id: "s2", symbol: "authGuard", file_path: "src/auth.ts", line: 12, edge_kind: "middleware" },
      { symbol_id: "s3", symbol: "RunnerService.run", file_path: "src/service.ts", line: 24, edge_kind: "di_binding" },
      { symbol_id: "s4", symbol: "ShellRunner.exec", file_path: "src/runner.ts", line: 42, edge_kind: "polymorphic_impl" },
    ],
    guards_along_chain: [
      { file_path: "src/service.ts", line: 20, symbol: "RunnerService.run", kind: "auth_check", detail: "require_admin(user)" },
    ],
  },
  {
    chain_id: "chain-2",
    entrypoint_label: "GET /api/jobs",
    entrypoint_file: "src/jobs.ts",
    sink_label: "eval",
    sink_file: "src/worker.ts",
    sink_line: 88,
    hop_count: 3,
    severity: "critical",
    cwe_id: "CWE-94",
    edge_kinds: ["async_task", "ambiguous_candidate"],
    hops: [
      { symbol_id: "j1", symbol: "enqueueJob", file_path: "src/jobs.ts", line: 5, edge_kind: "entrypoint" },
      { symbol_id: "j2", symbol: "dispatch", file_path: "src/queue.ts", line: 18, edge_kind: "async_task" },
      { symbol_id: "j3", symbol: "runEval", file_path: "src/worker.ts", line: 88, edge_kind: "ambiguous_candidate" },
    ],
    guards_along_chain: [],
  },
];

const SUMMARIES: Record<string, unknown> = {
  s3: {
    symbol_key: "RunnerService.run",
    file_path: "src/service.ts",
    line_start: 24,
    tainted_params_to_sink: ["cmd"],
    tainted_params_to_return: ["stdout"],
    sanitizers: ["shellEscape"],
    auth_checks: ["require_admin"],
  },
};

function parseTranslateX(transform: string | null): number {
  const match = /translate\(([-\d.]+)\s+([-\d.]+)\)/.exec(transform || "");
  return match ? Number(match[1]) : 0;
}

describe("AttackPathGraph", () => {
  it("renders layered DAG nodes, styled hairline edges, and edge-kind legend", () => {
    render(<AttackPathGraph chains={SAMPLE_CHAINS} compositionalSummaries={SUMMARIES} />);

    const svg = screen.getByRole("img", { name: "攻击路径拓扑图" });
    const entryNode = svg.querySelector('[data-node-id="chain-1::s1"]');
    const guardNode = svg.querySelector('[data-node-id="chain-1::s2"]');
    const hopNode = svg.querySelector('[data-node-id="chain-1::s3"]');
    const sinkNode = svg.querySelector('[data-node-id="chain-1::s4"]');

    expect(entryNode).not.toBeNull();
    expect(guardNode).not.toBeNull();
    expect(hopNode).not.toBeNull();
    expect(sinkNode).not.toBeNull();

    const x1 = parseTranslateX(entryNode!.getAttribute("transform"));
    const x2 = parseTranslateX(guardNode!.getAttribute("transform"));
    const x3 = parseTranslateX(hopNode!.getAttribute("transform"));
    const x4 = parseTranslateX(sinkNode!.getAttribute("transform"));
    expect(x1).toBeLessThan(x2);
    expect(x2).toBeLessThan(x3);
    expect(x3).toBeLessThan(x4);

    expect(svg.querySelector('[data-edge-kind="middleware"]')).not.toBeNull();
    expect(svg.querySelector('[data-edge-kind="di_binding"]')).not.toBeNull();
    expect(svg.querySelector('[data-edge-kind="polymorphic_impl"]')).not.toBeNull();

    const legend = screen.getByLabelText("边类型");
    expect(within(legend).getByText("直接调用")).toBeVisible();
    expect(within(legend).getByText("多态实现")).toBeVisible();
    expect(within(legend).getByText("依赖注入")).toBeVisible();
    expect(within(legend).getByText("中间件")).toBeVisible();
    expect(within(legend).getByText("异步 / 回调 / 事件")).toBeVisible();
    expect(within(legend).getByText("候选模糊")).toBeVisible();
  });

  it("supports zoom +, -, Reset (clamped) and mouse drag panning", async () => {
    const user = userEvent.setup();
    render(<AttackPathGraph chains={[SAMPLE_CHAINS[0]]} />);

    const zoomValue = screen.getByTestId("attack-graph-zoom-value");
    const zoomIn = screen.getByRole("button", { name: "放大" });
    const zoomOut = screen.getByRole("button", { name: "缩小" });
    const reset = screen.getByRole("button", { name: "重置" });
    const viewport = screen.getByTestId("attack-graph-viewport");

    expect(zoomValue).toHaveTextContent("100%");
    await user.click(zoomIn);
    expect(zoomValue).toHaveTextContent("120%");
    expect(viewport.getAttribute("transform")).toContain("scale(1.2)");

    for (let i = 0; i < 10; i += 1) {
      if (zoomIn.hasAttribute("disabled")) break;
      await user.click(zoomIn);
    }
    expect(zoomValue).toHaveTextContent("220%");
    expect(zoomIn).toBeDisabled();

    for (let i = 0; i < 15; i += 1) {
      if (zoomOut.hasAttribute("disabled")) break;
      await user.click(zoomOut);
    }
    expect(zoomValue).toHaveTextContent("50%");
    expect(zoomOut).toBeDisabled();

    const canvas = screen.getByRole("img", { name: "攻击路径拓扑图" }).parentElement!;
    fireEvent.mouseDown(canvas, { button: 0, clientX: 100, clientY: 100 });
    fireEvent.mouseMove(canvas, { clientX: 145, clientY: 120 });
    fireEvent.mouseUp(canvas);
    expect(viewport.getAttribute("transform")).toContain("translate(45 20)");

    await user.click(reset);
    expect(zoomValue).toHaveTextContent("100%");
    expect(viewport.getAttribute("transform")).toBe("translate(0 0) scale(1)");
  });

  it("opens Node Inspector on click with file:line, guards, summary, copy, and jump callback", async () => {
    const user = userEvent.setup();
    const onSelectNode = vi.fn();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    render(
      <AttackPathGraph
        chains={SAMPLE_CHAINS}
        compositionalSummaries={SUMMARIES}
        onSelectNode={onSelectNode}
      />,
    );

    await user.click(screen.getByRole("button", { name: /RunnerService\.run/ }));
    const inspector = screen.getByRole("region", { name: "节点详情" });
    expect(within(inspector).getByText("RunnerService.run")).toBeVisible();
    expect(within(inspector).getByText("src/service.ts:24")).toBeVisible();
    expect(within(inspector).getByText(/di_binding/)).toBeVisible();
    expect(within(inspector).getByText("require_admin(user)")).toBeVisible();
    expect(within(inspector).getByText("cmd")).toBeVisible();
    expect(within(inspector).getByText("stdout")).toBeVisible();
    expect(within(inspector).getByText("shellEscape")).toBeVisible();
    expect(within(inspector).getByText("require_admin")).toBeVisible();

    await user.click(within(inspector).getByRole("button", { name: "复制位置" }));
    expect(writeText).toHaveBeenCalledWith("src/service.ts:24");

    await user.click(within(inspector).getByRole("button", { name: "跳转定位" }));
    expect(onSelectNode).toHaveBeenCalledTimes(1);
    expect(onSelectNode.mock.calls[0][0]).toMatchObject({
      symbol: "RunnerService.run",
      file_path: "src/service.ts",
      line_start: 24,
      incoming_edge_kind: "di_binding",
    });

    await user.click(within(inspector).getByRole("button", { name: "关闭详情" }));
    expect(screen.queryByRole("region", { name: "节点详情" })).toBeNull();
  });

  it("switches chains using ThemedSelect and renders the selected chain edges", async () => {
    const user = userEvent.setup();
    render(<AttackPathGraph chains={SAMPLE_CHAINS} />);

    const selector = screen.getByRole("combobox", { name: "选择调用链" });
    await user.click(selector);
    await user.click(await screen.findByRole("option", { name: /GET \/api\/jobs/ }));

    const svg = screen.getByRole("img", { name: "攻击路径拓扑图" });
    expect(svg.querySelector('[data-edge-kind="async_task"]')).not.toBeNull();
    expect(svg.querySelector('[data-edge-kind="ambiguous_candidate"]')).not.toBeNull();
    expect(svg.querySelector('[data-node-id="chain-2::j3"]')).not.toBeNull();
  });

  it("toggles SurfacePanel multi-hop call chains between list and graph views", async () => {
    const user = userEvent.setup();
    render(
      <SurfacePanel
        task={task({
          repo_stats: {
            call_chains: SAMPLE_CHAINS,
            compositional_summaries: SUMMARIES,
          },
        })}
        notes={[]}
        signals={[]}
        onSignal={vi.fn()}
      />,
    );

    const section = screen.getByRole("region", { name: "多跳调用链" });
    expect(section.querySelector("details")).not.toBeNull();
    expect(within(section).getByRole("button", { name: "列表" })).toHaveAttribute("aria-pressed", "true");

    await user.click(within(section).getByRole("button", { name: "拓扑图" }));
    expect(within(section).getByRole("img", { name: "攻击路径拓扑图" })).toBeVisible();
    expect(section.querySelector("details")).toBeNull();
  });
});
