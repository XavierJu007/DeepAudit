import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { toast } from "sonner";
import i18n from "@/i18n";
import zhAgent from "@/i18n/locales/zh/agent";
import enAgent from "@/i18n/locales/en/agent";
import * as agentTasksApi from "@/shared/api/agentTasks";
import * as interactiveApi from "@/shared/api/interactiveWorkbench";
import * as utils from "@/shared/utils/utils";
import { PocReplayWorkshop } from "../components/PocReplayWorkshop";
import { VariantSweepDialog } from "../components/VariantSweepDialog";
import { VerificationPacketCard } from "../components/VerificationPacketCard";
import { FindingsPanel } from "../components/FindingsPanel";
import { finding } from "./fixtures";

vi.mock("@/shared/api/agentTasks", async (importOriginal) => ({
  ...(await importOriginal<typeof agentTasksApi>()),
  getAgentFindingReviews: vi.fn().mockResolvedValue([]),
  expandAgentTaskSlices: vi.fn(),
}));

const SAMPLE_CURL = [
  "curl -i -X POST 'https://staging.example.com/monitor/job/add' \\",
  "  -H 'Cookie: JSESSIONID=demo-session' \\",
  "  -H 'Content-Type: application/x-www-form-urlencoded' \\",
  "  -d 'invokeTarget=ryTask.ryNoParams'",
].join("\n");

const SAMPLE_DIFF = [
  "--- a/src/JobController.java",
  "+++ b/src/JobController.java",
  "@@ -90,2 +90,3 @@",
  "-invoke(target);",
  "+validateAllowlist(target);",
  "+invoke(target);",
].join("\n");

function setupClipboard() {
  const writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText },
    configurable: true,
  });
  return writeText;
}

function extractPlaceholders(value: string): string[] {
  return [...value.matchAll(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g)]
    .map((m) => m[1])
    .sort();
}

beforeEach(async () => {
  await act(() => i18n.changeLanguage("zh"));
  HTMLElement.prototype.scrollIntoView ??= () => {};
});

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  await act(() => i18n.changeLanguage("zh"));
});

describe("PocReplayWorkshop", () => {
  it("runs isolated sandbox replay (--network none) and renders real stdout, stderr, exit_code, and provenance", async () => {
    const user = userEvent.setup();
    const replaySpy = vi.spyOn(interactiveApi, "replayFindingPoc").mockResolvedValue({
      mode: "sandbox",
      ok: true,
      exit_code: 0,
      stdout: "SANDBOX_CONFIRMED_EXPLOIT",
      stderr: "warn: deprecation notice",
      elapsed_ms: 412,
      sandbox_provenance: {
        image: "shadowlens/sandbox:py312",
        network_mode: "none",
        user: "1000:1000",
        cap_drop: ["ALL"],
      },
    });

    const sandboxFinding = finding({
      id: "f-sandbox-1",
      task_id: "task-v11b",
      verification_tier: "tier_a_poc",
      poc_code: "print('initial poc')",
      verification_artifact: {
        kind: "sandbox_executed",
        not_executed: false,
        format: "script",
      },
    });

    render(
      <PocReplayWorkshop
        open
        onOpenChange={vi.fn()}
        taskId="task-v11b"
        finding={sandboxFinding}
      />,
    );

    const langSelect = screen.getByLabelText("脚本语言");
    expect(langSelect).toHaveValue("python");
    await user.selectOptions(langSelect, "node");

    const editor = screen.getByLabelText("验证脚本");
    expect(editor).toHaveValue("print('initial poc')");
    fireEvent.change(editor, { target: { value: "console.log('SANDBOX_CONFIRMED_EXPLOIT')" } });

    await user.click(screen.getByRole("button", { name: "运行沙箱重放" }));

    await waitFor(() => expect(replaySpy).toHaveBeenCalledTimes(1));
    expect(replaySpy).toHaveBeenCalledWith("task-v11b", "f-sandbox-1", {
      mode: "sandbox",
      script_language: "node",
      script_content: "console.log('SANDBOX_CONFIRMED_EXPLOIT')",
    });

    expect(await screen.findByText("SANDBOX_CONFIRMED_EXPLOIT")).toBeVisible();
    expect(screen.getByText("warn: deprecation notice")).toBeVisible();
    expect(screen.getByText("退出码 0")).toBeVisible();
    expect(screen.getByText("耗时 412 ms")).toBeVisible();
    expect(screen.getByText("shadowlens/sandbox:py312")).toBeVisible();
    expect(screen.getByText("none")).toBeVisible();
    expect(screen.getByText("1000:1000")).toBeVisible();
    expect(screen.getByText("ALL")).toBeVisible();
  });

  it("renders amber authorized-target/SSRF warning strip, sends HTTP replay with follow_redirects=false, and displays unified diff", async () => {
    const user = userEvent.setup();
    const replaySpy = vi.spyOn(interactiveApi, "replayFindingPoc").mockResolvedValue({
      mode: "http_target",
      ok: true,
      status_code: 200,
      baseline_status_code: 403,
      headers: { "content-type": "application/json", "x-trace-id": "tr-900" },
      body: '{"ok":true,"job":"scheduled"}',
      elapsed_ms: 87,
      truncated: false,
      diff: "--- baseline\n+++ replay\n@@ -1 +1 @@\n-{\"error\":\"forbidden\"}\n+{\"ok\":true,\"job\":\"scheduled\"}",
      warning: "Target resolves to a private network range; ensure explicit authorization.",
    });

    const staticFinding = finding({
      id: "f-http-1",
      task_id: "task-v11b",
      verification_tier: "tier_c_static",
      poc_code: SAMPLE_CURL,
      verification_artifact: {
        kind: "static_request_template",
        not_executed: true,
        format: "curl",
        curl_command: SAMPLE_CURL,
      },
    });

    render(
      <PocReplayWorkshop
        open
        onOpenChange={vi.fn()}
        taskId="task-v11b"
        finding={staticFinding}
      />,
    );

    // Static curl template must never be pre-populated into the sandbox script editor
    expect(screen.getByLabelText("验证脚本")).toHaveValue("");

    await user.click(screen.getByRole("tab", { name: "HTTP 目标重放" }));

    // Amber hairline authorized-target / SSRF reminder strip
    const warningStrip = screen.getByTestId("http-replay-warning-strip");
    expect(warningStrip).toBeVisible();
    expect(warningStrip).toHaveTextContent("授权目标与 SSRF 安全提醒");

    // Pre-parsed from curl command
    expect(screen.getByLabelText("请求方法")).toHaveValue("POST");
    expect(screen.getByLabelText("目标 URL")).toHaveValue(
      "https://staging.example.com/monitor/job/add",
    );
    expect(screen.getByLabelText("跟随 HTTP 重定向（默认关闭）")).not.toBeChecked();

    fireEvent.change(screen.getByLabelText("对照基线请求体（可选，用于响应 Diff）"), {
      target: { value: "invokeTarget=safeNoop" },
    });

    await user.click(screen.getByRole("button", { name: "发送 HTTP 重放" }));

    await waitFor(() => expect(replaySpy).toHaveBeenCalledTimes(1));
    expect(replaySpy).toHaveBeenCalledWith("task-v11b", "f-http-1", {
      mode: "http_target",
      method: "POST",
      url: "https://staging.example.com/monitor/job/add",
      headers: {
        Cookie: "JSESSIONID=demo-session",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: "invokeTarget=ryTask.ryNoParams",
      baseline_body: "invokeTarget=safeNoop",
      follow_redirects: false,
    });

    expect(await screen.findByText("状态码 200")).toBeVisible();
    expect(screen.getByText("基线 403")).toBeVisible();
    expect(screen.getByText("耗时 87 ms")).toBeVisible();
    expect(screen.getByText("tr-900")).toBeVisible();
    expect(screen.getByText('{"ok":true,"job":"scheduled"}')).toBeVisible();
    expect(screen.getByText("基线响应 Diff")).toBeVisible();
    expect(
      screen.getByText("Target resolves to a private network range; ensure explicit authorization."),
    ).toBeVisible();
  });

  it("generates regression pack (never invoking Dual-Proof on tier_c_static) with test code, fix_diff, PR markdown, Copy, and Download", async () => {
    const user = userEvent.setup();
    const writeText = setupClipboard();
    vi.spyOn(toast, "success").mockImplementation(() => "");
    const downloadSpy = vi.spyOn(utils, "downloadBlob").mockImplementation(() => {});
    const packSpy = vi.spyOn(interactiveApi, "generateRegressionPack").mockResolvedValue({
      finding_id: "f-static-pack",
      language: "java",
      test_filename: "SysJobRegressionTest.java",
      test_code: "class SysJobRegressionTest { @Test void blocksUnauthorizedTarget() {} }",
      fix_diff: SAMPLE_DIFF,
      pr_markdown: "## Security Fix\nValidates Quartz invokeTarget against allowlist.",
      dual_proof_result: null,
      dual_proof_skipped_reason: "Skipped Dual-Proof: static request template (tier_c_static).",
    });

    const staticFinding = finding({
      id: "f-static-pack",
      task_id: "task-v11b",
      verification_tier: "tier_c_static",
      poc_code: SAMPLE_CURL,
      fix_code: SAMPLE_DIFF,
      verification_artifact: {
        kind: "static_request_template",
        not_executed: true,
        format: "curl",
        curl_command: SAMPLE_CURL,
      },
    });

    render(
      <PocReplayWorkshop
        open
        onOpenChange={vi.fn()}
        taskId="task-v11b"
        finding={staticFinding}
      />,
    );

    // Tier C static findings must not offer Dual-Proof checkbox
    expect(screen.queryByRole("checkbox", { name: /双证校验/ })).toBeNull();

    await user.click(screen.getByRole("button", { name: "生成回归补丁包" }));
    await waitFor(() => expect(packSpy).toHaveBeenCalledTimes(1));
    expect(packSpy).toHaveBeenCalledWith("task-v11b", "f-static-pack", {
      verify_in_sandbox: false,
    });

    expect(await screen.findByText("SysJobRegressionTest.java")).toBeVisible();
    expect(
      screen.getByText("class SysJobRegressionTest { @Test void blocksUnauthorizedTarget() {} }"),
    ).toBeVisible();
    expect(
      screen.getByText("Skipped Dual-Proof: static request template (tier_c_static)."),
    ).toBeVisible();

    // Copy & download test code
    await user.click(screen.getByRole("button", { name: "复制当前内容" }));
    expect(writeText).toHaveBeenCalledWith(
      "class SysJobRegressionTest { @Test void blocksUnauthorizedTarget() {} }",
    );
    await user.click(screen.getByRole("button", { name: "下载文件" }));
    expect(downloadSpy).toHaveBeenCalledWith(expect.any(Blob), "SysJobRegressionTest.java");

    // Switch to Fix Diff and PR Markdown tabs
    await user.click(screen.getByRole("tab", { name: "修复补丁 Diff" }));
    expect(screen.getByText("+validateAllowlist(target);")).toBeVisible();

    await user.click(screen.getByRole("tab", { name: "PR 说明 (Markdown)" }));
    expect(screen.getByText(/Validates Quartz invokeTarget against allowlist\./)).toBeVisible();
  });
});

describe("VariantSweepDialog", () => {
  it("sweeps sibling variants with custom pattern & sibling projects toggle and promotes selected files via expandAgentTaskSlices", async () => {
    const user = userEvent.setup();
    vi.spyOn(toast, "success").mockImplementation(() => "");
    const sweepSpy = vi.spyOn(interactiveApi, "runVariantSweep").mockResolvedValue({
      pattern_used: "cursor.execute($SQL)",
      engine: "ast_grep",
      promoted_count: 0,
      matches: [
        {
          project_id: "proj-main",
          project_name: "OrderService",
          file_path: "app/reports/export.py",
          line_start: 42,
          line_end: 44,
          snippet: "cursor.execute(f'SELECT * FROM orders WHERE id={order_id}')",
          score: 0.96,
        },
        {
          project_id: "proj-sibling",
          project_name: "BillingService",
          file_path: "billing/query.py",
          line_start: 19,
          line_end: 19,
          snippet: "cursor.execute('DELETE FROM invoices WHERE ref=' + ref)",
          score: 0.89,
        },
      ],
    });
    const expandSpy = vi.mocked(agentTasksApi.expandAgentTaskSlices).mockResolvedValue({
      task_id: "task-v11b",
      expanded_slice_ids: ["slice-var-1"],
      status: "running",
    });
    const onOpenSource = vi.fn();
    const onSlicesExpanded = vi.fn();

    render(
      <VariantSweepDialog
        open
        onOpenChange={vi.fn()}
        taskId="task-v11b"
        projectId="proj-main"
        finding={finding({
          id: "f-sqli",
          task_id: "task-v11b",
          title: "SQL Injection in Search",
          file_path: "app/search.py",
          line_start: 15,
          line_end: 16,
          code_snippet: "cursor.execute(f'SELECT * FROM items WHERE q={q}')",
        })}
        onOpenSource={onOpenSource}
        onSlicesExpanded={onSlicesExpanded}
      />,
    );

    expect(screen.getByText("SQL Injection in Search")).toBeVisible();
    expect(screen.getByText("app/search.py:15-16")).toBeVisible();

    const patternInput = screen.getByLabelText("自定义检索模式（可选）");
    await user.type(patternInput, "cursor.execute");
    await user.click(screen.getByRole("checkbox", { name: "同时扫描我有权访问的其他项目" }));
    await user.click(screen.getByRole("button", { name: "开始变体狩猎" }));

    await waitFor(() => expect(sweepSpy).toHaveBeenCalledTimes(1));
    expect(sweepSpy).toHaveBeenCalledWith("task-v11b", "f-sqli", {
      include_sibling_projects: true,
      custom_pattern: "cursor.execute",
    });

    expect(await screen.findByText("OrderService")).toBeVisible();
    expect(screen.getByText("BillingService")).toBeVisible();
    expect(screen.getByText("ast_grep")).toBeVisible();

    // Clicking file:line triggers onOpenSource
    await user.click(screen.getByRole("button", { name: "app/reports/export.py:42-44" }));
    expect(onOpenSource).toHaveBeenCalledWith({
      filePath: "app/reports/export.py",
      lineStart: 42,
      lineEnd: 44,
    });

    // Multi-select matches: sibling-project match is disabled and cannot be promoted or opened against taskId
    const promoteBtn = screen.getByRole("button", { name: "加入追加深挖切片 (0)" });
    expect(promoteBtn).toBeDisabled();

    expect(screen.queryByRole("button", { name: "billing/query.py:19" })).not.toBeInTheDocument();
    const siblingCheckbox = screen.getByRole("checkbox", { name: /billing\/query\.py:19/ });
    expect(siblingCheckbox).toBeDisabled();

    await user.click(screen.getByRole("checkbox", { name: /app\/reports\/export\.py:42-44/ }));

    const activePromoteBtn = screen.getByRole("button", { name: "加入追加深挖切片 (1)" });
    expect(activePromoteBtn).toBeEnabled();
    await user.click(activePromoteBtn);

    await waitFor(() => expect(expandSpy).toHaveBeenCalledTimes(1));
    expect(expandSpy).toHaveBeenCalledWith("task-v11b", {
      file_paths: ["app/reports/export.py"],
    });
    expect(onSlicesExpanded).toHaveBeenCalledTimes(1);
  });
});

describe("VerificationPacketCard actions & FindingsPanel onOpenSource", () => {
  it("renders 3 compact hairline action buttons and triggers Replay Workshop, Variant Sweep, and Regression Pack", async () => {
    const user = userEvent.setup();
    const packSpy = vi.spyOn(interactiveApi, "generateRegressionPack").mockResolvedValue({
      finding_id: "f-card-1",
      test_filename: "test_regression_f_card_1.py",
      test_code: "def test_regression(): assert True",
      fix_diff: SAMPLE_DIFF,
      pr_markdown: "## Regression Fix",
      dual_proof_result: null,
    });

    const staticFinding = finding({
      id: "f-card-1",
      task_id: "task-card",
      verification_tier: "tier_c_static",
      poc_code: SAMPLE_CURL,
      verification_artifact: {
        kind: "static_request_template",
        not_executed: true,
        format: "curl",
        curl_command: SAMPLE_CURL,
      },
    });

    render(<VerificationPacketCard finding={staticFinding} taskId="task-card" />);

    const replayBtn = screen.getByRole("button", { name: "重放验证工坊" });
    const sweepBtn = screen.getByRole("button", { name: "全仓变体狩猎" });
    const packBtn = screen.getByRole("button", { name: "生成回归补丁包" });

    expect(replayBtn).toBeEnabled();
    expect(sweepBtn).toBeEnabled();
    expect(packBtn).toBeEnabled();

    // Open Replay Workshop -> static curl finding opens on HTTP tab with warning strip
    await user.click(replayBtn);
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByTestId("http-replay-warning-strip")).toBeVisible();
    await user.keyboard("{Escape}");

    // Open Variant Sweep dialog
    await user.click(sweepBtn);
    expect(await screen.findByText("基准漏洞上下文")).toBeVisible();
    await user.keyboard("{Escape}");

    // Click Generate Regression Pack -> opens dialog and invokes generateRegressionPack with verify_in_sandbox: false
    await user.click(packBtn);
    await waitFor(() => expect(packSpy).toHaveBeenCalledTimes(1));
    expect(packSpy).toHaveBeenCalledWith("task-card", "f-card-1", {
      verify_in_sandbox: false,
    });
    expect(await screen.findByText("test_regression_f_card_1.py")).toBeVisible();
  });

  it("makes file:line labels clickable in FindingsPanel header and EvidenceChainViewer when onOpenSource is provided", async () => {
    const user = userEvent.setup();
    const onOpenSource = vi.fn();

    const richFinding = finding({
      id: "f-src-1",
      task_id: "task-src",
      title: "Unsafe Deserialization",
      file_path: "src/api/UploadController.java",
      line_start: 55,
      line_end: 62,
      verification_tier: "tier_c_static",
      critic_verdict: "accepted",
      evidence_chain: [
        {
          step: 1,
          role: "source",
          file_path: "src/api/UploadController.java",
          line_start: 28,
          line_end: 30,
          explanation: "Reads multipart upload stream.",
        },
        {
          step: 2,
          role: "sink",
          file_path: "src/util/ObjectCodec.java",
          line_start: 84,
          line_end: 84,
          explanation: "Calls ObjectInputStream.readObject().",
        },
      ],
    });

    render(
      <MemoryRouter>
        <FindingsPanel
          findings={[richFinding]}
          legacy={false}
          canTriage={false}
          focusId="f-src-1"
          refresh={vi.fn()}
          taskId="task-src"
          onOpenSource={onOpenSource}
        />
      </MemoryRouter>,
    );

    await user.click(screen.getByRole("button", { name: "src/api/UploadController.java:55-62" }));
    expect(onOpenSource).toHaveBeenCalledWith({
      filePath: "src/api/UploadController.java",
      lineStart: 55,
      lineEnd: 62,
    });

    await user.click(screen.getByRole("button", { name: "src/util/ObjectCodec.java:84" }));
    expect(onOpenSource).toHaveBeenLastCalledWith({
      filePath: "src/util/ObjectCodec.java",
      lineStart: 84,
      lineEnd: 84,
    });
  });
});

describe("Wave 11B ZH/EN i18n key and placeholder parity", () => {
  it("maintains 100% identical non-empty keys and interpolation placeholders in zh/agent.ts and en/agent.ts", () => {
    const zhKeys = Object.keys(zhAgent).sort();
    const enKeys = Object.keys(enAgent).sort();
    expect(zhKeys).toEqual(enKeys);

    const requiredWave11BKeys = [
      // Copilot & SourceCodeDrawer keys
      "sourceDrawerTitle",
      "sourceDrawerAskCopilot",
      "sourceDrawerLinesRange",
      "sourceDrawerOpenFile",
      "copilotToggleButton",
      "copilotTitle",
      "copilotAllowSandbox",
      "copilotPromoteFindings",
      "copilotPresetPrivEsc",
      "copilotPresetSiblingIdor",
      "copilotPresetSandboxRepro",
      "copilotToolCallsTitle",
      "copilotPromotedFindings",
      // Replay Workshop, Regression Pack & Variant Sweep keys
      "verificationActionReplayWorkshop",
      "verificationActionVariantSweep",
      "verificationActionRegressionPack",
      "replayWorkshopTitle",
      "replayTabSandbox",
      "replayTabHttpTarget",
      "replayHttpWarningTitle",
      "replayHttpWarningBody",
      "replayHttpFollowRedirects",
      "replayResponseDiff",
      "regressionPackGenerate",
      "regressionPackTabTest",
      "regressionPackTabDiff",
      "regressionPackTabPr",
      "variantSweepTitle",
      "variantSweepIncludeSiblings",
      "variantSweepPromoteCount",
      "variantSweepPromoteSuccess",
    ];

    for (const key of requiredWave11BKeys) {
      expect(zhKeys).toContain(key);
      expect(enKeys).toContain(key);
    }

    for (const key of zhKeys) {
      const zhVal = zhAgent[key as keyof typeof zhAgent];
      const enVal = enAgent[key as keyof typeof enAgent];
      expect(typeof zhVal).toBe("string");
      expect(typeof enVal).toBe("string");
      expect(zhVal.trim().length).toBeGreaterThan(0);
      expect(enVal.trim().length).toBeGreaterThan(0);
      expect(extractPlaceholders(zhVal)).toEqual(extractPlaceholders(enVal));
    }
  });
});
