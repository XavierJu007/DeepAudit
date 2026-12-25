import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { toast } from "sonner";
import i18n from "@/i18n";
import zhAgent from "@/i18n/locales/zh/agent";
import enAgent from "@/i18n/locales/en/agent";
import type { ComposedAttackChain, VerificationArtifact } from "@/shared/api/agentTasks";
import { VerificationPacketCard } from "../components/VerificationPacketCard";
import { FindingsPanel } from "../components/FindingsPanel";
import { SurfacePanel } from "../components/SurfacePanel";
import { DEFAULT_EXPORT_OPTIONS, filteredReportMarkdown, serializeReportJson } from "../reportExport";
import { finding, task } from "./fixtures";

vi.mock("@/shared/api/agentTasks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/shared/api/agentTasks")>()),
  getAgentFindingReviews: vi.fn().mockResolvedValue([]),
}));

const SAMPLE_CURL = [
  "curl -i -X POST 'http://<TARGET_HOST>/monitor/job/add' \\",
  "  -H 'Cookie: <AUTH_HEADER_OR_COOKIE>' \\",
  "  -d 'invokeTarget=<PARAM_VALUE>'",
].join("\n");

const SAMPLE_HTTP_RAW = [
  "POST /monitor/job/add HTTP/1.1",
  "Host: <TARGET_HOST>",
  "Cookie: <AUTH_HEADER_OR_COOKIE>",
  "Content-Type: application/x-www-form-urlencoded",
  "",
  "invokeTarget=<PARAM_VALUE>",
].join("\n");

const STATIC_ARTIFACT: VerificationArtifact = {
  kind: "static_request_template",
  not_executed: true,
  format: "curl",
  curl_command: SAMPLE_CURL,
  http_raw: SAMPLE_HTTP_RAW,
  expected_observation: "HTTP 200 且返回任务创建成功，触发器调用目标方法。",
  evidence_refs: ["ruoyi-quartz/src/main/java/SysJobController.java:92"],
  sandbox_provenance: null,
};

const SANDBOX_ARTIFACT: VerificationArtifact = {
  kind: "sandbox_executed",
  not_executed: false,
  format: "script",
  curl_command: null,
  http_raw: null,
  expected_observation: null,
  evidence_refs: ["app/routes.py:44"],
  sandbox_provenance: {
    image: "python:3.12-slim",
    image_digest: "sha256:abcdef1234567890",
    exit_code: 0,
    network_mode: "none",
    commands_run: ["python3 /tmp/poc.py"],
  },
};

const COMPOSED_CHAINS: ComposedAttackChain[] = [
  {
    chain_id: "comp-001",
    title: "SQL 注入写表 → 定时任务反序列化 RCE",
    chain_confidence: "supported",
    composite_severity: "critical",
    primitives: ["db_write_sqli", "code_exec_rce"],
    finding_ids: ["f-sqli", "f-rce"],
    steps: [
      {
        step: 1,
        finding_id: "f-sqli",
        title: "sys_job 表 SQL 注入写入恶意 invoke_target",
        primitive: "db_write_sqli",
        severity: "high",
        file_path: "src/mapper/SysJobMapper.xml",
        line_start: 48,
        evidence_refs: ["src/mapper/SysJobMapper.xml:48"],
      },
      {
        step: 2,
        finding_id: "f-rce",
        title: "Quartz 定时任务反射执行 invoke_target",
        primitive: "code_exec_rce",
        severity: "critical",
        file_path: "src/util/JobInvokeUtil.java",
        line_start: 61,
        evidence_refs: ["src/util/JobInvokeUtil.java:61"],
      },
    ],
    shared_assets: ["sys_job", "quartz"],
    unproven_assumptions: [],
    narrative: "攻击者先利用 SQL 注入篡改 sys_job 记录，再经由 Quartz 定时任务反射触发任意方法调用。",
  },
  {
    chain_id: "comp-002",
    title: "任意文件写入 → 潜在代码执行（待核验共享路径）",
    chain_confidence: "candidate",
    composite_severity: "high",
    primitives: ["file_write", "code_exec_rce"],
    finding_ids: ["f-upload", "f-eval"],
    steps: [
      {
        step: 1,
        finding_id: "f-upload",
        title: "头像上传路径遍历写入文件",
        primitive: "file_write",
        severity: "high",
        file_path: "src/upload/UploadController.java",
        line_start: 33,
      },
      {
        step: 2,
        finding_id: "f-eval",
        title: "模板引擎渲染本地模板文件",
        primitive: "code_exec_rce",
        severity: "high",
        file_path: "src/view/TemplateLoader.java",
        line_start: 75,
      },
    ],
    shared_assets: [],
    unproven_assumptions: [
      "未证明上传目录与模板加载根目录在部署配置中可互相覆盖",
      "未验证运行进程对模板目录具备写权限",
    ],
    narrative: "两个原语在能力上可组合，但尚未在源码中观察到共享存储目录。",
  },
];

function setupUserWithClipboard() {
  const user = userEvent.setup();
  const writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", {
    value: { writeText },
    configurable: true,
  });
  return { user, writeText };
}

beforeEach(async () => {
  await i18n.changeLanguage("zh");
});

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  await i18n.changeLanguage("zh");
});

describe("VerificationPacketCard", () => {
  it("renders static template provenance, curl/Burp tabs, copy buttons, expected observation, and zero fake sandbox output", async () => {
    const { user, writeText } = setupUserWithClipboard();
    const toastSpy = vi.spyOn(toast, "success").mockImplementation(() => "");

    const staticFinding = finding({
      verification_tier: "tier_c_static",
      critic_verdict: "accepted",
      poc_code: SAMPLE_CURL,
      poc_steps: ["替换 <TARGET_HOST> 与有效会话 Cookie", "发送请求并检查响应与任务调度表"],
      poc_output: "SHOULD_NEVER_RENDER_ON_STATIC",
      expected_observation: STATIC_ARTIFACT.expected_observation,
      verification_artifact: STATIC_ARTIFACT,
    });

    const { container } = render(<VerificationPacketCard finding={staticFinding} />);

    expect(screen.getByText("静态推导模板 · 未执行")).toBeVisible();
    expect(screen.getByText("预期现象（非动态实测输出）")).toBeVisible();
    expect(screen.getByText(STATIC_ARTIFACT.expected_observation!)).toBeVisible();
    expect(screen.queryByText("沙箱实测输出")).toBeNull();
    expect(screen.queryByText("SHOULD_NEVER_RENDER_ON_STATIC")).toBeNull();

    // Default tab shows curl; switch to Burp HTTP tab
    expect(container.querySelector("code")?.textContent).toContain("curl -i -X POST");
    await user.click(screen.getByRole("tab", { name: "Burp HTTP" }));
    expect(container.querySelector("code")?.textContent).toContain("POST /monitor/job/add HTTP/1.1");

    // Copy curl, Burp HTTP, and steps
    await user.click(screen.getByRole("button", { name: "复制 curl" }));
    expect(writeText).toHaveBeenLastCalledWith(SAMPLE_CURL);
    await user.click(screen.getByRole("button", { name: "复制 Burp HTTP" }));
    expect(writeText).toHaveBeenLastCalledWith(SAMPLE_HTTP_RAW);
    await user.click(screen.getByRole("button", { name: "复制步骤" }));
    expect(writeText).toHaveBeenLastCalledWith(
      "1. 替换 <TARGET_HOST> 与有效会话 Cookie\n2. 发送请求并检查响应与任务调度表",
    );
    expect(toastSpy).toHaveBeenCalledTimes(3);

    // EN locale renders exact English labels
    cleanup();
    await i18n.changeLanguage("en");
    render(<VerificationPacketCard finding={staticFinding} />);
    expect(screen.getByText("Static Template · Not Executed")).toBeVisible();
    expect(screen.getByText("Expected Observation (Not Executed)")).toBeVisible();
    expect(screen.getByRole("button", { name: "Copy curl" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Copy Burp HTTP" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Copy Steps" })).toBeVisible();
  });

  it("renders non-HTTP static finding without fabricating curl or Burp copy buttons", () => {
    const nonHttpStatic = finding({
      verification_tier: "tier_c_static",
      poc_code: null,
      poc_steps: ["调用 InternalRunner.bootstrap() 初始化恶意配置"],
      expected_observation: "应用启动阶段加载未校验的类路径。",
      verification_artifact: {
        kind: "static_request_template",
        not_executed: true,
        format: "steps",
        curl_command: null,
        http_raw: null,
        expected_observation: "应用启动阶段加载未校验的类路径。",
        evidence_refs: ["src/Bootstrap.java:18"],
        sandbox_provenance: null,
      },
    });

    render(<VerificationPacketCard finding={nonHttpStatic} />);
    expect(screen.getByText("静态推导模板 · 未执行")).toBeVisible();
    expect(screen.queryByRole("button", { name: "复制 curl" })).toBeNull();
    expect(screen.queryByRole("button", { name: "复制 Burp HTTP" })).toBeNull();
    expect(screen.getByRole("button", { name: "复制步骤" })).toBeVisible();
    expect(screen.getByText("应用启动阶段加载未校验的类路径。")).toBeVisible();
  });

  it("renders sandbox executed provenance and real poc_output for tier_a_poc", async () => {
    const { user, writeText } = setupUserWithClipboard();
    const sandboxFinding = finding({
      verification_tier: "tier_a_poc",
      critic_verdict: "accepted",
      poc_code: "import requests\nprint('VULN_CONFIRMED: uid=0')",
      poc_output: "VULN_CONFIRMED: uid=0",
      verification_artifact: SANDBOX_ARTIFACT,
    });

    render(<VerificationPacketCard finding={sandboxFinding} />);

    expect(screen.getByText("沙箱动态实测")).toBeVisible();
    expect(screen.getByText("python:3.12-slim@sha256:abcdef123456")).toBeVisible();
    expect(screen.getByText("none")).toBeVisible();
    expect(screen.getByText("沙箱实测输出")).toBeVisible();
    expect(screen.getByText("VULN_CONFIRMED: uid=0")).toBeVisible();
    expect(screen.queryByText("静态推导模板 · 未执行")).toBeNull();

    await user.click(screen.getByRole("button", { name: "复制脚本" }));
    expect(writeText).toHaveBeenCalledWith(sandboxFinding.poc_code);

    cleanup();
    await i18n.changeLanguage("en");
    const repoDigestFinding = finding({
      ...sandboxFinding,
      verification_artifact: {
        ...SANDBOX_ARTIFACT,
        sandbox_provenance: {
          ...SANDBOX_ARTIFACT.sandbox_provenance!,
          image: "deepaudit/sandbox:latest",
          image_digest: "ghcr.io/lintsinghua/deepaudit-sandbox@sha256:f1bb2d3594bd9999",
        },
      },
    });
    render(<VerificationPacketCard finding={repoDigestFinding} />);
    expect(screen.getByText("Sandbox Executed")).toBeVisible();
    expect(screen.getByText("deepaudit/sandbox:latest@sha256:f1bb2d3594bd")).toBeVisible();
    expect(screen.getByText("Sandbox Output")).toBeVisible();
  });
});

describe("FindingsPanel Dual-Proof guard", () => {
  it("hides Dual-Proof PoC Verify for static curl templates while keeping it enabled for sandbox scripts", () => {
    const diff = "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-eval(x)\n+safe(x)";
    const staticFinding = finding({
      id: "f-static",
      verification_tier: "tier_c_static",
      critic_verdict: "accepted",
      poc_code: SAMPLE_CURL,
      fix_code: diff,
      verification_artifact: STATIC_ARTIFACT,
    });

    const { unmount } = render(
      <MemoryRouter>
        <FindingsPanel
          findings={[staticFinding]}
          legacy={false}
          canTriage={false}
          focusId="f-static"
          refresh={vi.fn()}
          taskId="task"
          projectId="proj"
          canVerify
        />
      </MemoryRouter>,
    );

    expect(screen.getByText("静态推导模板 · 未执行")).toBeVisible();
    expect(screen.queryByRole("button", { name: /双证 PoC 验证|Dual-Proof PoC Verify/i })).toBeNull();
    expect(screen.getByRole("button", { name: /^验证补丁$|^Verify Patch$/i })).toBeVisible();
    unmount();

    const sandboxFinding = finding({
      id: "f-sandbox",
      verification_tier: "tier_a_poc",
      critic_verdict: "accepted",
      poc_code: "assert False, 'vulnerable'",
      poc_output: "AssertionError: vulnerable",
      fix_code: diff,
      verification_artifact: SANDBOX_ARTIFACT,
    });

    render(
      <MemoryRouter>
        <FindingsPanel
          findings={[sandboxFinding]}
          legacy={false}
          canTriage={false}
          focusId="f-sandbox"
          refresh={vi.fn()}
          taskId="task"
          projectId="proj"
          canVerify
        />
      </MemoryRouter>,
    );

    expect(screen.getByText("沙箱动态实测")).toBeVisible();
    expect(screen.getByRole("button", { name: /双证 PoC 验证|Dual-Proof PoC Verify/i })).toBeVisible();
  });
});

describe("Composed Attack Chains in SurfacePanel", () => {
  it("renders supported vs candidate chains with shared_assets, unproven_assumptions, and finding actions", async () => {
    const { user, writeText } = setupUserWithClipboard();
    const onSelectFinding = vi.fn();

    render(
      <SurfacePanel
        task={task({
          repo_stats: {
            composed_attack_chains: COMPOSED_CHAINS,
          },
        })}
        notes={[]}
        signals={[]}
        onSignal={vi.fn()}
        onSelectFinding={onSelectFinding}
      />,
    );

    const section = screen.getByRole("region", { name: "组合攻击链" });
    expect(within(section).getByText("SQL 注入写表 → 定时任务反序列化 RCE")).toBeVisible();
    expect(within(section).getByText("静态支撑")).toBeVisible();
    expect(within(section).getByText("sys_job · quartz")).toBeVisible();

    expect(within(section).getByText("任意文件写入 → 潜在代码执行（待核验共享路径）")).toBeVisible();
    expect(within(section).getByText("候选假设")).toBeVisible();
    expect(within(section).getByText("待证实假设")).toBeVisible();
    expect(within(section).getByText("未证明上传目录与模板加载根目录在部署配置中可互相覆盖")).toBeVisible();

    // Clicking step finding button focuses finding
    await user.click(within(section).getByRole("button", { name: "定位漏洞 f-sqli" }));
    expect(onSelectFinding).toHaveBeenCalledWith("f-sqli");

    // Without onSelectFinding, clicking copies finding_id
    cleanup();
    render(
      <SurfacePanel
        task={task({ repo_stats: { composed_attack_chains: [COMPOSED_CHAINS[0]] } })}
        notes={[]}
        signals={[]}
        onSignal={vi.fn()}
      />,
    );
    await user.click(screen.getByRole("button", { name: "复制漏洞 ID f-rce" }));
    expect(writeText).toHaveBeenCalledWith("f-rce");
  });
});

describe("reportExport with verification provenance and composed_attack_chains", () => {
  it("preserves verification_artifact and composed_attack_chains in JSON and Markdown exports", () => {
    const rawReport = {
      report_metadata: {
        project_name: "DemoApp",
        task_id: "task-1",
        engine_version: "v2",
        engine_mode: "standard",
        task_status: "completed",
      },
      summary: {
        security_score: 62,
        total_findings: 2,
        verified_findings: 2,
        findings_rejected_fp: 0,
      },
      repo_stats: {
        composed_attack_chains: COMPOSED_CHAINS,
      },
      findings: [
        {
          id: "f-static",
          title: "SQL Injection in SysJob",
          severity: "high",
          vulnerability_type: "sql_injection",
          cwe_id: "CWE-89",
          file_path: "src/mapper/SysJobMapper.xml",
          line_start: 48,
          verification_tier: "tier_c_static",
          critic_verdict: "accepted",
          poc_code: SAMPLE_CURL,
          poc_steps: ["Send payload with placeholder host"],
          poc_output: "MUST_NOT_LEAK_ON_STATIC",
          expected_observation: STATIC_ARTIFACT.expected_observation,
          verification_artifact: STATIC_ARTIFACT,
        },
        {
          id: "f-sandbox",
          title: "RCE in Worker",
          severity: "critical",
          vulnerability_type: "code_injection",
          cwe_id: "CWE-94",
          file_path: "app/routes.py",
          line_start: 44,
          verification_tier: "tier_a_poc",
          critic_verdict: "accepted",
          poc_code: "print('pwn')",
          poc_output: "SANDBOX_STDOUT_OK",
          verification_artifact: SANDBOX_ARTIFACT,
        },
      ],
    };

    const json = serializeReportJson(rawReport, DEFAULT_EXPORT_OPTIONS);
    const parsed = JSON.parse(json);
    expect(parsed.composed_attack_chains).toHaveLength(2);
    expect(parsed.findings[0].verification_artifact.kind).toBe("static_request_template");
    expect(parsed.findings[0].verification_artifact.not_executed).toBe(true);
    expect(parsed.findings[1].verification_artifact.kind).toBe("sandbox_executed");

    // Also preserved when includeMetadata is false
    const strippedJson = serializeReportJson(rawReport, {
      ...DEFAULT_EXPORT_OPTIONS,
      includeMetadata: false,
    });
    const parsedStripped = JSON.parse(strippedJson);
    expect(parsedStripped.composed_attack_chains).toHaveLength(2);
    expect(parsedStripped.findings[0].verification_artifact.not_executed).toBe(true);

    // Markdown export includes composed attack chains + static provenance + expected observation + real sandbox output
    const markdown = filteredReportMarkdown(json);
    expect(markdown).toContain("## 组合攻击链");
    expect(markdown).toContain("SQL 注入写表 → 定时任务反序列化 RCE");
    expect(markdown).toContain("sys_job, quartz");
    expect(markdown).toContain("未证明上传目录与模板加载根目录在部署配置中可互相覆盖");
    expect(markdown).toContain("静态推导模板 · 未执行");
    expect(markdown).toContain("预期现象（非动态实测输出）");
    expect(markdown).toContain(STATIC_ARTIFACT.expected_observation!);
    expect(markdown).toContain(SAMPLE_CURL);
    expect(markdown).toContain(SAMPLE_HTTP_RAW);
    expect(markdown).not.toContain("MUST_NOT_LEAK_ON_STATIC");
    expect(markdown).toContain("沙箱动态实测");
    expect(markdown).toContain("沙箱实测输出");
    expect(markdown).toContain("SANDBOX_STDOUT_OK");
  });
});

describe("i18n agent locale parity", () => {
  it("keeps identical keys in zh/agent.ts and en/agent.ts", () => {
    const zhKeys = Object.keys(zhAgent).sort();
    const enKeys = Object.keys(enAgent).sort();
    expect(zhKeys).toEqual(enKeys);
  });
});
