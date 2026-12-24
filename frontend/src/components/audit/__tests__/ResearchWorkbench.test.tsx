import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import enAgent from "@/i18n/locales/en/agent";
import enAudit from "@/i18n/locales/en/audit";
import enProjects from "@/i18n/locales/en/projects";
import zhAgent from "@/i18n/locales/zh/agent";
import zhAudit from "@/i18n/locales/zh/audit";
import zhProjects from "@/i18n/locales/zh/projects";
import { FindingReviewTimeline } from "@/components/audit/FindingReviewTimeline";
import { FixDiffBlock } from "@/components/audit/FixDiffBlock";
import { FindingsPanel } from "@/pages/AgentAudit/components/FindingsPanel";
import { SteeringBar } from "@/pages/AgentAudit/components/SteeringBar";
import { TestProfilesSection } from "@/pages/project-detail/components/TestProfilesSection";
import type { AgentFinding } from "@/shared/api/agentTasks";
import type {
  PatchVerificationRun,
  ProjectTestProfile,
  TaskControlEvent,
  TestProfilePreset,
} from "@/shared/api/researchWorkbench";

const mockSendTaskControl = vi.fn();
const mockGetTaskControlEvents = vi.fn();
const mockVerifyProjectPatch = vi.fn();
const mockVerifyDualProof = vi.fn();
const mockExportTaskPatch = vi.fn();
const mockGetProjectTestProfiles = vi.fn();
const mockCreateProjectTestProfile = vi.fn();
const mockDeleteProjectTestProfile = vi.fn();
const mockUpdateAgentFinding = vi.fn();
const mockGetAgentFindingReviews = vi.fn();
const mockDownloadBlob = vi.fn();

vi.mock("@/shared/utils/utils", async importOriginal => {
  const actual = await importOriginal<typeof import("@/shared/utils/utils")>();
  return {
    ...actual,
    downloadBlob: (...args: unknown[]) => mockDownloadBlob(...args),
  };
});

vi.mock("@/shared/api/researchWorkbench", async importOriginal => {
  const actual = await importOriginal<typeof import("@/shared/api/researchWorkbench")>();
  return {
    ...actual,
    sendTaskControl: (...args: unknown[]) => mockSendTaskControl(...args),
    getTaskControlEvents: (...args: unknown[]) => mockGetTaskControlEvents(...args),
    verifyProjectPatch: (...args: unknown[]) => mockVerifyProjectPatch(...args),
    verifyDualProof: (...args: unknown[]) => mockVerifyDualProof(...args),
    exportTaskPatch: (...args: unknown[]) => mockExportTaskPatch(...args),
    getProjectTestProfiles: (...args: unknown[]) => mockGetProjectTestProfiles(...args),
    createProjectTestProfile: (...args: unknown[]) => mockCreateProjectTestProfile(...args),
    deleteProjectTestProfile: (...args: unknown[]) => mockDeleteProjectTestProfile(...args),
  };
});

vi.mock("@/shared/api/agentTasks", async importOriginal => {
  const actual = await importOriginal<typeof import("@/shared/api/agentTasks")>();
  return {
    ...actual,
    updateAgentFinding: (...args: unknown[]) => mockUpdateAgentFinding(...args),
    getAgentFindingReviews: (...args: unknown[]) => mockGetAgentFindingReviews(...args),
  };
});

function extractPlaceholders(value: string): string[] {
  const matches = value.match(/\{\{\s*[^}]+\s*\}\}/g) ?? [];
  return matches.map(token => token.replace(/\s+/g, "")).sort();
}

async function selectOption(user: ReturnType<typeof userEvent.setup>, combobox: HTMLElement, optionName: string) {
  await user.click(combobox);
  await user.click(await screen.findByRole("option", { name: optionName }));
}

function collectEntries(obj: Record<string, unknown>, prefix = ""): Array<[string, string]> {
  const entries: Array<[string, string]> = [];
  for (const [key, value] of Object.entries(obj)) {
    const fullKey = prefix ? `${prefix}.${key}` : key;
    if (value !== null && typeof value === "object" && !Array.isArray(value)) {
      entries.push(...collectEntries(value as Record<string, unknown>, fullKey));
    } else if (typeof value === "string") {
      entries.push([fullKey, value]);
    }
  }
  return entries.sort((a, b) => a[0].localeCompare(b[0]));
}

const sampleDiff = [
  "--- a/src/auth.py",
  "+++ b/src/auth.py",
  "@@ -10,2 +10,2 @@",
  "-return db.execute(f\"SELECT * FROM users WHERE id={user_id}\")",
  "+return db.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))",
].join("\n");

beforeEach(async () => {
  await i18n.changeLanguage("en");
  vi.clearAllMocks();
});

afterEach(() => {
  cleanup();
});

describe("SteeringBar", () => {
  it("dispatches Pause, Skip Engine, Steer directives and toggles event history", async () => {
    const user = userEvent.setup();
    const onRefresh = vi.fn();
    const initialEvents: TaskControlEvent[] = [
      {
        id: "evt-1",
        task_id: "task-1",
        project_id: "proj-1",
        actor_id: "u-1",
        action: "STEER",
        payload: { directive: "Focus on auth middleware" },
        status: "applied",
        applied_at: "2026-12-23T10:00:05Z",
        created_at: "2026-12-23T10:00:00Z",
      },
      {
        id: "evt-2",
        task_id: "task-1",
        project_id: "proj-1",
        actor_id: "u-1",
        action: "PAUSE",
        payload: null,
        status: "pending",
        applied_at: null,
        created_at: "2026-12-23T10:01:00Z",
      },
    ];
    mockGetTaskControlEvents.mockResolvedValue(initialEvents);
    mockSendTaskControl.mockImplementation(async (_taskId: string, body: { action: TaskControlEvent["action"]; directive?: string; engine?: string }) => ({
      id: `evt-${body.action}`,
      task_id: "task-1",
      project_id: "proj-1",
      actor_id: "u-1",
      action: body.action,
      payload: body.directive ? { directive: body.directive } : body.engine ? { engine: body.engine } : null,
      status: "pending",
      applied_at: null,
      created_at: "2026-12-23T10:02:00Z",
    }));

    render(
      <SteeringBar
        taskId="task-1"
        status="running"
        engineMode="deep_joern"
        running
        canControl
        onRefresh={onRefresh}
      />,
    );

    await waitFor(() => {
      expect(mockGetTaskControlEvents).toHaveBeenCalledWith("task-1", expect.any(AbortSignal));
    });

    await user.click(screen.getByRole("button", { name: "Pause" }));
    await waitFor(() => {
      expect(mockSendTaskControl).toHaveBeenCalledWith("task-1", { action: "PAUSE" });
    });
    expect(onRefresh).toHaveBeenCalled();

    await user.click(screen.getByRole("button", { name: "Skip engine" }));
    await waitFor(() => {
      expect(mockSendTaskControl).toHaveBeenCalledWith("task-1", {
        action: "SKIP_ENGINE",
        engine: "deep_joern",
      });
    });

    const directiveInput = screen.getByLabelText("Steering directive");
    await user.type(directiveInput, "Check IDOR on /orders");
    await user.click(screen.getByRole("button", { name: "Send" }));
    await waitFor(() => {
      expect(mockSendTaskControl).toHaveBeenCalledWith("task-1", {
        action: "STEER",
        directive: "Check IDOR on /orders",
      });
    });
    expect(directiveInput).toHaveValue("");

    await user.click(screen.getByRole("button", { name: /Control events/ }));
    const list = await screen.findByRole("list");
    expect(within(list).getByText("Focus on auth middleware")).toBeVisible();
    expect(within(list).getByText("Applied")).toBeVisible();
    expect(within(list).getAllByText("Pending").length).toBeGreaterThanOrEqual(1);
  });

  it("shows Resume button when paused and dispatches RESUME", async () => {
    const user = userEvent.setup();
    mockGetTaskControlEvents.mockResolvedValue([]);
    mockSendTaskControl.mockResolvedValue({
      id: "evt-res",
      task_id: "task-2",
      project_id: "proj-1",
      actor_id: "u-1",
      action: "RESUME",
      payload: null,
      status: "pending",
      applied_at: null,
      created_at: "2026-12-23T10:05:00Z",
    });

    render(
      <SteeringBar
        taskId="task-2"
        status="paused"
        running={false}
        canControl
      />,
    );

    await user.click(screen.getByRole("button", { name: "Resume" }));
    await waitFor(() => {
      expect(mockSendTaskControl).toHaveBeenCalledWith("task-2", { action: "RESUME" });
    });
  });

  it("renders nothing when inactive and no control events exist", async () => {
    mockGetTaskControlEvents.mockResolvedValue([]);
    const { container } = render(
      <SteeringBar
        taskId="task-3"
        status="completed"
        running={false}
        canControl
      />,
    );

    await waitFor(() => {
      expect(mockGetTaskControlEvents).toHaveBeenCalledTimes(1);
    });
    expect(container).toBeEmptyDOMElement();
  });
});

describe("FindingReviewTimeline FP memory", () => {
  it("shows Remember for project checkbox and TTL select only for FP-eligible statuses", async () => {
    const user = userEvent.setup();
    const onSubmitReview = vi.fn().mockResolvedValue(undefined);

    render(
      <FindingReviewTimeline
        currentStatus="needs_review"
        statusOptions={["needs_review", "confirmed", "false_positive", "accepted_risk", "wont_fix"]}
        onSubmitReview={onSubmitReview}
        loadReviews={async () => []}
      />,
    );

    expect(screen.queryByRole("checkbox", { name: "Remember for project" })).not.toBeInTheDocument();

    const statusSelect = screen.getByRole("combobox", { name: "Review status" });
    await selectOption(user, statusSelect, "confirmed");
    expect(screen.queryByRole("checkbox", { name: "Remember for project" })).not.toBeInTheDocument();

    await selectOption(user, statusSelect, "false_positive");
    const rememberCheckbox = screen.getByRole("checkbox", { name: "Remember for project" });
    const ttlSelect = screen.getByRole("combobox", { name: "Memory duration" });
    expect(rememberCheckbox).not.toBeChecked();
    expect(ttlSelect).toBeDisabled();

    await user.click(rememberCheckbox);
    expect(ttlSelect).toBeEnabled();
    await selectOption(user, ttlSelect, "180 days");
    await user.type(screen.getByPlaceholderText("Optional review note…"), "Sanitized upstream");
    await user.click(screen.getByRole("button", { name: "Submit Review" }));

    await waitFor(() => {
      expect(onSubmitReview).toHaveBeenCalledWith(
        "false_positive",
        "Sanitized upstream",
        { rememberFp: true, memoryDays: 180 },
      );
    });
    expect(rememberCheckbox).not.toBeChecked();
  });

  it("resets Remember checkbox when switching to non-FP status and keeps 2-arg call", async () => {
    const user = userEvent.setup();
    const onSubmitReview = vi.fn().mockResolvedValue(undefined);

    render(
      <FindingReviewTimeline
        currentStatus="needs_review"
        statusOptions={["needs_review", "confirmed", "accepted_risk"]}
        onSubmitReview={onSubmitReview}
        loadReviews={async () => []}
      />,
    );

    const statusSelect = screen.getByRole("combobox", { name: "Review status" });
    await selectOption(user, statusSelect, "accepted_risk");
    await user.click(screen.getByRole("checkbox", { name: "Remember for project" }));
    await selectOption(user, statusSelect, "confirmed");
    await user.click(screen.getByRole("button", { name: "Submit Review" }));

    await waitFor(() => {
      expect(onSubmitReview).toHaveBeenCalledWith("confirmed", undefined);
    });
    expect(onSubmitReview.mock.calls[0]).toHaveLength(2);
  });
});

describe("FixDiffBlock patch verification", () => {
  it("hides Verify Patch when canVerify is false", () => {
    render(
      <FixDiffBlock
        filePath="src/auth.py"
        fixDiff={sampleDiff}
        projectId="proj-1"
        canVerify={false}
      />,
    );
    expect(screen.queryByRole("button", { name: "Verify Patch" })).not.toBeInTheDocument();
  });

  it("verifies patch, displays structured verdict row, and toggles redacted logs", async () => {
    const user = userEvent.setup();
    const run: PatchVerificationRun = {
      id: "run-1",
      project_id: "proj-1",
      finding_kind: "agent_finding",
      finding_id: "f-1",
      task_id: "t-1",
      profile_id: "prof-1",
      profile_name: "pytest-unit",
      actor_id: "u-1",
      source_tree_hash: "abc123",
      patch_sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      outcome: "TESTS_PASSED",
      exit_code: 0,
      duration_ms: 1420,
      summary: "All 42 tests passed with patch applied.",
      stdout_excerpt: "42 passed [REDACTED]",
      stderr_excerpt: "warning: deprecation note",
      created_at: "2026-12-23T12:00:00Z",
    };
    mockVerifyProjectPatch.mockResolvedValue(run);

    render(
      <FixDiffBlock
        filePath="src/auth.py"
        fixDiff={sampleDiff}
        projectId="proj-1"
        findingKind="agent_finding"
        findingId="f-1"
        taskId="t-1"
        canVerify
      />,
    );

    await user.click(screen.getByRole("button", { name: "Verify Patch" }));

    await waitFor(() => {
      expect(mockVerifyProjectPatch).toHaveBeenCalledWith("proj-1", {
        patch: sampleDiff,
        finding_kind: "agent_finding",
        finding_id: "f-1",
        task_id: "t-1",
      });
    });

    expect(await screen.findByText("Tests passed")).toBeVisible();
    expect(screen.getByText("1.4s")).toBeVisible();
    expect(screen.getByText("Exit 0")).toBeVisible();
    expect(screen.getByText("9f86d081")).toBeVisible();
    expect(screen.getByText("All 42 tests passed with patch applied.")).toBeVisible();
    expect(screen.queryByText("42 passed [REDACTED]")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Show logs" }));
    expect(screen.getByText("42 passed [REDACTED]")).toBeVisible();
    expect(screen.getByText("warning: deprecation note")).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Hide logs" }));
    expect(screen.queryByText("42 passed [REDACTED]")).not.toBeInTheDocument();
  });

  it("hides Dual-Proof PoC Verify when pocScript is empty or canVerify is false", () => {
    const { rerender } = render(
      <FixDiffBlock
        filePath="src/auth.py"
        fixDiff={sampleDiff}
        projectId="proj-1"
        canVerify
      />,
    );
    expect(screen.queryByRole("button", { name: "Dual-Proof PoC Verify" })).not.toBeInTheDocument();

    rerender(
      <FixDiffBlock
        filePath="src/auth.py"
        fixDiff={sampleDiff}
        pocScript="print('SHADOWLENS_VULN_CONFIRMED')"
        projectId="proj-1"
        canVerify={false}
      />,
    );
    expect(screen.queryByRole("button", { name: "Dual-Proof PoC Verify" })).not.toBeInTheDocument();
  });

  it("runs Dual-Proof verification, renders 3-step proof bar, and toggles redacted excerpts", async () => {
    const user = userEvent.setup();
    const poc = "print('SHADOWLENS_VULN_CONFIRMED')";
    const run: PatchVerificationRun = {
      id: "run-dp-1",
      project_id: "proj-1",
      finding_kind: "agent_finding",
      finding_id: "f-dp-1",
      task_id: "t-1",
      profile_id: null,
      profile_name: null,
      actor_id: "u-1",
      source_tree_hash: "def456",
      patch_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      outcome: "VERIFIED_FIX",
      verification_mode: "dual_proof",
      poc_before_outcome: "BEFORE_VULNERABLE",
      poc_after_outcome: "AFTER_BLOCKED",
      poc_before_excerpt: "BEFORE: SHADOWLENS_VULN_CONFIRMED [REDACTED]",
      poc_after_excerpt: "AFTER: SHADOWLENS_BLOCKED [REDACTED]",
      exit_code: 0,
      duration_ms: 2150,
      summary: "Exploit reproduced before patch and blocked after patch.",
      stdout_excerpt: null,
      stderr_excerpt: null,
      created_at: "2026-12-24T00:00:00Z",
    };
    mockVerifyDualProof.mockResolvedValue(run);

    render(
      <FixDiffBlock
        filePath="src/auth.py"
        fixDiff={sampleDiff}
        pocScript={poc}
        pocLanguage="python"
        projectId="proj-1"
        findingKind="agent_finding"
        findingId="f-dp-1"
        taskId="t-1"
        canVerify
      />,
    );

    await user.click(screen.getByRole("button", { name: "Dual-Proof PoC Verify" }));

    await waitFor(() => {
      expect(mockVerifyDualProof).toHaveBeenCalledWith("proj-1", {
        patch: sampleDiff,
        poc_script: poc,
        poc_language: "python",
        finding_kind: "agent_finding",
        finding_id: "f-dp-1",
        task_id: "t-1",
      });
    });

    expect(await screen.findByText("Verified fix")).toBeVisible();
    const steps = screen.getAllByRole("listitem");
    expect(steps).toHaveLength(3);
    expect(steps[0]).toHaveTextContent("Before PoC");
    expect(steps[0]).toHaveTextContent("Vulnerable");
    expect(steps[1]).toHaveTextContent("Patch");
    expect(steps[1]).toHaveTextContent("Applied");
    expect(steps[2]).toHaveTextContent("After PoC / Tests");
    expect(steps[2]).toHaveTextContent("Blocked");
    expect(screen.queryByText("BEFORE: SHADOWLENS_VULN_CONFIRMED [REDACTED]")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Show logs" }));
    expect(screen.getByText("BEFORE: SHADOWLENS_VULN_CONFIRMED [REDACTED]")).toBeVisible();
    expect(screen.getByText("AFTER: SHADOWLENS_BLOCKED [REDACTED]")).toBeVisible();
  });

  it("renders rose dot for FIX_INCOMPLETE and amber dot for POC_NOT_REPRODUCED", async () => {
    const user = userEvent.setup();
    const baseRun: PatchVerificationRun = {
      id: "run-dp-2",
      project_id: "proj-1",
      finding_kind: "agent_finding",
      finding_id: "f-dp-2",
      task_id: "t-1",
      profile_id: null,
      profile_name: null,
      actor_id: "u-1",
      source_tree_hash: null,
      patch_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      outcome: "FIX_INCOMPLETE",
      verification_mode: "dual_proof",
      poc_before_outcome: "BEFORE_VULNERABLE",
      poc_after_outcome: "FIX_INCOMPLETE",
      poc_before_excerpt: null,
      poc_after_excerpt: null,
      exit_code: 0,
      duration_ms: 800,
      summary: null,
      stdout_excerpt: null,
      stderr_excerpt: null,
      created_at: "2026-12-24T00:00:00Z",
    };
    mockVerifyDualProof.mockResolvedValueOnce(baseRun).mockResolvedValueOnce({
      ...baseRun,
      outcome: "POC_NOT_REPRODUCED",
      poc_before_outcome: "POC_NOT_REPRODUCED",
      poc_after_outcome: null,
    });

    render(
      <FixDiffBlock
        filePath="src/auth.py"
        fixDiff={sampleDiff}
        pocScript="exit 0"
        projectId="proj-1"
        canVerify
      />,
    );

    await user.click(screen.getByRole("button", { name: "Dual-Proof PoC Verify" }));
    const incompleteLabel = await screen.findByText("Fix incomplete");
    expect(incompleteLabel.querySelector("span")).toHaveClass("bg-rose-500");
    expect(screen.getByText("Still vulnerable")).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Dual-Proof PoC Verify" }));
    const notReproLabel = await screen.findByText("PoC not reproduced");
    expect(notReproLabel.querySelector("span")).toHaveClass("bg-amber-500");
    expect(screen.getByText("Not reproduced")).toBeVisible();
  });

  it("downloads patch via client Blob by default or calls onDownloadPatch when supplied", async () => {
    const user = userEvent.setup();
    const { rerender } = render(
      <FixDiffBlock
        filePath="src/auth.py"
        findingId="finding-42"
        fixDiff={sampleDiff}
      />,
    );

    await user.click(screen.getByRole("button", { name: "Download .patch" }));
    expect(mockDownloadBlob).toHaveBeenCalledTimes(1);
    const [blob, filename] = mockDownloadBlob.mock.calls[0] as [Blob, string];
    expect(blob).toBeInstanceOf(Blob);
    expect(filename).toBe("shadowlens-finding-42.patch");

    const customDownload = vi.fn();
    rerender(
      <FixDiffBlock
        filePath="src/auth.py"
        findingId="finding-42"
        fixDiff={sampleDiff}
        onDownloadPatch={customDownload}
      />,
    );
    await user.click(screen.getByRole("button", { name: "Download .patch" }));
    expect(customDownload).toHaveBeenCalledTimes(1);
    expect(mockDownloadBlob).toHaveBeenCalledTimes(1);
  });
});

describe("TestProfilesSection", () => {
  const presets: TestProfilePreset[] = [
    {
      preset: "python-pytest",
      docker_image: "python:3.12-slim",
      command_argv: ["pytest", "-q"],
      description: "Run pytest unit tests",
    },
    {
      preset: "node-vitest",
      docker_image: "node:20-slim",
      command_argv: ["npx", "vitest", "run"],
      description: "Run Vitest",
    },
    {
      preset: "go-test",
      docker_image: "golang:1.22",
      command_argv: ["go", "test", "./..."],
      description: "Run Go tests",
    },
    {
      preset: "java-maven",
      docker_image: "maven:3.9-eclipse-temurin-17",
      command_argv: ["mvn", "test"],
      description: "Run Maven tests",
    },
  ];

  const existingProfile: ProjectTestProfile = {
    id: "prof-1",
    project_id: "proj-1",
    name: "backend-pytest",
    preset: "python-pytest",
    docker_image: "python:3.12-slim",
    command_argv: ["pytest", "-q"],
    working_subdir: "backend",
    timeout_seconds: 120,
    network_disabled: true,
    enabled: true,
  };

  it("lists profiles, quick-adds presets, creates custom argv profile, and deletes", async () => {
    const user = userEvent.setup();
    mockGetProjectTestProfiles.mockResolvedValue({
      presets,
      profiles: [existingProfile],
    });
    mockCreateProjectTestProfile
      .mockResolvedValueOnce({
        id: "prof-2",
        project_id: "proj-1",
        name: "go-test",
        preset: "go-test",
        docker_image: "golang:1.22",
        command_argv: ["go", "test", "./..."],
        timeout_seconds: 120,
        network_disabled: true,
        enabled: true,
      })
      .mockResolvedValueOnce({
        id: "prof-3",
        project_id: "proj-1",
        name: "custom-check",
        docker_image: "node:20-slim",
        command_argv: ["node", "scripts/check.js", "--strict"],
        working_subdir: "frontend",
        timeout_seconds: 60,
        network_disabled: true,
        enabled: true,
      });
    mockDeleteProjectTestProfile.mockResolvedValue({ deleted: true, id: "prof-1" });

    render(<TestProfilesSection projectId="proj-1" />);

    expect(await screen.findByText("backend-pytest")).toBeVisible();
    expect(screen.getByText('["pytest","-q"]')).toBeVisible();
    expect(screen.getByText("backend")).toBeVisible();
    expect(screen.getByText(/Shell wrappers such as sh or bash -c are forbidden/)).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Add go-test" }));
    await waitFor(() => {
      expect(mockCreateProjectTestProfile).toHaveBeenCalledWith("proj-1", {
        name: "go-test",
        preset: "go-test",
        docker_image: "golang:1.22",
        command_argv: ["go", "test", "./..."],
        timeout_seconds: 120,
        network_disabled: true,
        enabled: true,
      });
    });
    expect(await screen.findByText('["go","test","./..."]')).toBeVisible();
    expect(screen.getByRole("button", { name: "Delete profile go-test" })).toBeVisible();

    await user.type(screen.getByLabelText("Profile name"), "custom-check");
    await user.type(screen.getByLabelText("Docker image"), "node:20-slim");
    await user.type(screen.getByLabelText("Command argv"), "node, scripts/check.js\n--strict");
    await user.type(screen.getByLabelText("Working subdir"), "frontend");
    const timeoutInput = screen.getByLabelText("Timeout (s)");
    await user.clear(timeoutInput);
    await user.type(timeoutInput, "60");
    await user.click(screen.getByRole("button", { name: "Add profile" }));

    await waitFor(() => {
      expect(mockCreateProjectTestProfile).toHaveBeenCalledWith("proj-1", {
        name: "custom-check",
        docker_image: "node:20-slim",
        command_argv: ["node", "scripts/check.js", "--strict"],
        working_subdir: "frontend",
        timeout_seconds: 60,
        network_disabled: true,
        enabled: true,
      });
    });
    expect(await screen.findByText("custom-check")).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Delete profile backend-pytest" }));
    await waitFor(() => {
      expect(mockDeleteProjectTestProfile).toHaveBeenCalledWith("proj-1", "prof-1");
    });
    await waitFor(() => {
      expect(screen.queryByText("backend-pytest")).not.toBeInTheDocument();
    });
  });
});

describe("FindingsPanel historical FP banner & wiring", () => {
  it("never hides findings with historical_review and displays warning banner + FP memory submit", async () => {
    const user = userEvent.setup();
    const finding: AgentFinding = {
      id: "finding-fp-1",
      task_id: "task-99",
      vulnerability_type: "sql_injection",
      severity: "high",
      title: "Possible SQL injection",
      description: "Query concatenates parameter.",
      file_path: "src/auth.py",
      line_start: 10,
      line_end: 12,
      code_snippet: null,
      status: "needs_review",
      historical_review: {
        review_id: "rev-old",
        finding_kind: "agent_finding",
        finding_id: "finding-old",
        task_id: "task-1",
        to_status: "false_positive",
        note: "Previously escaped by middleware",
        reviewer_id: "u-1",
        reviewed_tree_hash: "aaa111",
        current_tree_hash: "bbb222",
        code_changed: true,
        created_at: "2026-10-01T00:00:00Z",
        expires_at: "2027-01-01T00:00:00Z",
      },
      needs_reconfirmation: true,
      is_verified: false,
      has_poc: false,
      poc_code: null,
      suggestion: "Use parameterized query",
      fix_code: sampleDiff,
      ai_explanation: null,
      ai_confidence: 0.85,
      cwe_id: "CWE-89",
      original_severity: "high",
      evidence_chain: null,
      hard_gate_passed: true,
      critic_verdict: "accepted",
      critic_confidence: 0.8,
      critic_reasoning: "Direct string interpolation reaches execute.",
      counter_evidence: null,
      attack_preconditions: null,
      verification_tier: "tier_c_static",
      poc_output: null,
      poc_steps: null,
      slice_id: null,
      signal_id: null,
      fix_description: null,
      created_at: "2026-12-23T09:00:00Z",
    };
    mockUpdateAgentFinding.mockResolvedValue({ finding_id: finding.id, status: "false_positive" });
    mockGetAgentFindingReviews.mockResolvedValue([]);
    const refresh = vi.fn();

    render(
      <MemoryRouter>
        <FindingsPanel
          findings={[finding]}
          legacy={false}
          canTriage
          projectId="proj-1"
          canVerify
          focusId={null}
          refresh={refresh}
        />
      </MemoryRouter>,
    );

    expect(screen.getByText("Possible SQL injection")).toBeVisible();
    expect(screen.getAllByText("Historical FP · Needs re-confirmation").length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText("Previously escaped by middleware")).toBeVisible();
    expect(screen.getByText("Code changed since the previous review.")).toBeVisible();
    expect(screen.getByRole("button", { name: "Verify Patch" })).toBeVisible();

    await selectOption(user, screen.getByRole("combobox", { name: "Review status" }), "False Positive");
    await user.click(screen.getByRole("checkbox", { name: "Remember for project" }));
    await selectOption(user, screen.getByRole("combobox", { name: "Memory duration" }), "30 days");
    await user.click(screen.getByRole("button", { name: "Submit Review" }));

    await waitFor(() => {
      expect(mockUpdateAgentFinding).toHaveBeenCalledWith("task-99", "finding-fp-1", {
        status: "false_positive",
        remember_fp: true,
        memory_days: 30,
      });
    });
    expect(refresh).toHaveBeenCalled();
  });

  it("passes poc_code to FixDiffBlock and exports .patch bundle from toolbar", async () => {
    const user = userEvent.setup();
    const patchBlob = new Blob([sampleDiff], { type: "text/x-patch" });
    mockExportTaskPatch.mockResolvedValue({ blob: patchBlob, filename: "shadowlens-task-99.patch" });

    const findingWithPoc: AgentFinding = {
      id: "finding-dp-1",
      task_id: "task-99",
      vulnerability_type: "sql_injection",
      severity: "high",
      title: "SQL injection with PoC",
      description: "Reproducible SQL injection.",
      file_path: "src/auth.py",
      line_start: 10,
      line_end: 12,
      code_snippet: null,
      status: "needs_review",
      is_verified: false,
      has_poc: true,
      poc_code: "print('SHADOWLENS_VULN_CONFIRMED')",
      suggestion: "Use parameterized query",
      fix_code: sampleDiff,
      ai_explanation: null,
      ai_confidence: 0.9,
      cwe_id: "CWE-89",
      original_severity: "high",
      evidence_chain: null,
      hard_gate_passed: true,
      critic_verdict: "accepted",
      critic_confidence: 0.85,
      critic_reasoning: "Direct interpolation.",
      counter_evidence: null,
      attack_preconditions: null,
      verification_tier: "tier_a_poc",
      poc_output: null,
      poc_steps: null,
      slice_id: null,
      signal_id: null,
      fix_description: null,
      created_at: "2026-12-24T00:00:00Z",
    };

    render(
      <MemoryRouter>
        <FindingsPanel
          findings={[findingWithPoc]}
          legacy={false}
          canTriage
          projectId="proj-1"
          taskId="task-99"
          canVerify
          focusId={null}
          refresh={vi.fn()}
        />
      </MemoryRouter>,
    );

    expect(screen.getByRole("button", { name: "Dual-Proof PoC Verify" })).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Export .patch" }));

    await waitFor(() => {
      expect(mockExportTaskPatch).toHaveBeenCalledWith("proj-1", "task-99");
    });
    expect(mockDownloadBlob).toHaveBeenCalledWith(patchBlob, "shadowlens-task-99.patch");
  });
});

describe("EN/ZH key and placeholder parity", () => {
  it.each([
    ["audit", enAudit, zhAudit],
    ["agent", enAgent, zhAgent],
    ["projects", enProjects, zhProjects],
  ] as const)("keeps identical keys and interpolation placeholders for %s", (_ns, enDict, zhDict) => {
    const enEntries = collectEntries(enDict);
    const zhEntries = collectEntries(zhDict);
    expect(enEntries.map(([key]) => key)).toEqual(zhEntries.map(([key]) => key));
    for (let i = 0; i < enEntries.length; i += 1) {
      expect(extractPlaceholders(zhEntries[i][1]), `placeholder mismatch for ${enEntries[i][0]}`).toEqual(
        extractPlaceholders(enEntries[i][1]),
      );
    }
  });
});
