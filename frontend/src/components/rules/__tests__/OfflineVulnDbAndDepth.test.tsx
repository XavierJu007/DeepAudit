import { useState } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import i18n from "@/i18n";
import enAgent from "@/i18n/locales/en/agent";
import zhAgent from "@/i18n/locales/zh/agent";
import enRulesPrompts from "@/i18n/locales/en/rulesPrompts";
import zhRulesPrompts from "@/i18n/locales/zh/rulesPrompts";
import enAudit from "@/i18n/locales/en/audit";
import zhAudit from "@/i18n/locales/zh/audit";
import AuditDepthSelector from "@/components/agent/AuditDepthSelector";
import OfflineVulnDbPanel from "@/components/rules/OfflineVulnDbPanel";
import AuditRules from "@/pages/AuditRules";
import { SurfacePanel } from "@/pages/AgentAudit/components/SurfacePanel";
import { task } from "@/pages/AgentAudit/__tests__/fixtures";
import type { AuditProfile } from "@/shared/api/agentTasks";
import * as vulnDbApi from "@/shared/api/vulnDb";
import * as rulesApi from "@/shared/api/rules";

const authState = { isAdmin: true, user: { id: "u1", role: "admin" } };
vi.mock("@/shared/context/AuthContext", () => ({ useAuth: () => authState }));

vi.mock("@/shared/api/vulnDb", async (importOriginal) => {
  const actual = await importOriginal<typeof vulnDbApi>();
  return {
    ...actual,
    getVulnDbStats: vi.fn(),
    getVulnDbPatterns: vi.fn(),
    getVulnDbCves: vi.fn(),
    importVulnDbBundle: vi.fn(),
    deleteVulnDbBundle: vi.fn(),
  };
});

vi.mock("@/shared/api/rules", async (importOriginal) => {
  const actual = await importOriginal<typeof rulesApi>();
  return {
    ...actual,
    getRuleSets: vi.fn(),
  };
});

const SAMPLE_STATS: vulnDbApi.VulnDbStats = {
  total_patterns: 2,
  builtin_patterns: 1,
  pack_patterns: 1,
  total_cves: 2,
  builtin_cves: 1,
  imported_cves: 1,
  languages: ["python", "javascript"],
  ecosystems: ["PyPI", "npm"],
  categories: ["injection", "deserialization"],
  bundles: [
    {
      id: "bundle-1",
      filename: "custom-cve-pack.zip",
      sha256: "abcdef1234567890fedcba0987654321",
      entry_count: 14,
      imported_at: "2026-12-20T10:00:00Z",
    },
  ],
};

const SAMPLE_PATTERNS: vulnDbApi.CodePatternEntry[] = [
  {
    id: "PAT-SQLI-001",
    title: "Raw SQL String Concatenation",
    title_zh: "原生 SQL 字符串拼接",
    cwe_id: "CWE-89",
    owasp: "A03:2021",
    severity: "critical",
    languages: ["python"],
    frameworks: ["django"],
    category: "injection",
    sinks: ["cursor\\.execute\\(.*\\+"],
    sources: ["request.GET"],
    bypass_techniques: ["Comment injection", "Unicode normalization"],
    effective_defenses: ["Parameterized query bindings"],
    remediation: "Use parameterized queries instead of string concatenation.",
    fix_example: "cursor.execute('SELECT * FROM users WHERE id = %s', [user_id])",
    references: ["https://cwe.mitre.org/data/definitions/89.html"],
    source: "builtin",
  },
];

const SAMPLE_CVES: vulnDbApi.CveAdvisoryEntry[] = [
  {
    id: "CVE-2021-44228",
    aliases: ["GHSA-jfh8-c2jp-5v3q"],
    ecosystem: "Maven",
    package: "org.apache.logging.log4j:log4j-core",
    affected_ranges: [{ introduced: "2.0", fixed: "2.15.0" }],
    fixed_version: "2.15.0",
    severity: "critical",
    cvss: 10,
    cwe_ids: ["CWE-502"],
    summary: "Remote code execution via JNDI lookup substitution.",
    remediation: "Upgrade log4j-core to 2.17.1 or later.",
    source: "builtin",
  },
];

function extractPlaceholders(value: string): string[] {
  const matches = value.match(/\{\{[^}]+\}\}/g) ?? [];
  return [...matches].sort();
}

async function selectOption(user: ReturnType<typeof userEvent.setup>, combobox: HTMLElement, optionName: string) {
  await user.click(combobox);
  await user.click(await screen.findByRole("option", { name: optionName }));
}

beforeEach(async () => {
  authState.isAdmin = true;
  authState.user = { id: "u1", role: "admin" };
  await i18n.changeLanguage("en");
  vi.mocked(vulnDbApi.getVulnDbStats).mockResolvedValue(SAMPLE_STATS);
  vi.mocked(vulnDbApi.getVulnDbPatterns).mockResolvedValue({ total: SAMPLE_PATTERNS.length, items: SAMPLE_PATTERNS });
  vi.mocked(vulnDbApi.getVulnDbCves).mockResolvedValue({ total: SAMPLE_CVES.length, items: SAMPLE_CVES });
  vi.mocked(rulesApi.getRuleSets).mockResolvedValue({ items: [], total: 0 });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("AuditDepthSelector", () => {
  it("renders all 3 depths, displays Phase 0 recon note, and switches profiles", async () => {
    const onChange = vi.fn();
    function Harness() {
      const [profile, setProfile] = useState<AuditProfile>("standard");
      return (
        <AuditDepthSelector
          value={profile}
          onChange={(next) => {
            setProfile(next);
            onChange(next);
          }}
        />
      );
    }

    const user = userEvent.setup();
    render(<Harness />);

    const quick = screen.getByRole("radio", { name: /Quick · Line-by-line/i });
    const standard = screen.getByRole("radio", { name: /Standard · Critical paths/i });
    const deep = screen.getByRole("radio", { name: /Deep · Full coverage/i });

    expect(standard).toBeChecked();
    expect(screen.getByText(/Phase 0 Recon Modeling/i)).toBeVisible();
    expect(screen.getByText(/Recommended/i)).toBeVisible();

    await user.click(quick);
    expect(quick).toBeChecked();
    expect(onChange).toHaveBeenLastCalledWith("quick");

    await user.click(deep);
    expect(deep).toBeChecked();
    expect(onChange).toHaveBeenLastCalledWith("deep");
  });
});

describe("OfflineVulnDbPanel", () => {
  it("loads stats, filters and expands code patterns, and filters CVEs", async () => {
    const user = userEvent.setup();
    render(<OfflineVulnDbPanel />);

    expect(await screen.findByText("PAT-SQLI-001")).toBeVisible();
    expect(screen.getByText("Raw SQL String Concatenation")).toBeVisible();
    expect(screen.getByText("CWE-89")).toBeVisible();

    // Expand pattern row and verify sinks, bypasses, counter-evidence, remediation, and fix example.
    await user.click(screen.getByRole("button", { name: /PAT-SQLI-001/i }));
    expect(screen.getByText("Comment injection")).toBeVisible();
    expect(screen.getByText("Parameterized query bindings")).toBeVisible();
    expect(screen.getByText("Use parameterized queries instead of string concatenation.")).toBeVisible();
    expect(screen.getByText(/SELECT \* FROM users WHERE id = %s/)).toBeVisible();

    // Filter patterns by language and severity.
    await selectOption(user, screen.getByRole("combobox", { name: "Languages" }), "python");
    await selectOption(user, screen.getByRole("combobox", { name: "Severity" }), "Critical");
    await user.type(screen.getByRole("searchbox"), "SQL");
    await waitFor(() => {
      expect(vulnDbApi.getVulnDbPatterns).toHaveBeenLastCalledWith({
        q: "SQL",
        language: "python",
        severity: "critical",
        limit: 50,
        offset: 0,
      });
    });

    // Switch to Offline CVEs tab and verify CVE table + filter.
    await user.click(screen.getByRole("tab", { name: /Offline CVEs/i }));
    expect(await screen.findByText("CVE-2021-44228")).toBeVisible();
    expect(screen.getByText("org.apache.logging.log4j:log4j-core")).toBeVisible();
    expect(screen.getByText("2.15.0")).toBeVisible();
    expect(screen.getByText(/Upgrade log4j-core to 2\.17\.1/)).toBeVisible();

    await selectOption(user, screen.getByRole("combobox", { name: "Ecosystems" }), "PyPI");
    await waitFor(() => {
      expect(vulnDbApi.getVulnDbCves).toHaveBeenLastCalledWith({
        ecosystem: "PyPI",
        limit: 50,
        offset: 0,
      });
    });
  });

  it("allows admins to upload and delete offline bundles while hiding controls from non-admins", async () => {
    vi.mocked(vulnDbApi.importVulnDbBundle).mockResolvedValue({
      bundle: {
        id: "bundle-2",
        filename: "advisories.json",
        sha256: "1234567890abcdef",
        entry_count: 3,
        imported_at: "2026-12-24T00:00:00Z",
      },
      imported_count: 3,
      skipped_count: 0,
    });
    vi.mocked(vulnDbApi.deleteVulnDbBundle).mockResolvedValue({ deleted: true, id: "bundle-1" });

    const user = userEvent.setup();
    const { unmount } = render(<OfflineVulnDbPanel />);

    await user.click(await screen.findByRole("tab", { name: /Offline Bundles/i }));
    expect(screen.getByText("custom-cve-pack.zip")).toBeVisible();
    expect(screen.getByText("abcdef12")).toBeVisible();

    const fileInput = screen.getByLabelText(/Import offline bundle/i) as HTMLInputElement;
    const uploadFile = new File(['{"advisories":[]}'], "advisories.json", { type: "application/json" });
    await user.upload(fileInput, uploadFile);
    await user.click(screen.getByRole("button", { name: "Import Bundle" }));

    await waitFor(() => {
      expect(vulnDbApi.importVulnDbBundle).toHaveBeenCalledWith(uploadFile);
    });

    await user.click(screen.getByRole("button", { name: /Delete bundle custom-cve-pack\.zip/i }));
    await waitFor(() => {
      expect(vulnDbApi.deleteVulnDbBundle).toHaveBeenCalledWith("bundle-1");
    });

    unmount();

    // Non-admin view must hide upload form and delete button.
    authState.isAdmin = false;
    authState.user = { id: "u2", role: "member" };
    render(<OfflineVulnDbPanel />);

    await user.click(await screen.findByRole("tab", { name: /Offline Bundles/i }));
    expect(screen.getByText("custom-cve-pack.zip")).toBeVisible();
    expect(screen.queryByLabelText(/Import offline bundle/i)).toBeNull();
    expect(screen.queryByRole("button", { name: /Delete bundle/i })).toBeNull();
    expect(screen.getByText(/Administrator permissions are required/i)).toBeVisible();
  });

  it("renders the Offline Vulnerability Library tab inside AuditRules", async () => {
    const user = userEvent.setup();
    render(<AuditRules />);

    expect(await screen.findByRole("tab", { name: "Rule Sets" })).toHaveAttribute("aria-selected", "true");
    await user.click(screen.getByRole("tab", { name: "Offline Vulnerability Library" }));
    expect(await screen.findByText("PAT-SQLI-001")).toBeVisible();
  });
});

describe("SurfacePanel recon_model", () => {
  it("renders structured Phase 0 recon anomalies, offline hits, CVEs, and candidate paths alongside blackboard notes", () => {
    const taskWithRecon = task({
      repo_stats: {
        recon_model: {
          generated_at: "2026-12-24T04:00:00Z",
          languages: ["python"],
          frameworks: ["fastapi"],
          summary: {
            files_indexed: 12,
            entrypoints_count: 5,
            routes_count: 8,
            authz_anomalies_count: 1,
            offline_hits_count: 1,
            cve_hits_count: 1,
            defenses_count: 1,
            candidate_paths_count: 1,
          },
          route_anomalies: [
            {
              method: "DELETE",
              path: "/api/admin/users/{id}",
              file_path: "app/routes/admin.py",
              line: 42,
              guard_status: "missing_auth",
              anomaly_reason: "Sibling POST /api/admin/users enforces require_admin",
            },
          ],
          offline_hits: [
            {
              pattern_id: "PAT-CMDI-001",
              title: "Subprocess shell=True",
              cwe_id: "CWE-78",
              severity: "high",
              file_path: "app/services/exec.py",
              line: 19,
              snippet: "subprocess.run(cmd, shell=True)",
              remediation: "Pass argument list with shell=False.",
            },
          ],
          dependency_cves: [
            {
              id: "CVE-2023-32681",
              ecosystem: "PyPI",
              package: "requests",
              installed_version: "2.28.0",
              fixed_version: "2.31.0",
              severity: "medium",
              cwe_ids: ["CWE-200"],
              manifest_path: "requirements.txt",
              summary: "Proxy-Authorization header leak across redirects.",
            },
          ],
          candidate_paths: [
            {
              entrypoint: "POST /run",
              sink_file: "app/services/exec.py",
              sink_line: 19,
              pattern_id: "PAT-CMDI-001",
              cwe_id: "CWE-78",
              hops: ["run_handler", "exec_cmd"],
            },
          ],
          defenses: [
            {
              category: "authz",
              name: "require_admin",
              file_path: "app/auth.py",
              line: 10,
              scope: "router",
            },
          ],
        },
      },
    });

    render(
      <SurfacePanel
        task={taskWithRecon}
        notes={[
          {
            id: "note-1",
            task_id: "task",
            note_type: "defense_primitive",
            note_key: "csrf_guard",
            payload: { scope: "global" },
            author_agent_id: "arch-1",
            created_at: "2026-12-24T04:01:00Z",
          },
        ]}
        signals={null}
        onSignal={vi.fn()}
      />
    );

    const reconSection = screen.getByRole("region", { name: "Phase 0 Recon Model" });
    expect(within(reconSection).getByText("/api/admin/users/{id}")).toBeVisible();
    expect(within(reconSection).getByText(/missing_auth/)).toBeVisible();
    expect(within(reconSection).getByText("Subprocess shell=True")).toBeVisible();
    expect(within(reconSection).getByText("CVE-2023-32681")).toBeVisible();
    expect(within(reconSection).getByText("requests@2.28.0")).toBeVisible();
    expect(within(reconSection).getByText("POST /run")).toBeVisible();
    expect(within(reconSection).getByText("exec_cmd")).toBeVisible();
    expect(within(reconSection).getByText("require_admin")).toBeVisible();
    expect(reconSection.querySelector(".cyber-card")).toBeNull();

    // Existing blackboard notes remain visible alongside recon model.
    expect(screen.getByText(/csrf_guard/i)).toBeVisible();
  });
});

describe("EN/ZH i18n parity", () => {
  it.each([
    ["agent", enAgent as Record<string, string>, zhAgent as Record<string, string>],
    ["rulesPrompts", enRulesPrompts as Record<string, string>, zhRulesPrompts as Record<string, string>],
    ["audit", enAudit as Record<string, string>, zhAudit as Record<string, string>],
  ])("maintains exact key and placeholder parity for %s", (_name, enDict, zhDict) => {
    const enKeys = Object.keys(enDict).sort();
    const zhKeys = Object.keys(zhDict).sort();
    expect(zhKeys).toEqual(enKeys);

    for (const key of enKeys) {
      expect(extractPlaceholders(zhDict[key])).toEqual(extractPlaceholders(enDict[key]));
    }
  });
});
