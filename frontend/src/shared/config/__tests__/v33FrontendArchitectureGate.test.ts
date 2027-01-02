import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const FRONTEND_ROOT = path.resolve(__dirname, "../../../..");

const V33_W5_DECOMPOSITIONS: ReadonlyArray<readonly [string, string]> = [
  ["src/pages/BenchmarkLab.tsx", "src/pages/benchmark-lab"],
  [
    "src/pages/AgentAudit/components/PocReplayWorkshop.tsx",
    "src/pages/AgentAudit/components/poc-replay",
  ],
  ["src/components/system/SystemConfig.tsx", "src/components/system/system-config"],
  [
    "src/pages/AgentAudit/components/FindingsPanel.tsx",
    "src/pages/AgentAudit/components/findings-panel",
  ],
  ["src/shared/api/agentTasks.ts", "src/shared/api/agent-tasks"],
  [
    "src/pages/AgentAudit/components/AttackPathGraph.tsx",
    "src/pages/AgentAudit/components/attack-path-graph",
  ],
  ["src/pages/ProjectDetail.tsx", "src/pages/project-detail"],
  ["src/pages/Projects.tsx", "src/pages/projects-page"],
  [
    "src/pages/AgentAudit/components/ReportExportDialog.tsx",
    "src/pages/AgentAudit/components/report-export",
  ],
  [
    "src/pages/AgentAudit/components/AttackSurfaceDriftPanel.tsx",
    "src/pages/AgentAudit/components/attack-surface-drift",
  ],
];

const V33_W10_DECOMPOSITIONS: ReadonlyArray<readonly [string, string]> = [
  [
    "src/components/theme/ArcadePixelBattle.tsx",
    "src/components/theme/arcade-pixel-battle",
  ],
  ["src/components/theme/AuthThemeStage.tsx", "src/components/theme/auth-theme-stage"],
  [
    "src/pages/project-detail/components/AutomationTab.tsx",
    "src/pages/project-detail/components/automation-tab",
  ],
  [
    "src/pages/AgentAudit/components/VerificationPacketCard.tsx",
    "src/pages/AgentAudit/components/verification-packet",
  ],
  [
    "src/pages/AgentAudit/components/StageBaselineView.tsx",
    "src/pages/AgentAudit/components/stage-baseline",
  ],
  ["src/components/system/EngineDoctorPanel.tsx", "src/components/system/engine-doctor"],
  ["src/pages/TaskDetail.tsx", "src/pages/task-detail"],
  [
    "src/components/audit/CreateTaskDialog.tsx",
    "src/components/audit/create-task-dialog",
  ],
  [
    "src/components/agent/CreateAgentTaskDialog.tsx",
    "src/components/agent/create-agent-task-dialog",
  ],
  ["src/pages/AuditTasks.tsx", "src/pages/audit-tasks"],
  [
    "src/pages/AgentAudit/components/SourceCodeDrawer.tsx",
    "src/pages/AgentAudit/components/source-code-drawer",
  ],
  [
    "src/pages/AgentAudit/components/TelemetryHeatmapPanel.tsx",
    "src/pages/AgentAudit/components/telemetry-heatmap",
  ],
];

const V34_W18_DECOMPOSITIONS: ReadonlyArray<readonly [string, string]> = [
  ["src/pages/InstantAnalysis.tsx", "src/pages/instant-analysis"],
  [
    "src/pages/AgentAudit/components/verification-packet/BlindReproduceDialog.tsx",
    "src/pages/AgentAudit/components/verification-packet/blind-reproduce",
  ],
  ["src/pages/AgentAudit/index.tsx", "src/pages/AgentAudit/workbench"],
  [
    "src/pages/AgentAudit/components/verification-packet/V31ProofCards.tsx",
    "src/pages/AgentAudit/components/verification-packet/v31-proof-cards",
  ],
  ["src/components/database/DatabaseManager.tsx", "src/components/database/database-manager"],
  ["src/shared/audio/themeSfx.ts", "src/shared/audio/theme-sfx"],
  [
    "src/components/settings/RoleModelRoutingCard.tsx",
    "src/components/settings/role-model-routing",
  ],
  [
    "src/pages/AgentAudit/components/stage-views/StageVerificationView.tsx",
    "src/pages/AgentAudit/components/stage-views/stage-verification",
  ],
  [
    "src/pages/AgentAudit/components/stage-views/StageHuntingView.tsx",
    "src/pages/AgentAudit/components/stage-views/stage-hunting",
  ],
  ["src/components/theme/NixieTubeDisplay.tsx", "src/components/theme/nixie-tube"],
  ["src/pages/AgentAudit/components/SurfacePanel.tsx", "src/pages/AgentAudit/components/surface-panel"],
  ["src/pages/PromptManager.tsx", "src/pages/prompt-manager"],
];

const V34_W20B_DECOMPOSITIONS: ReadonlyArray<readonly [string, string]> = [
  ["src/components/rules/OfflineVulnDbPanel.tsx", "src/components/rules/offline-vuln-db"],
  [
    "src/pages/AgentAudit/components/verification-packet/proofExtractors.ts",
    "src/pages/AgentAudit/components/verification-packet/proof-extractors",
  ],
  ["src/components/audit/FileSelectionDialog.tsx", "src/components/audit/file-selection"],
  ["src/pages/AuditRules.tsx", "src/pages/audit-rules"],
  [
    "src/pages/project-detail/components/AlertChannelsPanel.tsx",
    "src/pages/project-detail/components/alert-channels",
  ],
  [
    "src/pages/AgentAudit/components/RegressionComparePanel.tsx",
    "src/pages/AgentAudit/components/regression-compare",
  ],
  [
    "src/pages/AgentAudit/components/AuditCopilotDrawer.tsx",
    "src/pages/AgentAudit/components/audit-copilot",
  ],
  [
    "src/pages/AgentAudit/components/stage-views/StageReportingView.tsx",
    "src/pages/AgentAudit/components/stage-views/stage-reporting",
  ],
  ["src/components/common/CommandPalette.tsx", "src/components/common/command-palette"],
  [
    "src/components/system/NornelleIntegrationPanel.tsx",
    "src/components/system/nornelle-integration",
  ],
  ["src/components/system/LLMMaskingPanel.tsx", "src/components/system/llm-masking"],
  ["src/components/audit/FixDiffBlock.tsx", "src/components/audit/fix-diff"],
];

const ALL_DECOMPOSITIONS = [
  ...V33_W5_DECOMPOSITIONS,
  ...V33_W10_DECOMPOSITIONS,
  ...V34_W18_DECOMPOSITIONS,
  ...V34_W20B_DECOMPOSITIONS,
];

function collectTsFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === "__tests__") continue;
      out.push(...collectTsFiles(full));
    } else if (entry.isFile() && /\.(ts|tsx)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

describe("v33 frontend architecture gate", () => {
  it("pins all 46 non-Dashboard facades <= 450 LOC and extracted modules <= 700 LOC", () => {
    expect(V33_W5_DECOMPOSITIONS).toHaveLength(10);
    expect(V33_W10_DECOMPOSITIONS).toHaveLength(12);
    expect(V34_W18_DECOMPOSITIONS).toHaveLength(12);
    expect(V34_W20B_DECOMPOSITIONS).toHaveLength(12);

    const violations: string[] = [];
    for (const [facadeRel, subDirRel] of ALL_DECOMPOSITIONS) {
      const facadeAbs = path.join(FRONTEND_ROOT, facadeRel);
      const subDirAbs = path.join(FRONTEND_ROOT, subDirRel);
      if (!fs.existsSync(facadeAbs)) {
        violations.push(`Missing facade: ${facadeRel}`);
        continue;
      }
      if (!fs.existsSync(subDirAbs) || !fs.statSync(subDirAbs).isDirectory()) {
        violations.push(`Missing subdir: ${subDirRel}`);
        continue;
      }
      const facadeLoc = fs.readFileSync(facadeAbs, "utf8").split(/\r?\n/).length;
      if (facadeLoc > 450) {
        violations.push(`Facade exceeded 450 LOC (${facadeLoc}): ${facadeRel}`);
      }
      const files = collectTsFiles(subDirAbs);
      if (files.length === 0) {
        violations.push(`Empty subdir: ${subDirRel}`);
      }
      for (const fileAbs of files) {
        const rel = path.relative(FRONTEND_ROOT, fileAbs).replace(/\\/g, "/");
        const loc = fs.readFileSync(fileAbs, "utf8").split(/\r?\n/).length;
        if (loc > 700) {
          violations.push(`Module exceeded 700 LOC (${loc}): ${rel}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it("enforces zero production 'any' type annotations in non-test src/", () => {
    const anyRe = /:\s*any\b|\bas\s+any\b|<any>|Array<any>|Record<[^,>]+,\s*any>|any\[\]/;
    const files = collectTsFiles(path.join(FRONTEND_ROOT, "src")).filter(
      (f) => !/\.(test|spec)\.(ts|tsx)$/.test(f),
    );
    const hits: string[] = [];
    for (const fileAbs of files) {
      const rel = path.relative(FRONTEND_ROOT, fileAbs).replace(/\\/g, "/");
      const lines = fs.readFileSync(fileAbs, "utf8").split(/\r?\n/);
      for (let i = 0; i < lines.length; i += 1) {
        if (anyRe.test(lines[i])) {
          hits.push(`${rel}:${i + 1}: ${lines[i].trim()}`);
        }
      }
    }
    expect(hits).toEqual([]);
  });
});
