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

const ALL_DECOMPOSITIONS = [...V33_W5_DECOMPOSITIONS, ...V33_W10_DECOMPOSITIONS];

// Pre-existing modules that lived inside verification-packet/ before Wave 10.
const LEGACY_SUBMODULE_BUDGETS: Readonly<Record<string, number>> = {
  "src/pages/AgentAudit/components/verification-packet/BlindReproduceDialog.tsx": 860,
  "src/pages/AgentAudit/components/verification-packet/V31ProofCards.tsx": 790,
};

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
  it("pins all 22 non-Dashboard facades <= 450 LOC and extracted modules <= 700 LOC", () => {
    expect(V33_W5_DECOMPOSITIONS).toHaveLength(10);
    expect(V33_W10_DECOMPOSITIONS).toHaveLength(12);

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
        const limit = LEGACY_SUBMODULE_BUDGETS[rel] ?? 700;
        const loc = fs.readFileSync(fileAbs, "utf8").split(/\r?\n/).length;
        if (loc > limit) {
          violations.push(`Module exceeded ${limit} LOC (${loc}): ${rel}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });
});
