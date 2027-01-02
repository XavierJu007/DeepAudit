import type { AgentTask } from "@/shared/api/agentTasks";
import type { DiffFindingItem } from "@/shared/api/diffAndSarif";
import type {
  ClientFindingDriftResult,
  DriftBaselineCandidate,
  ExtendedTaskDiffResponse,
  ResolvedFindingDrift,
} from "./types";
import { asPositiveLine, asRecord, asStringArray } from "./utils";

function normalizeSnapshotFinding(raw: unknown, idx: number): DiffFindingItem | null {
  if (typeof raw === "string" && raw.trim()) {
    const fp = raw.trim();
    return {
      id: fp,
      fingerprint: fp,
      title: fp,
      severity: "medium",
      category: null,
      cwe_id: null,
      file_path: "",
      line_start: null,
      line_end: null,
      status: null,
      grounding_status: null,
      critic_verdict: null,
      code_snippet: null,
    };
  }
  const obj = asRecord(raw);
  if (!obj) return null;
  const title = typeof obj.title === "string" ? obj.title : "";
  const filePath = typeof obj.file_path === "string" ? obj.file_path : "";
  const lineStart = asPositiveLine(obj.line_start ?? obj.line);
  const cweId = typeof obj.cwe_id === "string" ? obj.cwe_id : null;
  const fp =
    typeof obj.fingerprint === "string" && obj.fingerprint.trim()
      ? obj.fingerprint.trim()
      : `${(cweId || title || "finding").toLowerCase()}::${filePath}::${lineStart ?? 0}`;
  return {
    id: typeof obj.id === "string" && obj.id ? obj.id : `snap-${idx}-${fp}`,
    fingerprint: fp,
    title: title || fp,
    severity:
      typeof obj.severity === "string" && obj.severity ? obj.severity.toLowerCase() : "medium",
    category:
      typeof obj.category === "string"
        ? obj.category
        : typeof obj.vulnerability_type === "string"
          ? obj.vulnerability_type
          : null,
    cwe_id: cweId,
    file_path: filePath,
    line_start: lineStart,
    line_end: asPositiveLine(obj.line_end),
    status: typeof obj.status === "string" ? obj.status.toLowerCase() : null,
    grounding_status: typeof obj.grounding_status === "string" ? obj.grounding_status : null,
    critic_verdict: typeof obj.critic_verdict === "string" ? obj.critic_verdict : null,
    code_snippet: typeof obj.code_snippet === "string" ? obj.code_snippet : null,
  };
}

function extractFixedFingerprints(repoStats?: Record<string, unknown> | null): Set<string> {
  const fixed = new Set<string>();
  if (!repoStats) return fixed;
  for (const fp of asStringArray(repoStats.fixed_fingerprints)) fixed.add(fp);
  for (const fp of asStringArray(repoStats.fixed_finding_fingerprints)) fixed.add(fp);
  if (Array.isArray(repoStats.fixed_findings)) {
    repoStats.fixed_findings.forEach((raw, idx) => {
      const item = normalizeSnapshotFinding(raw, idx);
      if (item) fixed.add(item.fingerprint);
    });
  }
  if (Array.isArray(repoStats.findings)) {
    repoStats.findings.forEach((raw, idx) => {
      const item = normalizeSnapshotFinding(raw, idx);
      if (item && item.status === "fixed") fixed.add(item.fingerprint);
    });
  }
  return fixed;
}

export function computeClientFindingDrift(
  baseline: Pick<DriftBaselineCandidate, "repo_stats"> | null | undefined,
  current: Pick<AgentTask, "repo_stats">,
): ClientFindingDriftResult {
  const baseRaw = baseline?.repo_stats?.findings;
  const currRaw = current.repo_stats?.findings;
  if (!Array.isArray(baseRaw) || !Array.isArray(currRaw)) {
    return {
      hasData: false,
      newFindings: [],
      fixedFindings: [],
      regressedFindings: [],
      persistentCount: 0,
    };
  }

  const baseActive = new Map<string, DiffFindingItem>();
  const baseFixed = extractFixedFingerprints(baseline?.repo_stats);
  baseRaw.forEach((raw, idx) => {
    const item = normalizeSnapshotFinding(raw, idx);
    if (!item || item.critic_verdict === "rejected_fp") return;
    if (item.status === "fixed") {
      baseFixed.add(item.fingerprint);
    } else if (item.status !== "false_positive") {
      baseActive.set(item.fingerprint, item);
    }
  });

  const currActive = new Map<string, DiffFindingItem>();
  currRaw.forEach((raw, idx) => {
    const item = normalizeSnapshotFinding(raw, idx);
    if (!item || item.critic_verdict === "rejected_fp") return;
    if (item.status !== "fixed" && item.status !== "false_positive") {
      currActive.set(item.fingerprint, item);
    }
  });

  const newFindings: DiffFindingItem[] = [];
  const regressedFindings: DiffFindingItem[] = [];
  const fixedFindings: DiffFindingItem[] = [];
  let persistentCount = 0;

  for (const [fp, item] of currActive) {
    if (baseActive.has(fp)) {
      persistentCount += 1;
    } else if (baseFixed.has(fp) || item.status === "regressed") {
      regressedFindings.push(item);
    } else {
      newFindings.push(item);
    }
  }

  for (const [fp, item] of baseActive) {
    if (!currActive.has(fp)) {
      fixedFindings.push(item);
    }
  }

  return {
    hasData: true,
    newFindings,
    fixedFindings,
    regressedFindings,
    persistentCount,
  };
}

function normalizeRegressedFinding(
  raw: Partial<DiffFindingItem> & Record<string, unknown>,
  fallbackIndex: number,
): DiffFindingItem {
  const id = typeof raw.id === "string" && raw.id.trim() ? raw.id : `regressed-${fallbackIndex}`;
  const fp = typeof raw.fingerprint === "string" && raw.fingerprint.trim() ? raw.fingerprint : id;
  return {
    id,
    fingerprint: fp,
    title: typeof raw.title === "string" ? raw.title : "",
    severity: typeof raw.severity === "string" ? raw.severity : "medium",
    category:
      typeof raw.category === "string"
        ? raw.category
        : typeof raw.vulnerability_type === "string"
          ? raw.vulnerability_type
          : null,
    cwe_id: typeof raw.cwe_id === "string" ? raw.cwe_id : null,
    file_path: typeof raw.file_path === "string" ? raw.file_path : "",
    line_start: typeof raw.line_start === "number" ? raw.line_start : null,
    line_end: typeof raw.line_end === "number" ? raw.line_end : null,
    status: typeof raw.status === "string" ? raw.status : "regressed",
    grounding_status: typeof raw.grounding_status === "string" ? raw.grounding_status : null,
    critic_verdict: typeof raw.critic_verdict === "string" ? raw.critic_verdict : null,
    code_snippet: typeof raw.code_snippet === "string" ? raw.code_snippet : null,
  };
}

export function resolveFindingDrift(
  apiDiff: ExtendedTaskDiffResponse | null,
  baselineRepoStats: Record<string, unknown> | null | undefined,
  clientFindingDrift: ClientFindingDriftResult,
): ResolvedFindingDrift {
  if (apiDiff && apiDiff.baseline_task_id) {
    const rawRegressed = Array.isArray(apiDiff.baseline_diff?.regressed)
      ? apiDiff.baseline_diff.regressed.map((item, idx) => normalizeRegressedFinding(item, idx))
      : Array.isArray(apiDiff.regressed_findings)
        ? apiDiff.regressed_findings
        : [];
    const explicitRegressed: DiffFindingItem[] = [];
    const explicitRegressedFps = new Set<string>();
    for (const item of rawRegressed) {
      if (explicitRegressedFps.has(item.fingerprint)) continue;
      explicitRegressedFps.add(item.fingerprint);
      explicitRegressed.push(item);
    }
    const baseFixedFps = extractFixedFingerprints(baselineRepoStats);

    const newItems: DiffFindingItem[] = [];
    const regressedItems: DiffFindingItem[] = [...explicitRegressed];
    for (const item of apiDiff.new_findings ?? []) {
      if (explicitRegressedFps.has(item.fingerprint)) continue;
      if (baseFixedFps.has(item.fingerprint) || (item.status ?? "").toLowerCase() === "regressed") {
        regressedItems.push(item);
      } else {
        newItems.push(item);
      }
    }
    return {
      source: "api",
      hasData: true,
      newFindings: newItems,
      fixedFindings: apiDiff.fixed_findings ?? [],
      regressedFindings: regressedItems,
      persistentCount:
        apiDiff.summary?.persistent_count ?? apiDiff.persistent_findings?.length ?? 0,
    };
  }

  if (clientFindingDrift.hasData) {
    return {
      source: "client",
      ...clientFindingDrift,
    };
  }

  return {
    source: "none",
    hasData: false,
    newFindings: [],
    fixedFindings: [],
    regressedFindings: [],
    persistentCount: 0,
  };
}
