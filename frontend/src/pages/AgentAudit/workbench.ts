import i18n from "@/i18n";
import type { AgentFinding, AgentTask, AgentTreeNode, CriticVerdict, EvidenceStep, VerificationTier } from "@/shared/api/agentTasks";

export const phases = [
  ["baseline", "Baseline"], ["architect", "Architect"], ["hunting", "Parallel Hunt"],
  ["critic", "Critic"], ["verification", "Verify"], ["reporting", "Report"],
] as const;

export function isV2Task(task: { engine_version?: AgentTask["engine_version"] | null }) {
  return task.engine_version === "v2";
}

export function percent(numerator: number, denominator: number): number | null {
  return denominator > 0 ? Math.min(100, Math.max(0, Math.round(100 * numerator / denominator))) : null;
}

export function auditTokens(task: AgentTask) {
  return (isV2Task(task) && task.tokens_prompt + task.tokens_completion) || task.tokens_used || 0;
}

export function locationLabel(path: string | null, start?: number | null, end?: number | null) {
  if (!path) return "";
  if (!start) return path;
  return end && end > start ? `${path}:${start}-${end}` : `${path}:${start}`;
}

export type CollapsibleAgentTreeNode = AgentTreeNode & {
  repeatCount?: number;
  children?: CollapsibleAgentTreeNode[];
};

export function collapseRepeatedTreeNodes(nodes: AgentTreeNode[]): CollapsibleAgentTreeNode[] {
  const groups = new Map<string, CollapsibleAgentTreeNode[]>();
  const order: string[] = [];
  for (const node of nodes) {
    const identity =
      node.agent_type === "hunter" && node.slice_id
        ? `slice:${node.slice_id}`
        : `name:${node.agent_name || node.agent_id}`;
    const key = `${node.agent_type}|${identity}`;
    const list = groups.get(key);
    if (list) {
      list.push(node);
    } else {
      groups.set(key, [node]);
      order.push(key);
    }
  }
  return order.map((key) => {
    const members = groups.get(key)!;
    // Prefer an active/running node; otherwise keep the latest retry attempt.
    let chosen = members[members.length - 1];
    for (let i = members.length - 1; i >= 0; i -= 1) {
      if (members[i].status === "running") {
        chosen = members[i];
        break;
      }
    }
    const mergedChildren = members.flatMap((member) => member.children ?? []);
    const collapsedChildren = mergedChildren.length
      ? collapseRepeatedTreeNodes(mergedChildren)
      : undefined;
    return {
      ...chosen,
      ...(members.length > 1 ? { repeatCount: members.length } : {}),
      ...(collapsedChildren ? { children: collapsedChildren } : {}),
    };
  });
}

export function orderedEvidence(steps: EvidenceStep[] | null | undefined) {
  return [...(steps ?? [])].sort((a, b) => a.step - b.step);
}

export const severityLabels: Record<string, string> = {
  get critical() { return i18n.t("common:critical"); },
  get high() { return i18n.t("agent:high"); },
  get medium() { return i18n.t("agent:medium"); },
  get low() { return i18n.t("agent:low"); },
  get info() { return i18n.t("agent:severityInfo"); },
};

export const statusLabels: Record<string, string> = {
  get created() { return i18n.t("agent:created"); },
  get pending() { return i18n.t("common:pending"); },
  get initializing() { return i18n.t("agent:initializing"); },
  get running() { return i18n.t("agent:running"); },
  get waiting() { return i18n.t("common:waiting"); },
  get indexing() { return i18n.t("agent:indexing"); },
  get planning() { return i18n.t("agent:planning"); },
  get analyzing() { return i18n.t("common:analyzing"); },
  get verifying() { return i18n.t("agent:verifying"); },
  get reporting() { return i18n.t("agent:generatingReport"); },
  get completed() { return i18n.t("common:completed"); },
  get partial() { return i18n.t("common:partial"); },
  get failed() { return i18n.t("common:failed"); },
  get cancelled() { return i18n.t("common:cancelled"); },
  get paused() { return i18n.t("common:paused"); },
  get skipped_budget() { return i18n.t("agent:skippedDueToBudget"); },
  get superseded() { return i18n.t("agent:rerun"); },
  get confirmed() { return i18n.t("agent:confirmedStatus"); },
  get false_positive() { return i18n.t("common:falsePositive"); },
  get duplicate() { return i18n.t("common:duplicate"); },
  get skipped() { return i18n.t("agent:skipped"); },
  get new() { return i18n.t("agent:newFinding"); },
  get open() { return i18n.t("common:pending"); },
  get fixed() { return i18n.t("common:fixed"); },
  get verified() { return i18n.t("common:verified"); },
  get needs_review() { return i18n.t("agent:suspiciousNeedsReview"); },
  get wont_fix() { return i18n.t("agent:wontFix"); },
  get max_iterations() { return i18n.t("agent:statusMaxIterations"); },
  get timed_out() { return i18n.t("agent:statusTimedOut"); },
};

export interface InterruptionReasonItem {
  agent_id?: string | null;
  agent_name?: string | null;
  role?: string | null;
  status?: string | null;
  slice_id?: string | null;
  iterations?: number | null;
  reason: string;
}

const INTERRUPTED_NODE_STATUSES = new Set([
  "failed",
  "max_iterations",
  "timed_out",
  "budget_exhausted",
]);

function flattenTreeNodes(nodes: AgentTreeNode[]): AgentTreeNode[] {
  const out: AgentTreeNode[] = [];
  const stack = [...nodes];
  while (stack.length) {
    const node = stack.shift()!;
    out.push(node);
    if (node.children?.length) {
      stack.unshift(...node.children);
    }
  }
  return out;
}

export function extractInterruptionReasons(
  task: Pick<AgentTask, "attack_surface_summary">,
  treeNodes: AgentTreeNode[]
): InterruptionReasonItem[] {
  const structured = task.attack_surface_summary?.interruption_reasons;
  if (Array.isArray(structured) && structured.length > 0) {
    const parsed: InterruptionReasonItem[] = [];
    for (const raw of structured) {
      if (!raw || typeof raw !== "object") continue;
      const rec = raw as Record<string, unknown>;
      const reason = typeof rec.reason === "string" ? rec.reason.trim() : "";
      if (!reason) continue;
      parsed.push({
        agent_id: typeof rec.agent_id === "string" ? rec.agent_id : null,
        agent_name: typeof rec.agent_name === "string" ? rec.agent_name : null,
        role: typeof rec.role === "string" ? rec.role : null,
        status: typeof rec.status === "string" ? rec.status : null,
        slice_id: typeof rec.slice_id === "string" ? rec.slice_id : null,
        iterations: typeof rec.iterations === "number" ? rec.iterations : null,
        reason,
      });
    }
    if (parsed.length > 0) return parsed;
  }

  const fromTree: InterruptionReasonItem[] = [];
  for (const node of flattenTreeNodes(treeNodes)) {
    const role = (node.role || node.agent_type || "").toLowerCase();
    if (role === "orchestrator" || node.agent_id === "orchestrator") continue;
    if (!INTERRUPTED_NODE_STATUSES.has(node.status)) continue;
    const rawSummary = (node.result_summary || "").trim();
    const reason =
      rawSummary ||
      (node.status === "max_iterations"
        ? i18n.t("agent:maxIterationsFallbackReason", { count: node.iterations ?? 0 })
        : statusLabels[node.status] ?? node.status);
    fromTree.push({
      agent_id: node.agent_id,
      agent_name: node.agent_name || node.agent_id,
      role: node.role || node.agent_type,
      status: node.status,
      slice_id: node.slice_id ?? null,
      iterations: node.iterations ?? null,
      reason,
    });
  }
  if (fromTree.length > 0) return fromTree;

  const warnings = task.attack_surface_summary?.warnings;
  if (Array.isArray(warnings)) {
    return warnings
      .filter((w): w is string => typeof w === "string" && w.trim().length > 0)
      .filter(w => !w.includes("自动断点重试") && !w.includes("自动续跑"))
      .map(reason => ({ reason: reason.trim() }));
  }
  return [];
}

const tiers: Record<VerificationTier, string> = {
  get tier_a_live_verified() { return i18n.t("agent:tierALiveVerified"); },
  get tier_a_poc() { return i18n.t("agent:tierAPocReproduced"); },
  get tier_b_script() { return i18n.t("agent:tierBScriptVerified"); },
  get tier_c_static() { return i18n.t("agent:tierCStaticEvidenceChainConfirmed"); },
  legacy_verified: "Legacy v1",
  get unreproducible() { return i18n.t("agent:tierUnreproducible"); },
  get unverified() { return i18n.t("agent:awaitingVerification"); },
};

export function tierLabel(tier: VerificationTier | undefined, legacy = false) {
  return legacy ? tiers.legacy_verified : tiers[tier ?? "unverified"] ?? tiers.unverified;
}

const verdicts: Record<CriticVerdict, string> = {
  get accepted() { return i18n.t("agent:accepted"); },
  get downgraded() { return i18n.t("agent:acceptedAtLowerSeverity"); },
  get rejected_fp() { return i18n.t("agent:falsePositiveRejected"); },
};

export function verdictLabel(verdict: CriticVerdict | null) {
  return verdict ? verdicts[verdict] : i18n.t("agent:awaitingReview");
}

export type FindingGroup = "confirmed" | "review" | "rejected";

const CJK_RE = /[\u4e00-\u9fff]/;
const LATIN_RE = /[A-Za-z]/;
const ASCII_WORD_RE = /[A-Za-z]{2,}/g;

function hasCjk(text?: string | null): boolean {
  return Boolean(text && CJK_RE.test(text));
}

function looksLikeAsciiSentence(text?: string | null): boolean {
  if (!text || hasCjk(text)) return false;
  return (text.match(ASCII_WORD_RE)?.length ?? 0) >= 3;
}

export function needsFindingLocalization(finding: AgentFinding, lang: "zh" | "en"): boolean {
  const cached = finding.translations?.[lang];
  if (cached && Object.keys(cached).length > 0) return false;
  const title = finding.title ?? "";
  const description = finding.description ?? "";
  const narratives = [
    finding.attack_preconditions ?? "",
    finding.critic_reasoning ?? "",
    finding.suggestion ?? finding.fix_description ?? "",
    ...(finding.evidence_chain ?? []).map(step => step.explanation ?? ""),
    ...(finding.poc_steps ?? []),
  ];
  if (lang === "zh") {
    if ((LATIN_RE.test(title) && !hasCjk(title)) || (LATIN_RE.test(description) && !hasCjk(description))) {
      return true;
    }
    return narratives.some(text => looksLikeAsciiSentence(text));
  }
  return [title, description, ...narratives].some(text => hasCjk(text));
}

export function localizeFinding(finding: AgentFinding, lang: "zh" | "en"): AgentFinding {
  const entry = finding.translations?.[lang];
  if (!entry) return finding;
  const translatedSuggestion = entry.suggestion?.trim() || undefined;
  const evidenceExplanations = entry.evidence_explanations;
  const evidenceChain =
    Array.isArray(evidenceExplanations) && Array.isArray(finding.evidence_chain)
      ? finding.evidence_chain.map((step, idx) => {
          const text = evidenceExplanations[idx];
          return typeof text === "string" && text.trim() ? { ...step, explanation: text } : step;
        })
      : finding.evidence_chain;
  return {
    ...finding,
    title: entry.title?.trim() || finding.title,
    description: entry.description?.trim() || finding.description,
    attack_preconditions: entry.attack_preconditions?.trim() || finding.attack_preconditions,
    critic_reasoning: entry.critic_reasoning?.trim() || finding.critic_reasoning,
    suggestion: translatedSuggestion ?? finding.suggestion,
    fix_description: translatedSuggestion ?? finding.fix_description,
    poc_steps:
      Array.isArray(entry.poc_steps) && entry.poc_steps.length > 0
        ? entry.poc_steps.map(String)
        : finding.poc_steps,
    evidence_chain: evidenceChain,
  };
}

export function findingGroup(
  finding: Pick<AgentFinding, "critic_verdict" | "verification_tier" | "is_verified"> & {
    verification_status?: string | null;
  },
  legacy: boolean
): FindingGroup {
  if (legacy) return finding.is_verified || finding.verification_tier === "legacy_verified" ? "confirmed" : "review";
  if (finding.critic_verdict === "rejected_fp") return "rejected";
  if (
    finding.verification_tier === "unreproducible" ||
    finding.verification_tier === "unverified" ||
    finding.verification_status === "report_incomplete"
  ) {
    return "review";
  }
  const verified = [
    "tier_a_live_verified",
    "tier_a_poc",
    "tier_b_script",
    "tier_c_static",
  ].includes(finding.verification_tier);
  return verified && (finding.critic_verdict === "accepted" || finding.critic_verdict === "downgraded") ? "confirmed" : "review";
}

export const groupLabels: Record<FindingGroup, string> = {
  get confirmed() { return i18n.t("agent:highConfidenceFindings"); },
  get review() { return i18n.t("agent:needsReview"); },
  get rejected() { return i18n.t("agent:falsePositivesRejectedByCritic"); },
};

export function elapsedTime(task: Pick<AgentTask, "status" | "started_at" | "completed_at" | "active_duration_ms" | "run_started_at">, now: number) {
  let duration: number;
  const anchor = task.run_started_at ? Date.parse(task.run_started_at) : NaN;
  if (task.active_duration_ms != null && ["completed", "partial", "cancelled", "failed", "paused"].includes(task.status)) {
    duration = task.active_duration_ms;
  } else if (task.active_duration_ms != null && task.status === "running" && Number.isFinite(anchor)) {
    duration = task.active_duration_ms + Math.max(0, now - anchor);
  } else {
    if (!task.started_at) return "—";
    const end = task.completed_at ? Date.parse(task.completed_at) : now;
    if (!task.completed_at && ["completed", "partial", "cancelled", "failed"].includes(task.status)) return "—";
    duration = end - Date.parse(task.started_at);
  }
  const seconds = Math.floor(duration / 1000);
  if (!Number.isFinite(seconds) || seconds < 0) return "—";
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor(seconds / 60) % 60;
  return hours ? `${hours}h ${minutes}m` : minutes ? `${minutes}m ${seconds % 60}s` : `${seconds}s`;
}
