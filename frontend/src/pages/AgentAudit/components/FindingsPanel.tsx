import { useTranslation } from "react-i18next";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { isAxiosError } from "axios";
import { Ban, Check, ChevronDown, Download, Eye, FileCode2, GitCompare, GitPullRequest, Globe, Languages, Loader2, RotateCcw, Send, ShieldAlert, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { AnchoredCodeBlock } from "@/components/audit/AnchoredCodeBlock";
import { BaselineDiffPanel, type BaselineTaskCandidate } from "@/components/audit/BaselineDiffPanel";
import { FindingReviewTimeline } from "@/components/audit/FindingReviewTimeline";
import { FixDiffBlock } from "@/components/audit/FixDiffBlock";
import { issueStatusLabel } from "@/components/audit/IssueStatusMenu";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import { uiLocale } from "@/i18n";
import {
  distillFindingRule,
  getAgentFindingReviews,
  localizeAgentFindings,
  updateAgentFinding,
  type AgentFinding,
  type AuditDomain,
  type DistillRuleResponse,
  type EvidenceStep,
  type IssueDomain,
} from "@/shared/api/agentTasks";
import {
  runTaskPrReview,
  type PRReviewResponse,
  type WebhookProvider,
} from "@/shared/api/automation";
import {
  deleteProjectSuppression,
  type SuppressionStatus,
} from "@/shared/api/governance";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import { exportTaskPatch, type HistoricalReview, type ReviewSubmitOptions } from "@/shared/api/researchWorkbench";
import { useVirtualList } from "@/shared/hooks/useVirtualList";
import { cn, downloadBlob } from "@/shared/utils/utils";
import { formatTitle } from "../utils";
import { Empty, EvidenceCode, FilterSelect, Severity, Tag } from "./WorkbenchUI";
import {
  extractBrowserLiveProof,
  extractExternalVerification,
  extractPatchSummary,
  extractSanitizerProof,
  isStaticVerificationTemplate,
  patchStatusMeta,
  resolveConfirmationState,
  VerificationPacketCard,
} from "./VerificationPacketCard";
import { findingGroup, groupLabels, localizeFinding, locationLabel, needsFindingLocalization, orderedEvidence, severityLabels, statusLabels, tierLabel, verdictLabel, type FindingGroup } from "../workbench";

const roles: Record<string, string> = {
  source: "Source", propagator: "Propagator", sanitizer_bypass: "Sanitizer Bypass", sink: "Sink",
};

const triageActions = [
  { status: "confirmed", label: "agent:confirmVulnerability" },
  { status: "needs_review", label: "agent:suspiciousNeedsReview" },
  { status: "false_positive", label: "agent:markAsFalsePositive" },
  { status: "fixed", label: "agent:markAsFixed" },
] as const;

const agentReviewStatuses = [
  "new",
  "needs_review",
  "confirmed",
  "verified",
  "false_positive",
  "accepted_risk",
  "fixed",
  "wont_fix",
  "closed",
] as const;

type FindingsTabGroup = FindingGroup | "suppressed";

interface ExtractedInlineComment {
  path: string;
  line: number | null;
  body: string;
}

function extractInlineComments(preview: PRReviewResponse | null): ExtractedInlineComment[] {
  if (!preview?.requests) return [];
  const comments: ExtractedInlineComment[] = [];
  for (const req of preview.requests) {
    if (req.kind === "review" && Array.isArray(req.json.comments)) {
      for (const raw of req.json.comments) {
        if (!raw || typeof raw !== "object") continue;
        const entry = raw as Record<string, unknown>;
        if (typeof entry.body === "string") {
          comments.push({
            path: typeof entry.path === "string" ? entry.path : "",
            line: typeof entry.line === "number" ? entry.line : null,
            body: entry.body,
          });
        }
      }
    } else if (req.kind === "inline_discussion" && typeof req.json.body === "string") {
      const pos = (req.json.position && typeof req.json.position === "object"
        ? req.json.position
        : {}) as Record<string, unknown>;
      comments.push({
        path: typeof pos.new_path === "string" ? pos.new_path : "",
        line: typeof pos.new_line === "number" ? pos.new_line : null,
        body: req.json.body,
      });
    }
  }
  return comments;
}

function formatSuppressionStatus(status: string | undefined, translate: (key: string) => string): string {
  switch (status) {
    case "false_positive":
      return translate("agent:suppressionStatusFalsePositive");
    case "accepted_risk":
      return translate("agent:suppressionStatusAcceptedRisk");
    case "wont_fix":
      return translate("agent:suppressionStatusWontFix");
    default:
      return status || "—";
  }
}

async function extractErrorDetail(err: unknown, fallback: string): Promise<string> {
  if (isAxiosError(err)) {
    const data = err.response?.data;
    if (data instanceof Blob) {
      try {
        const text = await data.text();
        const parsed = JSON.parse(text) as { detail?: unknown };
        if (typeof parsed.detail === "string" && parsed.detail.trim()) return parsed.detail;
      } catch {
        // Ignore unparseable blob error body and fall back cleanly.
      }
    } else if (data && typeof data === "object" && "detail" in data) {
      const detail = (data as { detail?: unknown }).detail;
      if (typeof detail === "string" && detail.trim()) return detail;
    }
  }
  if (err instanceof Error && err.message.trim()) return err.message;
  return fallback;
}

const emptyFilters = { search: "", severity: "", vulnerabilityType: "", status: "" };

function resolveIssueDomain(finding: Pick<AgentFinding, "issue_domain">): IssueDomain {
  if (finding.issue_domain === "quality" || finding.issue_domain === "performance") {
    return finding.issue_domain;
  }
  return "security";
}

function domainIndicatorMeta(domain: IssueDomain): { labelKey: string; dotClass: string; textClass: string } {
  switch (domain) {
    case "quality":
      return {
        labelKey: "agent:findingsDomainQuality",
        dotClass: "bg-primary",
        textClass: "text-primary",
      };
    case "performance":
      return {
        labelKey: "agent:findingsDomainPerformance",
        dotClass: "bg-amber-500",
        textClass: "text-amber-700 dark:text-amber-300",
      };
    default:
      return {
        labelKey: "agent:findingsDomainSecurity",
        dotClass: "bg-muted-foreground/70",
        textClass: "text-muted-foreground",
      };
  }
}

function readMetricNumber(metrics: Record<string, unknown>, key: string): number | null {
  const raw = metrics[key];
  return typeof raw === "number" && Number.isFinite(raw) ? raw : null;
}

function readMetricString(metrics: Record<string, unknown>, key: string): string | null {
  const raw = metrics[key];
  return typeof raw === "string" && raw.trim().length > 0 ? raw.trim() : null;
}

function DomainMetricsSummary({
  domain,
  metrics,
  expanded = false,
}: {
  domain: IssueDomain;
  metrics: Record<string, unknown> | null | undefined;
  expanded?: boolean;
}) {
  const { t: translate } = useTranslation();
  if (domain === "security" || !metrics || typeof metrics !== "object") return null;

  const items: string[] = [];
  let peerLocations: string[] = [];
  let cyclePathText: string | null = null;

  if (domain === "quality") {
    const cc = readMetricNumber(metrics, "cyclomatic_complexity");
    const cog = readMetricNumber(metrics, "cognitive_complexity");
    const depth = readMetricNumber(metrics, "nesting_depth");
    const loc = readMetricNumber(metrics, "loc");
    const params = readMetricNumber(metrics, "param_count");
    const cloneLines = readMetricNumber(metrics, "clone_lines");
    if (cc != null) items.push(translate("agent:metricCyclomatic", { value: cc }));
    if (cog != null) items.push(translate("agent:metricCognitive", { value: cog }));
    if (depth != null) items.push(translate("agent:metricNestingDepth", { value: depth }));
    if (loc != null) items.push(translate("agent:metricLoc", { value: loc }));
    if (params != null) items.push(translate("agent:metricParams", { value: params }));
    if (cloneLines != null) items.push(translate("agent:metricCloneLines", { value: cloneLines }));
    if (Array.isArray(metrics.peer_locations)) {
      peerLocations = metrics.peer_locations.filter((p): p is string => typeof p === "string" && p.trim().length > 0);
      if (peerLocations.length > 0) {
        items.push(translate("agent:metricClonePeers", { value: peerLocations.length }));
      }
    }
    if (Array.isArray(metrics.cycle_path)) {
      const nodes = metrics.cycle_path.filter((p): p is string => typeof p === "string" && p.trim().length > 0);
      if (nodes.length > 0) cyclePathText = nodes.join(" → ");
    } else {
      cyclePathText = readMetricString(metrics, "cycle_path");
    }
  } else if (domain === "performance") {
    const kind = readMetricString(metrics, "bottleneck_kind");
    const before = readMetricString(metrics, "complexity_before");
    const after = readMetricString(metrics, "complexity_after");
    const gain = readMetricString(metrics, "expected_gain");
    if (kind) items.push(translate("agent:metricBottleneckKind", { kind }));
    if (before && after) {
      items.push(translate("agent:metricComplexityTransition", { before, after }));
    } else if (before) {
      items.push(before);
    }
    if (gain) items.push(translate("agent:metricExpectedGain", { gain }));
  }

  if (items.length === 0 && !cyclePathText && peerLocations.length === 0) return null;

  if (!expanded) {
    return (
      <div
        data-domain-metrics={domain}
        className="flex flex-wrap items-center gap-x-3 gap-y-0.5 font-mono text-[11px] tabular-nums text-muted-foreground"
      >
        {items.map((text, idx) => (
          <span key={idx}>{text}</span>
        ))}
        {cyclePathText && (
          <span className="truncate max-w-md">
            {translate("agent:metricCyclePath", { path: cyclePathText })}
          </span>
        )}
      </div>
    );
  }

  return (
    <div
      data-domain-metrics-detail={domain}
      className="space-y-1.5 border-l-2 border-primary/40 pl-3 text-xs"
    >
      <h4 className="text-[11px] font-semibold text-muted-foreground">
        {translate("agent:metricDomainSummaryTitle")}
      </h4>
      {items.length > 0 && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] tabular-nums text-foreground">
          {items.map((text, idx) => (
            <span key={idx}>{text}</span>
          ))}
        </div>
      )}
      {cyclePathText && (
        <p className="break-all font-mono text-[11px] text-foreground/90">
          {translate("agent:metricCyclePath", { path: cyclePathText })}
        </p>
      )}
      {peerLocations.length > 0 && (
        <p className="break-all font-mono text-[11px] text-muted-foreground">
          {peerLocations.join(" · ")}
        </p>
      )}
    </div>
  );
}

function formatCounterEvidence(entry: Record<string, unknown> | string): {
  loc: string;
  filePath: string;
  lineStart?: number;
  text: string;
} {
  if (typeof entry === "string") return { loc: "", filePath: "", text: entry };
  const file = typeof entry.file_path === "string" ? entry.file_path : typeof entry.file === "string" ? entry.file : "";
  const rawLine = entry.line ?? entry.line_start;
  const parsedLine = typeof rawLine === "number" ? rawLine : typeof rawLine === "string" && /^\d+$/.test(rawLine) ? Number(rawLine) : undefined;
  const line = typeof rawLine === "number" || typeof rawLine === "string" ? String(rawLine) : "";
  const loc = file ? (line ? `${file}:${line}` : file) : "";
  const primary = [entry.check, entry.reason, entry.message, entry.detail, entry.summary]
    .find((val): val is string => typeof val === "string" && val.trim().length > 0);
  if (primary) return { loc, filePath: file, lineStart: parsedLine, text: primary };
  const rest = Object.entries(entry)
    .filter(([key]) => !["file_path", "file", "line", "line_start"].includes(key))
    .map(([key, value]) => `${key}: ${typeof value === "object" && value !== null ? JSON.stringify(value) : String(value ?? "—")}`);
  return { loc, filePath: file, lineStart: parsedLine, text: rest.join(" · ") || JSON.stringify(entry) };
}

function CounterEvidencePills({
  items,
  onOpenSource,
}: {
  items: Array<Record<string, unknown> | string>;
  onOpenSource?: (loc: SourceLocationTarget) => void;
}) {
  const { t: translate } = useTranslation();
  return <div className="space-y-1.5">
    <h4 className="flex items-center gap-1.5 text-xs font-semibold text-muted-foreground">
      <ShieldAlert className="size-3.5 text-amber-600 dark:text-amber-400" />
      {translate("agent:counterEvidence", { defaultValue: translate("agent:counterevidenceCheck") })}
    </h4>
    <ul className="space-y-1.5 border-l-2 border-amber-500/60 pl-3">
      {items.map((item, i) => {
        const { loc, filePath, lineStart, text } = formatCounterEvidence(item);
        return <li key={i} className="text-xs text-amber-800 dark:text-amber-200">
          {loc && (
            onOpenSource && filePath ? (
              <button
                type="button"
                onClick={() => onOpenSource({ filePath, lineStart })}
                title={translate("agent:sourceDrawerOpenFile", {
                  location: loc,
                  defaultValue: `查看源码 ${loc}`,
                })}
                className="mr-1.5 break-all font-mono text-[11px] text-primary underline-offset-2 hover:underline"
              >
                {loc}
              </button>
            ) : (
              <span className="mr-1.5 break-all font-mono text-[11px] text-foreground">{loc}</span>
            )
          )}
          <span className="break-words">{text}</span>
        </li>;
      })}
    </ul>
  </div>;
}

function GroundingPill({ status }: { status?: string | null }) {
  const { t: translate } = useTranslation();
  const normalized = status?.toLowerCase();
  if (normalized === "grounded") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-300">
        <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
        {translate("agent:diskAnchored", { defaultValue: "Disk Anchored" })}
      </span>
    );
  }
  if (normalized === "reanchored") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-700 dark:text-amber-300">
        <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-amber-500" />
        {translate("agent:reanchored", { defaultValue: "Re-anchored" })}
      </span>
    );
  }
  if (normalized === "ungrounded") {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-300">
        <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-slate-400" />
        {translate("agent:needsVerification", { defaultValue: "Needs Verification" })}
      </span>
    );
  }
  return null;
}

export function EvidenceChainViewer({
  steps,
  onOpenSource,
}: {
  steps: EvidenceStep[];
  onOpenSource?: (loc: SourceLocationTarget) => void;
}) {
  const { t: translate } = useTranslation();
  return <section aria-label={translate("agent:crossFileEvidenceChain")} className="space-y-3">
    <h3 className="flex items-center gap-2 text-sm font-semibold"><GitPullRequest size={16} />{translate("agent:evidenceChain", { defaultValue: translate("agent:crossFileEvidenceChain") })}</h3>
    <ol className="ml-2 space-y-3 border-l border-border">
      {orderedEvidence(steps).map((step, index) => {
        const loc = locationLabel(step.file_path, step.line_start, step.line_end);
        return <li key={`${step.step}-${index}`} className="relative pl-5">
          <span aria-hidden="true" className="absolute -left-[5px] top-2 size-2 rounded-full bg-primary ring-4 ring-card" />
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <Tag>{roles[step.role] ?? step.role}</Tag>
            {onOpenSource && step.file_path ? (
              <button
                type="button"
                onClick={() =>
                  onOpenSource({
                    filePath: step.file_path,
                    lineStart: step.line_start,
                    lineEnd: step.line_end,
                  })
                }
                title={translate("agent:sourceDrawerOpenFile", {
                  location: loc,
                  defaultValue: `查看源码 ${loc}`,
                })}
                className="break-all font-mono text-xs text-primary underline-offset-2 hover:underline"
              >
                {loc}
              </button>
            ) : (
              <span className="break-all font-mono text-xs">{loc}</span>
            )}
            {step.symbol && <code className="break-all text-xs text-muted-foreground">{step.symbol}</code>}
          </div>
          {step.explanation && <p className="mt-1.5 whitespace-pre-wrap text-sm">{step.explanation}</p>}
          {step.code_snippet && <details className="mt-1">
            <summary className="w-fit cursor-pointer rounded py-1 text-xs font-medium text-primary">{translate("agent:viewCode")}</summary>
            <EvidenceCode code={step.code_snippet} start={step.line_start} />
          </details>}
        </li>;
      })}
    </ol>
  </section>;
}

export function CriticReviewCard({
  finding,
  hideCounterEvidence = false,
  onOpenSource,
}: {
  finding: AgentFinding;
  hideCounterEvidence?: boolean;
  onOpenSource?: (loc: SourceLocationTarget) => void;
}) {
  const { t: translate } = useTranslation();
  const verdict = finding.critic_verdict;
  return <section className="space-y-3 rounded-lg border border-border bg-surface-sunken p-4">
    <div className="flex flex-wrap items-center gap-2">
      <h3 className="mr-auto flex items-center gap-2 text-sm font-semibold"><ShieldCheck size={16} />{translate("agent:criticReview")}</h3>
      <Tag className={verdict === "rejected_fp" ? "border-severity-medium/35 bg-severity-medium/10 text-severity-medium" : verdict ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300" : ""}>{verdictLabel(verdict)}</Tag>
    </div>
    <dl className="flex flex-wrap gap-x-5 gap-y-2 text-xs">
      {finding.critic_confidence != null && <div><dt className="text-muted-foreground">{translate("agent:criticConfidence")}</dt><dd>{Math.round(finding.critic_confidence * 100)}%</dd></div>}
      {finding.hard_gate_passed != null && <div><dt className="text-muted-foreground">{translate("agent:hardgate")}</dt><dd>{finding.hard_gate_passed ? translate("common:passed") : translate("agent:failed")}</dd></div>}
      {finding.original_severity && <div><dt className="text-muted-foreground">{translate("agent:originalSeverity")}</dt><dd>{severityLabels[finding.original_severity] ?? finding.original_severity}</dd></div>}
    </dl>
    {finding.attack_preconditions && <div><h4 className="text-xs font-semibold text-muted-foreground">{translate("agent:attackPrerequisites")}</h4><p className="mt-1 whitespace-pre-wrap text-sm">{finding.attack_preconditions}</p></div>}
    {finding.critic_reasoning && <div><h4 className="text-xs font-semibold text-muted-foreground">{translate("agent:verdictRationale")}</h4><p className="mt-1 whitespace-pre-wrap text-sm">{finding.critic_reasoning}</p></div>}
    {!hideCounterEvidence && !!finding.counter_evidence?.length && <CounterEvidencePills items={finding.counter_evidence} onOpenSource={onOpenSource} />}
  </section>;
}

function HistoricalFpBanner({
  review,
  formatStatus,
}: {
  review: HistoricalReview;
  formatStatus: (status: string) => string;
}) {
  const { t: translate } = useTranslation();
  return (
    <div
      role="status"
      className="border-l-2 border-amber-500/70 bg-amber-500/5 px-3 py-2 text-xs text-amber-800 dark:text-amber-200"
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="inline-flex items-center gap-1.5 font-semibold">
          <ShieldAlert className="size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
          {translate("audit:historicalFpBanner", { defaultValue: "Historical FP · Needs re-confirmation" })}
        </span>
        <span className="text-foreground/85">
          {translate("audit:historicalFpPreviousStatus", {
            status: formatStatus(review.to_status),
            defaultValue: `Previous review: ${formatStatus(review.to_status)}`,
          })}
        </span>
        {review.expires_at && (
          <span className="ml-auto font-mono text-[11px] text-muted-foreground tabular-nums">
            {translate("audit:historicalFpExpiresAt", {
              date: new Date(review.expires_at).toLocaleDateString(uiLocale()),
            })}
          </span>
        )}
      </div>
      {review.note && (
        <p className="mt-1 whitespace-pre-wrap text-foreground/90">{review.note}</p>
      )}
      {review.code_changed && (
        <p className="mt-1 font-medium text-amber-700 dark:text-amber-300">
          {translate("audit:historicalFpCodeChanged", { defaultValue: "Code changed since the previous review." })}
        </p>
      )}
    </div>
  );
}

const FP_TRIAGE_REASONS = [
  { value: "dead_code", labelKey: "agent:triageReasonDeadCode" },
  { value: "default_disabled", labelKey: "agent:triageReasonDefaultDisabled" },
  { value: "strict_allowlist", labelKey: "agent:triageReasonStrictAllowlist" },
  { value: "server_only_storage", labelKey: "agent:triageReasonServerOnlyStorage" },
] as const;

const CONFIRMED_TRIAGE_REASONS = [
  { value: "true_exploit", labelKey: "agent:triageReasonTrueExploit" },
  { value: "authz_bypass", labelKey: "agent:triageReasonAuthzBypass" },
] as const;

const CONFIRMED_REASON_SET = new Set<string>(CONFIRMED_TRIAGE_REASONS.map((r) => r.value));

function VerificationCard({
  finding,
  legacy,
  canTriage,
  taskId,
  projectId,
  canVerify,
  issueDomain = "security",
  onOpenSource,
  refresh,
}: {
  finding: AgentFinding;
  legacy: boolean;
  canTriage: boolean;
  taskId?: string;
  projectId?: string;
  canVerify?: boolean;
  issueDomain?: IssueDomain;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  refresh: () => void;
}) {
  const { t: translate } = useTranslation();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [triageReason, setTriageReason] = useState("");
  const [triageNote, setTriageNote] = useState("");
  const [distilling, setDistilling] = useState(false);
  const [distilled, setDistilled] = useState<DistillRuleResponse | null>(null);
  const [distillError, setDistillError] = useState("");
  const [suppressOpen, setSuppressOpen] = useState(false);
  const [suppressStatus, setSuppressStatus] = useState<SuppressionStatus>("false_positive");
  const [suppressReason, setSuppressReason] = useState("");
  const [suppressExpiry, setSuppressExpiry] = useState("");
  const [suppressSaving, setSuppressSaving] = useState(false);
  const [suppressError, setSuppressError] = useState("");

  async function handleSaveBaselineSuppress() {
    if (suppressSaving || legacy || !canTriage) return;
    setSuppressSaving(true);
    setSuppressError("");
    const reason = suppressReason.trim();
    const expiresAt = suppressExpiry ? `${suppressExpiry}T23:59:59Z` : null;
    try {
      await updateAgentFinding(finding.task_id, finding.id, {
        status: suppressStatus,
        apply_to_project_baseline: true,
        ...(reason ? { suppression_reason: reason } : {}),
        ...(expiresAt ? { suppression_expires_at: expiresAt } : {}),
      });
      toast.success(translate("agent:baselineSuppressSaved"));
      setSuppressOpen(false);
      setSuppressReason("");
      setSuppressExpiry("");
      refresh();
    } catch (err) {
      const msg = await extractErrorDetail(err, translate("agent:baselineSuppressFailed"));
      setSuppressError(msg);
      toast.error(msg);
    } finally {
      setSuppressSaving(false);
    }
  }

  async function triage(status: string, note?: string, options?: ReviewSubmitOptions) {
    if (saving || legacy || !canTriage) return;
    setSaving(true);
    setError("");
    const effectiveNote = note ?? (triageNote.trim() || undefined);
    try {
      await updateAgentFinding(finding.task_id, finding.id, {
        status,
        ...(effectiveNote ? { note: effectiveNote, triage_note: effectiveNote } : {}),
        ...(triageReason ? { triage_reason: triageReason } : {}),
        ...(options?.rememberFp ? { remember_fp: true, memory_days: options.memoryDays ?? 90 } : {}),
      });
      refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : translate("agent:couldNotUpdateStatus"));
      if (note !== undefined || options?.rememberFp) throw err;
    } finally {
      setSaving(false);
    }
  }

  async function handleDistillRule() {
    if (distilling || legacy || !canTriage) return;
    setDistilling(true);
    setDistillError("");
    const verdict: "confirmed" | "false_positive" = triageReason
      ? CONFIRMED_REASON_SET.has(triageReason)
        ? "confirmed"
        : "false_positive"
      : finding.status === "confirmed" || finding.status === "verified"
        ? "confirmed"
        : "false_positive";
    try {
      const res = await distillFindingRule(finding.task_id, finding.id, {
        verdict,
        ...(triageReason ? { triage_reason: triageReason } : {}),
      });
      setDistilled(res);
      toast.success(translate("agent:distillSuccessToast", { path: res.relative_path }));
    } catch (err) {
      const message = err instanceof Error && err.message.trim()
        ? err.message.trim()
        : translate("agent:distillFailed");
      setDistillError(message);
      toast.error(message);
    } finally {
      setDistilling(false);
    }
  }
  const isSecurityDomain = issueDomain === "security";
  const normalizedStatus = finding.status === "open" ? "new" : finding.status;
  const formatStatus = (value: string) => statusLabels[value] ?? issueStatusLabel(value);
  return <section className="space-y-3 rounded-lg border border-border bg-surface-sunken p-4">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="flex items-center gap-2 text-sm font-semibold"><FileCode2 size={16} />{translate("agent:verificationAndRemediation")}</h3>
      {isSecurityDomain ? (
        <Tag>{tierLabel(finding.verification_tier, legacy)}</Tag>
      ) : (
        <span className="text-xs text-muted-foreground">{translate("agent:findingsStaticAnalysisOnly")}</span>
      )}
    </div>
    {isSecurityDomain && (
      <VerificationPacketCard
        finding={finding}
        taskId={taskId ?? finding.task_id}
        projectId={projectId}
        legacy={legacy}
        onOpenSource={onOpenSource}
        onSlicesExpanded={refresh}
      />
    )}
    <FixDiffBlock
      remediation={finding.fix_description || finding.suggestion}
      fixDiff={finding.fix_code}
      filePath={finding.file_path}
      projectId={projectId}
      findingKind="agent_finding"
      findingId={finding.id}
      taskId={finding.task_id}
      canVerify={isSecurityDomain ? canVerify : false}
      pocScript={!isSecurityDomain || isStaticVerificationTemplate(finding) ? undefined : (finding.poc_script ?? finding.poc_code)}
      defaultExpanded
    />
    <div className="space-y-2.5 border-t border-border pt-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="mr-auto text-xs text-muted-foreground">{translate("agent:manualTriage")} <strong className="font-medium text-foreground">{formatStatus(finding.status)}</strong></span>
        {!legacy && canTriage && triageActions.map(({ status, label }) =>
          <Button key={status} size="sm" variant="outline" className="h-7 px-2 text-xs" disabled={saving || finding.status === status} onClick={() => void triage(status)}>
            {finding.status === status && <Check size={12} />}{translate(label)}
          </Button>)}
        {!legacy && canTriage && (
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1 px-2 text-xs text-muted-foreground hover:text-foreground"
            onClick={() => {
              setSuppressError("");
              setSuppressOpen(true);
            }}
          >
            <Ban className="size-3" />
            {translate("agent:baselineSuppressAction")}
          </Button>
        )}
      </div>
      <Dialog open={suppressOpen} onOpenChange={setSuppressOpen}>
        <DialogContent className="sm:max-w-md bg-card border-border">
          <DialogHeader>
            <DialogTitle className="text-base">{translate("agent:baselineSuppressTitle")}</DialogTitle>
            <DialogDescription className="text-xs">{translate("agent:baselineSuppressDesc")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-3 py-1">
            <div className="space-y-1.5">
              <Label htmlFor={`suppress-status-${finding.id}`} className="text-xs text-muted-foreground">
                {translate("agent:baselineSuppressStatusLabel")}
              </Label>
              <ThemedSelect
                id={`suppress-status-${finding.id}`}
                ariaLabel={translate("agent:baselineSuppressStatusLabel")}
                value={suppressStatus}
                onValueChange={(value) => setSuppressStatus(value as SuppressionStatus)}
                options={[
                  { value: "false_positive", label: translate("agent:suppressionStatusFalsePositive") },
                  { value: "accepted_risk", label: translate("agent:suppressionStatusAcceptedRisk") },
                  { value: "wont_fix", label: translate("agent:suppressionStatusWontFix") },
                ]}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor={`suppress-reason-${finding.id}`} className="text-xs text-muted-foreground">
                {translate("agent:suppressionReasonLabel")}
              </Label>
              <Textarea
                id={`suppress-reason-${finding.id}`}
                value={suppressReason}
                onChange={(e) => setSuppressReason(e.target.value)}
                placeholder={translate("agent:baselineSuppressReasonPlaceholder")}
                rows={3}
                className="text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor={`suppress-expiry-${finding.id}`} className="text-xs text-muted-foreground">
                {translate("agent:baselineSuppressExpiryLabel")}
              </Label>
              <Input
                id={`suppress-expiry-${finding.id}`}
                type="date"
                value={suppressExpiry}
                onChange={(e) => setSuppressExpiry(e.target.value)}
                className="h-9 font-mono text-xs"
              />
            </div>
            {suppressError && (
              <p role="alert" className="text-xs text-destructive">
                {suppressError}
              </p>
            )}
          </div>
          <DialogFooter>
            <Button type="button" variant="ghost" size="sm" onClick={() => setSuppressOpen(false)}>
              {translate("common:cancel")}
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={suppressSaving}
              onClick={() => void handleSaveBaselineSuppress()}
              className="gap-1.5"
            >
              {suppressSaving && <Loader2 className="size-3.5 motion-safe:animate-spin" />}
              {suppressSaving ? translate("agent:baselineSuppressSaving") : translate("agent:baselineSuppressSubmit")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {!legacy && canTriage && (
        <div className="flex flex-wrap items-center gap-2">
          <label className="sr-only" htmlFor={`triage-reason-${finding.id}`}>
            {translate("agent:triageReasonLabel")}
          </label>
          <select
            id={`triage-reason-${finding.id}`}
            aria-label={translate("agent:triageReasonLabel")}
            value={triageReason}
            onChange={(e) => setTriageReason(e.target.value)}
            className="h-7 rounded border border-border bg-card px-2 text-xs text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary"
          >
            <option value="">{translate("agent:triageReasonPlaceholder")}</option>
            <optgroup label={translate("agent:triageReasonGroupFp")}>
              {FP_TRIAGE_REASONS.map((r) => (
                <option key={r.value} value={r.value}>
                  {translate(r.labelKey)}
                </option>
              ))}
            </optgroup>
            <optgroup label={translate("agent:triageReasonGroupConfirmed")}>
              {CONFIRMED_TRIAGE_REASONS.map((r) => (
                <option key={r.value} value={r.value}>
                  {translate(r.labelKey)}
                </option>
              ))}
            </optgroup>
          </select>
          <Input
            type="text"
            aria-label={translate("agent:triageNotePlaceholder")}
            placeholder={translate("agent:triageNotePlaceholder")}
            value={triageNote}
            onChange={(e) => setTriageNote(e.target.value)}
            className="h-7 min-w-[10rem] flex-1 px-2 text-xs"
          />
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={distilling}
            onClick={() => void handleDistillRule()}
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs hover:border-primary/60 hover:text-primary"
          >
            {distilling && <Loader2 className="size-3 motion-safe:animate-spin" />}
            {distilling
              ? translate("agent:distillRunning")
              : translate("agent:distillToPrivatePackBtn")}
          </Button>
        </div>
      )}
      {distilled && (
        <div
          data-distilled-rule-path={distilled.relative_path}
          className={cn(
            "flex flex-wrap items-baseline gap-x-2 gap-y-0.5 border-l-2 pl-2.5 text-[11px]",
            distilled.relative_path.startsWith("packs/private/")
              ? "border-success/70 text-foreground/90"
              : "border-warning/70 text-warning",
          )}
        >
          <span className="font-medium">{translate("agent:distillIsolatedLabel")}:</span>
          <code className="break-all font-mono">{distilled.relative_path}</code>
          <span className="text-muted-foreground">({distilled.rule_kind})</span>
          {!distilled.relative_path.startsWith("packs/private/") && (
            <span className="text-warning">{translate("agent:distillNonPrivateWarning")}</span>
          )}
        </div>
      )}
      {distillError && (
        <p role="alert" className="text-[11px] text-destructive">
          {distillError}
        </p>
      )}
    </div>
    {!legacy && (
      <FindingReviewTimeline
        currentStatus={normalizedStatus}
        statusOptions={agentReviewStatuses}
        onSubmitReview={(toStatus, note, options) => triage(toStatus, note, options)}
        loadReviews={() => getAgentFindingReviews(finding.task_id, finding.id)}
        statusLabel={formatStatus}
        namespace="agent"
        disabled={!canTriage}
      />
    )}
    {error && <p role="alert" className="text-sm text-destructive">{translate("common:updateFailed")} {error}</p>}
  </section>;
}

export function FindingsPanel({ findings, legacy, canTriage, focusId, refresh, taskId, projectId, canVerify, baselineCandidates, auditDomain, onOpenSource }: {
  findings: AgentFinding[];
  legacy: boolean;
  canTriage: boolean;
  focusId: string | null;
  refresh: () => void;
  taskId?: string;
  projectId?: string;
  canVerify?: boolean;
  baselineCandidates?: BaselineTaskCandidate[];
  auditDomain?: AuditDomain;
  onOpenSource?: (loc: { filePath: string; lineStart?: number; lineEnd?: number }) => void;
}) {
  const { t: translate, i18n } = useTranslation();
  const activeLang: "zh" | "en" = i18n.resolvedLanguage === "en" ? "en" : "zh";
  const params = useParams<{ taskId?: string }>();
  const resolvedTaskId = taskId ?? findings[0]?.task_id ?? params.taskId;
  const [localizedById, setLocalizedById] = useState<Record<string, AgentFinding>>({});
  const [translating, setTranslating] = useState(false);
  useEffect(() => { setLocalizedById({}); }, [findings]);
  const mergedFindings = useMemo(
    () => findings.map(item => localizeFinding(localizedById[item.id] ?? item, activeLang)),
    [findings, localizedById, activeLang]
  );
  const untranslatedCount = useMemo(
    () => mergedFindings.filter(item => needsFindingLocalization(item, activeLang)).length,
    [mergedFindings, activeLang]
  );
  const focused = focusId ? mergedFindings.find(item => item.id === focusId || item.candidate_id === focusId) : undefined;
  const linked = useRef<HTMLElement>(null);
  useEffect(() => { linked.current?.scrollIntoView?.({ block: "nearest" }); }, [focused?.id]);
  const [chosenGroup, setGroup] = useState<FindingsTabGroup | null>(null);
  const [domainFilter, setDomainFilter] = useState<"all" | IssueDomain>("all");
  const [filters, setFilters] = useState(emptyFilters);
  const [openId, setOpenId] = useState<string | null>();
  const [diffOpen, setDiffOpen] = useState(false);
  const [exportingPatch, setExportingPatch] = useState(false);
  const [revokingRuleId, setRevokingRuleId] = useState<string | null>(null);
  const [prModalOpen, setPrModalOpen] = useState(false);
  const [prProvider, setPrProvider] = useState<WebhookProvider>("github");
  const [prRepo, setPrRepo] = useState("");
  const [prNumber, setPrNumber] = useState("");
  const [prCommitSha, setPrCommitSha] = useState("");
  const [prOnlyNew, setPrOnlyNew] = useState(true);
  const [prPostStatus, setPrPostStatus] = useState(false);
  const [prPreview, setPrPreview] = useState<PRReviewResponse | null>(null);
  const [prPreviewKey, setPrPreviewKey] = useState<string | null>(null);
  const [prError, setPrError] = useState("");
  const [prLoading, setPrLoading] = useState(false);
  const [prPublishing, setPrPublishing] = useState(false);
  const prRequestIdRef = useRef(0);
  const activeCount = useMemo(
    () => mergedFindings.filter(item => item.suppressed !== true).length,
    [mergedFindings],
  );
  const domainCounts = useMemo(() => {
    const counts = { all: activeCount, security: 0, quality: 0, performance: 0 };
    for (const item of mergedFindings) {
      if (item.suppressed === true) continue;
      counts[resolveIssueDomain(item)] += 1;
    }
    return counts;
  }, [mergedFindings, activeCount]);
  const showDomainUI =
    domainCounts.quality > 0 ||
    domainCounts.performance > 0 ||
    (auditDomain != null && auditDomain !== "security");
  const inlineComments = useMemo(() => extractInlineComments(prPreview), [prPreview]);
  const { search, severity, vulnerabilityType, status } = filters;
  const keyword = search.trim().toLowerCase();
  const hasFilters = Boolean(keyword || severity || vulnerabilityType || status || chosenGroup || domainFilter !== "all");
  const vulnerabilityTypes = useMemo(() => (
    [...new Set(mergedFindings.map(finding => finding.vulnerability_type).filter(Boolean))].sort((a, b) => a.localeCompare(b))
  ), [mergedFindings]);
  const currentPrKey = JSON.stringify([
    prProvider,
    prRepo.trim(),
    prNumber.trim(),
    prCommitSha.trim(),
    prOnlyNew,
    prPostStatus,
  ]);
  function resetPrPreview() {
    prRequestIdRef.current += 1;
    setPrPreview(null);
    setPrPreviewKey(null);
    setPrError("");
    setPrLoading(false);
  }
  useEffect(() => {
    prRequestIdRef.current += 1;
    setPrPreview(null);
    setPrPreviewKey(null);
    setPrError("");
    setPrLoading(false);
    setPrPublishing(false);
    return () => {
      prRequestIdRef.current += 1;
    };
  }, [resolvedTaskId]);
  async function handleRevokeSuppression(ruleId: string) {
    if (!projectId || !canTriage || revokingRuleId) return;
    setRevokingRuleId(ruleId);
    try {
      await deleteProjectSuppression(projectId, ruleId);
      toast.success(translate("agent:suppressionRevoked"));
      refresh();
    } catch (err) {
      toast.error(await extractErrorDetail(err, translate("agent:suppressionRevokeFailed")));
    } finally {
      setRevokingRuleId(null);
    }
  }
  async function handlePrReview(dryRun: boolean) {
    if (!resolvedTaskId || prLoading || prPublishing) return;
    const trimmedRepo = prRepo.trim();
    const parsedNum = Number(prNumber.trim());
    if (!trimmedRepo || !Number.isInteger(parsedNum) || parsedNum <= 0) {
      setPrError(translate("agent:prReviewValidationError"));
      return;
    }
    const reqKey = currentPrKey;
    if (dryRun) {
      setPrLoading(true);
    } else {
      if (!canTriage || !prPreview?.dry_run || prPreviewKey !== reqKey) return;
      setPrPublishing(true);
    }
    const reqId = ++prRequestIdRef.current;
    setPrError("");
    const trimmedSha = prCommitSha.trim();
    try {
      const response = await runTaskPrReview(resolvedTaskId, {
        provider: prProvider,
        repo: trimmedRepo,
        pr_number: parsedNum,
        ...(trimmedSha ? { commit_sha: trimmedSha } : {}),
        only_new: prOnlyNew,
        post_commit_status: prPostStatus,
        dry_run: dryRun,
      });
      if (reqId !== prRequestIdRef.current) return;
      if (dryRun) {
        setPrPreview(response);
        setPrPreviewKey(reqKey);
      } else {
        toast.success(
          translate("agent:prReviewPublishedSuccess", { count: response.inline_comments_count }),
        );
        setPrModalOpen(false);
        setPrPreview(null);
        setPrPreviewKey(null);
      }
    } catch (err) {
      if (reqId !== prRequestIdRef.current) return;
      const msg = await extractErrorDetail(err, translate("agent:prReviewFailed"));
      setPrError(msg);
      toast.error(msg);
    } finally {
      if (reqId === prRequestIdRef.current) {
        setPrLoading(false);
        setPrPublishing(false);
      }
    }
  }
  function changeFilter(key: keyof typeof filters, value: string) {
    setFilters(previous => ({ ...previous, [key]: value }));
    setOpenId(undefined);
  }
  function changeDomainFilter(next: "all" | IssueDomain) {
    setDomainFilter(next);
    setGroup(null);
    setOpenId(undefined);
  }
  function clearFilters() {
    setFilters(emptyFilters);
    setDomainFilter("all");
    setGroup(null);
    setOpenId(undefined);
  }
  async function handleExportPatch() {
    if (!projectId || !resolvedTaskId || exportingPatch) return;
    setExportingPatch(true);
    try {
      const { blob, filename } = await exportTaskPatch(projectId, resolvedTaskId);
      if (blob.size === 0) {
        toast.error(translate("agent:patchExportNoDiff"));
        return;
      }
      downloadBlob(blob, filename);
      toast.success(translate("audit:patchExported", { defaultValue: "Patch bundle exported" }));
    } catch (err) {
      const fallback =
        isAxiosError(err) && err.response?.status === 404
          ? translate("agent:patchExportNoDiff")
          : translate("audit:patchExportFailed", { defaultValue: "Could not export patch bundle" });
      toast.error(await extractErrorDetail(err, fallback));
    } finally {
      setExportingPatch(false);
    }
  }
  async function handleLocalizeFindings() {
    if (!resolvedTaskId || translating || legacy || !canTriage) return;
    setTranslating(true);
    try {
      const res = await localizeAgentFindings(resolvedTaskId, { locale: uiLocale() });
      const nextMap: Record<string, AgentFinding> = {};
      for (const item of res.findings) {
        nextMap[item.id] = item;
      }
      setLocalizedById(nextMap);
      if (res.translated_count > 0) {
        toast.success(translate("agent:findingsTranslated", { count: res.translated_count }));
      } else {
        toast.info(translate("agent:findingsAlreadyLocalized"));
      }
      refresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : translate("agent:findingsTranslateFailed"));
    } finally {
      setTranslating(false);
    }
  }
  const groups = useMemo(() => {
    const result: Record<FindingsTabGroup, AgentFinding[]> = {
      confirmed: [],
      review: [],
      rejected: [],
      suppressed: [],
    };
    for (const finding of mergedFindings) {
      if (domainFilter !== "all" && resolveIssueDomain(finding) !== domainFilter) continue;
      if (severity && severity !== finding.severity) continue;
      if (vulnerabilityType && vulnerabilityType !== finding.vulnerability_type) continue;
      if (status && status !== (finding.status === "open" ? "new" : finding.status)) continue;
      if (keyword && ![finding.title, finding.file_path, finding.cwe_id, finding.vulnerability_type, finding.description]
        .some(field => field?.toLowerCase().includes(keyword))) continue;
      if (finding.suppressed === true) {
        result.suppressed.push(finding);
      } else {
        result[findingGroup(finding, legacy)].push(finding);
      }
    }
    return result;
  }, [mergedFindings, legacy, domainFilter, severity, vulnerabilityType, status, keyword]);
  const available: FindingsTabGroup[] = legacy
    ? ["confirmed", "review", ...(groups.suppressed.length > 0 ? ["suppressed" as const] : [])]
    : ["confirmed", "review", "rejected", "suppressed"];
  const activeTabCandidates: FindingsTabGroup[] = legacy ? ["confirmed", "review"] : ["confirmed", "review", "rejected"];
  const focusedTab = focused ? available.find(key => groups[key].includes(focused)) : undefined;
  const group: FindingsTabGroup =
    chosenGroup ??
    focusedTab ??
    activeTabCandidates.find(key => groups[key].length) ??
    "confirmed";
  const items = groups[group];
  const initial = focusId && !focused && !chosenGroup ? undefined : items.find(item => item.id === focused?.id) ?? items[0];
  const expanded = openId === undefined ? initial?.id : openId;
  const expandedIndex = expanded ? items.findIndex(item => item.id === expanded) : -1;
  const focusedItemIndex = focused ? items.findIndex(item => item.id === focused.id) : -1;
  const useScrollableFindings = items.length > 50;
  const findingsVirtual = useVirtualList<HTMLDivElement>({
    count: items.length,
    estimateSize: 88,
    overscan: 6,
    fallbackCount: Math.max(50, focusedItemIndex + 1),
  });
  const virtualItems = findingsVirtual.virtualItems;
  const firstVirtualIndex = virtualItems[0]?.index ?? 0;
  const lastVirtualIndex = virtualItems[virtualItems.length - 1]?.index ?? -1;
  const pinExpandedBefore =
    useScrollableFindings && expandedIndex >= 0 && expandedIndex < firstVirtualIndex;
  const pinExpandedAfter =
    useScrollableFindings && expandedIndex >= 0 && expandedIndex > lastVirtualIndex;
  const adjustedPaddingTop = pinExpandedBefore
    ? Math.max(0, findingsVirtual.paddingTop - 88)
    : findingsVirtual.paddingTop;
  const adjustedPaddingBottom = pinExpandedAfter
    ? Math.max(0, findingsVirtual.paddingBottom - 88)
    : findingsVirtual.paddingBottom;
  useEffect(() => {
    if (focusedItemIndex >= 0 && useScrollableFindings) {
      findingsVirtual.scrollToIndex(focusedItemIndex, "auto");
    }
  }, [focusedItemIndex, useScrollableFindings, findingsVirtual.scrollToIndex]);

  return <div className="space-y-4">
    {focusId && !focused && <div role="status" className="flex items-center gap-2 text-xs text-muted-foreground">
      {translate("agent:linkedFindingHasNotLoaded")}<button type="button" onClick={refresh} className="rounded px-1 text-primary hover:underline">{translate("agent:refreshFindings")}</button>
    </div>}
    {showDomainUI && (
      <div
        role="group"
        aria-label={translate("agent:findingsDomainFilterLabel")}
        data-domain-filter-tabs=""
        className="flex flex-wrap items-center gap-4 border-b border-border/70 text-xs"
      >
        {(
          [
            { key: "all", label: translate("agent:findingsDomainAll"), count: domainCounts.all },
            { key: "security", label: translate("agent:findingsDomainSecurity"), count: domainCounts.security },
            { key: "quality", label: translate("agent:findingsDomainQuality"), count: domainCounts.quality },
            { key: "performance", label: translate("agent:findingsDomainPerformance"), count: domainCounts.performance },
          ] as const
        ).map(tab => (
          <button
            key={tab.key}
            type="button"
            data-domain-tab={tab.key}
            aria-pressed={domainFilter === tab.key}
            onClick={() => changeDomainFilter(tab.key)}
            className={cn(
              "-mb-px border-b-2 border-transparent pb-2 transition-colors hover:text-foreground",
              domainFilter === tab.key
                ? "border-primary font-semibold text-foreground"
                : "text-muted-foreground",
            )}
          >
            {tab.label} <span className="ml-1 font-mono tabular-nums">{tab.count}</span>
          </button>
        ))}
      </div>
    )}
    <div className="flex flex-wrap items-center gap-2">
      <div aria-label={translate("agent:findingGroups")} role="group" className="flex flex-wrap items-center gap-1 border-b border-border">
        {available.map(key => <button key={key} type="button" data-finding-group={key} aria-pressed={group === key}
          className={cn("-mb-px border-b-2 border-transparent px-3 py-1.5 text-xs text-muted-foreground transition-colors hover:text-foreground", group === key && "border-primary font-semibold text-foreground")}
          onClick={() => { setGroup(key); setOpenId(undefined); }}>
          {key === "suppressed"
            ? translate("agent:findingsGroupSuppressed")
            : legacy && key === "confirmed"
              ? translate("common:verified")
              : groupLabels[key]} <span className="ml-1 font-mono tabular-nums">{groups[key].length}</span>
        </button>)}
      </div>
      <Input type="search" aria-label={translate("agent:searchFindings")} placeholder={translate("agent:searchFindings")}
        value={search} onChange={e => changeFilter("search", e.target.value)} className="h-9 flex-[1_1_12rem] px-3 py-1 text-sm" />
      <FilterSelect
        aria-label={translate("agent:severity")}
        value={severity}
        onValueChange={value => changeFilter("severity", value)}
        options={[
          { value: "", label: translate("agent:allSeverities") },
          ...Object.entries(severityLabels).map(([key, label]) => ({ value: key, label })),
        ]}
      />
      <FilterSelect
        aria-label={translate("agent:vulnerabilityType")}
        value={vulnerabilityType}
        onValueChange={value => changeFilter("vulnerabilityType", value)}
        options={[
          { value: "", label: translate("audit:allTypes") },
          ...vulnerabilityTypes.map(type => ({ value: type, label: type })),
        ]}
      />
      <FilterSelect
        aria-label={translate("audit:triageStatus")}
        value={status}
        onValueChange={value => changeFilter("status", value)}
        options={[
          { value: "", label: translate("agent:allTriageStatuses") },
          { value: "new", label: translate("agent:newOrOpen") },
          ...triageActions.map(action => ({ value: action.status, label: statusLabels[action.status] })),
          { value: "accepted_risk", label: issueStatusLabel("accepted_risk") },
          { value: "closed", label: issueStatusLabel("closed") },
        ]}
      />
      {hasFilters && <Button type="button" size="sm" variant="ghost" onClick={clearFilters}>{translate("agent:clearFilters")}</Button>}
      {!legacy && canTriage && resolvedTaskId && untranslatedCount > 0 && (
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={translating}
          onClick={() => void handleLocalizeFindings()}
          className="h-9 gap-1.5 border-border bg-transparent px-2.5 text-xs font-medium text-muted-foreground hover:text-foreground"
        >
          {translating ? <Loader2 className="size-3.5 motion-safe:animate-spin" /> : <Languages className="size-3.5" />}
          {translating
            ? translate("agent:translatingFindings")
            : translate(activeLang === "zh" ? "agent:translateFindingsToZh" : "agent:translateFindingsToEn")}
        </Button>
      )}
      {projectId && resolvedTaskId && !legacy && (
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={exportingPatch}
          onClick={() => void handleExportPatch()}
          className="h-9 gap-1.5 border-border bg-transparent px-2.5 text-xs font-medium text-muted-foreground hover:text-foreground"
        >
          {exportingPatch ? <Loader2 className="size-3.5 motion-safe:animate-spin" /> : <Download className="size-3.5" />}
          {exportingPatch
            ? translate("audit:exportingPatch", { defaultValue: "Exporting .patch…" })
            : translate("audit:exportPatch", { defaultValue: "Export .patch" })}
        </Button>
      )}
      {resolvedTaskId && !legacy && (
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => {
            resetPrPreview();
            setPrModalOpen(true);
          }}
          className="h-9 gap-1.5 border-border bg-transparent px-2.5 text-xs font-medium text-muted-foreground hover:text-foreground"
        >
          <GitPullRequest className="size-3.5" />
          {translate("agent:prReviewButton")}
        </Button>
      )}
      {resolvedTaskId && (
        <Button
          type="button"
          size="sm"
          variant="outline"
          aria-expanded={diffOpen}
          onClick={() => setDiffOpen(prev => !prev)}
          className={cn(
            "h-9 gap-1.5 border-border bg-transparent px-2.5 text-xs font-medium text-muted-foreground hover:text-foreground",
            diffOpen && "border-primary/50 text-foreground",
          )}
        >
          <GitCompare className="size-3.5" />
          {translate("audit:compareBaseline")}
        </Button>
      )}
    </div>
    {diffOpen && resolvedTaskId && (
      <BaselineDiffPanel
        kind="agent"
        taskId={resolvedTaskId}
        candidates={baselineCandidates}
        className="border-t border-border/60 pt-4"
      />
    )}
    {items.length === 0 && (
      <Empty>
        {group === "suppressed"
          ? translate("agent:noSuppressedFindings")
          : mergedFindings.length
            ? translate("agent:noFindingsMatchTheseFilters")
            : translate("agent:noFindingsYet")}
      </Empty>
    )}
    <div
      ref={useScrollableFindings ? findingsVirtual.containerRef : undefined}
      className={cn("space-y-2", useScrollableFindings && "custom-scrollbar max-h-[75vh] overflow-y-auto pr-1")}
    >
      {(() => {
        const entries: Array<number | "pad-top" | "pad-bottom"> = [];
        if (pinExpandedBefore) entries.push(expandedIndex);
        if (adjustedPaddingTop > 0) entries.push("pad-top");
        for (const v of virtualItems) entries.push(v.index);
        if (adjustedPaddingBottom > 0) entries.push("pad-bottom");
        if (pinExpandedAfter) entries.push(expandedIndex);
        return entries.map((entry) => {
          if (entry === "pad-top") {
            return <div key="pad-top" aria-hidden="true" style={{ height: adjustedPaddingTop }} />;
          }
          if (entry === "pad-bottom") {
            return <div key="pad-bottom" aria-hidden="true" style={{ height: adjustedPaddingBottom }} />;
          }
          const index = entry;
          const item = items[index];
          if (!item) return null;
        const open = expanded === item.id;
        const prominentCounterEvidence =
          !!item.counter_evidence?.length &&
          (item.critic_verdict === "rejected_fp" || item.critic_verdict === "downgraded" || item.status === "needs_review");
        const findingLoc = locationLabel(item.file_path, item.line_start, item.line_end);
        const itemDomain = resolveIssueDomain(item);
        const isSecurityDomain = itemDomain === "security";
        const domainMeta = domainIndicatorMeta(itemDomain);
        const confState = legacy ? "rejected_fp" : resolveConfirmationState(item);
        const patchSummary = isSecurityDomain ? extractPatchSummary(item) : null;
        const patchMeta = patchSummary ? patchStatusMeta(patchSummary.patch_status, translate) : null;
        const externalVerification = isSecurityDomain ? extractExternalVerification(item) : null;
        const browserLiveProof = isSecurityDomain ? extractBrowserLiveProof(item) : null;
        const sanitizerProof = isSecurityDomain ? extractSanitizerProof(item) : null;
        return <article key={item.id} ref={item.id === focused?.id ? linked : undefined} className={cn("min-w-0 overflow-hidden rounded-lg border border-border bg-card", open && "border-primary/35")}>
          <div className="flex w-full items-start gap-3 px-4 py-3 transition-colors hover:bg-surface-hover">
            <div className="min-w-0 flex-1 space-y-1.5">
              <button
                type="button"
                aria-expanded={open}
                aria-controls={`finding-${item.id}`}
                className="flex w-full flex-wrap items-center gap-2 text-left focus-visible:-outline-offset-2"
                onClick={() => setOpenId(open ? null : item.id)}
              >
                <Severity value={item.severity} />
                {showDomainUI && (
                  <span
                    data-issue-domain={itemDomain}
                    className={cn("inline-flex items-center gap-1 text-[11px] font-medium", domainMeta.textClass)}
                  >
                    <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", domainMeta.dotClass)} />
                    {translate(domainMeta.labelKey)}
                  </span>
                )}
                <strong className="break-words text-sm">{formatTitle(item.title) || translate("agent:vulnerabilityFindings")}</strong>
                {isSecurityDomain && !legacy && confState !== "rejected_fp" && (
                  <span
                    data-confirmation-state={confState}
                    className={cn(
                      "inline-flex items-center gap-1.5 text-xs font-medium",
                      confState === "confirmed" ? "text-success" : "text-warning",
                    )}
                  >
                    <span
                      aria-hidden="true"
                      className={cn(
                        "h-1.5 w-1.5 rounded-full",
                        confState === "confirmed" ? "bg-success" : "bg-warning",
                      )}
                    />
                    {confState === "confirmed"
                      ? translate("agent:confirmationStateConfirmed")
                      : translate("agent:confirmationStateNeedsReview")}
                  </span>
                )}
                <GroundingPill status={item.grounding_status} />
                {patchSummary && patchMeta && (
                  <span className="inline-flex flex-wrap items-center gap-1.5">
                    <span
                      data-finding-patch-status={patchSummary.patch_status}
                      className={cn(
                        "inline-flex items-center gap-1 border border-border/70 px-1.5 py-0.5 text-[11px] font-medium",
                        patchMeta.toneClass,
                      )}
                    >
                      <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", patchMeta.dotClass)} />
                      {patchMeta.label}
                    </span>
                    {patchSummary.repaired && (
                      <span
                        data-finding-patch-repaired="true"
                        className="inline-flex items-center border border-primary/40 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-primary"
                      >
                        {translate("agent:patchAutoRepaired")}
                      </span>
                    )}
                  </span>
                )}
                {browserLiveProof && (
                  <span
                    data-finding-browser-live-proof={browserLiveProof.mode ?? "browser"}
                    className={cn(
                      "inline-flex items-center gap-1 border px-1.5 py-0.5 text-[11px] font-medium",
                      browserLiveProof.confirmed
                        ? "border-success/45 bg-success/10 text-success"
                        : "border-warning/45 bg-warning/10 text-warning",
                    )}
                  >
                    <Globe aria-hidden="true" className="size-3" />
                    <span>{translate("agent:browserLiveProofLabel")}</span>
                    {browserLiveProof.mode && (
                      <code className="font-mono text-[10px] opacity-90">
                        {browserLiveProof.mode}
                      </code>
                    )}
                  </span>
                )}
                {sanitizerProof && (
                  <span
                    data-finding-sanitizer-proof={sanitizerProof.verdict}
                    className={cn(
                      "inline-flex items-center gap-1 border px-1.5 py-0.5 text-[11px] font-medium",
                      sanitizerProof.verdict === "bypassable"
                        ? "border-rose-500/45 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                        : "border-emerald-500/45 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
                    )}
                  >
                    {sanitizerProof.verdict === "bypassable" ? (
                      <ShieldAlert aria-hidden="true" className="size-3" />
                    ) : (
                      <ShieldCheck aria-hidden="true" className="size-3" />
                    )}
                    <span>
                      {sanitizerProof.verdict === "bypassable"
                        ? translate("agent:sanitizerBypassProvenLabel")
                        : translate("agent:sanitizerSoundLabel")}
                    </span>
                  </span>
                )}
                {item.historical_review && (
                  <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-700 dark:text-amber-300">
                    <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-amber-500" />
                    {translate("audit:historicalFpBanner", { defaultValue: "Historical FP · Needs re-confirmation" })}
                  </span>
                )}
              </button>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                {item.cwe_id && <span>{item.cwe_id}</span>}
                {findingLoc && (
                  onOpenSource && item.file_path ? (
                    <button
                      type="button"
                      onClick={() =>
                        onOpenSource({
                          filePath: item.file_path!,
                          lineStart: item.line_start ?? undefined,
                          lineEnd: item.line_end ?? undefined,
                        })
                      }
                      title={translate("agent:sourceDrawerOpenFile", {
                        location: findingLoc,
                        defaultValue: `查看源码 ${findingLoc}`,
                      })}
                      className="break-all font-mono text-primary underline-offset-2 hover:underline"
                    >
                      {findingLoc}
                    </button>
                  ) : (
                    <span className="break-all font-mono">{findingLoc}</span>
                  )
                )}
                {isSecurityDomain && <span>{tierLabel(item.verification_tier, legacy)}</span>}
                {externalVerification && (
                  <span
                    data-finding-external-verification={externalVerification.source}
                    className="inline-flex flex-wrap items-center gap-1.5 text-[11px] text-primary"
                  >
                    <Link
                      to="/settings?tab=nornelle"
                      className="inline-flex items-center gap-1 font-medium underline-offset-2 hover:underline"
                    >
                      {externalVerification.isNornelle
                        ? translate("agent:nornelleVerifyPackLabel")
                        : translate("agent:externalVerifyPackLabel", {
                            source: externalVerification.source,
                          })}
                    </Link>
                    {externalVerification.verifypackId && (
                      <code className="font-mono text-foreground/85">
                        {externalVerification.verifypackId}
                      </code>
                    )}
                  </span>
                )}
                {item.ensemble_meta && (
                  <span
                    title={item.ensemble_meta.models?.join(", ") || undefined}
                    className={cn(
                      "font-mono text-[11px]",
                      item.ensemble_meta.consensus_level === "unanimous"
                        ? "font-semibold text-emerald-600 dark:text-emerald-400"
                        : item.ensemble_meta.consensus_level === "majority"
                          ? "font-medium text-amber-600 dark:text-amber-400"
                          : "text-muted-foreground"
                    )}
                  >
                    {translate(
                      item.ensemble_meta.consensus_level === "unanimous"
                        ? "agent:ensembleConsensusUnanimous"
                        : item.ensemble_meta.consensus_level === "majority"
                          ? "agent:ensembleConsensusMajority"
                          : "agent:ensembleConsensusSingle",
                      { votes: item.ensemble_meta.votes, total: item.ensemble_meta.total_passes }
                    )}
                  </span>
                )}
              </div>
              {!isSecurityDomain && (
                <DomainMetricsSummary domain={itemDomain} metrics={item.domain_metrics} />
              )}
              {item.suppressed === true && item.suppression_rule && (
                <div
                  data-suppression-meta={item.suppression_rule.id}
                  className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border/50 pt-1.5 text-xs text-muted-foreground"
                >
                  <span className="font-medium text-foreground">
                    {formatSuppressionStatus(item.suppression_rule.status, translate)}
                  </span>
                  {item.suppression_rule.reason && (
                    <span className="break-words">{item.suppression_rule.reason}</span>
                  )}
                  <span className="font-mono text-[11px] tabular-nums">
                    {translate("agent:suppressionExpiryLabel")}:{" "}
                    {item.suppression_rule.expires_at
                      ? new Date(item.suppression_rule.expires_at).toLocaleDateString(uiLocale())
                      : translate("agent:suppressionNoExpiry")}
                  </span>
                </div>
              )}
            </div>
            {item.suppressed === true && canTriage && projectId && item.suppression_rule?.id && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={revokingRuleId === item.suppression_rule.id}
                onClick={() => void handleRevokeSuppression(item.suppression_rule!.id)}
                className="h-7 shrink-0 gap-1 border-border bg-transparent px-2 text-xs text-muted-foreground hover:text-foreground"
              >
                {revokingRuleId === item.suppression_rule.id ? (
                  <Loader2 className="size-3 motion-safe:animate-spin" />
                ) : (
                  <RotateCcw className="size-3" />
                )}
                {revokingRuleId === item.suppression_rule.id
                  ? translate("agent:suppressionRevoking")
                  : translate("agent:suppressionRevoke")}
              </Button>
            )}
            <button
              type="button"
              aria-label={open ? translate("agent:collapse") : translate("common:expand")}
              aria-expanded={open}
              aria-controls={`finding-${item.id}`}
              onClick={() => setOpenId(open ? null : item.id)}
              className="mt-0.5 shrink-0 rounded p-0.5 text-muted-foreground hover:text-foreground"
            >
              <ChevronDown className={cn("size-4 motion-safe:transition-transform", open && "rotate-180")} />
            </button>
          </div>
          {open && <div id={`finding-${item.id}`} className="space-y-4 border-t border-border p-4 motion-safe:animate-in motion-safe:fade-in-0">
            {item.historical_review && (
              <HistoricalFpBanner
                review={item.historical_review}
                formatStatus={value => statusLabels[value] ?? issueStatusLabel(value)}
              />
            )}
            {item.description && <p className="whitespace-pre-wrap text-sm leading-relaxed">{item.description}</p>}
            {!isSecurityDomain && (
              <DomainMetricsSummary domain={itemDomain} metrics={item.domain_metrics} expanded />
            )}
            {prominentCounterEvidence && item.counter_evidence && <CounterEvidencePills items={item.counter_evidence} onOpenSource={onOpenSource} />}
            {(item.code_context || item.code_snippet) && (
              <AnchoredCodeBlock
                filePath={item.file_path}
                lineStart={item.line_start}
                lineEnd={item.line_end}
                codeSnippet={item.code_snippet}
                codeContext={item.code_context}
                groundingStatus={item.grounding_status}
                namespace="agent"
                defaultExpanded
              />
            )}
            {!!item.evidence_chain?.length && <EvidenceChainViewer steps={item.evidence_chain} onOpenSource={onOpenSource} />}
            {!legacy && <CriticReviewCard finding={item} hideCounterEvidence={prominentCounterEvidence} onOpenSource={onOpenSource} />}
            <VerificationCard finding={item} legacy={legacy} canTriage={canTriage} taskId={resolvedTaskId} projectId={projectId} canVerify={canVerify} issueDomain={itemDomain} onOpenSource={onOpenSource} refresh={refresh} />
          </div>}
        </article>;
        });
      })()}
    </div>
    <Dialog
      open={prModalOpen}
      onOpenChange={(next) => {
        setPrModalOpen(next);
        if (!next) {
          resetPrPreview();
          setPrPublishing(false);
        }
      }}
    >
      <DialogContent className="sm:max-w-2xl max-h-[85vh] overflow-y-auto bg-card border-border">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <GitPullRequest className="size-4 text-primary" />
            {translate("agent:prReviewModalTitle")}
          </DialogTitle>
          <DialogDescription className="text-xs">
            {translate("agent:prReviewModalDesc")}
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4 py-1">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="pr-review-provider" className="text-xs text-muted-foreground">
                {translate("agent:prReviewProviderLabel")}
              </Label>
              <ThemedSelect
                id="pr-review-provider"
                ariaLabel={translate("agent:prReviewProviderLabel")}
                value={prProvider}
                onValueChange={(value) => {
                  setPrProvider(value as WebhookProvider);
                  resetPrPreview();
                }}
                options={[
                  { value: "github", label: "GitHub" },
                  { value: "gitlab", label: "GitLab" },
                ]}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="pr-review-number" className="text-xs text-muted-foreground">
                {translate("agent:prReviewNumberLabel")}
              </Label>
              <Input
                id="pr-review-number"
                type="number"
                min={1}
                step={1}
                value={prNumber}
                onChange={(e) => {
                  setPrNumber(e.target.value);
                  resetPrPreview();
                }}
                placeholder="42"
                className="h-9 font-mono text-xs"
              />
            </div>
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="pr-review-repo" className="text-xs text-muted-foreground">
                {translate("agent:prReviewRepoLabel")}
              </Label>
              <Input
                id="pr-review-repo"
                value={prRepo}
                onChange={(e) => {
                  setPrRepo(e.target.value);
                  resetPrPreview();
                }}
                placeholder={translate("agent:prReviewRepoPlaceholder")}
                className="h-9 font-mono text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="pr-review-sha" className="text-xs text-muted-foreground">
                {translate("agent:prReviewCommitShaLabel")}
              </Label>
              <Input
                id="pr-review-sha"
                value={prCommitSha}
                onChange={(e) => {
                  setPrCommitSha(e.target.value);
                  resetPrPreview();
                }}
                placeholder="HEAD"
                className="h-9 font-mono text-xs"
              />
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-6 text-xs">
            <label className="inline-flex cursor-pointer items-center gap-2 text-foreground">
              <ChoiceIndicator
                id="pr-review-only-new"
                type="checkbox"
                checked={prOnlyNew}
                onChange={(e) => {
                  setPrOnlyNew(e.target.checked);
                  resetPrPreview();
                }}
              />
              <span>{translate("agent:prReviewOnlyNewLabel")}</span>
            </label>
            <label className="inline-flex cursor-pointer items-center gap-2 text-foreground">
              <ChoiceIndicator
                id="pr-review-post-status"
                type="checkbox"
                checked={prPostStatus}
                onChange={(e) => {
                  setPrPostStatus(e.target.checked);
                  resetPrPreview();
                }}
              />
              <span>{translate("agent:prReviewPostStatusLabel")}</span>
            </label>
          </div>
          {prError && (
            <p role="alert" className="border-l-2 border-destructive/70 pl-2.5 text-xs text-destructive">
              {prError}
            </p>
          )}
          {prPreview && (
            <div data-pr-review-preview="" className="space-y-3 border-t border-border/70 pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-mono text-foreground">
                  {translate("agent:prReviewPreviewSummary", {
                    count: prPreview.inline_comments_count,
                    status: prPreview.commit_status,
                  })}
                </span>
                <span className="text-muted-foreground">
                  {prPreview.repo}#{prPreview.pr_number}
                </span>
              </div>
              <pre className="max-h-40 overflow-auto whitespace-pre-wrap border-l-2 border-primary/40 bg-surface-sunken px-3 py-2 font-mono text-[11px] text-foreground">
                {prPreview.summary_markdown}
              </pre>
              <div className="space-y-2">
                <h4 className="text-xs font-semibold text-foreground">
                  {translate("agent:prReviewInlineCommentsTitle", { count: inlineComments.length })}
                </h4>
                {inlineComments.length === 0 ? (
                  <p className="text-xs text-muted-foreground">
                    {translate("agent:prReviewNoInlineComments")}
                  </p>
                ) : (
                  <ul className="divide-y divide-border/50 border-y border-border/60">
                    {inlineComments.map((comment, idx) => (
                      <li key={`${comment.path}-${comment.line ?? idx}-${idx}`} className="py-2.5 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
                          <span className="text-foreground">
                            {comment.line ? `${comment.path}:${comment.line}` : comment.path}
                          </span>
                          {comment.body.includes("suggestion") && (
                            <span className="text-primary">{translate("agent:prReviewSuggestionTag")}</span>
                          )}
                        </div>
                        <pre className="max-h-40 overflow-auto whitespace-pre-wrap bg-surface-sunken px-2.5 py-2 font-mono text-[11px] text-foreground">
                          {comment.body}
                        </pre>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              <p className="text-[11px] text-muted-foreground">
                {translate("agent:prReviewConfirmHint")}
              </p>
            </div>
          )}
        </div>
        <DialogFooter className="gap-2">
          <Button type="button" variant="ghost" size="sm" onClick={() => setPrModalOpen(false)}>
            {translate("common:cancel")}
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={prLoading || prPublishing}
            onClick={() => void handlePrReview(true)}
            className="gap-1.5"
          >
            {prLoading ? <Loader2 className="size-3.5 motion-safe:animate-spin" /> : <Eye className="size-3.5" />}
            {prLoading ? translate("agent:prReviewPreviewing") : translate("agent:prReviewPreviewBtn")}
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={!canTriage || !prPreview?.dry_run || prPreviewKey !== currentPrKey || prLoading || prPublishing}
            onClick={() => void handlePrReview(false)}
            className="gap-1.5"
          >
            {prPublishing ? <Loader2 className="size-3.5 motion-safe:animate-spin" /> : <Send className="size-3.5" />}
            {prPublishing ? translate("agent:prReviewPublishing") : translate("agent:prReviewPublishBtn")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  </div>;
}
