import { useTranslation } from "react-i18next";
import { useEffect, useMemo, useRef, useState } from "react";
import { useParams } from "react-router-dom";
import { Check, ChevronDown, Download, FileCode2, GitCompare, GitPullRequest, Languages, Loader2, ShieldAlert, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { AnchoredCodeBlock } from "@/components/audit/AnchoredCodeBlock";
import { BaselineDiffPanel, type BaselineTaskCandidate } from "@/components/audit/BaselineDiffPanel";
import { FindingReviewTimeline } from "@/components/audit/FindingReviewTimeline";
import { FixDiffBlock } from "@/components/audit/FixDiffBlock";
import { issueStatusLabel } from "@/components/audit/IssueStatusMenu";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { uiLocale } from "@/i18n";
import {
  distillFindingRule,
  getAgentFindingReviews,
  localizeAgentFindings,
  updateAgentFinding,
  type AgentFinding,
  type DistillRuleResponse,
  type EvidenceStep,
} from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import { exportTaskPatch, type HistoricalReview, type ReviewSubmitOptions } from "@/shared/api/researchWorkbench";
import { cn, downloadBlob } from "@/shared/utils/utils";
import { formatTitle } from "../utils";
import { Empty, EvidenceCode, FilterSelect, Severity, Tag } from "./WorkbenchUI";
import {
  isStaticVerificationTemplate,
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

const emptyFilters = { search: "", severity: "", vulnerabilityType: "", status: "" };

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
  onOpenSource,
  refresh,
}: {
  finding: AgentFinding;
  legacy: boolean;
  canTriage: boolean;
  taskId?: string;
  projectId?: string;
  canVerify?: boolean;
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
  const normalizedStatus = finding.status === "open" ? "new" : finding.status;
  const formatStatus = (value: string) => statusLabels[value] ?? issueStatusLabel(value);
  return <section className="space-y-3 rounded-lg border border-border bg-surface-sunken p-4">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="flex items-center gap-2 text-sm font-semibold"><FileCode2 size={16} />{translate("agent:verificationAndRemediation")}</h3>
      <Tag>{tierLabel(finding.verification_tier, legacy)}</Tag>
    </div>
    <VerificationPacketCard
      finding={finding}
      taskId={taskId ?? finding.task_id}
      legacy={legacy}
      onOpenSource={onOpenSource}
      onSlicesExpanded={refresh}
    />
    <FixDiffBlock
      remediation={finding.fix_description || finding.suggestion}
      fixDiff={finding.fix_code}
      filePath={finding.file_path}
      projectId={projectId}
      findingKind="agent_finding"
      findingId={finding.id}
      taskId={finding.task_id}
      canVerify={canVerify}
      pocScript={isStaticVerificationTemplate(finding) ? undefined : (finding.poc_script ?? finding.poc_code)}
      defaultExpanded
    />
    <div className="space-y-2.5 border-t border-border pt-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="mr-auto text-xs text-muted-foreground">{translate("agent:manualTriage")} <strong className="font-medium text-foreground">{formatStatus(finding.status)}</strong></span>
        {!legacy && canTriage && triageActions.map(({ status, label }) =>
          <Button key={status} size="sm" variant="outline" className="h-7 px-2 text-xs" disabled={saving || finding.status === status} onClick={() => void triage(status)}>
            {finding.status === status && <Check size={12} />}{translate(label)}
          </Button>)}
      </div>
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

export function FindingsPanel({ findings, legacy, canTriage, focusId, refresh, taskId, projectId, canVerify, baselineCandidates, onOpenSource }: {
  findings: AgentFinding[];
  legacy: boolean;
  canTriage: boolean;
  focusId: string | null;
  refresh: () => void;
  taskId?: string;
  projectId?: string;
  canVerify?: boolean;
  baselineCandidates?: BaselineTaskCandidate[];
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
  const [chosenGroup, setGroup] = useState<FindingGroup | null>(null);
  const [filters, setFilters] = useState(emptyFilters);
  const [openId, setOpenId] = useState<string | null>();
  const [diffOpen, setDiffOpen] = useState(false);
  const [exportingPatch, setExportingPatch] = useState(false);
  const hasPatches = useMemo(() => mergedFindings.some(item => Boolean(item.fix_code?.trim())), [mergedFindings]);
  const { search, severity, vulnerabilityType, status } = filters;
  const keyword = search.trim().toLowerCase();
  const hasFilters = Boolean(keyword || severity || vulnerabilityType || status || chosenGroup);
  const vulnerabilityTypes = useMemo(() => (
    [...new Set(mergedFindings.map(finding => finding.vulnerability_type).filter(Boolean))].sort((a, b) => a.localeCompare(b))
  ), [mergedFindings]);
  function changeFilter(key: keyof typeof filters, value: string) {
    setFilters(previous => ({ ...previous, [key]: value }));
    setOpenId(undefined);
  }
  function clearFilters() {
    setFilters(emptyFilters);
    setGroup(null);
    setOpenId(undefined);
  }
  async function handleExportPatch() {
    if (!projectId || !resolvedTaskId || exportingPatch) return;
    setExportingPatch(true);
    try {
      const { blob, filename } = await exportTaskPatch(projectId, resolvedTaskId);
      downloadBlob(blob, filename);
      toast.success(translate("audit:patchExported", { defaultValue: "Patch bundle exported" }));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : translate("audit:patchExportFailed", { defaultValue: "Could not export patch bundle" }));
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
    const result: Record<FindingGroup, AgentFinding[]> = { confirmed: [], review: [], rejected: [] };
    for (const finding of mergedFindings) {
      if (severity && severity !== finding.severity) continue;
      if (vulnerabilityType && vulnerabilityType !== finding.vulnerability_type) continue;
      if (status && status !== (finding.status === "open" ? "new" : finding.status)) continue;
      if (keyword && ![finding.title, finding.file_path, finding.cwe_id, finding.vulnerability_type, finding.description]
        .some(field => field?.toLowerCase().includes(keyword))) continue;
      result[findingGroup(finding, legacy)].push(finding);
    }
    return result;
  }, [mergedFindings, legacy, severity, vulnerabilityType, status, keyword]);
  const available: FindingGroup[] = legacy ? ["confirmed", "review"] : ["confirmed", "review", "rejected"];
  const group = chosenGroup ?? (focused && available.find(key => groups[key].includes(focused))) ?? available.find(key => groups[key].length) ?? "confirmed";
  const items = groups[group];
  const initial = focusId && !focused && !chosenGroup ? undefined : items.find(item => item.id === focused?.id) ?? items[0];
  const expanded = openId === undefined ? initial?.id : openId;

  return <div className="space-y-4">
    {focusId && !focused && <div role="status" className="flex items-center gap-2 text-xs text-muted-foreground">
      {translate("agent:linkedFindingHasNotLoaded")}<button type="button" onClick={refresh} className="rounded px-1 text-primary hover:underline">{translate("agent:refreshFindings")}</button>
    </div>}
    <div className="flex flex-wrap items-center gap-2">
      <div aria-label={translate("agent:findingGroups")} role="group" className="flex flex-wrap items-center gap-1 border-b border-border">
        {available.map(key => <button key={key} type="button" aria-pressed={group === key}
          className={cn("-mb-px border-b-2 border-transparent px-3 py-1.5 text-xs text-muted-foreground transition-colors hover:text-foreground", group === key && "border-primary font-semibold text-foreground")}
          onClick={() => { setGroup(key); setOpenId(undefined); }}>
          {legacy && key === "confirmed" ? translate("common:verified") : groupLabels[key]} <span className="ml-1 font-mono tabular-nums">{groups[key].length}</span>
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
      {projectId && resolvedTaskId && hasPatches && (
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
    {items.length === 0 && <Empty>{mergedFindings.length ? translate("agent:noFindingsMatchTheseFilters") : translate("agent:noFindingsYet")}</Empty>}
    <div className="space-y-2">
      {items.map(item => {
        const open = expanded === item.id;
        const prominentCounterEvidence =
          !!item.counter_evidence?.length &&
          (item.critic_verdict === "rejected_fp" || item.critic_verdict === "downgraded" || item.status === "needs_review");
        const findingLoc = locationLabel(item.file_path, item.line_start, item.line_end);
        const confState = legacy ? "rejected_fp" : resolveConfirmationState(item);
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
                <strong className="break-words text-sm">{formatTitle(item.title) || translate("agent:vulnerabilityFindings")}</strong>
                {!legacy && confState !== "rejected_fp" && (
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
                <span>{tierLabel(item.verification_tier, legacy)}</span>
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
            </div>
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
            <VerificationCard finding={item} legacy={legacy} canTriage={canTriage} taskId={resolvedTaskId} projectId={projectId} canVerify={canVerify} onOpenSource={onOpenSource} refresh={refresh} />
          </div>}
        </article>;
      })}
    </div>
  </div>;
}
