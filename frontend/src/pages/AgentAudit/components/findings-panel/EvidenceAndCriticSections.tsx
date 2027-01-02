import { useTranslation } from "react-i18next";
import { GitPullRequest, ShieldAlert, ShieldCheck } from "lucide-react";
import { uiLocale } from "@/i18n";
import type { AgentFinding, EvidenceStep, IssueDomain } from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import type { HistoricalReview } from "@/shared/api/researchWorkbench";
import { locationLabel, orderedEvidence, severityLabels, verdictLabel } from "../../workbench";
import { EvidenceCode, Tag } from "../WorkbenchUI";
import {
  formatCounterEvidence,
  readMetricNumber,
  readMetricString,
  roles,
} from "./helpers";

export function DomainMetricsSummary({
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
      peerLocations = metrics.peer_locations.filter(
        (p): p is string => typeof p === "string" && p.trim().length > 0,
      );
      if (peerLocations.length > 0) {
        items.push(translate("agent:metricClonePeers", { value: peerLocations.length }));
      }
    }
    if (Array.isArray(metrics.cycle_path)) {
      const nodes = metrics.cycle_path.filter(
        (p): p is string => typeof p === "string" && p.trim().length > 0,
      );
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

export function CounterEvidencePills({
  items,
  onOpenSource,
}: {
  items: Array<Record<string, unknown> | string>;
  onOpenSource?: (loc: SourceLocationTarget) => void;
}) {
  const { t: translate } = useTranslation();
  return (
    <div className="space-y-1.5">
      <h4 className="flex items-center gap-1.5 text-xs font-semibold text-muted-foreground">
        <ShieldAlert className="size-3.5 text-amber-600 dark:text-amber-400" />
        {translate("agent:counterEvidence", { defaultValue: translate("agent:counterevidenceCheck") })}
      </h4>
      <ul className="space-y-1.5 border-l-2 border-amber-500/60 pl-3">
        {items.map((item, i) => {
          const { loc, filePath, lineStart, text } = formatCounterEvidence(item);
          return (
            <li key={i} className="text-xs text-amber-800 dark:text-amber-200">
              {loc &&
                (onOpenSource && filePath ? (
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
                ))}
              <span className="break-words">{text}</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export function GroundingPill({ status }: { status?: string | null }) {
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
  return (
    <section aria-label={translate("agent:crossFileEvidenceChain")} className="space-y-3">
      <h3 className="flex items-center gap-2 text-sm font-semibold">
        <GitPullRequest size={16} />
        {translate("agent:evidenceChain", { defaultValue: translate("agent:crossFileEvidenceChain") })}
      </h3>
      <ol className="ml-2 space-y-3 border-l border-border">
        {orderedEvidence(steps).map((step, index) => {
          const loc = locationLabel(step.file_path, step.line_start, step.line_end);
          return (
            <li key={`${step.step}-${index}`} className="relative pl-5">
              <span
                aria-hidden="true"
                className="absolute -left-[5px] top-2 size-2 rounded-full bg-primary ring-4 ring-card"
              />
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
              {step.code_snippet && (
                <details className="mt-1">
                  <summary className="w-fit cursor-pointer rounded py-1 text-xs font-medium text-primary">
                    {translate("agent:viewCode")}
                  </summary>
                  <EvidenceCode code={step.code_snippet} start={step.line_start} />
                </details>
              )}
            </li>
          );
        })}
      </ol>
    </section>
  );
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
  return (
    <section className="space-y-3 rounded-lg border border-border bg-surface-sunken p-4">
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="mr-auto flex items-center gap-2 text-sm font-semibold">
          <ShieldCheck size={16} />
          {translate("agent:criticReview")}
        </h3>
        <Tag
          className={
            verdict === "rejected_fp"
              ? "border-severity-medium/35 bg-severity-medium/10 text-severity-medium"
              : verdict
                ? "border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                : ""
          }
        >
          {verdictLabel(verdict)}
        </Tag>
      </div>
      <dl className="flex flex-wrap gap-x-5 gap-y-2 text-xs">
        {finding.critic_confidence != null && (
          <div>
            <dt className="text-muted-foreground">{translate("agent:criticConfidence")}</dt>
            <dd>{Math.round(finding.critic_confidence * 100)}%</dd>
          </div>
        )}
        {finding.hard_gate_passed != null && (
          <div>
            <dt className="text-muted-foreground">{translate("agent:hardgate")}</dt>
            <dd>{finding.hard_gate_passed ? translate("common:passed") : translate("agent:failed")}</dd>
          </div>
        )}
        {finding.original_severity && (
          <div>
            <dt className="text-muted-foreground">{translate("agent:originalSeverity")}</dt>
            <dd>{severityLabels[finding.original_severity] ?? finding.original_severity}</dd>
          </div>
        )}
      </dl>
      {finding.attack_preconditions && (
        <div>
          <h4 className="text-xs font-semibold text-muted-foreground">
            {translate("agent:attackPrerequisites")}
          </h4>
          <p className="mt-1 whitespace-pre-wrap text-sm">{finding.attack_preconditions}</p>
        </div>
      )}
      {finding.critic_reasoning && (
        <div>
          <h4 className="text-xs font-semibold text-muted-foreground">
            {translate("agent:verdictRationale")}
          </h4>
          <p className="mt-1 whitespace-pre-wrap text-sm">{finding.critic_reasoning}</p>
        </div>
      )}
      {!hideCounterEvidence && !!finding.counter_evidence?.length && (
        <CounterEvidencePills items={finding.counter_evidence} onOpenSource={onOpenSource} />
      )}
    </section>
  );
}

export function HistoricalFpBanner({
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
      {review.note && <p className="mt-1 whitespace-pre-wrap text-foreground/90">{review.note}</p>}
      {review.code_changed && (
        <p className="mt-1 font-medium text-amber-700 dark:text-amber-300">
          {translate("audit:historicalFpCodeChanged", {
            defaultValue: "Code changed since the previous review.",
          })}
        </p>
      )}
    </div>
  );
}
