import {
  ChevronDown,
  Code2,
  Gauge,
  Globe,
  Loader2,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { forwardRef } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { AnchoredCodeBlock } from "@/components/audit/AnchoredCodeBlock";
import { issueStatusLabel } from "@/components/audit/IssueStatusMenu";
import { Button } from "@/components/ui/button";
import { uiLocale } from "@/i18n";
import type { AgentFinding, IssueDomain } from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../../utils";
import { locationLabel, statusLabels, tierLabel } from "../../workbench";
import {
  extractBrowserLiveProof,
  extractExternalVerification,
  extractPatchSummary,
  extractSanitizerProof,
  patchStatusMeta,
  resolveConfirmationState,
} from "../VerificationPacketCard";
import { Severity } from "../WorkbenchUI";
import {
  CounterEvidencePills,
  CriticReviewCard,
  DomainMetricsSummary,
  EvidenceChainViewer,
  GroundingPill,
  HistoricalFpBanner,
} from "./EvidenceAndCriticSections";
import {
  domainIndicatorMeta,
  formatSuppressionStatus,
  readMetricString,
  resolveIssueDomain,
} from "./helpers";
import { VerificationCard } from "./VerificationCard";

const DOMAIN_DEFAULT_LABELS: Record<IssueDomain, string> = {
  security: "Security",
  quality: "Code Quality",
  performance: "Performance",
};

function domainBadgeClass(domain: IssueDomain): string {
  switch (domain) {
    case "quality":
      return "border-primary/35 bg-primary/10 text-primary";
    case "performance":
      return "border-warning/35 bg-warning/10 text-warning";
    default:
      return "border-border/70 bg-surface-sunken text-muted-foreground";
  }
}

function DomainIcon({ domain }: { domain: IssueDomain }) {
  if (domain === "quality") return <Code2 aria-hidden="true" className="size-3 shrink-0" />;
  if (domain === "performance") return <Gauge aria-hidden="true" className="size-3 shrink-0" />;
  return <Shield aria-hidden="true" className="size-3 shrink-0" />;
}

interface DomainChipValues {
  bottleneckKind: string | null;
  complexityBefore: string | null;
  complexityAfter: string | null;
  expectedGain: string | null;
}

function readDomainChipValues(
  metrics: Record<string, unknown> | null | undefined,
): DomainChipValues | null {
  if (!metrics || typeof metrics !== "object") return null;
  const bottleneckKind = readMetricString(metrics, "bottleneck_kind");
  const complexityBefore = readMetricString(metrics, "complexity_before");
  const complexityAfter = readMetricString(metrics, "complexity_after");
  const expectedGain = readMetricString(metrics, "expected_gain");
  if (!bottleneckKind && !complexityBefore && !complexityAfter && !expectedGain) return null;
  return { bottleneckKind, complexityBefore, complexityAfter, expectedGain };
}

function DomainMetadataChips({
  domain,
  values,
  dataAttr,
}: {
  domain: Exclude<IssueDomain, "security">;
  values: DomainChipValues;
  dataAttr: "data-domain-metrics" | "data-domain-metric-chips";
}) {
  const { t: translate } = useTranslation();
  const complexityText =
    values.complexityBefore && values.complexityAfter
      ? translate("agent:metricComplexityTransition", {
          before: values.complexityBefore,
          after: values.complexityAfter,
          defaultValue: `${values.complexityBefore} → ${values.complexityAfter}`,
        })
      : (values.complexityBefore ?? values.complexityAfter);
  const attrs =
    dataAttr === "data-domain-metrics"
      ? { "data-domain-metrics": domain }
      : { "data-domain-metric-chips": domain };

  return (
    <div {...attrs} className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] tabular-nums">
      {values.bottleneckKind && (
        <span
          data-domain-metric-chip="bottleneck_kind"
          className="inline-flex items-center rounded-[var(--radius-pill)] border border-warning/35 bg-warning/10 px-1.5 py-0.5 font-medium text-warning"
        >
          {translate("agent:metricBottleneckKind", {
            kind: values.bottleneckKind,
            defaultValue: `Bottleneck: ${values.bottleneckKind}`,
          })}
        </span>
      )}
      {complexityText && (
        <span
          data-domain-metric-chip="complexity"
          className="inline-flex items-center rounded-[var(--radius-pill)] border border-border bg-surface-raised px-1.5 py-0.5 text-foreground"
        >
          {complexityText}
        </span>
      )}
      {values.expectedGain && (
        <span
          data-domain-metric-chip="expected_gain"
          className="inline-flex items-center rounded-[var(--radius-pill)] border border-success/35 bg-success/10 px-1.5 py-0.5 text-success"
        >
          {translate("agent:metricExpectedGain", {
            gain: values.expectedGain,
            defaultValue: `Gain: ${values.expectedGain}`,
          })}
        </span>
      )}
    </div>
  );
}

export interface FindingCardProps {
  item: AgentFinding;
  open: boolean;
  onToggleOpen: () => void;
  legacy: boolean;
  canTriage: boolean;
  resolvedTaskId?: string;
  projectId?: string;
  canVerify?: boolean;
  showDomainUI: boolean;
  revokingRuleId: string | null;
  onRevokeSuppression: (ruleId: string) => void;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  refresh: () => void;
}

export const FindingCard = forwardRef<HTMLElement, FindingCardProps>(function FindingCard(
  {
    item,
    open,
    onToggleOpen,
    legacy,
    canTriage,
    resolvedTaskId,
    projectId,
    canVerify,
    showDomainUI,
    revokingRuleId,
    onRevokeSuppression,
    onOpenSource,
    refresh,
  },
  ref,
) {
  const { t: translate } = useTranslation();
  const prominentCounterEvidence =
    !!item.counter_evidence?.length &&
    (item.critic_verdict === "rejected_fp" ||
      item.critic_verdict === "downgraded" ||
      item.status === "needs_review");
  const findingLoc = locationLabel(item.file_path, item.line_start, item.line_end);
  const itemDomain = resolveIssueDomain(item);
  const isSecurityDomain = itemDomain === "security";
  const domainMeta = domainIndicatorMeta(itemDomain);
  const domainChipValues = isSecurityDomain ? null : readDomainChipValues(item.domain_metrics);
  const confState = legacy ? "rejected_fp" : resolveConfirmationState(item);
  const patchSummary = isSecurityDomain ? extractPatchSummary(item) : null;
  const patchMeta = patchSummary ? patchStatusMeta(patchSummary.patch_status, translate) : null;
  const externalVerification = isSecurityDomain ? extractExternalVerification(item) : null;
  const browserLiveProof = isSecurityDomain ? extractBrowserLiveProof(item) : null;
  const sanitizerProof = isSecurityDomain ? extractSanitizerProof(item) : null;

  return (
    <article
      ref={ref}
      className={cn(
        "min-w-0 overflow-hidden rounded-lg border border-border bg-card",
        open && "border-primary/35",
      )}
    >
      <div className="flex w-full items-start gap-3 px-4 py-3 transition-colors hover:bg-surface-hover">
        <div className="min-w-0 flex-1 space-y-1.5">
          <button
            type="button"
            aria-expanded={open}
            aria-controls={`finding-${item.id}`}
            className="flex w-full flex-wrap items-center gap-2 text-left focus-visible:-outline-offset-2"
            onClick={onToggleOpen}
          >
            <Severity value={item.severity} />
            {showDomainUI && (
              <span
                data-issue-domain={itemDomain}
                className={cn(
                  "inline-flex items-center gap-1 rounded-[var(--radius-pill)] border px-1.5 py-0.5 text-[11px] font-medium leading-none",
                  domainBadgeClass(itemDomain),
                )}
              >
                <DomainIcon domain={itemDomain} />
                {translate(domainMeta.labelKey, { defaultValue: DOMAIN_DEFAULT_LABELS[itemDomain] })}
              </span>
            )}
            <strong className="break-words text-sm">
              {formatTitle(item.title) || translate("agent:vulnerabilityFindings")}
            </strong>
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
                  <code className="font-mono text-[10px] opacity-90">{browserLiveProof.mode}</code>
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
                {translate("audit:historicalFpBanner", {
                  defaultValue: "Historical FP · Needs re-confirmation",
                })}
              </span>
            )}
          </button>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
            {item.cwe_id && <span>{item.cwe_id}</span>}
            {findingLoc &&
              (onOpenSource && item.file_path ? (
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
              ))}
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
                  <code className="font-mono text-foreground/85">{externalVerification.verifypackId}</code>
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
                      : "text-muted-foreground",
                )}
              >
                {translate(
                  item.ensemble_meta.consensus_level === "unanimous"
                    ? "agent:ensembleConsensusUnanimous"
                    : item.ensemble_meta.consensus_level === "majority"
                      ? "agent:ensembleConsensusMajority"
                      : "agent:ensembleConsensusSingle",
                  { votes: item.ensemble_meta.votes, total: item.ensemble_meta.total_passes },
                )}
              </span>
            )}
          </div>
          {!isSecurityDomain && (
            <>
              {itemDomain === "quality" && (
                <DomainMetricsSummary domain={itemDomain} metrics={item.domain_metrics} />
              )}
              {domainChipValues && (
                <DomainMetadataChips
                  domain={itemDomain}
                  values={domainChipValues}
                  dataAttr={
                    itemDomain === "performance" ? "data-domain-metrics" : "data-domain-metric-chips"
                  }
                />
              )}
            </>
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
            onClick={() => onRevokeSuppression(item.suppression_rule!.id)}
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
          onClick={onToggleOpen}
          className="mt-0.5 shrink-0 rounded p-0.5 text-muted-foreground hover:text-foreground"
        >
          <ChevronDown className={cn("size-4 motion-safe:transition-transform", open && "rotate-180")} />
        </button>
      </div>
      {open && (
        <div
          id={`finding-${item.id}`}
          className="space-y-4 border-t border-border p-4 motion-safe:animate-in motion-safe:fade-in-0"
        >
          {item.historical_review && (
            <HistoricalFpBanner
              review={item.historical_review}
              formatStatus={(value) => statusLabels[value] ?? issueStatusLabel(value)}
            />
          )}
          {item.description && (
            <p className="whitespace-pre-wrap text-sm leading-relaxed">{item.description}</p>
          )}
          {!isSecurityDomain && (
            <DomainMetricsSummary domain={itemDomain} metrics={item.domain_metrics} expanded />
          )}
          {prominentCounterEvidence && item.counter_evidence && (
            <CounterEvidencePills items={item.counter_evidence} onOpenSource={onOpenSource} />
          )}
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
          {!!item.evidence_chain?.length && (
            <EvidenceChainViewer steps={item.evidence_chain} onOpenSource={onOpenSource} />
          )}
          {!legacy && (
            <CriticReviewCard
              finding={item}
              hideCounterEvidence={prominentCounterEvidence}
              onOpenSource={onOpenSource}
            />
          )}
          <VerificationCard
            finding={item}
            legacy={legacy}
            canTriage={canTriage}
            taskId={resolvedTaskId}
            projectId={projectId}
            canVerify={canVerify}
            issueDomain={itemDomain}
            onOpenSource={onOpenSource}
            refresh={refresh}
          />
        </div>
      )}
    </article>
  );
});
