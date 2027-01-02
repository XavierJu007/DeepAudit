import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Ban, Check, FileCode2, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { FindingReviewTimeline } from "@/components/audit/FindingReviewTimeline";
import { FixDiffBlock } from "@/components/audit/FixDiffBlock";
import { issueStatusLabel } from "@/components/audit/IssueStatusMenu";
import { Button } from "@/components/ui/button";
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
import {
  distillFindingRule,
  getAgentFindingReviews,
  updateAgentFinding,
  type AgentFinding,
  type DistillRuleResponse,
  type IssueDomain,
} from "@/shared/api/agentTasks";
import type { SuppressionStatus } from "@/shared/api/governance";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import type { ReviewSubmitOptions } from "@/shared/api/researchWorkbench";
import { cn } from "@/shared/utils/utils";
import { statusLabels, tierLabel } from "../../workbench";
import { isStaticVerificationTemplate, VerificationPacketCard } from "../VerificationPacketCard";
import { Tag } from "../WorkbenchUI";
import {
  agentReviewStatuses,
  CONFIRMED_REASON_SET,
  CONFIRMED_TRIAGE_REASONS,
  extractErrorDetail,
  FP_TRIAGE_REASONS,
  triageActions,
} from "./helpers";

export interface VerificationCardProps {
  finding: AgentFinding;
  legacy: boolean;
  canTriage: boolean;
  taskId?: string;
  projectId?: string;
  canVerify?: boolean;
  issueDomain?: IssueDomain;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  refresh: () => void;
}

export function VerificationCard({
  finding,
  legacy,
  canTriage,
  taskId,
  projectId,
  canVerify,
  issueDomain = "security",
  onOpenSource,
  refresh,
}: VerificationCardProps) {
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
      const message =
        err instanceof Error && err.message.trim()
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

  return (
    <section className="space-y-3 rounded-lg border border-border bg-surface-sunken p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-sm font-semibold">
          <FileCode2 size={16} />
          {translate("agent:verificationAndRemediation")}
        </h3>
        {isSecurityDomain ? (
          <Tag>{tierLabel(finding.verification_tier, legacy)}</Tag>
        ) : (
          <span className="text-xs text-muted-foreground">
            {translate("agent:findingsStaticAnalysisOnly")}
          </span>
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
        pocScript={
          !isSecurityDomain || isStaticVerificationTemplate(finding)
            ? undefined
            : (finding.poc_script ?? finding.poc_code)
        }
        defaultExpanded
      />
      <div className="space-y-2.5 border-t border-border pt-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="mr-auto text-xs text-muted-foreground">
            {translate("agent:manualTriage")}{" "}
            <strong className="font-medium text-foreground">{formatStatus(finding.status)}</strong>
          </span>
          {!legacy &&
            canTriage &&
            triageActions.map(({ status, label }) => (
              <Button
                key={status}
                size="sm"
                variant="outline"
                className="h-7 px-2 text-xs"
                disabled={saving || finding.status === status}
                onClick={() => void triage(status)}
              >
                {finding.status === status && <Check size={12} />}
                {translate(label)}
              </Button>
            ))}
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
              <DialogDescription className="text-xs">
                {translate("agent:baselineSuppressDesc")}
              </DialogDescription>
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
                {suppressSaving
                  ? translate("agent:baselineSuppressSaving")
                  : translate("agent:baselineSuppressSubmit")}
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
      {error && (
        <p role="alert" className="text-sm text-destructive">
          {translate("common:updateFailed")} {error}
        </p>
      )}
    </section>
  );
}
