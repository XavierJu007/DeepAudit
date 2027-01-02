import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  CalendarClock,
  Check,
  Copy,
  Download,
  Loader2,
  PackageCheck,
  Play,
  Plus,
  RefreshCw,
  Trash2,
  Webhook,
  Workflow,
} from "lucide-react";
import { toast } from "sonner";

import { uiLocale } from "@/i18n";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import { copyToClipboard } from "@/shared/utils/utils";
import type { AuditDomain } from "@/shared/api/agentTasks";
import { AlertChannelsPanel } from "./AlertChannelsPanel";
import {
  buildWebhookCallbackUrl,
  createProjectSchedule,
  createProjectWebhook,
  deleteProjectSchedule,
  deleteProjectWebhook,
  exportProjectSbom,
  getProjectSchedules,
  getProjectWebhooks,
  runProjectScheduleNow,
  updateProjectSchedule,
  updateProjectWebhook,
  type AutomationAuditProfile,
  type ProjectSchedule,
  type ProjectWebhook,
  type SbomExportResult,
  type WebhookProvider,
} from "@/shared/api/automation";

export interface AutomationTabProps {
  projectId: string;
  canManage?: boolean;
  defaultBranch?: string;
}

const CRON_PRESETS = {
  daily: "0 2 * * *",
  weekly: "0 3 * * 1",
  every6h: "0 */6 * * *",
} as const;

type CronPresetValue = (typeof CRON_PRESETS)[keyof typeof CRON_PRESETS] | "custom";

function extractErrorMessage(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "response" in error) {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  if (error instanceof Error && error.message.trim()) return error.message;
  return fallback;
}

function formatTimestamp(value: string | null | undefined): string {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString(uiLocale(), {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function isValidCronExpression(expr: string): boolean {
  const parts = expr.trim().split(/\s+/).filter(Boolean);
  return parts.length === 5;
}

function statusDotClass(status: string | null | undefined, enabled: boolean): string {
  if (!enabled) return "bg-muted-foreground/45";
  const normalized = String(status || "").toLowerCase();
  if (normalized === "failed" || normalized === "error") return "bg-rose-500";
  if (normalized === "running" || normalized === "queued" || normalized === "pending") {
    return "bg-sky-500";
  }
  if (normalized === "completed" || normalized === "success" || normalized === "ok") {
    return "bg-emerald-500";
  }
  return "bg-emerald-500";
}

function providerLabel(provider: WebhookProvider, translate: (key: string) => string): string {
  return provider === "gitlab"
    ? translate("projects:automationWebhookProviderGitlab")
    : translate("projects:automationWebhookProviderGithub");
}

export function AutomationTab({
  projectId,
  canManage = true,
  defaultBranch = "main",
}: AutomationTabProps) {
  const { t: translate } = useTranslation();

  const [webhooks, setWebhooks] = useState<ProjectWebhook[]>([]);
  const [schedules, setSchedules] = useState<ProjectSchedule[]>([]);
  const [loading, setLoading] = useState(true);
  const [webhooksLoadError, setWebhooksLoadError] = useState<string | null>(null);
  const [schedulesLoadError, setSchedulesLoadError] = useState<string | null>(null);
  const [webhookActionError, setWebhookActionError] = useState<string | null>(null);
  const [scheduleActionError, setScheduleActionError] = useState<string | null>(null);
  const [sbomError, setSbomError] = useState<string | null>(null);

  const [copiedWebhookId, setCopiedWebhookId] = useState<string | null>(null);
  const [savingWebhook, setSavingWebhook] = useState(false);
  const [busyWebhookId, setBusyWebhookId] = useState<string | null>(null);

  const [savingSchedule, setSavingSchedule] = useState(false);
  const [busyScheduleId, setBusyScheduleId] = useState<string | null>(null);
  const [runningScheduleId, setRunningScheduleId] = useState<string | null>(null);

  const [exportingSbom, setExportingSbom] = useState(false);
  const [sbomResult, setSbomResult] = useState<SbomExportResult | null>(null);

  // Create webhook form state — auto_comment_pr is intentionally OFF by default
  const [webhookName, setWebhookName] = useState("");
  const [webhookProvider, setWebhookProvider] = useState<WebhookProvider>("github");
  const [webhookDepth, setWebhookDepth] = useState<AutomationAuditProfile>("standard");
  const [webhookDomain, setWebhookDomain] = useState<AuditDomain>("security");
  const [webhookBranch, setWebhookBranch] = useState("");
  const [webhookSecret, setWebhookSecret] = useState("");
  const [webhookPrToken, setWebhookPrToken] = useState("");
  const [autoCommentPr, setAutoCommentPr] = useState(false);

  // Create schedule form state
  const [scheduleName, setScheduleName] = useState("");
  const [schedulePreset, setSchedulePreset] = useState<CronPresetValue>(CRON_PRESETS.daily);
  const [scheduleCron, setScheduleCron] = useState<string>(CRON_PRESETS.daily);
  const [scheduleBranch, setScheduleBranch] = useState(defaultBranch || "main");
  const [scheduleDepth, setScheduleDepth] = useState<AutomationAuditProfile>("standard");
  const [scheduleDomain, setScheduleDomain] = useState<AuditDomain>("security");

  const requestIdRef = useRef(0);
  const projectIdRef = useRef(projectId);
  projectIdRef.current = projectId;
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    setScheduleBranch(defaultBranch || "main");
  }, [defaultBranch]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const loadAll = useCallback(
    async (signal?: AbortSignal) => {
      const requestId = ++requestIdRef.current;
      setLoading(true);
      setWebhooksLoadError(null);
      setSchedulesLoadError(null);

      const [webhooksRes, schedulesRes] = await Promise.allSettled([
        getProjectWebhooks(projectId, signal),
        getProjectSchedules(projectId, signal),
      ]);

      if (signal?.aborted || requestId !== requestIdRef.current) return;

      if (webhooksRes.status === "fulfilled") {
        setWebhooks(webhooksRes.value);
      } else {
        setWebhooksLoadError(
          extractErrorMessage(webhooksRes.reason, translate("projects:automationWebhooksLoadFailed")),
        );
      }

      if (schedulesRes.status === "fulfilled") {
        setSchedules(schedulesRes.value);
      } else {
        setSchedulesLoadError(
          extractErrorMessage(schedulesRes.reason, translate("projects:automationSchedulesLoadFailed")),
        );
      }

      setLoading(false);
    },
    [projectId, translate],
  );

  useEffect(() => {
    setWebhooks([]);
    setSchedules([]);
    setWebhooksLoadError(null);
    setSchedulesLoadError(null);
    setWebhookActionError(null);
    setScheduleActionError(null);
    setSbomError(null);
    setSbomResult(null);
    const controller = new AbortController();
    void loadAll(controller.signal);
    return () => {
      requestIdRef.current += 1;
      controller.abort();
    };
  }, [loadAll]);

  const depthOptions = [
    { value: "quick", label: translate("projects:automationWebhookDepthQuick") },
    { value: "standard", label: translate("projects:automationWebhookDepthStandard") },
    { value: "deep", label: translate("projects:automationWebhookDepthDeep") },
  ];

  const domainOptions = [
    { value: "security", label: translate("projects:automationDomainSecurity") },
    { value: "quality", label: translate("projects:automationDomainQuality") },
    { value: "performance", label: translate("projects:automationDomainPerformance") },
    { value: "all", label: translate("projects:automationDomainAll") },
  ];

  function formatAuditDomain(domain?: AuditDomain): string {
    switch (domain) {
      case "quality":
        return translate("projects:automationDomainQuality");
      case "performance":
        return translate("projects:automationDomainPerformance");
      case "all":
        return translate("projects:automationDomainAll");
      default:
        return translate("projects:automationDomainSecurity");
    }
  }

  const providerOptions = [
    { value: "github", label: translate("projects:automationWebhookProviderGithub") },
    { value: "gitlab", label: translate("projects:automationWebhookProviderGitlab") },
  ];

  const presetOptions = [
    { value: CRON_PRESETS.daily, label: translate("projects:automationSchedulePresetDaily") },
    { value: CRON_PRESETS.weekly, label: translate("projects:automationSchedulePresetWeekly") },
    { value: CRON_PRESETS.every6h, label: translate("projects:automationSchedulePresetEvery6h") },
    { value: "custom", label: translate("projects:automationSchedulePresetCustom") },
  ];

  async function handleCopyCallback(webhook: ProjectWebhook) {
    const url = buildWebhookCallbackUrl(webhook.callback_path);
    try {
      await copyToClipboard(url);
      setCopiedWebhookId(webhook.id);
      toast.success(translate("projects:automationWebhookCopied"));
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => {
        setCopiedWebhookId((current) => (current === webhook.id ? null : current));
      }, 2000);
    } catch (error) {
      toast.error(extractErrorMessage(error, translate("projects:automationWebhookCopyFailed")));
    }
  }

  async function handleCreateWebhook(event: FormEvent) {
    event.preventDefault();
    if (!canManage || savingWebhook) return;
    const trimmedName = webhookName.trim();
    const trimmedSecret = webhookSecret.trim();
    if (!trimmedName || !trimmedSecret) {
      setWebhookActionError(translate("projects:automationWebhookValidationError"));
      return;
    }

    setSavingWebhook(true);
    setWebhookActionError(null);
    const trimmedToken = webhookPrToken.trim();
    const trimmedBranch = webhookBranch.trim();

    try {
      const created = await createProjectWebhook(projectId, {
        provider: webhookProvider,
        name: trimmedName,
        secret: trimmedSecret,
        ...(trimmedToken ? { pr_token: trimmedToken } : {}),
        auto_comment_pr: autoCommentPr,
        enabled: true,
        audit_profile: webhookDepth,
        ...(webhookDomain !== "security" ? { audit_domain: webhookDomain } : {}),
        ...(trimmedBranch ? { target_branch: trimmedBranch } : {}),
      });
      if (projectIdRef.current !== projectId) return;
      setWebhooks((prev) => [created, ...prev]);
      setWebhookName("");
      setWebhookProvider("github");
      setWebhookDepth("standard");
      setWebhookDomain("security");
      setWebhookBranch("");
      setWebhookSecret("");
      setWebhookPrToken("");
      setAutoCommentPr(false);
      toast.success(translate("projects:automationWebhookCreated"));
    } catch (error) {
      if (projectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationWebhookCreateFailed"));
      setWebhookActionError(message);
      toast.error(message);
    } finally {
      if (projectIdRef.current === projectId) setSavingWebhook(false);
    }
  }

  async function handleToggleWebhook(webhook: ProjectWebhook) {
    if (!canManage || busyWebhookId) return;
    setBusyWebhookId(webhook.id);
    setWebhookActionError(null);
    try {
      const updated = await updateProjectWebhook(projectId, webhook.id, {
        enabled: !webhook.enabled,
      });
      if (projectIdRef.current !== projectId) return;
      setWebhooks((prev) => prev.map((item) => (item.id === webhook.id ? updated : item)));
      toast.success(translate("projects:automationWebhookUpdated"));
    } catch (error) {
      if (projectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationWebhookUpdateFailed"));
      setWebhookActionError(message);
      toast.error(message);
    } finally {
      if (projectIdRef.current === projectId) setBusyWebhookId(null);
    }
  }

  async function handleDeleteWebhook(webhook: ProjectWebhook) {
    if (!canManage || busyWebhookId) return;
    setBusyWebhookId(webhook.id);
    setWebhookActionError(null);
    try {
      await deleteProjectWebhook(projectId, webhook.id);
      if (projectIdRef.current !== projectId) return;
      setWebhooks((prev) => prev.filter((item) => item.id !== webhook.id));
      toast.success(translate("projects:automationWebhookDeleted"));
    } catch (error) {
      if (projectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationWebhookDeleteFailed"));
      setWebhookActionError(message);
      toast.error(message);
    } finally {
      if (projectIdRef.current === projectId) setBusyWebhookId(null);
    }
  }

  function handlePresetChange(nextValue: string) {
    if (nextValue === "custom") {
      setSchedulePreset("custom");
      return;
    }
    setSchedulePreset(nextValue as CronPresetValue);
    setScheduleCron(nextValue);
  }

  function handleCronInputChange(nextValue: string) {
    setScheduleCron(nextValue);
    const trimmed = nextValue.trim();
    if (
      trimmed === CRON_PRESETS.daily ||
      trimmed === CRON_PRESETS.weekly ||
      trimmed === CRON_PRESETS.every6h
    ) {
      setSchedulePreset(trimmed);
    } else {
      setSchedulePreset("custom");
    }
  }

  async function handleCreateSchedule(event: FormEvent) {
    event.preventDefault();
    if (!canManage || savingSchedule) return;
    const trimmedName = scheduleName.trim();
    const trimmedCron = scheduleCron.trim();
    if (!trimmedName || !isValidCronExpression(trimmedCron)) {
      setScheduleActionError(translate("projects:automationScheduleValidationError"));
      return;
    }

    setSavingSchedule(true);
    setScheduleActionError(null);
    const trimmedBranch = scheduleBranch.trim();

    try {
      const created = await createProjectSchedule(projectId, {
        name: trimmedName,
        cron_expr: trimmedCron,
        ...(trimmedBranch ? { branch: trimmedBranch } : {}),
        audit_profile: scheduleDepth,
        ...(scheduleDomain !== "security" ? { audit_domain: scheduleDomain } : {}),
        enabled: true,
      });
      if (projectIdRef.current !== projectId) return;
      setSchedules((prev) => [created, ...prev]);
      setScheduleName("");
      setSchedulePreset(CRON_PRESETS.daily);
      setScheduleCron(CRON_PRESETS.daily);
      setScheduleBranch(defaultBranch || "main");
      setScheduleDepth("standard");
      setScheduleDomain("security");
      toast.success(translate("projects:automationScheduleCreated"));
    } catch (error) {
      if (projectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationScheduleCreateFailed"));
      setScheduleActionError(message);
      toast.error(message);
    } finally {
      if (projectIdRef.current === projectId) setSavingSchedule(false);
    }
  }

  async function handleToggleSchedule(schedule: ProjectSchedule) {
    if (!canManage || busyScheduleId || runningScheduleId) return;
    setBusyScheduleId(schedule.id);
    setScheduleActionError(null);
    try {
      const updated = await updateProjectSchedule(projectId, schedule.id, {
        enabled: !schedule.enabled,
      });
      if (projectIdRef.current !== projectId) return;
      setSchedules((prev) => prev.map((item) => (item.id === schedule.id ? updated : item)));
      toast.success(translate("projects:automationScheduleUpdated"));
    } catch (error) {
      if (projectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationScheduleUpdateFailed"));
      setScheduleActionError(message);
      toast.error(message);
    } finally {
      if (projectIdRef.current === projectId) setBusyScheduleId(null);
    }
  }

  async function handleRunScheduleNow(schedule: ProjectSchedule) {
    if (!canManage || busyScheduleId || runningScheduleId) return;
    setRunningScheduleId(schedule.id);
    setScheduleActionError(null);
    try {
      await runProjectScheduleNow(projectId, schedule.id);
      if (projectIdRef.current !== projectId) return;
      toast.success(translate("projects:automationScheduleTriggered"));
      try {
        const refreshed = await getProjectSchedules(projectId);
        if (projectIdRef.current === projectId) setSchedules(refreshed);
      } catch {
        // Trigger succeeded; keep existing list if refresh fails transiently.
      }
    } catch (error) {
      if (projectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationScheduleRunFailed"));
      setScheduleActionError(message);
      toast.error(message);
    } finally {
      if (projectIdRef.current === projectId) setRunningScheduleId(null);
    }
  }

  async function handleDeleteSchedule(schedule: ProjectSchedule) {
    if (!canManage || busyScheduleId || runningScheduleId) return;
    setBusyScheduleId(schedule.id);
    setScheduleActionError(null);
    try {
      await deleteProjectSchedule(projectId, schedule.id);
      if (projectIdRef.current !== projectId) return;
      setSchedules((prev) => prev.filter((item) => item.id !== schedule.id));
      toast.success(translate("projects:automationScheduleDeleted"));
    } catch (error) {
      if (projectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationScheduleDeleteFailed"));
      setScheduleActionError(message);
      toast.error(message);
    } finally {
      if (projectIdRef.current === projectId) setBusyScheduleId(null);
    }
  }

  async function handleExportSbom() {
    if (exportingSbom) return;
    setExportingSbom(true);
    setSbomError(null);
    try {
      const result = await exportProjectSbom(projectId);
      setSbomResult(result);
      toast.success(translate("projects:automationSbomExported", { filename: result.filename }));
    } catch (error) {
      const message = extractErrorMessage(error, translate("projects:automationSbomExportFailed"));
      setSbomError(message);
      toast.error(message);
    } finally {
      setExportingSbom(false);
    }
  }

  const initialBothFailed =
    !loading &&
    webhooks.length === 0 &&
    schedules.length === 0 &&
    Boolean(webhooksLoadError) &&
    Boolean(schedulesLoadError);

  if (loading && webhooks.length === 0 && schedules.length === 0) {
    return (
      <div
        className="flex items-center justify-center py-12"
        role="status"
        aria-label={translate("common:loading")}
      >
        <div className="loading-spinner" />
      </div>
    );
  }

  if (initialBothFailed) {
    return (
      <div className="space-y-4">
        <div
          role="alert"
          className="border-l-2 border-rose-500/60 bg-rose-500/5 px-4 py-3 flex items-start gap-3"
        >
          <AlertTriangle className="h-4 w-4 text-rose-700 dark:text-rose-400 mt-0.5 shrink-0" />
          <div className="space-y-1 text-sm text-rose-700 dark:text-rose-300/90">
            <p>{webhooksLoadError}</p>
            {schedulesLoadError !== webhooksLoadError && <p>{schedulesLoadError}</p>}
          </div>
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void loadAll()}
          className="cyber-btn-ghost h-8"
        >
          <RefreshCw className="h-3.5 w-3.5 mr-2" />
          {translate("common:retry")}
        </Button>
      </div>
    );
  }

  return (
    <div className="divide-y divide-border/60">
      {/* Page Header */}
      <section className="pb-4 flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1 min-w-0">
          <div className="flex items-center gap-2">
            <Workflow className="w-4 h-4 text-primary shrink-0" />
            <h3 className="text-sm font-semibold tracking-tight text-foreground">
              {translate("projects:automationTitle")}
            </h3>
          </div>
          <p className="text-xs text-muted-foreground">{translate("projects:automationSubtitle")}</p>
          {!canManage && (
            <p className="text-xs text-muted-foreground border-l-2 border-border pl-2 mt-1">
              {translate("projects:automationReadOnlyNotice")}
            </p>
          )}
        </div>
        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => void loadAll()}
          disabled={loading}
          className="cyber-btn-ghost h-8 shrink-0"
        >
          <RefreshCw className={`h-3.5 w-3.5 mr-2 ${loading ? "animate-spin" : ""}`} />
          {translate("common:refresh")}
        </Button>
      </section>

      {/* Section 1: PR Webhooks */}
      <section className="py-6 space-y-5" aria-labelledby="automation-webhooks-heading">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Webhook className="w-4 h-4 text-primary shrink-0" />
            <h4
              id="automation-webhooks-heading"
              className="text-sm font-semibold tracking-tight text-foreground"
            >
              {translate("projects:automationWebhooksTitle")}
            </h4>
            <span className="font-mono text-xs text-muted-foreground tabular-nums">
              {webhooks.length}
            </span>
          </div>
          <p className="text-xs text-muted-foreground">
            {translate("projects:automationWebhooksSubtitle")}
          </p>
        </div>

        {webhooksLoadError && (
          <div
            role="alert"
            className="border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 flex items-start gap-2 text-xs text-rose-700 dark:text-rose-300"
          >
            <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
            <span>{webhooksLoadError}</span>
          </div>
        )}

        {webhookActionError && (
          <div
            role="alert"
            className="border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 flex items-start gap-2 text-xs text-rose-700 dark:text-rose-300"
          >
            <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
            <span>{webhookActionError}</span>
          </div>
        )}

        {webhooks.length === 0 ? (
          <p className="py-2 text-xs text-muted-foreground font-mono">
            {translate("projects:automationWebhooksEmpty")}
          </p>
        ) : (
          <ul className="divide-y divide-border/50 border-t border-b border-border/50">
            {webhooks.map((webhook) => {
              const callbackUrl = buildWebhookCallbackUrl(webhook.callback_path);
              const isBusy = busyWebhookId === webhook.id;
              const isCopied = copiedWebhookId === webhook.id;
              return (
                <li
                  key={webhook.id}
                  className="py-4 flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between"
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                      <span className="inline-flex items-center gap-1.5">
                        <span
                          aria-hidden="true"
                          className={`h-2 w-2 shrink-0 rounded-full ${statusDotClass(
                            webhook.last_status,
                            webhook.enabled,
                          )}`}
                        />
                        <span className="text-sm font-medium text-foreground">{webhook.name}</span>
                      </span>
                      <span className="font-mono text-xs text-muted-foreground">
                        {providerLabel(webhook.provider, translate)}
                      </span>
                      <span className="font-mono text-xs text-muted-foreground">
                        {webhook.audit_profile}
                      </span>
                      {webhook.audit_domain && webhook.audit_domain !== "security" && (
                        <span className="font-mono text-xs text-primary">
                          {formatAuditDomain(webhook.audit_domain)}
                        </span>
                      )}
                      {webhook.target_branch && (
                        <span className="font-mono text-xs text-muted-foreground">
                          {webhook.target_branch}
                        </span>
                      )}
                      <span className="text-xs text-muted-foreground">
                        {webhook.enabled
                          ? translate("projects:automationStatusEnabled")
                          : translate("projects:automationStatusDisabled")}
                      </span>
                      {webhook.auto_comment_pr && (
                        <span className="inline-flex items-center gap-1 text-xs text-amber-700 dark:text-amber-400">
                          <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-amber-500" />
                          {translate("projects:automationWebhookAutoCommentEnabled")}
                        </span>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="text-muted-foreground">
                        {translate("projects:automationWebhookCallbackLabel")}:
                      </span>
                      <code className="font-mono text-[11px] text-foreground/90 break-all">
                        {callbackUrl}
                      </code>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        aria-label={translate("projects:automationWebhookCopyCallback", {
                          name: webhook.name,
                        })}
                        onClick={() => void handleCopyCallback(webhook)}
                        className="h-6 px-1.5 text-xs text-muted-foreground hover:text-foreground"
                      >
                        {isCopied ? (
                          <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <Copy className="h-3.5 w-3.5" />
                        )}
                      </Button>
                    </div>

                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground font-mono">
                      <span>
                        {webhook.last_triggered_at
                          ? translate("projects:automationWebhookLastTriggered", {
                              time: formatTimestamp(webhook.last_triggered_at),
                            })
                          : translate("projects:automationWebhookNeverTriggered")}
                      </span>
                      {webhook.last_status && <span>{webhook.last_status}</span>}
                      {webhook.last_task_id && (
                        <span>
                          {translate("projects:automationLastTask", { id: webhook.last_task_id })}
                        </span>
                      )}
                      {webhook.has_secret && (
                        <span>{translate("projects:automationWebhookSecretConfigured")}</span>
                      )}
                      {webhook.has_pr_token && (
                        <span>{translate("projects:automationWebhookTokenConfigured")}</span>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={!canManage || isBusy}
                      aria-label={
                        webhook.enabled
                          ? translate("projects:automationWebhookDisableNamed", {
                              name: webhook.name,
                            })
                          : translate("projects:automationWebhookEnableNamed", {
                              name: webhook.name,
                            })
                      }
                      onClick={() => void handleToggleWebhook(webhook)}
                      className="cyber-btn-ghost h-7 px-2.5 text-xs"
                    >
                      {isBusy ? (
                        <Loader2 className="h-3.5 w-3.5 motion-safe:animate-spin" />
                      ) : webhook.enabled ? (
                        translate("projects:automationActionDisable")
                      ) : (
                        translate("projects:automationActionEnable")
                      )}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      disabled={!canManage || isBusy}
                      aria-label={translate("projects:automationWebhookDeleteNamed", {
                        name: webhook.name,
                      })}
                      onClick={() => void handleDeleteWebhook(webhook)}
                      className="h-7 px-2 text-xs text-muted-foreground hover:text-destructive"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}

        <form onSubmit={(e) => void handleCreateWebhook(e)} className="space-y-4 pt-2">
          <h5 className="font-mono text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            {translate("projects:automationWebhookAddTitle")}
          </h5>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
            <div className="space-y-1">
              <Label htmlFor="webhook-name" className="text-xs text-muted-foreground">
                {translate("projects:automationWebhookNameLabel")}
              </Label>
              <Input
                id="webhook-name"
                value={webhookName}
                onChange={(e) => setWebhookName(e.target.value)}
                placeholder={translate("projects:automationWebhookNamePlaceholder")}
                disabled={!canManage || savingWebhook}
                className="cyber-input h-8 font-mono text-xs"
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="webhook-provider" className="text-xs text-muted-foreground">
                {translate("projects:automationWebhookProviderLabel")}
              </Label>
              <ThemedSelect
                id="webhook-provider"
                ariaLabel={translate("projects:automationWebhookProviderLabel")}
                value={webhookProvider}
                onValueChange={(value) => setWebhookProvider(value as WebhookProvider)}
                disabled={!canManage || savingWebhook}
                triggerClassName="h-8 w-full px-2.5 text-xs font-mono"
                options={providerOptions}
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="webhook-depth" className="text-xs text-muted-foreground">
                {translate("projects:automationWebhookDepthLabel")}
              </Label>
              <ThemedSelect
                id="webhook-depth"
                ariaLabel={translate("projects:automationWebhookDepthLabel")}
                value={webhookDepth}
                onValueChange={(value) => setWebhookDepth(value as AutomationAuditProfile)}
                disabled={!canManage || savingWebhook}
                triggerClassName="h-8 w-full px-2.5 text-xs font-mono"
                options={depthOptions}
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="webhook-domain" className="text-xs text-muted-foreground">
                {translate("projects:automationDomainLabel")}
              </Label>
              <ThemedSelect
                id="webhook-domain"
                ariaLabel={translate("projects:automationDomainLabel")}
                value={webhookDomain}
                onValueChange={(value) => setWebhookDomain(value as AuditDomain)}
                disabled={!canManage || savingWebhook}
                triggerClassName="h-8 w-full px-2.5 text-xs font-mono"
                options={domainOptions}
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="webhook-branch" className="text-xs text-muted-foreground">
                {translate("projects:automationWebhookBranchLabel")}
              </Label>
              <Input
                id="webhook-branch"
                value={webhookBranch}
                onChange={(e) => setWebhookBranch(e.target.value)}
                placeholder={defaultBranch || translate("projects:automationWebhookBranchPlaceholder")}
                disabled={!canManage || savingWebhook}
                className="cyber-input h-8 font-mono text-xs"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label htmlFor="webhook-secret" className="text-xs text-muted-foreground">
                {translate("projects:automationWebhookSecretLabel")}
              </Label>
              <Input
                id="webhook-secret"
                type="password"
                autoComplete="new-password"
                value={webhookSecret}
                onChange={(e) => setWebhookSecret(e.target.value)}
                placeholder={translate("projects:automationWebhookSecretPlaceholder")}
                disabled={!canManage || savingWebhook}
                className="cyber-input h-8 font-mono text-xs"
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="webhook-pr-token" className="text-xs text-muted-foreground">
                {translate("projects:automationWebhookPrTokenLabel")}
              </Label>
              <Input
                id="webhook-pr-token"
                type="password"
                autoComplete="new-password"
                value={webhookPrToken}
                onChange={(e) => setWebhookPrToken(e.target.value)}
                placeholder={translate("projects:automationWebhookPrTokenPlaceholder")}
                disabled={!canManage || savingWebhook}
                className="cyber-input h-8 font-mono text-xs"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-foreground">
              <ChoiceIndicator
                id="webhook-auto-comment"
                type="checkbox"
                checked={autoCommentPr}
                onChange={(e) => setAutoCommentPr(e.target.checked)}
                disabled={!canManage || savingWebhook}
              />
              <span>{translate("projects:automationWebhookAutoCommentLabel")}</span>
            </label>
            <p className="border-l-2 border-amber-500/60 pl-2 text-[11px] text-muted-foreground">
              {translate("projects:automationWebhookAutoCommentWarning")}
            </p>
          </div>

          <div className="flex justify-end">
            <Button
              type="submit"
              size="sm"
              variant="outline"
              disabled={!canManage || savingWebhook}
              className="cyber-btn-ghost h-8 gap-1.5 text-xs"
            >
              {savingWebhook ? (
                <Loader2 className="h-3.5 w-3.5 motion-safe:animate-spin" />
              ) : (
                <Plus className="h-3.5 w-3.5" />
              )}
              {translate("projects:automationWebhookAddSubmit")}
            </Button>
          </div>
        </form>
      </section>

      {/* Section 2: Scheduled Audits */}
      <section className="py-6 space-y-5" aria-labelledby="automation-schedules-heading">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <CalendarClock className="w-4 h-4 text-primary shrink-0" />
            <h4
              id="automation-schedules-heading"
              className="text-sm font-semibold tracking-tight text-foreground"
            >
              {translate("projects:automationSchedulesTitle")}
            </h4>
            <span className="font-mono text-xs text-muted-foreground tabular-nums">
              {schedules.length}
            </span>
          </div>
          <p className="text-xs text-muted-foreground">
            {translate("projects:automationSchedulesSubtitle")}
          </p>
        </div>

        {schedulesLoadError && (
          <div
            role="alert"
            className="border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 flex items-start gap-2 text-xs text-rose-700 dark:text-rose-300"
          >
            <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
            <span>{schedulesLoadError}</span>
          </div>
        )}

        {scheduleActionError && (
          <div
            role="alert"
            className="border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 flex items-start gap-2 text-xs text-rose-700 dark:text-rose-300"
          >
            <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
            <span>{scheduleActionError}</span>
          </div>
        )}

        {schedules.length === 0 ? (
          <p className="py-2 text-xs text-muted-foreground font-mono">
            {translate("projects:automationSchedulesEmpty")}
          </p>
        ) : (
          <ul className="divide-y divide-border/50 border-t border-b border-border/50">
            {schedules.map((schedule) => {
              const isBusy = busyScheduleId === schedule.id;
              const isRunning = runningScheduleId === schedule.id;
              return (
                <li
                  key={schedule.id}
                  className="py-4 flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between"
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                      <span className="inline-flex items-center gap-1.5">
                        <span
                          aria-hidden="true"
                          className={`h-2 w-2 shrink-0 rounded-full ${statusDotClass(
                            schedule.last_status,
                            schedule.enabled,
                          )}`}
                        />
                        <span className="text-sm font-medium text-foreground">{schedule.name}</span>
                      </span>
                      <code className="font-mono text-xs text-foreground/90">
                        {schedule.cron_expr}
                      </code>
                      <span className="font-mono text-xs text-muted-foreground">
                        {schedule.branch || defaultBranch || "main"}
                      </span>
                      <span className="font-mono text-xs text-muted-foreground">
                        {schedule.audit_profile}
                      </span>
                      {schedule.audit_domain && schedule.audit_domain !== "security" && (
                        <span className="font-mono text-xs text-primary">
                          {formatAuditDomain(schedule.audit_domain)}
                        </span>
                      )}
                      <span className="text-xs text-muted-foreground">
                        {schedule.enabled
                          ? translate("projects:automationStatusEnabled")
                          : translate("projects:automationStatusDisabled")}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] font-mono text-muted-foreground tabular-nums">
                      <span>
                        {schedule.next_run_at
                          ? translate("projects:automationScheduleNextRun", {
                              time: formatTimestamp(schedule.next_run_at),
                            })
                          : translate("projects:automationScheduleUnscheduled")}
                      </span>
                      <span>
                        {schedule.last_run_at
                          ? translate("projects:automationScheduleLastRun", {
                              time: formatTimestamp(schedule.last_run_at),
                            })
                          : translate("projects:automationScheduleNeverRun")}
                      </span>
                      {schedule.last_status && <span>{schedule.last_status}</span>}
                      {schedule.last_task_id && (
                        <span>
                          {translate("projects:automationLastTask", { id: schedule.last_task_id })}
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2 shrink-0">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={!canManage || isBusy || isRunning}
                      aria-label={translate("projects:automationScheduleRunNowNamed", {
                        name: schedule.name,
                      })}
                      onClick={() => void handleRunScheduleNow(schedule)}
                      className="cyber-btn-ghost h-7 px-2.5 text-xs gap-1"
                    >
                      {isRunning ? (
                        <Loader2 className="h-3 w-3 motion-safe:animate-spin" />
                      ) : (
                        <Play className="h-3 w-3" />
                      )}
                      {translate("projects:automationScheduleRunNow")}
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={!canManage || isBusy || isRunning}
                      aria-label={
                        schedule.enabled
                          ? translate("projects:automationScheduleDisableNamed", {
                              name: schedule.name,
                            })
                          : translate("projects:automationScheduleEnableNamed", {
                              name: schedule.name,
                            })
                      }
                      onClick={() => void handleToggleSchedule(schedule)}
                      className="cyber-btn-ghost h-7 px-2.5 text-xs"
                    >
                      {isBusy ? (
                        <Loader2 className="h-3.5 w-3.5 motion-safe:animate-spin" />
                      ) : schedule.enabled ? (
                        translate("projects:automationActionDisable")
                      ) : (
                        translate("projects:automationActionEnable")
                      )}
                    </Button>
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      disabled={!canManage || isBusy || isRunning}
                      aria-label={translate("projects:automationScheduleDeleteNamed", {
                        name: schedule.name,
                      })}
                      onClick={() => void handleDeleteSchedule(schedule)}
                      className="h-7 px-2 text-xs text-muted-foreground hover:text-destructive"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}

        <form onSubmit={(e) => void handleCreateSchedule(e)} className="space-y-4 pt-2">
          <h5 className="font-mono text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            {translate("projects:automationScheduleAddTitle")}
          </h5>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <div className="space-y-1">
              <Label htmlFor="schedule-name" className="text-xs text-muted-foreground">
                {translate("projects:automationScheduleNameLabel")}
              </Label>
              <Input
                id="schedule-name"
                value={scheduleName}
                onChange={(e) => setScheduleName(e.target.value)}
                placeholder={translate("projects:automationScheduleNamePlaceholder")}
                disabled={!canManage || savingSchedule}
                className="cyber-input h-8 font-mono text-xs"
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="schedule-preset" className="text-xs text-muted-foreground">
                {translate("projects:automationSchedulePresetLabel")}
              </Label>
              <ThemedSelect
                id="schedule-preset"
                ariaLabel={translate("projects:automationSchedulePresetLabel")}
                value={schedulePreset}
                onValueChange={handlePresetChange}
                disabled={!canManage || savingSchedule}
                triggerClassName="h-8 w-full px-2.5 text-xs font-mono"
                options={presetOptions}
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="schedule-cron" className="text-xs text-muted-foreground">
                {translate("projects:automationScheduleCronLabel")}
              </Label>
              <Input
                id="schedule-cron"
                value={scheduleCron}
                onChange={(e) => handleCronInputChange(e.target.value)}
                placeholder={translate("projects:automationScheduleCronPlaceholder")}
                disabled={!canManage || savingSchedule}
                className="cyber-input h-8 font-mono text-xs"
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="schedule-branch" className="text-xs text-muted-foreground">
                {translate("projects:automationScheduleBranchLabel")}
              </Label>
              <Input
                id="schedule-branch"
                value={scheduleBranch}
                onChange={(e) => setScheduleBranch(e.target.value)}
                placeholder={translate("projects:automationScheduleBranchPlaceholder")}
                disabled={!canManage || savingSchedule}
                className="cyber-input h-8 font-mono text-xs"
              />
            </div>

            <div className="space-y-1">
              <Label htmlFor="schedule-depth" className="text-xs text-muted-foreground">
                {translate("projects:automationScheduleDepthLabel")}
              </Label>
              <ThemedSelect
                id="schedule-depth"
                ariaLabel={translate("projects:automationScheduleDepthLabel")}
                value={scheduleDepth}
                onValueChange={(value) => setScheduleDepth(value as AutomationAuditProfile)}
                disabled={!canManage || savingSchedule}
                triggerClassName="h-8 w-full px-2.5 text-xs font-mono"
                options={depthOptions}
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="schedule-domain" className="text-xs text-muted-foreground">
                {translate("projects:automationDomainLabel")}
              </Label>
              <ThemedSelect
                id="schedule-domain"
                ariaLabel={translate("projects:automationDomainLabel")}
                value={scheduleDomain}
                onValueChange={(value) => setScheduleDomain(value as AuditDomain)}
                disabled={!canManage || savingSchedule}
                triggerClassName="h-8 w-full px-2.5 text-xs font-mono"
                options={domainOptions}
              />
            </div>
          </div>

          <div className="flex justify-end">
            <Button
              type="submit"
              size="sm"
              variant="outline"
              disabled={!canManage || savingSchedule}
              className="cyber-btn-ghost h-8 gap-1.5 text-xs"
            >
              {savingSchedule ? (
                <Loader2 className="h-3.5 w-3.5 motion-safe:animate-spin" />
              ) : (
                <Plus className="h-3.5 w-3.5" />
              )}
              {translate("projects:automationScheduleAddSubmit")}
            </Button>
          </div>
        </form>
      </section>

      {/* Section 3: Supply Chain SBOM (CycloneDX 1.5) */}
      <section className="py-6 space-y-3" aria-labelledby="automation-sbom-heading">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1 min-w-0">
            <div className="flex items-center gap-2">
              <PackageCheck className="w-4 h-4 text-primary shrink-0" />
              <h4
                id="automation-sbom-heading"
                className="text-sm font-semibold tracking-tight text-foreground"
              >
                {translate("projects:automationSbomTitle")}
              </h4>
            </div>
            <p className="text-xs text-muted-foreground">
              {translate("projects:automationSbomSubtitle")}
            </p>
          </div>

          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={exportingSbom}
            onClick={() => void handleExportSbom()}
            className="cyber-btn-ghost h-8 gap-1.5 text-xs shrink-0"
          >
            {exportingSbom ? (
              <Loader2 className="h-3.5 w-3.5 motion-safe:animate-spin" />
            ) : (
              <Download className="h-3.5 w-3.5" />
            )}
            {translate("projects:automationSbomExport")}
          </Button>
        </div>

        {sbomError && (
          <div
            role="alert"
            className="border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 flex items-start gap-2 text-xs text-rose-700 dark:text-rose-300"
          >
            <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
            <span>{sbomError}</span>
          </div>
        )}

        {sbomResult && (
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-border/50 pt-3 text-xs font-mono tabular-nums">
            <span className="text-muted-foreground">
              {translate("projects:automationSbomLastExport", { filename: sbomResult.filename })}
            </span>
            <span className="text-foreground">
              {translate("projects:automationSbomComponents")}:{" "}
              <strong className="font-semibold">
                {sbomResult.componentsCount !== null ? sbomResult.componentsCount : "—"}
              </strong>
            </span>
            <span
              className={
                sbomResult.vulnerabilitiesCount !== null && sbomResult.vulnerabilitiesCount > 0
                  ? "text-amber-700 dark:text-amber-400"
                  : "text-foreground"
              }
            >
              {translate("projects:automationSbomVulnerabilities")}:{" "}
              <strong className="font-semibold">
                {sbomResult.vulnerabilitiesCount !== null ? sbomResult.vulnerabilitiesCount : "—"}
              </strong>
            </span>
          </div>
        )}
      </section>

      {/* Section 4: Outbound Alert Channels */}
      <AlertChannelsPanel projectId={projectId} canManage={canManage} />
    </div>
  );
}
