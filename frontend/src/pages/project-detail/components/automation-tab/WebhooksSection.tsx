import { useEffect, useRef, useState, type Dispatch, type SetStateAction } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Check, Copy, Loader2, Trash2, Webhook } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { copyToClipboard } from "@/shared/utils/utils";
import {
  buildWebhookCallbackUrl,
  deleteProjectWebhook,
  updateProjectWebhook,
  type ProjectWebhook,
} from "@/shared/api/automation";
import {
  extractErrorMessage,
  formatAuditDomain,
  formatTimestamp,
  providerLabel,
  statusDotClass,
} from "./helpers";
import { WebhookCreateForm } from "./WebhookCreateForm";

export interface WebhooksSectionProps {
  projectId: string;
  canManage: boolean;
  defaultBranch: string;
  webhooks: ProjectWebhook[];
  loadError: string | null;
  onWebhooksChange: Dispatch<SetStateAction<ProjectWebhook[]>>;
}

export function WebhooksSection({
  projectId,
  canManage,
  defaultBranch,
  webhooks,
  loadError,
  onWebhooksChange,
}: WebhooksSectionProps) {
  const { t: translate } = useTranslation();

  const [actionError, setActionError] = useState<string | null>(null);
  const [copiedWebhookId, setCopiedWebhookId] = useState<string | null>(null);
  const [busyWebhookId, setBusyWebhookId] = useState<string | null>(null);

  const activeProjectIdRef = useRef<string | null>(projectId);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    activeProjectIdRef.current = projectId;
    setActionError(null);
    return () => {
      activeProjectIdRef.current = null;
    };
  }, [projectId]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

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

  async function handleToggleWebhook(webhook: ProjectWebhook) {
    if (!canManage || busyWebhookId) return;
    setBusyWebhookId(webhook.id);
    setActionError(null);
    try {
      const updated = await updateProjectWebhook(projectId, webhook.id, {
        enabled: !webhook.enabled,
      });
      if (activeProjectIdRef.current !== projectId) return;
      onWebhooksChange((prev) => prev.map((item) => (item.id === webhook.id ? updated : item)));
      toast.success(translate("projects:automationWebhookUpdated"));
    } catch (error) {
      if (activeProjectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationWebhookUpdateFailed"));
      setActionError(message);
      toast.error(message);
    } finally {
      if (activeProjectIdRef.current === projectId) setBusyWebhookId(null);
    }
  }

  async function handleDeleteWebhook(webhook: ProjectWebhook) {
    if (!canManage || busyWebhookId) return;
    setBusyWebhookId(webhook.id);
    setActionError(null);
    try {
      await deleteProjectWebhook(projectId, webhook.id);
      if (activeProjectIdRef.current !== projectId) return;
      onWebhooksChange((prev) => prev.filter((item) => item.id !== webhook.id));
      toast.success(translate("projects:automationWebhookDeleted"));
    } catch (error) {
      if (activeProjectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationWebhookDeleteFailed"));
      setActionError(message);
      toast.error(message);
    } finally {
      if (activeProjectIdRef.current === projectId) setBusyWebhookId(null);
    }
  }

  return (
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

      {loadError && (
        <div
          role="alert"
          className="border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 flex items-start gap-2 text-xs text-rose-700 dark:text-rose-300"
        >
          <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
          <span>{loadError}</span>
        </div>
      )}

      {actionError && (
        <div
          role="alert"
          className="border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 flex items-start gap-2 text-xs text-rose-700 dark:text-rose-300"
        >
          <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
          <span>{actionError}</span>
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
                        {formatAuditDomain(webhook.audit_domain, translate)}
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

      <WebhookCreateForm
        projectId={projectId}
        canManage={canManage}
        defaultBranch={defaultBranch}
        onCreated={(created) => onWebhooksChange((prev) => [created, ...prev])}
        onActionError={setActionError}
      />
    </section>
  );
}
