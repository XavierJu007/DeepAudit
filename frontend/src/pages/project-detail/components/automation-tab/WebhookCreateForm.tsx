import { useEffect, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Loader2, Plus } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import type { AuditDomain } from "@/shared/api/agentTasks";
import {
  createProjectWebhook,
  type AutomationAuditProfile,
  type ProjectWebhook,
  type WebhookProvider,
} from "@/shared/api/automation";
import {
  buildDepthOptions,
  buildDomainOptions,
  buildProviderOptions,
  extractErrorMessage,
} from "./helpers";

export interface WebhookCreateFormProps {
  projectId: string;
  canManage: boolean;
  defaultBranch: string;
  onCreated: (webhook: ProjectWebhook) => void;
  onActionError: (error: string | null) => void;
}

export function WebhookCreateForm({
  projectId,
  canManage,
  defaultBranch,
  onCreated,
  onActionError,
}: WebhookCreateFormProps) {
  const { t: translate } = useTranslation();

  const [savingWebhook, setSavingWebhook] = useState(false);

  // Create webhook form state — auto_comment_pr is intentionally OFF by default
  const [webhookName, setWebhookName] = useState("");
  const [webhookProvider, setWebhookProvider] = useState<WebhookProvider>("github");
  const [webhookDepth, setWebhookDepth] = useState<AutomationAuditProfile>("standard");
  const [webhookDomain, setWebhookDomain] = useState<AuditDomain>("security");
  const [webhookBranch, setWebhookBranch] = useState("");
  const [webhookSecret, setWebhookSecret] = useState("");
  const [webhookPrToken, setWebhookPrToken] = useState("");
  const [autoCommentPr, setAutoCommentPr] = useState(false);

  const activeProjectIdRef = useRef<string | null>(projectId);

  useEffect(() => {
    activeProjectIdRef.current = projectId;
    return () => {
      activeProjectIdRef.current = null;
    };
  }, [projectId]);

  const depthOptions = buildDepthOptions(translate);
  const domainOptions = buildDomainOptions(translate);
  const providerOptions = buildProviderOptions(translate);

  async function handleCreateWebhook(event: FormEvent) {
    event.preventDefault();
    if (!canManage || savingWebhook) return;
    const trimmedName = webhookName.trim();
    const trimmedSecret = webhookSecret.trim();
    if (!trimmedName || !trimmedSecret) {
      onActionError(translate("projects:automationWebhookValidationError"));
      return;
    }

    setSavingWebhook(true);
    onActionError(null);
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
      if (activeProjectIdRef.current !== projectId) return;
      onCreated(created);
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
      if (activeProjectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationWebhookCreateFailed"));
      onActionError(message);
      toast.error(message);
    } finally {
      if (activeProjectIdRef.current === projectId) setSavingWebhook(false);
    }
  }

  return (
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
  );
}
