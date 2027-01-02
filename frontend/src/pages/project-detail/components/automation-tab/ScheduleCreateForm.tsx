import { useEffect, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Loader2, Plus } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import type { AuditDomain } from "@/shared/api/agentTasks";
import {
  createProjectSchedule,
  type AutomationAuditProfile,
  type ProjectSchedule,
} from "@/shared/api/automation";
import {
  CRON_PRESETS,
  buildDepthOptions,
  buildDomainOptions,
  buildPresetOptions,
  extractErrorMessage,
  isValidCronExpression,
  type CronPresetValue,
} from "./helpers";

export interface ScheduleCreateFormProps {
  projectId: string;
  canManage: boolean;
  defaultBranch: string;
  onCreated: (schedule: ProjectSchedule) => void;
  onActionError: (error: string | null) => void;
}

export function ScheduleCreateForm({
  projectId,
  canManage,
  defaultBranch,
  onCreated,
  onActionError,
}: ScheduleCreateFormProps) {
  const { t: translate } = useTranslation();

  const [savingSchedule, setSavingSchedule] = useState(false);

  // Create schedule form state
  const [scheduleName, setScheduleName] = useState("");
  const [schedulePreset, setSchedulePreset] = useState<CronPresetValue>(CRON_PRESETS.daily);
  const [scheduleCron, setScheduleCron] = useState<string>(CRON_PRESETS.daily);
  const [scheduleBranch, setScheduleBranch] = useState(defaultBranch || "main");
  const [scheduleDepth, setScheduleDepth] = useState<AutomationAuditProfile>("standard");
  const [scheduleDomain, setScheduleDomain] = useState<AuditDomain>("security");

  const activeProjectIdRef = useRef<string | null>(projectId);

  useEffect(() => {
    activeProjectIdRef.current = projectId;
    return () => {
      activeProjectIdRef.current = null;
    };
  }, [projectId]);

  useEffect(() => {
    setScheduleBranch(defaultBranch || "main");
  }, [defaultBranch]);

  const depthOptions = buildDepthOptions(translate);
  const domainOptions = buildDomainOptions(translate);
  const presetOptions = buildPresetOptions(translate);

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
      onActionError(translate("projects:automationScheduleValidationError"));
      return;
    }

    setSavingSchedule(true);
    onActionError(null);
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
      if (activeProjectIdRef.current !== projectId) return;
      onCreated(created);
      setScheduleName("");
      setSchedulePreset(CRON_PRESETS.daily);
      setScheduleCron(CRON_PRESETS.daily);
      setScheduleBranch(defaultBranch || "main");
      setScheduleDepth("standard");
      setScheduleDomain("security");
      toast.success(translate("projects:automationScheduleCreated"));
    } catch (error) {
      if (activeProjectIdRef.current !== projectId) return;
      const message = extractErrorMessage(error, translate("projects:automationScheduleCreateFailed"));
      onActionError(message);
      toast.error(message);
    } finally {
      if (activeProjectIdRef.current === projectId) setSavingSchedule(false);
    }
  }

  return (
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
  );
}
