import { useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, RefreshCw, Workflow } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  getProjectSchedules,
  getProjectWebhooks,
  type ProjectSchedule,
  type ProjectWebhook,
} from "@/shared/api/automation";
import { AlertChannelsPanel } from "./AlertChannelsPanel";
import { extractErrorMessage } from "./automation-tab/helpers";
import { SbomSection } from "./automation-tab/SbomSection";
import { SchedulesSection } from "./automation-tab/SchedulesSection";
import { WebhooksSection } from "./automation-tab/WebhooksSection";

export interface AutomationTabProps {
  projectId: string;
  canManage?: boolean;
  defaultBranch?: string;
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

  const requestIdRef = useRef(0);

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
          extractErrorMessage(
            webhooksRes.reason,
            translate("projects:automationWebhooksLoadFailed"),
          ),
        );
      }

      if (schedulesRes.status === "fulfilled") {
        setSchedules(schedulesRes.value);
      } else {
        setSchedulesLoadError(
          extractErrorMessage(
            schedulesRes.reason,
            translate("projects:automationSchedulesLoadFailed"),
          ),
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
    const controller = new AbortController();
    void loadAll(controller.signal);
    return () => {
      requestIdRef.current += 1;
      controller.abort();
    };
  }, [loadAll]);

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
      <WebhooksSection
        projectId={projectId}
        canManage={canManage}
        defaultBranch={defaultBranch}
        webhooks={webhooks}
        loadError={webhooksLoadError}
        onWebhooksChange={setWebhooks}
      />

      {/* Section 2: Scheduled Audits */}
      <SchedulesSection
        projectId={projectId}
        canManage={canManage}
        defaultBranch={defaultBranch}
        schedules={schedules}
        loadError={schedulesLoadError}
        onSchedulesChange={setSchedules}
      />

      {/* Section 3: Supply Chain SBOM (CycloneDX 1.5) */}
      <SbomSection projectId={projectId} />

      {/* Section 4: Outbound Alert Channels */}
      <AlertChannelsPanel projectId={projectId} canManage={canManage} />
    </div>
  );
}
