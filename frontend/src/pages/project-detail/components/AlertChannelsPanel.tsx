import { AlertTriangle, Bell } from "lucide-react";
import { useTranslation } from "react-i18next";

import { AlertChannelForm } from "./alert-channels/AlertChannelForm";
import { AlertChannelList } from "./alert-channels/AlertChannelList";
import { useAlertChannels } from "./alert-channels/useAlertChannels";

export interface AlertChannelsPanelProps {
  projectId: string;
  canManage?: boolean;
}

export function AlertChannelsPanel({ projectId, canManage = true }: AlertChannelsPanelProps) {
  const { t: translate } = useTranslation();
  const {
    channels,
    loading,
    loadError,
    actionError,
    saving,
    busyId,
    testingId,
    form,
    resetForm,
    startEdit,
    updateField,
    toggleEvent,
    toggleDomain,
    handleSubmit,
    handleToggle,
    handleDelete,
    handleTest,
  } = useAlertChannels(projectId, canManage);

  return (
    <section className="py-6 space-y-5" aria-labelledby="automation-alert-channels-heading">
      <div className="space-y-1">
        <div className="flex items-center gap-2">
          <Bell className="w-4 h-4 text-primary shrink-0" />
          <h4
            id="automation-alert-channels-heading"
            className="text-sm font-semibold tracking-tight text-foreground"
          >
            {translate("projects:automationAlertChannelsTitle")}
          </h4>
          <span className="font-mono text-xs text-muted-foreground tabular-nums">
            {channels.length}
          </span>
        </div>
        <p className="text-xs text-muted-foreground">
          {translate("projects:automationAlertChannelsSubtitle")}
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

      <AlertChannelList
        channels={channels}
        loading={loading}
        canManage={canManage}
        busyId={busyId}
        testingId={testingId}
        onTest={(channel) => void handleTest(channel)}
        onEdit={startEdit}
        onToggle={(channel) => void handleToggle(channel)}
        onDelete={(channel) => void handleDelete(channel)}
      />

      <AlertChannelForm
        form={form}
        canManage={canManage}
        saving={saving}
        onFieldChange={updateField}
        onToggleEvent={toggleEvent}
        onToggleDomain={toggleDomain}
        onCancelEdit={resetForm}
        onSubmit={(e) => void handleSubmit(e)}
      />
    </section>
  );
}
