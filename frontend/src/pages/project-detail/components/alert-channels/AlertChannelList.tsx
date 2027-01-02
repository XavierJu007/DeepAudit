import { Loader2, Pencil, Send, Trash2 } from "lucide-react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/ui/button";
import type { AlertChannel } from "@/shared/api/automation";
import { domainLabel, eventLabel, providerLabel } from "./helpers";

export interface AlertChannelListProps {
  channels: AlertChannel[];
  loading: boolean;
  canManage: boolean;
  busyId: string | null;
  testingId: string | null;
  onTest: (channel: AlertChannel) => void;
  onEdit: (channel: AlertChannel) => void;
  onToggle: (channel: AlertChannel) => void;
  onDelete: (channel: AlertChannel) => void;
}

/** Renders the configured outbound alert channels list, loading state, or empty state. */
export function AlertChannelList({
  channels,
  loading,
  canManage,
  busyId,
  testingId,
  onTest,
  onEdit,
  onToggle,
  onDelete,
}: AlertChannelListProps) {
  const { t: translate } = useTranslation();

  if (loading && channels.length === 0) {
    return <p className="text-xs font-mono text-muted-foreground">{translate("common:loading")}</p>;
  }

  if (channels.length === 0) {
    return (
      <p className="py-2 text-xs font-mono text-muted-foreground">
        {translate("projects:automationAlertChannelsEmpty")}
      </p>
    );
  }

  return (
    <ul className="divide-y divide-border/50 border-y border-border/50">
      {channels.map((channel) => {
        const isBusy = busyId === channel.id;
        const isTesting = testingId === channel.id;
        return (
          <li
            key={channel.id}
            data-alert-channel-id={channel.id}
            className="py-4 flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between"
          >
            <div className="min-w-0 flex-1 space-y-1.5">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="inline-flex items-center gap-1.5">
                  <span
                    aria-hidden="true"
                    className={`h-2 w-2 shrink-0 rounded-full ${channel.enabled ? "bg-emerald-500" : "bg-muted-foreground/45"}`}
                  />
                  <span className="text-sm font-medium text-foreground">{channel.name}</span>
                </span>
                <span className="font-mono text-xs text-muted-foreground">
                  {providerLabel(channel.provider, translate)}
                </span>
                <span className="font-mono text-xs text-muted-foreground">
                  ≥ {channel.min_severity}
                </span>
                <span className="text-xs text-muted-foreground">
                  {channel.enabled
                    ? translate("projects:automationStatusEnabled")
                    : translate("projects:automationStatusDisabled")}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px] text-muted-foreground">
                <code className="break-all text-foreground/90">{channel.url_masked}</code>
                <span>
                  {channel.has_secret
                    ? translate("projects:automationAlertChannelSecretConfigured", {
                        preview: channel.secret_preview || "••••",
                      })
                    : translate("projects:automationAlertChannelNoSecret")}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
                <span>{channel.events.map((ev) => eventLabel(ev, translate)).join(" · ")}</span>
                <span>{channel.domains.map((dom) => domainLabel(dom, translate)).join(" · ")}</span>
                {channel.only_if_new_findings && (
                  <span className="text-amber-700 dark:text-amber-400">
                    {translate("projects:automationAlertChannelOnlyNew")}
                  </span>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={!canManage || isTesting}
                aria-label={translate("projects:automationAlertChannelTestNamed", {
                  name: channel.name,
                })}
                onClick={() => onTest(channel)}
                className="cyber-btn-ghost h-7 px-2.5 text-xs gap-1"
              >
                {isTesting ? (
                  <Loader2 className="h-3 w-3 motion-safe:animate-spin" />
                ) : (
                  <Send className="h-3 w-3" />
                )}
                {translate("projects:automationAlertChannelTest")}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={!canManage || isBusy}
                aria-label={translate("projects:automationAlertChannelEditNamed", {
                  name: channel.name,
                })}
                onClick={() => onEdit(channel)}
                className="cyber-btn-ghost h-7 px-2 text-xs"
              >
                <Pencil className="h-3 w-3" />
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={!canManage || isBusy}
                aria-label={
                  channel.enabled
                    ? translate("projects:automationAlertChannelDisableNamed", {
                        name: channel.name,
                      })
                    : translate("projects:automationAlertChannelEnableNamed", {
                        name: channel.name,
                      })
                }
                onClick={() => onToggle(channel)}
                className="cyber-btn-ghost h-7 px-2.5 text-xs"
              >
                {channel.enabled
                  ? translate("projects:automationActionDisable")
                  : translate("projects:automationActionEnable")}
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={!canManage || isBusy}
                aria-label={translate("projects:automationAlertChannelDeleteNamed", {
                  name: channel.name,
                })}
                onClick={() => onDelete(channel)}
                className="h-7 px-2 text-xs text-muted-foreground hover:text-destructive"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </Button>
            </div>
          </li>
        );
      })}
    </ul>
  );
}
