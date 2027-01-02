import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Bell, Loader2, Pencil, Plus, Send, Trash2 } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ThemedSelect } from "@/components/ui/ThemedSelect";
import type { AuditDomain } from "@/shared/api/agentTasks";
import {
  createProjectAlertChannel,
  deleteProjectAlertChannel,
  getProjectAlertChannels,
  testProjectAlertChannel,
  updateProjectAlertChannel,
  type AlertChannel,
  type AlertEvent,
  type AlertProvider,
  type AlertSeverity,
} from "@/shared/api/automation";

export interface AlertChannelsPanelProps {
  projectId: string;
  canManage?: boolean;
}

const ALL_EVENTS: AlertEvent[] = [
  "audit_completed",
  "audit_failed",
  "new_critical_high",
  "pr_review_posted",
];

const ALL_DOMAINS: AuditDomain[] = ["all", "security", "quality", "performance"];

function extractError(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "response" in error) {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  if (error instanceof Error && error.message.trim()) return error.message;
  return fallback;
}

function providerLabel(provider: AlertProvider, translate: (key: string) => string): string {
  switch (provider) {
    case "feishu":
      return translate("projects:automationAlertChannelProviderFeishu");
    case "dingtalk":
      return translate("projects:automationAlertChannelProviderDingtalk");
    case "slack":
      return translate("projects:automationAlertChannelProviderSlack");
    case "wecom":
      return translate("projects:automationAlertChannelProviderWecom");
    default:
      return translate("projects:automationAlertChannelProviderGeneric");
  }
}

function eventLabel(event: AlertEvent, translate: (key: string) => string): string {
  switch (event) {
    case "audit_completed":
      return translate("projects:automationAlertChannelEventCompleted");
    case "audit_failed":
      return translate("projects:automationAlertChannelEventFailed");
    case "new_critical_high":
      return translate("projects:automationAlertChannelEventCritHigh");
    case "pr_review_posted":
      return translate("projects:automationAlertChannelEventPrReview");
  }
}

function domainLabel(domain: AuditDomain, translate: (key: string) => string): string {
  switch (domain) {
    case "security":
      return translate("projects:automationDomainSecurity");
    case "quality":
      return translate("projects:automationDomainQuality");
    case "performance":
      return translate("projects:automationDomainPerformance");
    default:
      return translate("projects:automationDomainAll");
  }
}

export function AlertChannelsPanel({ projectId, canManage = true }: AlertChannelsPanelProps) {
  const { t: translate } = useTranslation();
  const [channels, setChannels] = useState<AlertChannel[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);

  const [editingId, setEditingId] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [provider, setProvider] = useState<AlertProvider>("feishu");
  const [url, setUrl] = useState("");
  const [secret, setSecret] = useState("");
  const [clearSecret, setClearSecret] = useState(false);
  const [minSeverity, setMinSeverity] = useState<AlertSeverity>("high");
  const [events, setEvents] = useState<AlertEvent[]>(["audit_completed"]);
  const [domains, setDomains] = useState<AuditDomain[]>(["all"]);
  const [onlyNew, setOnlyNew] = useState(false);

  const requestIdRef = useRef(0);
  const projectIdRef = useRef(projectId);
  projectIdRef.current = projectId;

  const loadChannels = useCallback(
    async (signal?: AbortSignal) => {
      const requestId = ++requestIdRef.current;
      setLoading(true);
      setLoadError(null);
      try {
        const list = await getProjectAlertChannels(projectId, signal);
        if (signal?.aborted || requestId !== requestIdRef.current) return;
        setChannels(list);
      } catch (err) {
        if (signal?.aborted || requestId !== requestIdRef.current) return;
        setLoadError(extractError(err, translate("projects:automationAlertChannelsLoadFailed")));
      } finally {
        if (!signal?.aborted && requestId === requestIdRef.current) {
          setLoading(false);
        }
      }
    },
    [projectId, translate],
  );

  useEffect(() => {
    setChannels([]);
    setLoadError(null);
    setActionError(null);
    resetForm();
    const controller = new AbortController();
    void loadChannels(controller.signal);
    return () => {
      requestIdRef.current += 1;
      controller.abort();
    };
  }, [loadChannels]);

  function resetForm() {
    setEditingId(null);
    setName("");
    setProvider("feishu");
    setUrl("");
    setSecret("");
    setClearSecret(false);
    setMinSeverity("high");
    setEvents(["audit_completed"]);
    setDomains(["all"]);
    setOnlyNew(false);
    setActionError(null);
  }

  function startEdit(channel: AlertChannel) {
    setEditingId(channel.id);
    setName(channel.name);
    setProvider(channel.provider);
    setUrl("");
    setSecret("");
    setClearSecret(false);
    setMinSeverity(channel.min_severity);
    setEvents(channel.events.length > 0 ? [...channel.events] : ["audit_completed"]);
    setDomains(channel.domains.length > 0 ? [...channel.domains] : ["all"]);
    setOnlyNew(channel.only_if_new_findings);
    setActionError(null);
  }

  function toggleEvent(ev: AlertEvent) {
    setEvents((prev) =>
      prev.includes(ev) ? (prev.length > 1 ? prev.filter((item) => item !== ev) : prev) : [...prev, ev],
    );
  }

  function toggleDomain(dom: AuditDomain) {
    setDomains((prev) =>
      prev.includes(dom) ? (prev.length > 1 ? prev.filter((item) => item !== dom) : prev) : [...prev, dom],
    );
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (!canManage || saving) return;
    const trimmedName = name.trim();
    const trimmedUrl = url.trim();
    if (!trimmedName || (!editingId && !trimmedUrl.startsWith("https://"))) {
      setActionError(translate("projects:automationAlertChannelValidationError"));
      return;
    }
    if (trimmedUrl && !trimmedUrl.startsWith("https://")) {
      setActionError(translate("projects:automationAlertChannelValidationError"));
      return;
    }

    setSaving(true);
    setActionError(null);
    const trimmedSecret = secret.trim();
    try {
      if (editingId) {
        const updated = await updateProjectAlertChannel(projectId, editingId, {
          name: trimmedName,
          provider,
          ...(trimmedUrl ? { url: trimmedUrl } : {}),
          ...(clearSecret ? { clear_secret: true } : trimmedSecret ? { secret: trimmedSecret } : {}),
          events,
          domains,
          min_severity: minSeverity,
          only_if_new_findings: onlyNew,
        });
        if (projectIdRef.current !== projectId) return;
        setChannels((prev) => prev.map((item) => (item.id === editingId ? updated : item)));
        toast.success(translate("projects:automationAlertChannelUpdated"));
      } else {
        const created = await createProjectAlertChannel(projectId, {
          name: trimmedName,
          provider,
          url: trimmedUrl,
          ...(trimmedSecret ? { secret: trimmedSecret } : {}),
          enabled: true,
          events,
          domains,
          min_severity: minSeverity,
          only_if_new_findings: onlyNew,
        });
        if (projectIdRef.current !== projectId) return;
        setChannels((prev) => [created, ...prev]);
        toast.success(translate("projects:automationAlertChannelCreated"));
      }
      resetForm();
    } catch (err) {
      if (projectIdRef.current !== projectId) return;
      const msg = extractError(
        err,
        translate(
          editingId
            ? "projects:automationAlertChannelUpdateFailed"
            : "projects:automationAlertChannelCreateFailed",
        ),
      );
      setActionError(msg);
      toast.error(msg);
    } finally {
      if (projectIdRef.current === projectId) setSaving(false);
    }
  }

  async function handleToggle(channel: AlertChannel) {
    if (!canManage || busyId) return;
    setBusyId(channel.id);
    setActionError(null);
    try {
      const updated = await updateProjectAlertChannel(projectId, channel.id, {
        enabled: !channel.enabled,
      });
      if (projectIdRef.current !== projectId) return;
      setChannels((prev) => prev.map((item) => (item.id === channel.id ? updated : item)));
      toast.success(translate("projects:automationAlertChannelUpdated"));
    } catch (err) {
      if (projectIdRef.current !== projectId) return;
      const msg = extractError(err, translate("projects:automationAlertChannelUpdateFailed"));
      setActionError(msg);
      toast.error(msg);
    } finally {
      if (projectIdRef.current === projectId) setBusyId(null);
    }
  }

  async function handleDelete(channel: AlertChannel) {
    if (!canManage || busyId) return;
    setBusyId(channel.id);
    setActionError(null);
    try {
      await deleteProjectAlertChannel(projectId, channel.id);
      if (projectIdRef.current !== projectId) return;
      setChannels((prev) => prev.filter((item) => item.id !== channel.id));
      if (editingId === channel.id) resetForm();
      toast.success(translate("projects:automationAlertChannelDeleted"));
    } catch (err) {
      if (projectIdRef.current !== projectId) return;
      const msg = extractError(err, translate("projects:automationAlertChannelDeleteFailed"));
      setActionError(msg);
      toast.error(msg);
    } finally {
      if (projectIdRef.current === projectId) setBusyId(null);
    }
  }

  async function handleTest(channel: AlertChannel) {
    if (!canManage || testingId) return;
    setTestingId(channel.id);
    setActionError(null);
    try {
      const res = await testProjectAlertChannel(projectId, channel.id);
      if (res.sent) {
        toast.success(translate("projects:automationAlertChannelTestOk", { status: res.status_code ?? 200 }));
      } else {
        const msg = translate("projects:automationAlertChannelTestFailed", {
          error: res.error || String(res.status_code ?? "error"),
        });
        setActionError(msg);
        toast.error(msg);
      }
    } catch (err) {
      const msg = extractError(err, translate("projects:automationAlertChannelUpdateFailed"));
      setActionError(msg);
      toast.error(msg);
    } finally {
      setTestingId(null);
    }
  }

  const providerOptions = [
    { value: "feishu", label: translate("projects:automationAlertChannelProviderFeishu") },
    { value: "dingtalk", label: translate("projects:automationAlertChannelProviderDingtalk") },
    { value: "slack", label: translate("projects:automationAlertChannelProviderSlack") },
    { value: "wecom", label: translate("projects:automationAlertChannelProviderWecom") },
    { value: "generic", label: translate("projects:automationAlertChannelProviderGeneric") },
  ];

  const severityOptions = [
    { value: "critical", label: "critical" },
    { value: "high", label: "high" },
    { value: "medium", label: "medium" },
    { value: "low", label: "low" },
    { value: "info", label: "info" },
  ];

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
          <span className="font-mono text-xs text-muted-foreground tabular-nums">{channels.length}</span>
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

      {loading && channels.length === 0 ? (
        <p className="text-xs font-mono text-muted-foreground">{translate("common:loading")}</p>
      ) : channels.length === 0 ? (
        <p className="py-2 text-xs font-mono text-muted-foreground">
          {translate("projects:automationAlertChannelsEmpty")}
        </p>
      ) : (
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
                    aria-label={translate("projects:automationAlertChannelTestNamed", { name: channel.name })}
                    onClick={() => void handleTest(channel)}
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
                    aria-label={translate("projects:automationAlertChannelEditNamed", { name: channel.name })}
                    onClick={() => startEdit(channel)}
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
                        ? translate("projects:automationAlertChannelDisableNamed", { name: channel.name })
                        : translate("projects:automationAlertChannelEnableNamed", { name: channel.name })
                    }
                    onClick={() => void handleToggle(channel)}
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
                    aria-label={translate("projects:automationAlertChannelDeleteNamed", { name: channel.name })}
                    onClick={() => void handleDelete(channel)}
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

      <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4 pt-2">
        <h5 className="font-mono text-xs font-semibold uppercase tracking-wider text-muted-foreground">
          {editingId
            ? translate("projects:automationAlertChannelEditTitle")
            : translate("projects:automationAlertChannelAddTitle")}
        </h5>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="space-y-1">
            <Label htmlFor="alert-channel-name" className="text-xs text-muted-foreground">
              {translate("projects:automationAlertChannelNameLabel")}
            </Label>
            <Input
              id="alert-channel-name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={translate("projects:automationAlertChannelNamePlaceholder")}
              disabled={!canManage || saving}
              className="cyber-input h-8 font-mono text-xs"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="alert-channel-provider" className="text-xs text-muted-foreground">
              {translate("projects:automationAlertChannelProviderLabel")}
            </Label>
            <ThemedSelect
              id="alert-channel-provider"
              ariaLabel={translate("projects:automationAlertChannelProviderLabel")}
              value={provider}
              onValueChange={(val) => setProvider(val as AlertProvider)}
              disabled={!canManage || saving}
              triggerClassName="h-8 w-full px-2.5 text-xs font-mono"
              options={providerOptions}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="alert-channel-severity" className="text-xs text-muted-foreground">
              {translate("projects:automationAlertChannelMinSeverityLabel")}
            </Label>
            <ThemedSelect
              id="alert-channel-severity"
              ariaLabel={translate("projects:automationAlertChannelMinSeverityLabel")}
              value={minSeverity}
              onValueChange={(val) => setMinSeverity(val as AlertSeverity)}
              disabled={!canManage || saving}
              triggerClassName="h-8 w-full px-2.5 text-xs font-mono"
              options={severityOptions}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="alert-channel-secret" className="text-xs text-muted-foreground">
              {translate("projects:automationAlertChannelSecretLabel")}
            </Label>
            <Input
              id="alert-channel-secret"
              type="password"
              autoComplete="new-password"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder={translate("projects:automationAlertChannelSecretPlaceholder")}
              disabled={!canManage || saving || clearSecret}
              className="cyber-input h-8 font-mono text-xs"
            />
          </div>
        </div>

        <div className="space-y-1">
          <Label htmlFor="alert-channel-url" className="text-xs text-muted-foreground">
            {translate("projects:automationAlertChannelUrlLabel")}
          </Label>
          <Input
            id="alert-channel-url"
            type="url"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder={translate("projects:automationAlertChannelUrlPlaceholder")}
            disabled={!canManage || saving}
            className="cyber-input h-8 font-mono text-xs"
          />
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 text-xs">
          <div className="space-y-1.5">
            <span className="text-muted-foreground">{translate("projects:automationAlertChannelEventsLabel")}</span>
            <div className="flex flex-wrap gap-x-4 gap-y-1.5">
              {ALL_EVENTS.map((ev) => (
                <label key={ev} className="inline-flex cursor-pointer items-center gap-1.5 text-foreground">
                  <ChoiceIndicator
                    type="checkbox"
                    checked={events.includes(ev)}
                    onChange={() => toggleEvent(ev)}
                    disabled={!canManage || saving}
                  />
                  <span>{eventLabel(ev, translate)}</span>
                </label>
              ))}
            </div>
          </div>

          <div className="space-y-1.5">
            <span className="text-muted-foreground">{translate("projects:automationAlertChannelDomainsLabel")}</span>
            <div className="flex flex-wrap gap-x-4 gap-y-1.5">
              {ALL_DOMAINS.map((dom) => (
                <label key={dom} className="inline-flex cursor-pointer items-center gap-1.5 text-foreground">
                  <ChoiceIndicator
                    type="checkbox"
                    checked={domains.includes(dom)}
                    onChange={() => toggleDomain(dom)}
                    disabled={!canManage || saving}
                  />
                  <span>{domainLabel(dom, translate)}</span>
                </label>
              ))}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-6 text-xs">
          <label className="inline-flex cursor-pointer items-center gap-2 text-foreground">
            <ChoiceIndicator
              type="checkbox"
              checked={onlyNew}
              onChange={(e) => setOnlyNew(e.target.checked)}
              disabled={!canManage || saving}
            />
            <span>{translate("projects:automationAlertChannelOnlyNew")}</span>
          </label>
          {editingId && (
            <label className="inline-flex cursor-pointer items-center gap-2 text-foreground">
              <ChoiceIndicator
                type="checkbox"
                checked={clearSecret}
                onChange={(e) => setClearSecret(e.target.checked)}
                disabled={!canManage || saving}
              />
              <span>{translate("projects:automationAlertChannelClearSecret")}</span>
            </label>
          )}
        </div>

        <div className="flex justify-end gap-2">
          {editingId && (
            <Button type="button" variant="ghost" size="sm" onClick={resetForm} className="h-8 text-xs">
              {translate("projects:automationAlertChannelCancelEdit")}
            </Button>
          )}
          <Button
            type="submit"
            size="sm"
            variant="outline"
            disabled={!canManage || saving}
            className="cyber-btn-ghost h-8 gap-1.5 text-xs"
          >
            {saving ? (
              <Loader2 className="h-3.5 w-3.5 motion-safe:animate-spin" />
            ) : (
              <Plus className="h-3.5 w-3.5" />
            )}
            {editingId
              ? translate("projects:automationAlertChannelSaveSubmit")
              : translate("projects:automationAlertChannelAddSubmit")}
          </Button>
        </div>
      </form>
    </section>
  );
}
