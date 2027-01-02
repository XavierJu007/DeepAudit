import { type FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import type { AuditDomain } from "@/shared/api/agentTasks";
import {
  type AlertChannel,
  type AlertEvent,
  createProjectAlertChannel,
  deleteProjectAlertChannel,
  getProjectAlertChannels,
  testProjectAlertChannel,
  updateProjectAlertChannel,
} from "@/shared/api/automation";
import {
  type AlertChannelFormState,
  createInitialAlertChannelFormState,
  extractAlertChannelError,
  formStateFromChannel,
  toggleMultiSelection,
} from "./helpers";

/** Manages alert channel loading, CRUD mutations, test sends, and form draft state. */
export function useAlertChannels(projectId: string, canManage: boolean) {
  const { t: translate } = useTranslation();
  const [channels, setChannels] = useState<AlertChannel[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [form, setForm] = useState<AlertChannelFormState>(createInitialAlertChannelFormState);

  const requestIdRef = useRef(0);
  const projectIdRef = useRef(projectId);
  projectIdRef.current = projectId;

  const resetForm = useCallback(() => {
    setForm(createInitialAlertChannelFormState());
    setActionError(null);
  }, []);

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
        setLoadError(
          extractAlertChannelError(err, translate("projects:automationAlertChannelsLoadFailed")),
        );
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
  }, [loadChannels, resetForm]);

  const startEdit = useCallback((channel: AlertChannel) => {
    setForm(formStateFromChannel(channel));
    setActionError(null);
  }, []);

  const updateField = useCallback(
    <K extends keyof AlertChannelFormState>(field: K, value: AlertChannelFormState[K]) => {
      setForm((prev) => ({ ...prev, [field]: value }));
    },
    [],
  );

  const toggleEvent = useCallback((ev: AlertEvent) => {
    setForm((prev) => ({ ...prev, events: toggleMultiSelection(prev.events, ev) }));
  }, []);

  const toggleDomain = useCallback((dom: AuditDomain) => {
    setForm((prev) => ({ ...prev, domains: toggleMultiSelection(prev.domains, dom) }));
  }, []);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (!canManage || saving) return;
    const editingId = form.editingId;
    const trimmedName = form.name.trim();
    const trimmedUrl = form.url.trim();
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
    const trimmedSecret = form.secret.trim();
    try {
      if (editingId) {
        const updated = await updateProjectAlertChannel(projectId, editingId, {
          name: trimmedName,
          provider: form.provider,
          ...(trimmedUrl ? { url: trimmedUrl } : {}),
          ...(form.clearSecret
            ? { clear_secret: true }
            : trimmedSecret
              ? { secret: trimmedSecret }
              : {}),
          events: form.events,
          domains: form.domains,
          min_severity: form.minSeverity,
          only_if_new_findings: form.onlyNew,
        });
        if (projectIdRef.current !== projectId) return;
        setChannels((prev) => prev.map((item) => (item.id === editingId ? updated : item)));
        toast.success(translate("projects:automationAlertChannelUpdated"));
      } else {
        const created = await createProjectAlertChannel(projectId, {
          name: trimmedName,
          provider: form.provider,
          url: trimmedUrl,
          ...(trimmedSecret ? { secret: trimmedSecret } : {}),
          enabled: true,
          events: form.events,
          domains: form.domains,
          min_severity: form.minSeverity,
          only_if_new_findings: form.onlyNew,
        });
        if (projectIdRef.current !== projectId) return;
        setChannels((prev) => [created, ...prev]);
        toast.success(translate("projects:automationAlertChannelCreated"));
      }
      resetForm();
    } catch (err) {
      if (projectIdRef.current !== projectId) return;
      const msg = extractAlertChannelError(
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
      const msg = extractAlertChannelError(
        err,
        translate("projects:automationAlertChannelUpdateFailed"),
      );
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
      setForm((prev) =>
        prev.editingId === channel.id ? createInitialAlertChannelFormState() : prev,
      );
      toast.success(translate("projects:automationAlertChannelDeleted"));
    } catch (err) {
      if (projectIdRef.current !== projectId) return;
      const msg = extractAlertChannelError(
        err,
        translate("projects:automationAlertChannelDeleteFailed"),
      );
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
        toast.success(
          translate("projects:automationAlertChannelTestOk", { status: res.status_code ?? 200 }),
        );
      } else {
        const msg = translate("projects:automationAlertChannelTestFailed", {
          error: res.error || String(res.status_code ?? "error"),
        });
        setActionError(msg);
        toast.error(msg);
      }
    } catch (err) {
      const msg = extractAlertChannelError(
        err,
        translate("projects:automationAlertChannelUpdateFailed"),
      );
      setActionError(msg);
      toast.error(msg);
    } finally {
      setTestingId(null);
    }
  }

  return {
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
  };
}
