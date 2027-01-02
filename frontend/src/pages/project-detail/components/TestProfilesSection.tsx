import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Loader2, Plus, ShieldCheck, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import {
  createProjectTestProfile,
  deleteProjectTestProfile,
  getProjectTestProfiles,
  type ProjectTestProfile,
  type TestProfilePreset,
} from "@/shared/api/researchWorkbench";

function extractDetail(error: unknown, fallback: string): string {
  if (error && typeof error === "object" && "response" in error) {
    const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail;
  }
  if (error instanceof Error && error.message.trim()) return error.message;
  return fallback;
}

function parseArgv(input: string): string[] {
  return input
    .split(/[\n,]+/)
    .map(token => token.trim())
    .filter(Boolean);
}

export function TestProfilesSection({ projectId }: { projectId: string }) {
  const { t } = useTranslation();
  const [presets, setPresets] = useState<TestProfilePreset[]>([]);
  const [profiles, setProfiles] = useState<ProjectTestProfile[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [addingPreset, setAddingPreset] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [dockerImage, setDockerImage] = useState("");
  const [argvText, setArgvText] = useState("");
  const [workingSubdir, setWorkingSubdir] = useState("");
  const [timeoutSeconds, setTimeoutSeconds] = useState("120");
  const [networkDisabled, setNetworkDisabled] = useState(true);
  const projectIdRef = useRef(projectId);
  projectIdRef.current = projectId;

  const loadProfiles = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setLoadError(null);
    try {
      const data = await getProjectTestProfiles(projectId, signal);
      if (!signal?.aborted) {
        setPresets(Array.isArray(data.presets) ? data.presets : []);
        setProfiles(Array.isArray(data.profiles) ? data.profiles : []);
      }
    } catch (error) {
      if (!signal?.aborted) {
        setLoadError(extractDetail(error, t("projects:testProfilesLoadFailed")));
      }
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, [projectId, t]);

  useEffect(() => {
    setPresets([]);
    setProfiles([]);
    setLoadError(null);
    setActionError(null);
    const controller = new AbortController();
    void loadProfiles(controller.signal);
    return () => controller.abort();
  }, [loadProfiles]);

  async function handleAddPreset(preset: TestProfilePreset) {
    if (addingPreset || saving) return;
    setAddingPreset(preset.preset);
    setActionError(null);
    try {
      const created = await createProjectTestProfile(projectId, {
        name: preset.preset,
        preset: preset.preset,
        docker_image: preset.docker_image,
        command_argv: preset.command_argv,
        timeout_seconds: 120,
        network_disabled: true,
        enabled: true,
      });
      if (projectIdRef.current !== projectId) return;
      setProfiles(prev => [...prev, created]);
      toast.success(t("projects:testProfilesCreated"));
    } catch (error) {
      if (projectIdRef.current !== projectId) return;
      setActionError(extractDetail(error, t("projects:testProfilesCreateFailed")));
      toast.error(t("projects:testProfilesCreateFailed"));
    } finally {
      if (projectIdRef.current === projectId) setAddingPreset(null);
    }
  }

  async function handleAddCustom(event: FormEvent) {
    event.preventDefault();
    if (saving || addingPreset) return;
    const trimmedName = name.trim();
    const argv = parseArgv(argvText);
    if (!trimmedName || argv.length === 0) {
      setActionError(t("projects:testProfilesValidationError"));
      return;
    }
    setSaving(true);
    setActionError(null);
    const parsedTimeout = Number(timeoutSeconds);
    try {
      const created = await createProjectTestProfile(projectId, {
        name: trimmedName,
        ...(dockerImage.trim() ? { docker_image: dockerImage.trim() } : {}),
        command_argv: argv,
        ...(workingSubdir.trim() ? { working_subdir: workingSubdir.trim() } : {}),
        ...(Number.isFinite(parsedTimeout) && parsedTimeout > 0 ? { timeout_seconds: Math.round(parsedTimeout) } : {}),
        network_disabled: networkDisabled,
        enabled: true,
      });
      if (projectIdRef.current !== projectId) return;
      setProfiles(prev => [...prev, created]);
      setName("");
      setDockerImage("");
      setArgvText("");
      setWorkingSubdir("");
      setTimeoutSeconds("120");
      setNetworkDisabled(true);
      toast.success(t("projects:testProfilesCreated"));
    } catch (error) {
      if (projectIdRef.current !== projectId) return;
      setActionError(extractDetail(error, t("projects:testProfilesCreateFailed")));
      toast.error(t("projects:testProfilesCreateFailed"));
    } finally {
      if (projectIdRef.current === projectId) setSaving(false);
    }
  }

  async function handleDelete(profile: ProjectTestProfile) {
    if (deletingId) return;
    setDeletingId(profile.id);
    setActionError(null);
    try {
      await deleteProjectTestProfile(projectId, profile.id);
      if (projectIdRef.current !== projectId) return;
      setProfiles(prev => prev.filter(item => item.id !== profile.id));
      toast.success(t("projects:testProfilesDeleted"));
    } catch (error) {
      if (projectIdRef.current !== projectId) return;
      setActionError(extractDetail(error, t("projects:testProfilesDeleteFailed")));
      toast.error(t("projects:testProfilesDeleteFailed"));
    } finally {
      if (projectIdRef.current === projectId) setDeletingId(null);
    }
  }

  return (
    <section className="space-y-5 border-t border-border/60 pt-6">
      <div className="space-y-1 border-b border-border/60 pb-3">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 shrink-0 text-primary" />
          <h3 className="text-sm font-semibold tracking-tight text-foreground">
            {t("projects:testProfilesTitle")}
          </h3>
        </div>
        <p className="text-xs text-muted-foreground">{t("projects:testProfilesSubtitle")}</p>
      </div>

      {loadError && (
        <div role="alert" className="flex items-start gap-2 border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
          <span>{loadError}</span>
        </div>
      )}

      {actionError && (
        <div role="alert" className="flex items-start gap-2 border-l-2 border-rose-500/60 bg-rose-500/5 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0" />
          <span>{actionError}</span>
        </div>
      )}

      {loading ? (
        <div role="status" className="flex items-center gap-2 py-4 text-xs text-muted-foreground">
          <Loader2 className="size-3.5 motion-safe:animate-spin" />
          <span>{t("common:loading")}</span>
        </div>
      ) : profiles.length === 0 ? (
        <p className="py-2 text-xs text-muted-foreground">{t("projects:testProfilesEmpty")}</p>
      ) : (
        <ul className="divide-y divide-border/50 border-b border-border/60">
          {profiles.map(profile => (
            <li key={profile.id} className="flex flex-wrap items-start justify-between gap-3 py-3 text-xs">
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                  <span className="font-semibold text-foreground">{profile.name}</span>
                  {profile.preset && (
                    <span className="font-mono text-[11px] text-primary">{profile.preset}</span>
                  )}
                  <span className="font-mono text-[11px] text-muted-foreground">{profile.docker_image}</span>
                  {!profile.enabled && (
                    <span className="text-[11px] text-muted-foreground">{t("projects:testProfilesDisabled")}</span>
                  )}
                </div>
                <p className="break-all font-mono text-[11px] text-foreground/90">
                  {JSON.stringify(profile.command_argv)}
                </p>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
                  {profile.working_subdir && <span className="font-mono">{profile.working_subdir}</span>}
                  <span className="font-mono tabular-nums">{profile.timeout_seconds}s</span>
                  <span className="inline-flex items-center gap-1.5">
                    <span
                      aria-hidden="true"
                      className={
                        profile.network_disabled
                          ? "h-1.5 w-1.5 rounded-full bg-emerald-500"
                          : "h-1.5 w-1.5 rounded-full bg-amber-500"
                      }
                    />
                    {profile.network_disabled
                      ? t("projects:testProfilesNetworkDisabled")
                      : t("projects:testProfilesNetworkEnabled")}
                  </span>
                </div>
              </div>
              <Button
                type="button"
                size="sm"
                variant="ghost"
                aria-label={t("projects:testProfilesDeleteNamed", { name: profile.name })}
                disabled={deletingId === profile.id}
                onClick={() => void handleDelete(profile)}
                className="h-7 px-2 text-xs text-muted-foreground hover:text-destructive"
              >
                {deletingId === profile.id ? <Loader2 className="size-3.5 motion-safe:animate-spin" /> : <Trash2 className="size-3.5" />}
              </Button>
            </li>
          ))}
        </ul>
      )}

      {presets.length > 0 && (
        <div className="space-y-2">
          <p className="font-mono text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
            {t("projects:testProfilesPresetsLabel")}
          </p>
          <div className="flex flex-wrap gap-2">
            {presets.map(preset => (
              <Button
                key={preset.preset}
                type="button"
                size="sm"
                variant="outline"
                disabled={addingPreset !== null || saving}
                onClick={() => void handleAddPreset(preset)}
                title={preset.description}
                className="h-7 gap-1.5 border-border bg-transparent px-2.5 font-mono text-xs text-foreground hover:bg-surface-hover"
              >
                {addingPreset === preset.preset ? (
                  <Loader2 className="size-3 motion-safe:animate-spin" />
                ) : (
                  <Plus className="size-3" />
                )}
                {t("projects:testProfilesAddPreset", { preset: preset.preset })}
              </Button>
            ))}
          </div>
        </div>
      )}

      <form onSubmit={e => void handleAddCustom(e)} className="space-y-3 border-t border-border/60 pt-4">
        <h4 className="font-mono text-xs font-bold uppercase tracking-wider text-muted-foreground">
          {t("projects:testProfilesCustomTitle")}
        </h4>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <Label htmlFor="test-profile-name" className="text-xs text-muted-foreground">
              {t("projects:testProfilesNameLabel")}
            </Label>
            <Input
              id="test-profile-name"
              value={name}
              onChange={e => setName(e.target.value)}
              placeholder={t("projects:testProfilesNamePlaceholder")}
              className="cyber-input h-8 font-mono text-xs"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="test-profile-image" className="text-xs text-muted-foreground">
              {t("projects:testProfilesImageLabel")}
            </Label>
            <Input
              id="test-profile-image"
              value={dockerImage}
              onChange={e => setDockerImage(e.target.value)}
              placeholder={t("projects:testProfilesImagePlaceholder")}
              className="cyber-input h-8 font-mono text-xs"
            />
          </div>
        </div>
        <div className="space-y-1">
          <Label htmlFor="test-profile-argv" className="text-xs text-muted-foreground">
            {t("projects:testProfilesArgvLabel")}
          </Label>
          <Textarea
            id="test-profile-argv"
            value={argvText}
            onChange={e => setArgvText(e.target.value)}
            placeholder={t("projects:testProfilesArgvPlaceholder")}
            rows={2}
            className="cyber-input min-h-[60px] font-mono text-xs"
          />
          <p className="border-l-2 border-amber-500/60 pl-2 text-[11px] text-amber-800 dark:text-amber-300">
            {t("projects:testProfilesShellForbidden")}
          </p>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div className="space-y-1">
            <Label htmlFor="test-profile-subdir" className="text-xs text-muted-foreground">
              {t("projects:testProfilesSubdirLabel")}
            </Label>
            <Input
              id="test-profile-subdir"
              value={workingSubdir}
              onChange={e => setWorkingSubdir(e.target.value)}
              placeholder={t("projects:testProfilesSubdirPlaceholder")}
              className="cyber-input h-8 font-mono text-xs"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="test-profile-timeout" className="text-xs text-muted-foreground">
              {t("projects:testProfilesTimeoutLabel")}
            </Label>
            <Input
              id="test-profile-timeout"
              type="number"
              min={1}
              max={600}
              value={timeoutSeconds}
              onChange={e => setTimeoutSeconds(e.target.value)}
              className="cyber-input h-8 font-mono text-xs tabular-nums"
            />
          </div>
          <label className="flex cursor-pointer items-center gap-2 self-end pb-1.5 text-xs text-foreground">
            <ChoiceIndicator
              type="checkbox"
              checked={networkDisabled}
              onChange={e => setNetworkDisabled(e.target.checked)}
            />
            <span>{t("projects:testProfilesNetworkDisabled")}</span>
          </label>
        </div>
        <div className="flex justify-end">
          <Button type="submit" size="sm" variant="outline" disabled={saving} className="h-8 gap-1.5 text-xs">
            {saving ? <Loader2 className="size-3.5 motion-safe:animate-spin" /> : <Plus className="size-3.5" />}
            {t("projects:testProfilesAddCustom")}
          </Button>
        </div>
      </form>
    </section>
  );
}
