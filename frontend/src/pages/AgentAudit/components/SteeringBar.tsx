import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { ChevronDown, ChevronRight, Loader2, Pause, Play, Send, SkipForward } from "lucide-react";
import { toast } from "sonner";
import { uiLocale } from "@/i18n";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  getTaskControlEvents,
  sendTaskControl,
  type TaskControlAction,
  type TaskControlEvent,
} from "@/shared/api/researchWorkbench";
import { cn } from "@/shared/utils/utils";

export interface SteeringBarProps {
  taskId: string;
  status: string;
  engineMode?: string;
  running: boolean;
  canControl: boolean;
  onRefresh?: () => void;
}

const ACTION_LABEL_KEYS: Record<TaskControlAction, string> = {
  PAUSE: "agent:steeringActionPause",
  RESUME: "agent:steeringActionResume",
  STEER: "agent:steeringActionSteer",
  RUN_ENGINE: "agent:steeringActionRunEngine",
  SKIP_ENGINE: "agent:steeringActionSkipEngine",
  CANCEL: "agent:steeringActionCancel",
};

function eventDetail(event: TaskControlEvent): string {
  const payload = event.payload;
  if (!payload) return "";
  const parts: string[] = [];
  if (typeof payload.directive === "string" && payload.directive.trim()) {
    parts.push(payload.directive.trim());
  }
  if (typeof payload.engine === "string" && payload.engine.trim()) {
    parts.push(payload.engine.trim());
  }
  if (typeof payload.reason === "string" && payload.reason.trim()) {
    parts.push(payload.reason.trim());
  }
  return parts.join(" · ");
}

function eventStatusDot(status: string): { dot: string; text: string; key: string } {
  if (status === "applied") {
    return { dot: "bg-emerald-500", text: "text-emerald-700 dark:text-emerald-300", key: "agent:steeringApplied" };
  }
  if (status === "pending") {
    return { dot: "bg-amber-500", text: "text-amber-700 dark:text-amber-300", key: "agent:steeringPending" };
  }
  return { dot: "bg-muted-foreground/60", text: "text-muted-foreground", key: "" };
}

export function SteeringBar({
  taskId,
  status,
  engineMode,
  running,
  canControl,
  onRefresh,
}: SteeringBarProps) {
  const { t } = useTranslation();
  const [events, setEvents] = useState<TaskControlEvent[]>([]);
  const [directive, setDirective] = useState("");
  const [sendingAction, setSendingAction] = useState<TaskControlAction | null>(null);
  const [eventsOpen, setEventsOpen] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const isPaused = status === "paused";
  const isActive = running || isPaused;

  const loadEvents = useCallback(async (signal?: AbortSignal) => {
    try {
      const data = await getTaskControlEvents(taskId, signal);
      if (!signal?.aborted) {
        setEvents(Array.isArray(data) ? data : []);
        setLoadError(null);
      }
    } catch (error) {
      if (signal?.aborted) return;
      setLoadError(error instanceof Error ? error.message : t("agent:steeringLoadFailed"));
    }
  }, [taskId, t]);

  useEffect(() => {
    const controller = new AbortController();
    void loadEvents(controller.signal);
    return () => controller.abort();
  }, [loadEvents, status, running]);

  async function dispatch(action: TaskControlAction, extra?: { directive?: string; engine?: string }) {
    if (!canControl || sendingAction) return;
    if ((action === "SKIP_ENGINE" || action === "RUN_ENGINE") && !extra?.engine?.trim()) return;
    setSendingAction(action);
    setActionError(null);
    try {
      const created = await sendTaskControl(taskId, { action, ...extra });
      setEvents(prev => [created, ...prev.filter(item => item.id !== created.id)]);
      if (action === "STEER") setDirective("");
      toast.success(t("agent:steeringSent"));
      onRefresh?.();
      void loadEvents();
    } catch (error) {
      const msg = error instanceof Error ? error.message : t("agent:steeringFailed");
      setActionError(msg);
      toast.error(t("agent:steeringFailed"));
    } finally {
      setSendingAction(null);
    }
  }

  function handleSteerSubmit(event: FormEvent) {
    event.preventDefault();
    const trimmed = directive.trim();
    if (!trimmed) return;
    void dispatch("STEER", { directive: trimmed });
  }

  function handleToggleEvents() {
    const next = !eventsOpen;
    setEventsOpen(next);
    if (next) void loadEvents();
  }

  if (!isActive && events.length === 0) return null;

  const skipEngineArg = engineMode && engineMode !== "standard" ? engineMode : undefined;

  return (
    <section
      aria-label={t("agent:steeringTitle")}
      className="shrink-0 border-b border-border bg-background px-4 py-2 text-xs lg:px-5"
    >
      <div className="flex flex-wrap items-center gap-2">
        <span className="shrink-0 font-mono text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
          {t("agent:steeringTitle")}
        </span>

        {canControl && isActive && (
          <>
            {isPaused ? (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={sendingAction !== null}
                onClick={() => void dispatch("RESUME")}
                className="h-7 gap-1 border-emerald-500/40 bg-transparent px-2 text-xs text-emerald-700 hover:bg-emerald-500/10 dark:text-emerald-300"
              >
                {sendingAction === "RESUME" ? <Loader2 className="size-3 motion-safe:animate-spin" /> : <Play className="size-3" />}
                {t("agent:steeringResume")}
              </Button>
            ) : (
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={sendingAction !== null}
                onClick={() => void dispatch("PAUSE")}
                className="h-7 gap-1 border-amber-500/40 bg-transparent px-2 text-xs text-amber-700 hover:bg-amber-500/10 dark:text-amber-300"
              >
                {sendingAction === "PAUSE" ? <Loader2 className="size-3 motion-safe:animate-spin" /> : <Pause className="size-3" />}
                {t("agent:steeringPause")}
              </Button>
            )}

            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={sendingAction !== null || !skipEngineArg}
              onClick={() => {
                if (!skipEngineArg) return;
                void dispatch("SKIP_ENGINE", { engine: skipEngineArg });
              }}
              className="h-7 gap-1 border-border bg-transparent px-2 text-xs text-muted-foreground hover:text-foreground"
            >
              {sendingAction === "SKIP_ENGINE" ? <Loader2 className="size-3 motion-safe:animate-spin" /> : <SkipForward className="size-3" />}
              {t("agent:steeringSkipEngine")}
            </Button>

            <form onSubmit={handleSteerSubmit} className="flex min-w-[14rem] flex-1 items-center gap-1.5">
              <Input
                type="text"
                value={directive}
                onChange={e => setDirective(e.target.value)}
                aria-label={t("agent:steeringDirectiveLabel")}
                placeholder={t("agent:steeringDirectivePlaceholder")}
                disabled={sendingAction !== null}
                className="h-7 flex-1 bg-background text-xs"
                maxLength={1000}
              />
              <Button
                type="submit"
                size="sm"
                variant="outline"
                disabled={sendingAction !== null || !directive.trim()}
                className="h-7 gap-1 border-border bg-transparent px-2 text-xs text-foreground hover:bg-surface-hover"
              >
                {sendingAction === "STEER" ? <Loader2 className="size-3 motion-safe:animate-spin" /> : <Send className="size-3" />}
                {t("agent:steeringSend")}
              </Button>
            </form>
          </>
        )}

        <button
          type="button"
          aria-expanded={eventsOpen}
          onClick={handleToggleEvents}
          className="ml-auto flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
        >
          {eventsOpen ? <ChevronDown className="size-3.5" /> : <ChevronRight className="size-3.5" />}
          <span>{t("agent:steeringEvents")}</span>
          <span className="font-mono tabular-nums">({events.length})</span>
        </button>
      </div>

      {actionError && (
        <p role="alert" className="mt-1.5 text-xs text-destructive">
          {actionError}
        </p>
      )}

      {eventsOpen && (
        <div className="mt-2 border-t border-border/60 pt-2">
          {loadError && (
            <p role="alert" className="mb-1.5 text-xs text-destructive">
              {loadError}
            </p>
          )}
          {events.length === 0 ? (
            <p className="text-xs text-muted-foreground">{t("agent:steeringNoEvents")}</p>
          ) : (
            <ol className="max-h-40 divide-y divide-border/50 overflow-y-auto">
              {events.map(item => {
                const statusMeta = eventStatusDot(item.status);
                const detail = eventDetail(item);
                return (
                  <li key={item.id} className="flex flex-wrap items-center gap-x-2.5 gap-y-1 py-1.5 text-xs">
                    <span className={cn("inline-flex items-center gap-1.5 font-medium", statusMeta.text)}>
                      <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", statusMeta.dot)} />
                      {statusMeta.key ? t(statusMeta.key) : item.status}
                    </span>
                    <span className="font-mono font-medium text-foreground">
                      {t(ACTION_LABEL_KEYS[item.action] ?? item.action, { defaultValue: item.action })}
                    </span>
                    {detail && <span className="min-w-0 flex-1 break-words text-foreground/85">{detail}</span>}
                    <span className="ml-auto font-mono text-[11px] text-muted-foreground tabular-nums">
                      {new Date(item.created_at).toLocaleTimeString(uiLocale())}
                    </span>
                  </li>
                );
              })}
            </ol>
          )}
        </div>
      )}
    </section>
  );
}
