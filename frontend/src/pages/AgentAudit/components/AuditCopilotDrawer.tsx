import { useEffect, useMemo, useRef, useState, type FormEvent, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  AlertCircle,
  ArrowUpRight,
  CheckCircle2,
  FileCode2,
  Loader2,
  Send,
  Sparkles,
  Wrench,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import {
  askAuditCopilot,
  getAuditCopilotHistory,
  type CopilotCitedLocation,
  type CopilotHistoryMessage,
  type CopilotPromotedFinding,
  type SourceLocationTarget,
} from "@/shared/api/interactiveWorkbench";
import { cn } from "@/shared/utils/utils";
import { locationLabel } from "../workbench";
import { Severity } from "./WorkbenchUI";
import type { SourceCodeCopilotContext } from "./SourceCodeDrawer";

export interface CopilotContextTarget extends SourceCodeCopilotContext {
  findingId?: string;
}

export interface AuditCopilotDrawerProps {
  taskId: string;
  open: boolean;
  onClose: () => void;
  context?: CopilotContextTarget | null;
  onClearContext?: () => void;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  onSelectFinding?: (findingId: string) => void;
  onFindingsPromoted?: (promoted: CopilotPromotedFinding[]) => void;
  disableEscape?: boolean;
}

interface PresetPrompt {
  id: string;
  labelKey: string;
  defaultLabel: string;
}

const PRESET_PROMPTS: readonly PresetPrompt[] = [
  {
    id: "priv_esc",
    labelKey: "agent:copilotPresetPrivEsc",
    defaultLabel: "分析能否组合提权",
  },
  {
    id: "sibling_idor",
    labelKey: "agent:copilotPresetSiblingIdor",
    defaultLabel: "检查同 Controller 其他越权点",
  },
  {
    id: "sandbox_repro",
    labelKey: "agent:copilotPresetSandboxRepro",
    defaultLabel: "在沙箱里写脚本复现验证",
  },
] as const;

const INLINE_REF_RE = /\b([A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8}):(\d+)(?:-(\d+))?\b/g;

function extractFallbackLocations(
  text: string,
  cited?: CopilotCitedLocation[],
): CopilotCitedLocation[] {
  if (cited && cited.length > 0) return cited;
  const found: CopilotCitedLocation[] = [];
  const seen = new Set<string>();
  for (const match of text.matchAll(INLINE_REF_RE)) {
    const filePath = match[1];
    const lineStart = Number.parseInt(match[2], 10);
    const lineEnd = match[3] ? Number.parseInt(match[3], 10) : lineStart;
    const key = `${filePath}:${lineStart}-${lineEnd}`;
    if (!seen.has(key)) {
      seen.add(key);
      found.push({ file_path: filePath, line_start: lineStart, line_end: lineEnd });
    }
  }
  return found;
}

export function AuditCopilotDrawer({
  taskId,
  open,
  onClose,
  context,
  onClearContext,
  onOpenSource,
  onSelectFinding,
  onFindingsPromoted,
  disableEscape = false,
}: AuditCopilotDrawerProps) {
  const { t: translate } = useTranslation();
  const [messages, setMessages] = useState<CopilotHistoryMessage[]>([]);
  const [threadId, setThreadId] = useState<string | null>(null);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [question, setQuestion] = useState("");
  const [asking, setAsking] = useState(false);
  const [askError, setAskError] = useState<string | null>(null);
  const [allowSandbox, setAllowSandbox] = useState(true);
  const [promoteFindings, setPromoteFindings] = useState(true);
  const historyLoadedTaskRef = useRef<string | null>(null);
  const endOfMessagesRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open || disableEscape) return;
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, disableEscape, onClose]);

  useEffect(() => {
    if (!open) return;
    if (historyLoadedTaskRef.current === taskId) return;

    const controller = new AbortController();
    setLoadingHistory(true);
    setHistoryError(null);

    getAuditCopilotHistory(taskId, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        const list = Array.isArray(res?.messages) ? res.messages : [];
        setMessages(list);
        setThreadId(res?.thread_id ?? null);
        historyLoadedTaskRef.current = taskId;
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        const message =
          err instanceof Error && err.message.trim()
            ? err.message
            : translate("agent:copilotHistoryLoadFailed", { defaultValue: "加载历史对话失败" });
        setHistoryError(message);
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoadingHistory(false);
        }
      });

    return () => controller.abort();
  }, [open, taskId, translate]);

  useEffect(() => {
    if (historyLoadedTaskRef.current && historyLoadedTaskRef.current !== taskId) {
      historyLoadedTaskRef.current = null;
      setMessages([]);
      setThreadId(null);
      setHistoryError(null);
      setAskError(null);
    }
  }, [taskId]);

  useEffect(() => {
    if (open && messages.length > 0) {
      endOfMessagesRef.current?.scrollIntoView?.({ block: "end" });
    }
  }, [open, messages.length]);

  const contextLabel = useMemo(() => {
    if (!context) return "";
    return (
      locationLabel(context.filePath, context.lineStart ?? null, context.lineEnd ?? null) ||
      context.filePath
    );
  }, [context]);

  if (!open) return null;

  async function submitQuestion(rawText: string) {
    const trimmed = rawText.trim();
    if (!trimmed || asking) return;
    setAsking(true);
    setAskError(null);

    const optimisticUserMsg: CopilotHistoryMessage = {
      id: `local-user-${Date.now()}`,
      role: "user",
      content: trimmed,
      file_path: context?.filePath ?? null,
      line_start: context?.lineStart ?? null,
      line_end: context?.lineEnd ?? null,
      finding_id: context?.findingId ?? null,
      created_at: new Date().toISOString(),
    };
    setMessages((prev) => [...prev, optimisticUserMsg]);
    setQuestion("");

    try {
      const response = await askAuditCopilot(taskId, {
        question: trimmed,
        finding_id: context?.findingId ?? undefined,
        file_path: context?.filePath ?? undefined,
        line_start: context?.lineStart ?? undefined,
        line_end: context?.lineEnd ?? undefined,
        allow_sandbox: allowSandbox,
        promote_findings: promoteFindings,
        thread_id: threadId ?? undefined,
      });

      if (response.thread_id) {
        setThreadId(response.thread_id);
      }

      const assistantMsg: CopilotHistoryMessage = {
        id: `assistant-${response.created_at || Date.now()}`,
        role: "assistant",
        content: response.answer,
        thread_id: response.thread_id,
        tool_calls: response.tool_calls ?? [],
        cited_locations: response.cited_locations ?? [],
        promoted_findings: response.promoted_findings ?? [],
        created_at: response.created_at,
      };
      setMessages((prev) => [...prev, assistantMsg]);
      if (response.promoted_findings?.length > 0) {
        onFindingsPromoted?.(response.promoted_findings);
      }
    } catch (err: unknown) {
      const message =
        err instanceof Error && err.message.trim()
          ? err.message
          : translate("agent:copilotAskFailed", { defaultValue: "Copilot 研判失败" });
      setAskError(message);
      setQuestion(trimmed);
      toast.error(message);
    } finally {
      setAsking(false);
    }
  }

  function handleFormSubmit(event: FormEvent) {
    event.preventDefault();
    void submitQuestion(question);
  }

  function handleTextareaKeyDown(event: ReactKeyboardEvent<HTMLTextAreaElement>) {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      void submitQuestion(question);
    }
  }

  return (
    <div className="fixed inset-0 z-40 flex justify-end pointer-events-none">
      <div
        aria-hidden="true"
        onClick={onClose}
        className="pointer-events-auto fixed inset-0 bg-background/30"
      />
      <aside
        id="audit-copilot-drawer"
        role="dialog"
        aria-modal="false"
        aria-label={translate("agent:copilotTitle", { defaultValue: "审计 Copilot" })}
        className="pointer-events-auto relative z-10 flex h-full w-full max-w-xl flex-col border-l border-border bg-card text-foreground shadow-xl"
      >
        {/* Header */}
        <div className="flex shrink-0 items-start justify-between gap-3 border-b border-border/60 px-4 py-3">
          <div className="min-w-0 flex-1 space-y-0.5">
            <div className="flex items-center gap-1.5">
              <Sparkles className="size-4 shrink-0 text-primary" />
              <h2 className="text-sm font-semibold text-foreground">
                {translate("agent:copilotTitle", { defaultValue: "审计 Copilot" })}
              </h2>
            </div>
            <p className="text-[11px] text-muted-foreground">
              {translate("agent:copilotSubtitle", {
                defaultValue: "基于代码索引、调用图与沙箱的研判助手",
              })}
            </p>
          </div>
          <Button
            type="button"
            size="sm"
            variant="ghost"
            aria-label={translate("agent:copilotClose", { defaultValue: "关闭 Copilot" })}
            onClick={onClose}
            className="size-7 shrink-0 p-0 text-muted-foreground hover:bg-surface-hover hover:text-foreground"
          >
            <X className="size-4" />
          </Button>
        </div>

        {/* Hairline control bar: allow_sandbox & promote_findings toggles */}
        <div className="flex shrink-0 flex-wrap items-center gap-x-5 gap-y-2 border-b border-border/50 bg-background/40 px-4 py-2 text-xs">
          <label className="inline-flex cursor-pointer items-center gap-2 text-foreground/90">
            <Switch
              aria-label={translate("agent:copilotAllowSandbox", { defaultValue: "允许沙箱验证" })}
              checked={allowSandbox}
              onCheckedChange={setAllowSandbox}
              className="h-5 w-9 [&_[data-slot=switch-thumb]]:size-3.5 [&_[data-slot=switch-thumb]]:data-[state=checked]:translate-x-4"
            />
            <span>{translate("agent:copilotAllowSandbox", { defaultValue: "允许沙箱验证" })}</span>
          </label>
          <label className="inline-flex cursor-pointer items-center gap-2 text-foreground/90">
            <Switch
              aria-label={translate("agent:copilotPromoteFindings", {
                defaultValue: "自动晋升验证发现",
              })}
              checked={promoteFindings}
              onCheckedChange={setPromoteFindings}
              className="h-5 w-9 [&_[data-slot=switch-thumb]]:size-3.5 [&_[data-slot=switch-thumb]]:data-[state=checked]:translate-x-4"
            />
            <span>
              {translate("agent:copilotPromoteFindings", { defaultValue: "自动晋升验证发现" })}
            </span>
          </label>
        </div>

        {/* Attached source context strip */}
        {context && contextLabel && (
          <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border/50 bg-primary/5 px-4 py-1.5 text-xs">
            <div className="flex min-w-0 items-center gap-1.5">
              <FileCode2 className="size-3.5 shrink-0 text-primary" />
              <span className="truncate font-mono text-[11px] text-foreground" title={contextLabel}>
                {translate("agent:copilotContextBadge", {
                  context: contextLabel,
                  defaultValue: "上下文：{{context}}",
                })}
              </span>
            </div>
            {onClearContext && (
              <button
                type="button"
                aria-label={translate("agent:copilotClearContext", { defaultValue: "清除上下文" })}
                onClick={onClearContext}
                className="shrink-0 rounded p-0.5 text-muted-foreground hover:bg-surface-hover hover:text-foreground"
              >
                <X className="size-3.5" />
              </button>
            )}
          </div>
        )}

        {/* Preset quick prompts */}
        <div
          aria-label={translate("agent:copilotQuickPromptsLabel", { defaultValue: "快捷追问" })}
          className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-border/50 px-4 py-2"
        >
          {PRESET_PROMPTS.map((preset) => {
            const label = translate(preset.labelKey, { defaultValue: preset.defaultLabel });
            return (
              <button
                key={preset.id}
                type="button"
                disabled={asking}
                onClick={() => void submitQuestion(label)}
                className="inline-flex h-7 items-center border border-border/70 bg-transparent px-2.5 text-xs text-muted-foreground transition-colors hover:border-primary/60 hover:bg-surface-hover hover:text-foreground disabled:opacity-50"
              >
                {label}
              </button>
            );
          })}
        </div>

        {/* Scrollable message history */}
        <div className="custom-scrollbar min-h-0 flex-1 overflow-y-auto px-4 py-3">
          {loadingHistory && messages.length === 0 ? (
            <div
              role="status"
              className="flex items-center gap-2 py-8 text-xs text-muted-foreground"
            >
              <Loader2 className="size-4 motion-safe:animate-spin text-primary" />
              <span>
                {translate("agent:copilotLoadingHistory", { defaultValue: "正在加载历史对话…" })}
              </span>
            </div>
          ) : (
            <div className="space-y-4">
              {historyError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 border-l-2 border-destructive bg-destructive/5 px-3 py-2 text-xs text-destructive"
                >
                  <AlertCircle className="mt-0.5 size-3.5 shrink-0" />
                  <span className="break-words">{historyError}</span>
                </div>
              )}

              {messages.length === 0 ? (
                <p className="border-y border-border/50 py-6 text-center text-xs leading-relaxed text-muted-foreground">
                  {translate("agent:copilotEmptyState", {
                    defaultValue:
                      "向 Copilot 提问以追踪跨文件调用链、核验防御原语或在隔离沙箱中复现漏洞。",
                  })}
                </p>
              ) : (
                <ol className="divide-y divide-border/50">
                  {messages.map((msg, idx) => {
                    const isUser = msg.role === "user";
                    const citations = isUser
                      ? []
                      : extractFallbackLocations(msg.content, msg.cited_locations);
                    const toolCalls = msg.tool_calls ?? [];
                    const promoted = msg.promoted_findings ?? [];
                    const msgLocation =
                      isUser && msg.file_path
                        ? locationLabel(msg.file_path, msg.line_start ?? null, msg.line_end ?? null)
                        : "";

                    return (
                      <li
                        key={msg.id ?? `${msg.role}-${idx}`}
                        data-copilot-role={msg.role}
                        className={cn(
                          "space-y-2.5 py-3.5 first:pt-1",
                          isUser ? "pl-3 border-l-2 border-primary/50" : "",
                        )}
                      >
                        <div className="flex flex-wrap items-baseline justify-between gap-2 text-[11px]">
                          <span
                            className={cn(
                              "font-mono font-semibold uppercase tracking-wider",
                              isUser ? "text-primary" : "text-foreground",
                            )}
                          >
                            {isUser
                              ? translate("agent:copilotRoleUser", { defaultValue: "研究员" })
                              : translate("agent:copilotRoleAssistant", { defaultValue: "Copilot" })}
                          </span>
                          {msgLocation && (
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {msgLocation}
                            </span>
                          )}
                        </div>

                        <p className="whitespace-pre-wrap break-words text-xs leading-relaxed text-foreground/95">
                          {msg.content}
                        </p>

                        {/* Compact tool-call summaries */}
                        {toolCalls.length > 0 && (
                          <div className="space-y-1 border-l-2 border-border-strong/70 pl-2.5 text-[11px]">
                            <div className="flex items-center gap-1 font-medium text-muted-foreground">
                              <Wrench className="size-3 shrink-0" />
                              <span>
                                {translate("agent:copilotToolCallsTitle", {
                                  count: toolCalls.length,
                                  defaultValue: "调用工具 ({{count}})",
                                })}
                              </span>
                            </div>
                            <ul className="space-y-1">
                              {toolCalls.map((tool, toolIdx) => (
                                <li
                                  key={`${tool.name}-${toolIdx}`}
                                  className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5"
                                >
                                  <span className="font-mono font-medium text-primary">
                                    {tool.name}
                                  </span>
                                  <span className="min-w-0 flex-1 break-words text-muted-foreground">
                                    {tool.summary}
                                  </span>
                                </li>
                              ))}
                            </ul>
                          </div>
                        )}

                        {/* Clickable cited file:line locations */}
                        {citations.length > 0 && (
                          <div className="space-y-1 text-[11px]">
                            <div className="font-medium text-muted-foreground">
                              {translate("agent:copilotCitedLocations", {
                                defaultValue: "引用源码",
                              })}
                            </div>
                            <div className="flex flex-wrap gap-x-3 gap-y-1">
                              {citations.map((loc, locIdx) => {
                                const label =
                                  locationLabel(
                                    loc.file_path,
                                    loc.line_start ?? null,
                                    loc.line_end ?? null,
                                  ) || loc.file_path;
                                return onOpenSource ? (
                                  <button
                                    key={`${label}-${locIdx}`}
                                    type="button"
                                    onClick={() =>
                                      onOpenSource({
                                        filePath: loc.file_path,
                                        lineStart: loc.line_start ?? undefined,
                                        lineEnd: loc.line_end ?? undefined,
                                      })
                                    }
                                    className="inline-flex items-center gap-1 font-mono text-primary underline-offset-2 hover:underline"
                                  >
                                    <FileCode2 className="size-3 shrink-0" />
                                    <span className="break-all">{label}</span>
                                  </button>
                                ) : (
                                  <span
                                    key={`${label}-${locIdx}`}
                                    className="font-mono text-muted-foreground"
                                  >
                                    {label}
                                  </span>
                                );
                              })}
                            </div>
                          </div>
                        )}

                        {/* Auto-promoted verified findings */}
                        {promoted.length > 0 && (
                          <div className="space-y-1.5 border-l-2 border-success bg-success/5 py-1.5 pl-2.5 pr-2 text-xs">
                            <div className="flex items-center gap-1.5 text-[11px] font-semibold text-success">
                              <CheckCircle2 className="size-3.5 shrink-0" />
                              <span>
                                {translate("agent:copilotPromotedFindings", {
                                  defaultValue: "已晋升为已验证漏洞",
                                })}
                              </span>
                            </div>
                            <ul className="divide-y divide-border/40">
                              {promoted.map((item) => {
                                const loc = locationLabel(
                                  item.file_path,
                                  item.line_start ?? null,
                                  item.line_end ?? null,
                                );
                                return (
                                  <li
                                    key={item.id}
                                    className="flex flex-wrap items-center justify-between gap-2 py-1"
                                  >
                                    <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                                      <Severity value={item.severity} />
                                      <span className="break-words font-medium text-foreground">
                                        {item.title}
                                      </span>
                                      {loc && (
                                        <span className="break-all font-mono text-[11px] text-muted-foreground">
                                          {loc}
                                        </span>
                                      )}
                                    </div>
                                    {onSelectFinding && (
                                      <button
                                        type="button"
                                        onClick={() => onSelectFinding(item.id)}
                                        className="inline-flex shrink-0 items-center gap-0.5 text-[11px] font-medium text-primary underline-offset-2 hover:underline"
                                      >
                                        <span>
                                          {translate("agent:copilotOpenFinding", {
                                            defaultValue: "查看漏洞",
                                          })}
                                        </span>
                                        <ArrowUpRight className="size-3" />
                                      </button>
                                    )}
                                  </li>
                                );
                              })}
                            </ul>
                          </div>
                        )}
                      </li>
                    );
                  })}
                </ol>
              )}

              {asking && (
                <div
                  role="status"
                  className="flex items-center gap-2 py-2 text-xs text-muted-foreground"
                >
                  <Loader2 className="size-3.5 motion-safe:animate-spin text-primary" />
                  <span>{translate("agent:copilotSending", { defaultValue: "研判中…" })}</span>
                </div>
              )}

              {askError && (
                <div
                  role="alert"
                  className="flex items-start gap-2 border-l-2 border-destructive bg-destructive/5 px-3 py-2 text-xs text-destructive"
                >
                  <AlertCircle className="mt-0.5 size-3.5 shrink-0" />
                  <span className="break-words">{askError}</span>
                </div>
              )}
              <div ref={endOfMessagesRef} />
            </div>
          )}
        </div>

        {/* Input composer */}
        <form
          onSubmit={handleFormSubmit}
          className="shrink-0 space-y-2 border-t border-border/60 bg-background/40 px-4 py-3"
        >
          <Textarea
            value={question}
            onChange={(event) => setQuestion(event.target.value)}
            onKeyDown={handleTextareaKeyDown}
            disabled={asking}
            rows={2}
            aria-label={translate("agent:copilotInputLabel", { defaultValue: "向 Copilot 提问" })}
            placeholder={translate("agent:copilotInputPlaceholder", {
              defaultValue: "输入研判问题，或点击上方快捷指令…",
            })}
            className="min-h-[3.5rem] resize-none bg-background text-xs"
          />
          <div className="flex items-center justify-end gap-2">
            <Button
              type="submit"
              size="sm"
              disabled={asking || !question.trim()}
              className="h-7 gap-1.5 px-3 text-xs"
            >
              {asking ? (
                <Loader2 className="size-3.5 motion-safe:animate-spin" />
              ) : (
                <Send className="size-3.5" />
              )}
              <span>
                {asking
                  ? translate("agent:copilotSending", { defaultValue: "研判中…" })
                  : translate("agent:copilotSend", { defaultValue: "发送" })}
              </span>
            </Button>
          </div>
        </form>
      </aside>
    </div>
  );
}
