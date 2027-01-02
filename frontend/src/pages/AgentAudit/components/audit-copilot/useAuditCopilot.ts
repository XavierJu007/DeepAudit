import {
  type FormEvent,
  type KeyboardEvent as ReactKeyboardEvent,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import {
  askAuditCopilot,
  type CopilotHistoryMessage,
  type CopilotPromotedFinding,
  getAuditCopilotHistory,
} from "@/shared/api/interactiveWorkbench";
import { locationLabel } from "../../workbench";
import type { CopilotContextTarget } from "./types";

interface UseAuditCopilotOptions {
  taskId: string;
  open: boolean;
  context?: CopilotContextTarget | null;
  onFindingsPromoted?: (promoted: CopilotPromotedFinding[]) => void;
}

/** Manages Audit Copilot conversation state, history loading, and question submission. */
export function useAuditCopilot({
  taskId,
  open,
  context,
  onFindingsPromoted,
}: UseAuditCopilotOptions) {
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

  return {
    messages,
    loadingHistory,
    historyError,
    question,
    setQuestion,
    asking,
    askError,
    allowSandbox,
    setAllowSandbox,
    promoteFindings,
    setPromoteFindings,
    endOfMessagesRef,
    contextLabel,
    submitQuestion,
    handleFormSubmit,
    handleTextareaKeyDown,
  };
}
