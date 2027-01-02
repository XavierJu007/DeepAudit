import { AlertCircle, Loader2 } from "lucide-react";
import type { RefObject } from "react";
import { useTranslation } from "react-i18next";
import type {
  CopilotHistoryMessage,
  SourceLocationTarget,
} from "@/shared/api/interactiveWorkbench";
import { CopilotMessageItem } from "./CopilotMessageItem";

export interface CopilotMessageListProps {
  messages: CopilotHistoryMessage[];
  loadingHistory: boolean;
  historyError: string | null;
  asking: boolean;
  askError: string | null;
  endOfMessagesRef: RefObject<HTMLDivElement | null>;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  onSelectFinding?: (findingId: string) => void;
}

export function CopilotMessageList({
  messages,
  loadingHistory,
  historyError,
  asking,
  askError,
  endOfMessagesRef,
  onOpenSource,
  onSelectFinding,
}: CopilotMessageListProps) {
  const { t: translate } = useTranslation();

  return (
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
              {messages.map((msg, idx) => (
                <CopilotMessageItem
                  key={msg.id ?? `${msg.role}-${idx}`}
                  msg={msg}
                  onOpenSource={onOpenSource}
                  onSelectFinding={onSelectFinding}
                />
              ))}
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
  );
}
