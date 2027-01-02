import { Sparkles, X } from "lucide-react";
import { useEffect } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { CopilotComposer } from "./audit-copilot/CopilotComposer";
import { CopilotControls } from "./audit-copilot/CopilotControls";
import { CopilotMessageList } from "./audit-copilot/CopilotMessageList";
import type {
  AuditCopilotDrawerProps,
  CopilotContextTarget,
} from "./audit-copilot/types";
import { useAuditCopilot } from "./audit-copilot/useAuditCopilot";

export type { AuditCopilotDrawerProps, CopilotContextTarget };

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
  const {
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
  } = useAuditCopilot({
    taskId,
    open,
    context,
    onFindingsPromoted,
  });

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

  if (!open) return null;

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

        <CopilotControls
          allowSandbox={allowSandbox}
          onAllowSandboxChange={setAllowSandbox}
          promoteFindings={promoteFindings}
          onPromoteFindingsChange={setPromoteFindings}
          contextLabel={contextLabel}
          hasContext={Boolean(context)}
          onClearContext={onClearContext}
          asking={asking}
          onSelectPreset={(label) => void submitQuestion(label)}
        />

        <CopilotMessageList
          messages={messages}
          loadingHistory={loadingHistory}
          historyError={historyError}
          asking={asking}
          askError={askError}
          endOfMessagesRef={endOfMessagesRef}
          onOpenSource={onOpenSource}
          onSelectFinding={onSelectFinding}
        />

        <CopilotComposer
          question={question}
          asking={asking}
          onQuestionChange={setQuestion}
          onKeyDown={handleTextareaKeyDown}
          onSubmit={handleFormSubmit}
        />
      </aside>
    </div>
  );
}
