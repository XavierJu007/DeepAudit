import { Loader2, Send } from "lucide-react";
import type { FormEvent, KeyboardEvent as ReactKeyboardEvent } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";

export interface CopilotComposerProps {
  question: string;
  asking: boolean;
  onQuestionChange: (value: string) => void;
  onKeyDown: (event: ReactKeyboardEvent<HTMLTextAreaElement>) => void;
  onSubmit: (event: FormEvent) => void;
}

export function CopilotComposer({
  question,
  asking,
  onQuestionChange,
  onKeyDown,
  onSubmit,
}: CopilotComposerProps) {
  const { t: translate } = useTranslation();

  return (
    <form
      onSubmit={onSubmit}
      className="shrink-0 space-y-2 border-t border-border/60 bg-background/40 px-4 py-3"
    >
      <Textarea
        value={question}
        onChange={(event) => onQuestionChange(event.target.value)}
        onKeyDown={onKeyDown}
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
  );
}
