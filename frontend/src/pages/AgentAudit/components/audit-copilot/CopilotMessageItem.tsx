import { ArrowUpRight, CheckCircle2, FileCode2, Wrench } from "lucide-react";
import { useTranslation } from "react-i18next";
import type {
  CopilotHistoryMessage,
  SourceLocationTarget,
} from "@/shared/api/interactiveWorkbench";
import { cn } from "@/shared/utils/utils";
import { locationLabel } from "../../workbench";
import { Severity } from "../WorkbenchUI";
import { extractFallbackLocations } from "./helpers";

export interface CopilotMessageItemProps {
  msg: CopilotHistoryMessage;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  onSelectFinding?: (findingId: string) => void;
}

export function CopilotMessageItem({
  msg,
  onOpenSource,
  onSelectFinding,
}: CopilotMessageItemProps) {
  const { t: translate } = useTranslation();
  const isUser = msg.role === "user";
  const citations = isUser ? [] : extractFallbackLocations(msg.content, msg.cited_locations);
  const toolCalls = msg.tool_calls ?? [];
  const promoted = msg.promoted_findings ?? [];
  const msgLocation =
    isUser && msg.file_path
      ? locationLabel(msg.file_path, msg.line_start ?? null, msg.line_end ?? null)
      : "";

  return (
    <li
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
          <span className="font-mono text-[11px] text-muted-foreground">{msgLocation}</span>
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
                <span className="font-mono font-medium text-primary">{tool.name}</span>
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
                locationLabel(loc.file_path, loc.line_start ?? null, loc.line_end ?? null) ||
                loc.file_path;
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
                <span key={`${label}-${locIdx}`} className="font-mono text-muted-foreground">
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
                    <span className="break-words font-medium text-foreground">{item.title}</span>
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
}
