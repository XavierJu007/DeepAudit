import type { RefObject } from "react";
import { AlertCircle, Loader2 } from "lucide-react";
import type { SourceFileResponse } from "@/shared/api/interactiveWorkbench";
import { cn } from "@/shared/utils/utils";
import { CodeSyntaxLine, resolveCodeLanguage } from "../CodeSyntaxLine";
import { getRoleStyle } from "./helpers";

export interface SourceCodePaneProps {
  label?: string;
  filePath: string;
  role?: string | null;
  data: SourceFileResponse | null;
  loading: boolean;
  error: string | null;
  highlightedLines: Set<number>;
  firstHighlightNo: number | null;
  lineRoleMap?: Map<number, string>;
  firstHighlightedRef?: RefObject<HTMLDivElement | null>;
  loadingText: string;
  emptyText: string;
}

export function SourceCodePane({
  label,
  filePath,
  role,
  data,
  loading,
  error,
  highlightedLines,
  firstHighlightNo,
  lineRoleMap,
  firstHighlightedRef,
  loadingText,
  emptyText,
}: SourceCodePaneProps) {
  const resolvedLang = resolveCodeLanguage(data?.language, data?.file_path || filePath);
  const activeRoleStyle = getRoleStyle(role);

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col">
      {label && (
        <div className="flex shrink-0 items-center justify-between gap-2 border-b border-border/50 bg-background/50 px-3 py-1.5 text-[11px]">
          <div className="flex min-w-0 items-center gap-1.5">
            <span aria-hidden="true" className={cn("size-1.5 shrink-0 rounded-full", activeRoleStyle.dot)} />
            <span className="shrink-0 font-medium text-muted-foreground">{label}</span>
            <span className="truncate font-mono text-foreground" title={data?.file_path || filePath}>
              {data?.file_path || filePath}
            </span>
          </div>
          {data?.language && (
            <span className="shrink-0 font-mono lowercase text-muted-foreground">{data.language}</span>
          )}
        </div>
      )}
      <div className="custom-scrollbar min-h-0 flex-1 overflow-auto bg-surface-sunken">
        {loading ? (
          <div role="status" className="flex items-center gap-2 px-4 py-8 text-xs text-muted-foreground">
            <Loader2 className="size-4 motion-safe:animate-spin text-primary" />
            <span>{loadingText}</span>
          </div>
        ) : error ? (
          <div
            role="alert"
            className="m-4 flex items-start gap-2 border-l-2 border-destructive bg-destructive/5 px-3 py-2.5 text-xs text-destructive"
          >
            <AlertCircle className="mt-0.5 size-4 shrink-0" />
            <span className="break-words">{error}</span>
          </div>
        ) : !data || data.lines.length === 0 ? (
          <p className="px-4 py-8 text-center text-xs text-muted-foreground">{emptyText}</p>
        ) : (
          <div className="py-2 font-mono text-xs leading-6" tabIndex={0}>
            {data.lines.map((entry) => {
              const isHighlighted = highlightedLines.has(entry.line_no);
              const isFirstHighlight = entry.line_no === firstHighlightNo;
              const hopRole = lineRoleMap?.get(entry.line_no);
              const rowStyle = isHighlighted
                ? getRoleStyle(hopRole ?? role)
                : hopRole
                  ? getRoleStyle(hopRole)
                  : null;
              return (
                <div
                  key={entry.line_no}
                  ref={isFirstHighlight ? firstHighlightedRef : undefined}
                  data-line={entry.line_no}
                  data-highlighted={isHighlighted ? "true" : "false"}
                  data-hop-role={hopRole ?? undefined}
                  className={cn(
                    "flex min-w-max border-l-2 pr-4 transition-colors",
                    isHighlighted
                      ? cn(rowStyle?.border, rowStyle?.rowBg, "text-foreground")
                      : hopRole
                        ? cn(rowStyle?.border, "bg-surface-hover/25 text-foreground/90 hover:bg-surface-hover/40")
                        : "border-transparent text-foreground/85 hover:bg-surface-hover/40",
                  )}
                >
                  <span
                    aria-hidden="true"
                    className={cn(
                      "mr-3 inline-block w-14 shrink-0 select-none border-r border-border/60 pr-2.5 text-right tabular-nums",
                      isHighlighted
                        ? cn("font-semibold", rowStyle?.lineNo)
                        : hopRole
                          ? cn("font-medium", rowStyle?.lineNo)
                          : "text-muted-foreground",
                    )}
                  >
                    {entry.line_no}
                  </span>
                  <CodeSyntaxLine text={entry.text} language={resolvedLang} />
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
