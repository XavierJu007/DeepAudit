import { useTranslation } from "react-i18next";
import type { ReactNode } from "react";
import { Loader2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { ThemedSelect, type ThemedSelectProps } from "@/components/ui/ThemedSelect";
import { cn } from "@/shared/utils/utils";
import type { AuditResource } from "../hooks/useAgentAuditState";
import { severityLabels } from "../workbench";

const SEVERITY_DOT_TEXT: Record<string, { dot: string; text: string }> = {
  critical: { dot: "bg-severity-critical", text: "text-severity-critical" },
  high: { dot: "bg-severity-high", text: "text-severity-high" },
  medium: { dot: "bg-severity-medium", text: "text-severity-medium" },
  low: { dot: "bg-severity-low", text: "text-severity-low" },
  info: { dot: "bg-severity-info", text: "text-severity-info" },
};

export function Tag({ children, className }: { children: ReactNode; className?: string }) {
  return <Badge variant="outline" className={cn("max-w-full rounded-sm border-border/50 bg-transparent px-1.5 py-0 text-[11px] font-medium normal-case tracking-normal", className)}>{children}</Badge>;
}

export function Severity({ value }: { value: string }) {
  const style = SEVERITY_DOT_TEXT[value] ?? SEVERITY_DOT_TEXT.info;
  return (
    <span className={cn("inline-flex items-center gap-1.5 text-xs font-semibold", style.text)}>
      <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", style.dot)} />
      {severityLabels[value] ?? value}
    </span>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="rounded-lg border border-dashed border-border px-4 py-7 text-center text-sm text-muted-foreground">{children}</p>;
}

export function ResourceView<T>({ resource, label, children }: {
  resource: AuditResource<T>; label: string; children: (data: T) => ReactNode;
}) {
  const { t: translate } = useTranslation();
  return <>
    {resource.error && <div role="alert" className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-destructive/35 px-3 py-2 text-sm">
      <span>{translate("agent:resourceLoadError", { label })} <span className="text-muted-foreground">{resource.error}</span></span>
      <Button size="sm" variant="outline" onClick={resource.refresh}>{translate("common:retry")}</Button>
    </div>}
    {resource.data !== null ? children(resource.data) : !resource.error && <div role="status" className="flex items-center gap-2 p-4 text-sm text-muted-foreground">
      <Loader2 className="size-4 motion-safe:animate-spin" />{translate("agent:loadingResource", { label })}
    </div>}
  </>;
}

export interface FilterSelectProps extends ThemedSelectProps {
  "aria-label"?: string;
}

export function FilterSelect({
  "aria-label": nativeAriaLabel,
  ariaLabel,
  className,
  triggerClassName,
  ...props
}: FilterSelectProps) {
  return (
    <ThemedSelect
      {...props}
      ariaLabel={ariaLabel ?? nativeAriaLabel}
      triggerClassName={cn(
        "h-9 w-auto min-w-[7.5rem] max-w-full px-2.5 text-sm font-sans",
        className,
        triggerClassName,
      )}
    />
  );
}

export function RecordFields({ record }: { record: Record<string, unknown> }) {
  return <dl className="divide-y divide-border/60">
    {Object.entries(record).map(([key, value]) => <div key={key} className="grid min-w-0 gap-1 py-2 text-sm sm:grid-cols-[minmax(7rem,1fr)_3fr] sm:gap-4">
      <dt className="break-words font-mono text-xs text-muted-foreground">{key}</dt>
      <dd className="min-w-0 whitespace-pre-wrap break-words">{typeof value === "object" && value !== null
        ? <pre className="whitespace-pre-wrap break-all font-mono text-xs leading-relaxed">{JSON.stringify(value, null, 2)}</pre>
        : String(value ?? "—")}</dd>
    </div>)}
  </dl>;
}

const syntaxTokens = /("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\/.*$|#.*$|\b(?:function|class|def|return|const|let|var|if|else|for|while|import|from|export|async|await|try|catch|throw|new|public|private|static|void|int|true|false|null|None|SELECT|WHERE|FROM)\b|\b\d+(?:\.\d+)?\b)/g;

export function EvidenceCode({ code, start = 1, diff = false }: { code: string; start?: number; diff?: boolean }) {
  return <pre className="max-h-80 overflow-auto rounded-lg border border-border bg-surface-sunken py-2 text-xs leading-6" tabIndex={0}>
    <code>{code.split(/\r?\n/).map((line, index) => <span key={index} className={cn("flex min-w-max",
      diff && line.startsWith("+") && "border-l-2 border-[hsl(var(--diff-add))] bg-[hsl(var(--diff-add-bg))]",
      diff && line.startsWith("-") && "border-l-2 border-[hsl(var(--diff-remove))] bg-[hsl(var(--diff-remove-bg))]")}>
      <span aria-hidden="true" className="mr-3 inline-block w-12 shrink-0 select-none border-r border-border pr-2 text-right text-muted-foreground">{start + index}</span>
      <span className="pr-4">{line.split(syntaxTokens).map((token, part) => {
        if (part % 2 === 0) return token;
        const color = /^['"]/.test(token) ? "text-[hsl(var(--diff-add))]" :
          /^(\/\/|#)/.test(token) ? "text-muted-foreground" : "text-primary";
        return <span key={part} className={color}>{token}</span>;
      })}</span>
    </span>)}</code>
  </pre>;
}
