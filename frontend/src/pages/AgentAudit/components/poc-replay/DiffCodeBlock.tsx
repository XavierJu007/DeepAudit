import { cn } from "@/shared/utils/utils";

function diffLineStyle(line: string): string {
  if (line.startsWith("---") || line.startsWith("+++")) {
    return "border-l-2 border-transparent bg-muted/40 font-semibold text-muted-foreground";
  }
  if (line.startsWith("@@")) {
    return "border-l-2 border-primary/50 bg-primary/10 font-medium text-primary";
  }
  if (line.startsWith("+")) {
    return "border-l-2 border-[hsl(var(--diff-add))] bg-[hsl(var(--diff-add-bg))] text-emerald-700 dark:text-emerald-300";
  }
  if (line.startsWith("-")) {
    return "border-l-2 border-[hsl(var(--diff-remove))] bg-[hsl(var(--diff-remove-bg))] text-rose-700 dark:text-rose-300";
  }
  return "border-l-2 border-transparent text-foreground/85";
}

export function DiffCodeBlock({ diff }: { diff: string }) {
  return (
    <pre
      className="custom-scrollbar max-h-64 overflow-auto border border-border/70 bg-surface-sunken py-2 font-mono text-xs leading-6"
      tabIndex={0}
    >
      <code>
        {diff.split(/\r?\n/).map((line, index) => (
          <span key={index} className={cn("block min-w-max whitespace-pre px-3", diffLineStyle(line))}>
            {line}
          </span>
        ))}
      </code>
    </pre>
  );
}
