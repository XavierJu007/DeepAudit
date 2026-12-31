import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Check, Copy, Download, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn, downloadBlob } from "@/shared/utils/utils";

export type DiffRowKind = "header" | "hunk" | "context" | "add" | "remove" | "meta";

export interface UnifiedDiffRow {
  kind: DiffRowKind;
  text: string;
  oldLine: number | null;
  newLine: number | null;
}

export type SplitDiffRow =
  | { kind: "header" | "hunk" | "meta"; text: string }
  | {
      kind: "pair";
      left: { line: number | null; text: string; type: "context" | "remove" } | null;
      right: { line: number | null; text: string; type: "context" | "add" } | null;
    };

const HUNK_HEADER_RE = /^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/;

export function isUnifiedDiff(raw: string | null | undefined): boolean {
  if (typeof raw !== "string") return false;
  const trimmed = raw.trim();
  if (!trimmed) return false;
  return (
    HUNK_HEADER_RE.test(trimmed) ||
    /^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/m.test(trimmed) ||
    (/^---\s+/m.test(trimmed) && /^\+\+\+\s+/m.test(trimmed))
  );
}

export function parseUnifiedDiff(raw: string): UnifiedDiffRow[] {
  const lines = raw.replace(/\r\n/g, "\n").split("\n");
  const rows: UnifiedDiffRow[] = [];
  let oldLine: number | null = null;
  let newLine: number | null = null;
  let inHunk = false;

  for (const line of lines) {
    if (line.startsWith("diff --git ") || line.startsWith("index ")) {
      inHunk = false;
      rows.push({ kind: "header", text: line, oldLine: null, newLine: null });
      continue;
    }
    if (line.startsWith("--- ") || line.startsWith("+++ ")) {
      inHunk = false;
      rows.push({ kind: "header", text: line, oldLine: null, newLine: null });
      continue;
    }
    const hunkMatch = HUNK_HEADER_RE.exec(line);
    if (hunkMatch) {
      oldLine = Number(hunkMatch[1]);
      newLine = Number(hunkMatch[2]);
      inHunk = true;
      rows.push({ kind: "hunk", text: line, oldLine: null, newLine: null });
      continue;
    }
    if (line.startsWith("\\ No newline")) {
      rows.push({ kind: "meta", text: line, oldLine: null, newLine: null });
      continue;
    }
    if (line.startsWith("+")) {
      rows.push({
        kind: "add",
        text: line.slice(1),
        oldLine: null,
        newLine: inHunk && newLine !== null ? newLine++ : null,
      });
      continue;
    }
    if (line.startsWith("-")) {
      rows.push({
        kind: "remove",
        text: line.slice(1),
        oldLine: inHunk && oldLine !== null ? oldLine++ : null,
        newLine: null,
      });
      continue;
    }
    rows.push({
      kind: "context",
      text: line.startsWith(" ") ? line.slice(1) : line,
      oldLine: inHunk && oldLine !== null ? oldLine++ : null,
      newLine: inHunk && newLine !== null ? newLine++ : null,
    });
  }
  return rows;
}

export function buildSplitDiffRows(rows: UnifiedDiffRow[]): SplitDiffRow[] {
  const result: SplitDiffRow[] = [];
  let i = 0;
  while (i < rows.length) {
    const row = rows[i];
    if (row.kind === "header" || row.kind === "hunk" || row.kind === "meta") {
      result.push({ kind: row.kind, text: row.text });
      i += 1;
      continue;
    }
    if (row.kind === "context") {
      result.push({
        kind: "pair",
        left: { line: row.oldLine, text: row.text, type: "context" },
        right: { line: row.newLine, text: row.text, type: "context" },
      });
      i += 1;
      continue;
    }
    const removes: UnifiedDiffRow[] = [];
    const adds: UnifiedDiffRow[] = [];
    while (i < rows.length && rows[i].kind === "remove") {
      removes.push(rows[i]);
      i += 1;
    }
    while (i < rows.length && rows[i].kind === "add") {
      adds.push(rows[i]);
      i += 1;
    }
    const maxLen = Math.max(removes.length, adds.length);
    for (let j = 0; j < maxLen; j += 1) {
      const rem = removes[j];
      const add = adds[j];
      result.push({
        kind: "pair",
        left: rem ? { line: rem.oldLine, text: rem.text, type: "remove" } : null,
        right: add ? { line: add.newLine, text: add.text, type: "add" } : null,
      });
    }
  }
  return result;
}

function sanitizePatchFilename(findingId?: string, filePath?: string | null): string {
  const base =
    (findingId || filePath?.split(/[\\/]/).pop() || "fix")
      .replace(/[^a-zA-Z0-9._-]/g, "_")
      .slice(0, 64) || "fix";
  return `shadowlens-${base}.patch`;
}

export function VerifiedPatchDiffViewer({
  rawDiff,
  findingId,
  filePath,
  patchVerified,
  copied,
  onCopy,
}: {
  rawDiff: string;
  findingId?: string;
  filePath?: string | null;
  patchVerified: boolean;
  copied: boolean;
  onCopy: () => void;
}) {
  const { t: translate } = useTranslation();
  const [viewMode, setViewMode] = useState<"unified" | "split">("unified");
  const rows = parseUnifiedDiff(rawDiff);
  const splitRows = viewMode === "split" ? buildSplitDiffRows(rows) : [];

  function handleDownload() {
    const content = rawDiff.endsWith("\n") ? rawDiff : `${rawDiff}\n`;
    downloadBlob(
      new Blob([content], { type: "text/x-patch;charset=utf-8" }),
      sanitizePatchFilename(findingId, filePath),
    );
  }

  return (
    <div data-patch-diff-viewer="" className="space-y-1.5 border-t border-border/60 pt-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-foreground">{translate("agent:patchDiffTitle")}</span>
          {patchVerified && (
            <span
              data-patch-diff-verified="true"
              className="inline-flex items-center gap-1 border border-success/45 bg-success/10 px-1.5 py-0.5 text-[11px] font-medium text-success"
            >
              <ShieldCheck className="size-3" />
              {translate("agent:patchStatusVerified")}
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <div
            role="tablist"
            aria-label={translate("agent:patchDiffViewAria")}
            className="inline-flex items-center border-b border-border/70 text-[11px]"
          >
            {(["unified", "split"] as const).map((mode) => {
              const selected = viewMode === mode;
              return (
                <button
                  key={mode}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setViewMode(mode)}
                  className={cn(
                    "-mb-px border-b-2 px-2 pb-1 font-mono transition-colors",
                    selected
                      ? "border-primary font-semibold text-foreground"
                      : "border-transparent text-muted-foreground hover:text-foreground",
                  )}
                >
                  {translate(
                    mode === "unified" ? "agent:patchDiffModeUnified" : "agent:patchDiffModeSplit",
                  )}
                </button>
              );
            })}
          </div>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-6 gap-1 border-border/70 bg-transparent px-2 text-[11px]"
            onClick={onCopy}
          >
            {copied ? (
              <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
            ) : (
              <Copy className="size-3" />
            )}
            {copied ? translate("agent:patchDiffCopied") : translate("agent:patchDiffCopy")}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-6 gap-1 border-border/70 bg-transparent px-2 text-[11px]"
            onClick={handleDownload}
          >
            <Download className="size-3" />
            {translate("agent:patchDiffDownload")}
          </Button>
        </div>
      </div>

      {viewMode === "unified" ? (
        <div
          data-patch-diff-mode="unified"
          className="custom-scrollbar max-h-72 overflow-auto border-y border-border/60 bg-surface-sunken/70 font-mono text-[11px] leading-5"
        >
          <table className="w-full border-collapse">
            <tbody>
              {rows.map((row, idx) => {
                if (row.kind === "header" || row.kind === "hunk" || row.kind === "meta") {
                  return (
                    <tr
                      key={idx}
                      className={cn(
                        row.kind === "hunk"
                          ? "bg-primary/10 text-primary"
                          : "bg-muted/40 text-muted-foreground",
                      )}
                    >
                      <td colSpan={3} className="whitespace-pre px-2.5 py-0.5">
                        {row.text}
                      </td>
                    </tr>
                  );
                }
                const marker = row.kind === "add" ? "+" : row.kind === "remove" ? "-" : " ";
                return (
                  <tr
                    key={idx}
                    className={cn(
                      row.kind === "add" &&
                        "bg-[hsl(var(--diff-add-bg))] text-emerald-800 dark:text-emerald-300",
                      row.kind === "remove" &&
                        "bg-[hsl(var(--diff-remove-bg))] text-rose-800 dark:text-rose-300",
                      row.kind === "context" && "text-foreground/85",
                    )}
                  >
                    <td className="w-9 select-none border-r border-border/40 px-1.5 text-right tabular-nums text-muted-foreground/75">
                      {row.oldLine ?? ""}
                    </td>
                    <td className="w-9 select-none border-r border-border/40 px-1.5 text-right tabular-nums text-muted-foreground/75">
                      {row.newLine ?? ""}
                    </td>
                    <td
                      className={cn(
                        "whitespace-pre px-2",
                        row.kind === "add" && "border-l-2 border-[hsl(var(--diff-add))]",
                        row.kind === "remove" && "border-l-2 border-[hsl(var(--diff-remove))]",
                      )}
                    >
                      <span className="mr-1.5 inline-block w-2 select-none opacity-75">
                        {marker}
                      </span>
                      {row.text}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <div
          data-patch-diff-mode="split"
          className="custom-scrollbar max-h-72 overflow-auto border-y border-border/60 bg-surface-sunken/70 font-mono text-[11px] leading-5"
        >
          <table className="w-full min-w-[34rem] table-fixed border-collapse">
            <thead>
              <tr className="border-b border-border/50 text-[10px] text-muted-foreground">
                <th scope="col" className="w-9 px-1.5 py-0.5 text-right font-normal">
                  #
                </th>
                <th scope="col" className="border-r border-border/60 px-2 py-0.5 text-left font-medium">
                  {translate("agent:patchDiffOriginalCol")}
                </th>
                <th scope="col" className="w-9 px-1.5 py-0.5 text-right font-normal">
                  #
                </th>
                <th scope="col" className="px-2 py-0.5 text-left font-medium">
                  {translate("agent:patchDiffPatchedCol")}
                </th>
              </tr>
            </thead>
            <tbody>
              {splitRows.map((row, idx) => {
                if (row.kind !== "pair") {
                  return (
                    <tr
                      key={idx}
                      className={cn(
                        row.kind === "hunk"
                          ? "bg-primary/10 text-primary"
                          : "bg-muted/40 text-muted-foreground",
                      )}
                    >
                      <td colSpan={4} className="whitespace-pre px-2.5 py-0.5">
                        {row.text}
                      </td>
                    </tr>
                  );
                }
                const leftRem = row.left?.type === "remove";
                const rightAdd = row.right?.type === "add";
                return (
                  <tr key={idx}>
                    <td
                      className={cn(
                        "select-none border-r border-border/30 px-1.5 text-right tabular-nums text-muted-foreground/75",
                        leftRem && "bg-[hsl(var(--diff-remove-bg))]",
                      )}
                    >
                      {row.left?.line ?? ""}
                    </td>
                    <td
                      className={cn(
                        "overflow-x-auto whitespace-pre border-r border-border/60 px-2",
                        leftRem
                          ? "border-l-2 border-l-[hsl(var(--diff-remove))] bg-[hsl(var(--diff-remove-bg))] text-rose-800 dark:text-rose-300"
                          : "text-foreground/85",
                      )}
                    >
                      {row.left ? row.left.text : ""}
                    </td>
                    <td
                      className={cn(
                        "select-none border-r border-border/30 px-1.5 text-right tabular-nums text-muted-foreground/75",
                        rightAdd && "bg-[hsl(var(--diff-add-bg))]",
                      )}
                    >
                      {row.right?.line ?? ""}
                    </td>
                    <td
                      className={cn(
                        "overflow-x-auto whitespace-pre px-2",
                        rightAdd
                          ? "border-l-2 border-l-[hsl(var(--diff-add))] bg-[hsl(var(--diff-add-bg))] text-emerald-800 dark:text-emerald-300"
                          : "text-foreground/85",
                      )}
                    >
                      {row.right ? row.right.text : ""}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
