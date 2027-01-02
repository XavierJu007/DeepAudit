import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { AlertTriangle, Check, Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { PocReplayResponse } from "@/shared/api/interactiveWorkbench";
import { cn } from "@/shared/utils/utils";
import { DiffCodeBlock } from "./DiffCodeBlock";

export interface ReplayResultSectionProps {
  replayResult: PocReplayResponse;
  copiedKey: string | null;
  onCopyText: (key: string, value: string, successMessage: string) => void | Promise<void>;
}

export function ReplayResultSection({
  replayResult,
  copiedKey,
  onCopyText,
}: ReplayResultSectionProps) {
  const { t: translate } = useTranslation();

  const responseHeaders = replayResult.headers ?? replayResult.response_headers ?? null;
  const responseBody = replayResult.body ?? replayResult.response_body ?? "";
  const isTruncated = Boolean(replayResult.truncated ?? replayResult.body_truncated);
  const provenanceEntries = useMemo(() => {
    const prov = replayResult.sandbox_provenance;
    if (!prov || typeof prov !== "object") return [];
    const items: Array<{ label: string; value: string }> = [];
    if (typeof prov.image === "string" && prov.image) {
      items.push({ label: "image", value: prov.image });
    }
    if (typeof prov.network_mode === "string" && prov.network_mode) {
      items.push({ label: "network", value: prov.network_mode });
    }
    if (typeof prov.user === "string" && prov.user) {
      items.push({ label: "user", value: prov.user });
    }
    if (Array.isArray(prov.cap_drop) && prov.cap_drop.length > 0) {
      items.push({ label: "cap_drop", value: prov.cap_drop.join(",") });
    }
    if (Array.isArray(prov.command) && prov.command.length > 0) {
      items.push({ label: "cmd", value: prov.command.join(" ") });
    }
    return items;
  }, [replayResult.sandbox_provenance]);

  return (
    <section className="space-y-3 border-t border-border/70 pt-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
          <h4 className="font-semibold text-foreground">
            {translate("agent:replayResultHeading", { defaultValue: "重放结果" })}
          </h4>
          <span
            className={cn(
              "inline-flex items-center gap-1.5 font-medium",
              replayResult.ok
                ? "text-emerald-700 dark:text-emerald-300"
                : "text-destructive",
            )}
          >
            <span
              aria-hidden="true"
              className={cn(
                "size-1.5 rounded-full",
                replayResult.ok ? "bg-emerald-500" : "bg-destructive",
              )}
            />
            {replayResult.ok
              ? translate("agent:replayStatusOk", { defaultValue: "执行成功" })
              : translate("agent:replayStatusFailed", { defaultValue: "执行未通过" })}
          </span>
          {typeof replayResult.exit_code === "number" && (
            <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
              {translate("agent:replayExitCode", {
                code: replayResult.exit_code,
                defaultValue: `退出码 ${replayResult.exit_code}`,
              })}
            </span>
          )}
          {typeof replayResult.status_code === "number" && (
            <span className="font-mono text-[11px] font-semibold tabular-nums text-foreground">
              {translate("agent:replayHttpStatusCode", {
                code: replayResult.status_code,
                defaultValue: `状态码 ${replayResult.status_code}`,
              })}
            </span>
          )}
          {typeof replayResult.baseline_status_code === "number" && (
            <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
              {translate("agent:replayBaselineStatusCode", {
                code: replayResult.baseline_status_code,
                defaultValue: `基线 ${replayResult.baseline_status_code}`,
              })}
            </span>
          )}
          {typeof replayResult.elapsed_ms === "number" && (
            <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
              {translate("agent:replayElapsedMs", {
                ms: replayResult.elapsed_ms,
                defaultValue: `耗时 ${replayResult.elapsed_ms} ms`,
              })}
            </span>
          )}
          {isTruncated && (
            <span className="font-mono text-[11px] text-amber-700 dark:text-amber-300">
              {translate("agent:replayBodyTruncated", {
                defaultValue: "响应体已截断 (256KB 上限)",
              })}
            </span>
          )}
        </div>

        {(replayResult.stdout || responseBody) && (
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1 border-border/70 bg-transparent px-2 text-xs"
            onClick={() =>
              void onCopyText(
                "replay-output",
                replayResult.mode === "sandbox"
                  ? [replayResult.stdout, replayResult.stderr].filter(Boolean).join("\n")
                  : responseBody,
                translate("agent:replayCopiedOutput", { defaultValue: "已复制输出" }),
              )
            }
          >
            {copiedKey === "replay-output" ? (
              <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
            ) : (
              <Copy className="size-3" />
            )}
            {translate("agent:replayCopyOutput", { defaultValue: "复制输出" })}
          </Button>
        )}
      </div>

      {replayResult.warning && (
        <div
          role="status"
          className="flex items-start gap-2 border-l-2 border-amber-500/70 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200"
        >
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
          <span>{replayResult.warning}</span>
        </div>
      )}

      {replayResult.error && (
        <p role="alert" className="text-xs text-destructive">
          {replayResult.error}
        </p>
      )}

      {provenanceEntries.length > 0 && (
        <dl className="flex flex-wrap items-center gap-x-4 gap-y-1 border-y border-border/50 py-2 font-mono text-[11px] text-muted-foreground">
          {provenanceEntries.map((item) => (
            <div key={item.label} className="inline-flex items-baseline gap-1.5">
              <dt className="text-muted-foreground/80">{item.label}:</dt>
              <dd className="break-all text-foreground">{item.value}</dd>
            </div>
          ))}
        </dl>
      )}

      {replayResult.mode === "sandbox" && (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="space-y-1">
            <h5 className="font-mono text-[11px] font-medium text-muted-foreground">
              {translate("agent:replayStdout", { defaultValue: "标准输出 (stdout)" })}
            </h5>
            <pre className="custom-scrollbar max-h-56 overflow-auto whitespace-pre-wrap break-all border border-border/70 bg-surface-sunken p-3 font-mono text-xs text-foreground">
              {replayResult.stdout ||
                translate("agent:replayNoOutput", { defaultValue: "无输出" })}
            </pre>
          </div>
          <div className="space-y-1">
            <h5 className="font-mono text-[11px] font-medium text-muted-foreground">
              {translate("agent:replayStderr", { defaultValue: "标准错误 (stderr)" })}
            </h5>
            <pre className="custom-scrollbar max-h-56 overflow-auto whitespace-pre-wrap break-all border border-border/70 bg-surface-sunken p-3 font-mono text-xs text-rose-700 dark:text-rose-300">
              {replayResult.stderr ||
                translate("agent:replayNoOutput", { defaultValue: "无输出" })}
            </pre>
          </div>
        </div>
      )}

      {replayResult.mode === "http_target" && (
        <div className="space-y-3">
          {responseHeaders && Object.keys(responseHeaders).length > 0 && (
            <div className="space-y-1">
              <h5 className="font-mono text-[11px] font-medium text-muted-foreground">
                {translate("agent:replayResponseHeaders", { defaultValue: "响应头" })}
              </h5>
              <dl className="max-h-36 divide-y divide-border/40 overflow-auto border border-border/70 bg-surface-sunken px-3 py-1 font-mono text-[11px]">
                {Object.entries(responseHeaders).map(([k, v]) => (
                  <div key={k} className="flex flex-wrap gap-x-2 py-1">
                    <dt className="font-medium text-muted-foreground">{k}:</dt>
                    <dd className="break-all text-foreground">{v}</dd>
                  </div>
                ))}
              </dl>
            </div>
          )}

          <div className="space-y-1">
            <h5 className="font-mono text-[11px] font-medium text-muted-foreground">
              {translate("agent:replayResponseBody", { defaultValue: "响应体" })}
            </h5>
            <pre className="custom-scrollbar max-h-56 overflow-auto whitespace-pre-wrap break-all border border-border/70 bg-surface-sunken p-3 font-mono text-xs text-foreground">
              {responseBody || translate("agent:replayNoOutput", { defaultValue: "无输出" })}
            </pre>
          </div>

          {replayResult.diff && replayResult.diff.trim() && (
            <div className="space-y-1">
              <h5 className="font-mono text-[11px] font-medium text-muted-foreground">
                {translate("agent:replayResponseDiff", {
                  defaultValue: "基线响应 Diff",
                })}
              </h5>
              <DiffCodeBlock diff={replayResult.diff} />
            </div>
          )}
        </div>
      )}
    </section>
  );
}
