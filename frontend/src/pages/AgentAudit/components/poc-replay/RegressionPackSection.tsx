import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { Check, Copy, Download, FileCode2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import type { RegressionPackResponse } from "@/shared/api/interactiveWorkbench";
import { cn, downloadBlob } from "@/shared/utils/utils";
import { DiffCodeBlock } from "./DiffCodeBlock";
import { dualProofOutcomeTone } from "./helpers";

export type RegressionPackTab = "test" | "diff" | "pr";

export interface RegressionPackSectionProps {
  findingId: string;
  isStatic: boolean;
  canRunDualProofInPack: boolean;
  verifyPackInSandbox: boolean;
  onVerifyPackInSandboxChange: (checked: boolean) => void;
  packError: string | null;
  regressionPack: RegressionPackResponse | null;
  packTab: RegressionPackTab;
  onPackTabChange: (tab: RegressionPackTab) => void;
  copiedKey: string | null;
  onCopyText: (key: string, value: string, successMessage: string) => void | Promise<void>;
}

export function RegressionPackSection({
  findingId,
  isStatic,
  canRunDualProofInPack,
  verifyPackInSandbox,
  onVerifyPackInSandboxChange,
  packError,
  regressionPack,
  packTab,
  onPackTabChange,
  copiedKey,
  onCopyText,
}: RegressionPackSectionProps) {
  const { t: translate } = useTranslation();

  const activePackContent = useMemo(() => {
    if (!regressionPack) return { filename: "", content: "", mime: "text/plain;charset=utf-8" };
    const safeId = findingId.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 48) || "finding";
    if (packTab === "test") {
      return {
        filename: regressionPack.test_filename || `test_regression_${safeId}.py`,
        content: regressionPack.test_code || "",
        mime: "text/plain;charset=utf-8",
      };
    }
    if (packTab === "diff") {
      return {
        filename: `shadowlens-${safeId}.patch`,
        content: regressionPack.fix_diff || "",
        mime: "text/x-patch;charset=utf-8",
      };
    }
    return {
      filename: `shadowlens-${safeId}-pr.md`,
      content: regressionPack.pr_markdown || "",
      mime: "text/markdown;charset=utf-8",
    };
  }, [findingId, packTab, regressionPack]);

  return (
    <section className="space-y-3 border-t border-border/70 pt-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <FileCode2 className="size-4 text-primary" />
          <h4 className="text-xs font-semibold text-foreground">
            {translate("agent:regressionPackSectionTitle", {
              defaultValue: "回归测试与补丁包",
            })}
          </h4>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {canRunDualProofInPack ? (
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
              <ChoiceIndicator
                type="checkbox"
                checked={verifyPackInSandbox}
                aria-label={translate("agent:regressionPackVerifyDualProof", {
                  defaultValue: "同时在隔离沙箱执行双证校验",
                })}
                onChange={(e) => onVerifyPackInSandboxChange(e.target.checked)}
              />
              <span>
                {translate("agent:regressionPackVerifyDualProof", {
                  defaultValue: "同时在隔离沙箱执行双证校验",
                })}
              </span>
            </label>
          ) : isStatic ? (
            <span className="text-[11px] text-muted-foreground">
              {translate("agent:regressionPackStaticSkipNotice", {
                defaultValue:
                  "静态推导模板（Tier C）不会自动传入 Python 双证沙箱，仅生成离线回归测试与补丁说明。",
              })}
            </span>
          ) : null}
        </div>
      </div>

      {packError && (
        <div
          role="alert"
          className="border-l-2 border-destructive bg-destructive/5 px-3 py-2 text-xs text-destructive"
        >
          {packError}
        </div>
      )}

      {regressionPack && (
        <div className="space-y-3 border border-border/70 bg-background/60 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 pb-2">
            <div
              role="tablist"
              aria-label={translate("agent:regressionPackSectionTitle", {
                defaultValue: "回归测试与补丁包",
              })}
              className="flex flex-wrap items-center gap-4 text-xs"
            >
              {(
                [
                  {
                    key: "test",
                    label: translate("agent:regressionPackTabTest", {
                      defaultValue: "回归测试",
                    }),
                  },
                  {
                    key: "diff",
                    label: translate("agent:regressionPackTabDiff", {
                      defaultValue: "修复补丁 Diff",
                    }),
                  },
                  {
                    key: "pr",
                    label: translate("agent:regressionPackTabPr", {
                      defaultValue: "PR 说明 (Markdown)",
                    }),
                  },
                ] as const
              ).map((item) => (
                <button
                  key={item.key}
                  type="button"
                  role="tab"
                  aria-selected={packTab === item.key}
                  onClick={() => onPackTabChange(item.key)}
                  className={cn(
                    "-mb-[9px] border-b-2 pb-2 font-medium transition-colors",
                    packTab === item.key
                      ? "border-primary text-foreground"
                      : "border-transparent text-muted-foreground hover:text-foreground",
                  )}
                >
                  {item.label}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {activePackContent.filename && (
                <span className="mr-1 font-mono text-[11px] text-muted-foreground">
                  {activePackContent.filename}
                </span>
              )}
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={!activePackContent.content}
                className="h-7 gap-1 border-border/70 bg-transparent px-2 text-xs"
                onClick={() =>
                  void onCopyText(
                    `pack-${packTab}`,
                    activePackContent.content,
                    translate("agent:regressionPackCopied", {
                      defaultValue: "已复制到剪贴板",
                    }),
                  )
                }
              >
                {copiedKey === `pack-${packTab}` ? (
                  <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
                ) : (
                  <Copy className="size-3" />
                )}
                {translate("agent:regressionPackCopy", { defaultValue: "复制当前内容" })}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={!activePackContent.content}
                className="h-7 gap-1 border-border/70 bg-transparent px-2 text-xs"
                onClick={() => {
                  const text = activePackContent.content.endsWith("\n")
                    ? activePackContent.content
                    : `${activePackContent.content}\n`;
                  downloadBlob(
                    new Blob([text], { type: activePackContent.mime }),
                    activePackContent.filename,
                  );
                }}
              >
                <Download className="size-3" />
                {translate("agent:regressionPackDownload", { defaultValue: "下载文件" })}
              </Button>
            </div>
          </div>

          {regressionPack.dual_proof_skipped_reason && (
            <p className="border-l-2 border-amber-500/60 bg-amber-500/5 px-2.5 py-1.5 text-xs text-amber-800 dark:text-amber-200">
              {regressionPack.dual_proof_skipped_reason}
            </p>
          )}

          {regressionPack.dual_proof_result && (() => {
            const dualProof = regressionPack.dual_proof_result as Record<string, unknown>;
            const outcome =
              typeof dualProof.outcome === "string" && dualProof.outcome.trim()
                ? dualProof.outcome.trim()
                : "unknown";
            return (
              <div
                data-dual-proof-outcome={outcome}
                className={cn(
                  "flex flex-wrap items-center gap-x-3 gap-y-1 border-l-2 px-2.5 py-1.5 font-mono text-xs",
                  dualProofOutcomeTone(outcome),
                )}
              >
                <span className="font-sans font-semibold">
                  {translate("agent:regressionPackDualProofOutcome", {
                    defaultValue: "双证校验结果",
                  })}
                  :
                </span>
                <span>{outcome}</span>
                {typeof dualProof.summary === "string" && (
                  <span className="font-sans text-foreground/85">{dualProof.summary}</span>
                )}
              </div>
            );
          })()}

          {activePackContent.content ? (
            packTab === "diff" ? (
              <DiffCodeBlock diff={activePackContent.content} />
            ) : (
              <pre className="custom-scrollbar max-h-64 overflow-auto whitespace-pre-wrap break-words border border-border/70 bg-surface-sunken p-3 font-mono text-xs leading-relaxed text-foreground">
                {activePackContent.content}
              </pre>
            )
          ) : (
            <p className="py-3 text-center text-xs text-muted-foreground">
              {translate("agent:regressionPackEmptyBlock", {
                defaultValue: "此项暂无生成内容",
              })}
            </p>
          )}
        </div>
      )}
    </section>
  );
}
