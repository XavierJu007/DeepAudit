import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { isAxiosError } from "axios";
import { Loader2, Plus, Radar, Search } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { expandAgentTaskSlices, type AgentFinding } from "@/shared/api/agentTasks";
import {
  runVariantSweep,
  type SourceLocationTarget,
  type VariantSweepMatch,
  type VariantSweepResponse,
} from "@/shared/api/interactiveWorkbench";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../utils";
import { locationLabel } from "../workbench";

export interface VariantSweepDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  taskId: string;
  projectId?: string;
  finding: AgentFinding;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  onSlicesExpanded?: () => void;
}

function matchKey(match: VariantSweepMatch): string {
  return `${match.project_id}::${match.file_path}:${match.line_start}:${match.line_end ?? match.line_start}`;
}

function extractApiError(error: unknown, fallback: string): string {
  if (isAxiosError(error)) {
    const detail = error.response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail.trim();
  }
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  return fallback;
}

export function VariantSweepDialog({
  open,
  onOpenChange,
  taskId,
  projectId,
  finding,
  onOpenSource,
  onSlicesExpanded,
}: VariantSweepDialogProps) {
  const { t: translate } = useTranslation();
  const [customPattern, setCustomPattern] = useState("");
  const [includeSiblingProjects, setIncludeSiblingProjects] = useState(false);
  const [sweeping, setSweeping] = useState(false);
  const [sweepError, setSweepError] = useState<string | null>(null);
  const [result, setResult] = useState<VariantSweepResponse | null>(null);
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [promoting, setPromoting] = useState(false);

  const resolvedProjectId =
    projectId ??
    (typeof (finding as AgentFinding & { project_id?: unknown }).project_id === "string"
      ? ((finding as AgentFinding & { project_id?: string }).project_id ?? undefined)
      : undefined);

  const isSameProjectMatch = (match: VariantSweepMatch): boolean => {
    const withFlag = match as VariantSweepMatch & { is_same_project?: unknown };
    if (typeof withFlag.is_same_project === "boolean") return withFlag.is_same_project;
    if (resolvedProjectId) return match.project_id === resolvedProjectId;
    return false;
  };

  const rankedMatches = useMemo(() => {
    const list = result?.matches ?? [];
    return [...list].sort((a, b) => (b.score ?? 0) - (a.score ?? 0));
  }, [result?.matches]);

  const promotableMatches = useMemo(
    () => rankedMatches.filter((match) => isSameProjectMatch(match)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [rankedMatches, resolvedProjectId],
  );

  const selectedFilePaths = useMemo(() => {
    const unique = new Set<string>();
    for (const match of promotableMatches) {
      if (selectedKeys.has(matchKey(match)) && match.file_path.trim()) {
        unique.add(match.file_path.trim());
      }
    }
    return [...unique];
  }, [promotableMatches, selectedKeys]);

  const allSelected =
    promotableMatches.length > 0 &&
    promotableMatches.every((match) => selectedKeys.has(matchKey(match)));

  function toggleMatch(key: string) {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  function toggleSelectAll() {
    if (allSelected) {
      setSelectedKeys(new Set());
    } else {
      setSelectedKeys(new Set(promotableMatches.map(matchKey)));
    }
  }

  async function handleRunSweep() {
    if (sweeping) return;
    setSweeping(true);
    setSweepError(null);
    try {
      const res = await runVariantSweep(taskId, finding.id, {
        include_sibling_projects: includeSiblingProjects,
        custom_pattern: customPattern.trim() || null,
      });
      setResult(res);
      setSelectedKeys(new Set());
    } catch (error) {
      const msg = extractApiError(
        error,
        translate("agent:variantSweepFailed", { defaultValue: "变体狩猎失败" }),
      );
      setSweepError(msg);
      toast.error(msg);
    } finally {
      setSweeping(false);
    }
  }

  async function handlePromoteToSlices() {
    if (promoting || selectedFilePaths.length === 0) return;
    setPromoting(true);
    try {
      await expandAgentTaskSlices(taskId, { file_paths: selectedFilePaths });
      toast.success(
        translate("agent:variantSweepPromoteSuccess", {
          count: selectedFilePaths.length,
          defaultValue: `已将 ${selectedFilePaths.length} 个变体文件加入追加深挖切片`,
        }),
      );
      setSelectedKeys(new Set());
      onSlicesExpanded?.();
    } catch (error) {
      const msg = extractApiError(
        error,
        translate("agent:variantSweepPromoteFailed", {
          defaultValue: "加入追加深挖切片失败",
        }),
      );
      toast.error(msg);
    } finally {
      setPromoting(false);
    }
  }

  const seedLocation = locationLabel(finding.file_path, finding.line_start, finding.line_end);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] max-w-3xl gap-0 border-border bg-card p-0 text-card-foreground">
        <DialogHeader className="border-b border-border/70 px-6 py-4">
          <DialogTitle className="flex items-center gap-2 text-base font-semibold text-foreground">
            <Radar className="size-4 shrink-0 text-primary" />
            <span>
              {translate("agent:variantSweepTitle", { defaultValue: "全仓变体狩猎" })}
            </span>
          </DialogTitle>
          <DialogDescription className="text-xs text-muted-foreground">
            {translate("agent:variantSweepSubtitle", {
              defaultValue: "基于当前漏洞模式检索同仓库及有权访问的关联项目中的同类风险变体。",
            })}
          </DialogDescription>
        </DialogHeader>

        <div className="custom-scrollbar max-h-[calc(90vh-12rem)] space-y-4 overflow-y-auto px-6 py-4">
          {/* Seed Finding Context Strip */}
          <div className="space-y-1.5 border-l-2 border-primary/60 bg-surface-sunken/70 px-3 py-2 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium text-muted-foreground">
                {translate("agent:variantSweepFindingContext", { defaultValue: "基准漏洞上下文" })}
              </span>
              <span className="font-mono text-[11px] text-muted-foreground">
                {[finding.vulnerability_type, finding.cwe_id].filter(Boolean).join(" · ")}
              </span>
            </div>
            <p className="font-medium text-foreground">{formatTitle(finding.title)}</p>
            {seedLocation && (
              <p className="break-all font-mono text-[11px] text-muted-foreground">
                {seedLocation}
              </p>
            )}
            {finding.code_snippet && (
              <pre className="max-h-20 overflow-auto whitespace-pre-wrap break-all border-t border-border/50 pt-1.5 font-mono text-[11px] text-foreground/85">
                {finding.code_snippet}
              </pre>
            )}
          </div>

          {/* Sweep Controls */}
          <div className="space-y-3 border-b border-border/60 pb-4">
            <div className="space-y-1">
              <label
                htmlFor="variant-custom-pattern"
                className="block text-xs font-medium text-muted-foreground"
              >
                {translate("agent:variantSweepCustomPatternLabel", {
                  defaultValue: "自定义检索模式（可选）",
                })}
              </label>
              <Input
                id="variant-custom-pattern"
                aria-label={translate("agent:variantSweepCustomPatternLabel", {
                  defaultValue: "自定义检索模式（可选）",
                })}
                value={customPattern}
                onChange={(e) => setCustomPattern(e.target.value)}
                placeholder={translate("agent:variantSweepCustomPatternPlaceholder", {
                  defaultValue: "留空自动从漏洞代码提取模式，或输入符号/正则模式…",
                })}
                className="h-9 border-border/70 bg-background font-mono text-xs"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-foreground">
                <ChoiceIndicator
                  type="checkbox"
                  checked={includeSiblingProjects}
                  disabled={sweeping}
                  aria-label={translate("agent:variantSweepIncludeSiblings", {
                    defaultValue: "同时扫描我有权访问的其他项目",
                  })}
                  onChange={(e) => setIncludeSiblingProjects(e.target.checked)}
                />
                <span>
                  {translate("agent:variantSweepIncludeSiblings", {
                    defaultValue: "同时扫描我有权访问的其他项目",
                  })}
                </span>
              </label>

              <Button
                type="button"
                size="sm"
                disabled={sweeping}
                onClick={() => void handleRunSweep()}
                className="h-8 gap-1.5 px-3 text-xs"
              >
                {sweeping ? (
                  <Loader2 className="size-3.5 motion-safe:animate-spin" />
                ) : (
                  <Search className="size-3.5" />
                )}
                {sweeping
                  ? translate("agent:variantSweepRunning", { defaultValue: "正在检索变体…" })
                  : translate("agent:variantSweepRun", { defaultValue: "开始变体狩猎" })}
              </Button>
            </div>
          </div>

          {sweepError && (
            <div
              role="alert"
              className="border-l-2 border-destructive bg-destructive/5 px-3 py-2 text-xs text-destructive"
            >
              {sweepError}
            </div>
          )}

          {/* Ranked Sibling Matches */}
          {result && (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-muted-foreground">
                  <span className="font-sans font-semibold text-foreground">
                    {translate("agent:variantSweepMatchCount", {
                      count: rankedMatches.length,
                      defaultValue: `命中 ${rankedMatches.length} 处候选变体`,
                    })}
                  </span>
                  {result.pattern_used && (
                    <span>
                      {translate("agent:variantSweepPatternUsed", { defaultValue: "匹配模式" })}:{" "}
                      <code className="text-foreground">{result.pattern_used}</code>
                    </span>
                  )}
                  {result.engine && (
                    <span>
                      {translate("agent:variantSweepEngine", { defaultValue: "引擎" })}:{" "}
                      <code className="text-foreground">{result.engine}</code>
                    </span>
                  )}
                </div>

                {promotableMatches.length > 0 && (
                  <button
                    type="button"
                    disabled={promoting}
                    onClick={toggleSelectAll}
                    className="text-xs text-muted-foreground underline-offset-2 transition-colors hover:text-foreground hover:underline disabled:opacity-50"
                  >
                    {allSelected
                      ? translate("agent:variantSweepClearSelection", {
                          defaultValue: "清空勾选",
                        })
                      : translate("agent:variantSweepSelectAll", { defaultValue: "全选变体" })}
                  </button>
                )}
              </div>

              {rankedMatches.length === 0 ? (
                <p className="border-y border-border/50 py-6 text-center text-xs text-muted-foreground">
                  {translate("agent:variantSweepNoMatches", {
                    defaultValue: "未在当前检索范围内发现同类变体。",
                  })}
                </p>
              ) : (
                <ul className="divide-y divide-border/50 border-y border-border/60">
                  {rankedMatches.map((match) => {
                    const key = matchKey(match);
                    const sameProject = isSameProjectMatch(match);
                    const checked = sameProject && selectedKeys.has(key);
                    const loc = locationLabel(match.file_path, match.line_start, match.line_end);
                    return (
                      <li
                        key={key}
                        className={cn(
                          "space-y-1.5 py-2.5 transition-colors hover:bg-surface-hover/40",
                          checked && "bg-primary/[0.05]",
                        )}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="flex min-w-0 flex-1 items-center gap-2.5">
                            <ChoiceIndicator
                              type="checkbox"
                              checked={checked}
                              disabled={promoting || !sameProject}
                              aria-label={translate("agent:variantSweepSelectMatch", {
                                location: loc,
                                defaultValue: `选择变体 ${loc}`,
                              })}
                              onChange={() => {
                                if (!sameProject) return;
                                toggleMatch(key);
                              }}
                            />
                            <span className="shrink-0 border border-border/60 px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                              {match.project_name}
                            </span>
                            {onOpenSource && sameProject ? (
                              <button
                                type="button"
                                onClick={() =>
                                  onOpenSource({
                                    filePath: match.file_path,
                                    lineStart: match.line_start,
                                    lineEnd: match.line_end ?? undefined,
                                  })
                                }
                                className="min-w-0 break-all text-left font-mono text-xs text-primary underline-offset-2 hover:underline"
                              >
                                {loc}
                              </button>
                            ) : (
                              <span className="min-w-0 break-all font-mono text-xs text-foreground">
                                {loc}
                              </span>
                            )}
                          </div>

                          <span className="shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
                            {translate("agent:variantSweepScore", {
                              score:
                                typeof match.score === "number"
                                  ? match.score.toFixed(2)
                                  : String(match.score ?? ""),
                              defaultValue: `相关度 ${typeof match.score === "number" ? match.score.toFixed(2) : String(match.score ?? "")}`,
                            })}
                          </span>
                        </div>

                        {match.snippet && (
                          <pre className="ml-6 max-h-24 overflow-auto whitespace-pre-wrap break-all border-l border-border/70 bg-surface-sunken/70 px-2.5 py-1.5 font-mono text-[11px] text-foreground/90">
                            {match.snippet}
                          </pre>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          )}
        </div>

        <DialogFooter className="border-t border-border/70 bg-surface-sunken/40 px-6 py-3">
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => onOpenChange(false)}
            className="h-8 border-border/70 bg-transparent text-xs"
          >
            {translate("common:uiClose", { defaultValue: "关闭" })}
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={promoting || selectedFilePaths.length === 0}
            onClick={() => void handlePromoteToSlices()}
            className="h-8 gap-1.5 px-3 text-xs"
          >
            {promoting ? (
              <Loader2 className="size-3.5 motion-safe:animate-spin" />
            ) : (
              <Plus className="size-3.5" />
            )}
            {promoting
              ? translate("agent:variantSweepPromoting", { defaultValue: "正在加入切片…" })
              : translate("agent:variantSweepPromoteCount", {
                  count: selectedFilePaths.length,
                  defaultValue: `加入追加深挖切片 (${selectedFilePaths.length})`,
                })}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
