import { useTranslation } from "react-i18next";
import { ChevronDown } from "lucide-react";
import { cn } from "@/shared/utils/utils";
import {
  DEFAULT_SCA_ROWS,
  normalizeReachability,
  SEVERITY_DOT_CLASS,
  SEVERITY_TEXT_CLASS,
  type DependencyCveLike,
} from "./helpers";

export interface ScaSummaryData {
  total: number;
  reachable: number;
  importedOnly: number;
  unreachable: number;
}

export function ReachableScaSection({
  scaSummary,
  dependencyCves,
  visibleCves,
  hiddenCvesCount,
  expandScaList,
  setExpandScaList,
  showAllSca,
  setShowAllSca,
}: {
  scaSummary: ScaSummaryData;
  dependencyCves: DependencyCveLike[];
  visibleCves: DependencyCveLike[];
  hiddenCvesCount: number;
  expandScaList: boolean;
  setExpandScaList: (updater: (prev: boolean) => boolean) => void;
  showAllSca: boolean;
  setShowAllSca: (updater: (prev: boolean) => boolean) => void;
}) {
  const { t: translate } = useTranslation();
  return (
    <>
      {/* Reachable SCA Summary & Expandable CVE List */}
      {scaSummary.total > 0 && (
        <section
          aria-label={translate("agent:stageBaselineScaTitle", {
            defaultValue: "可达依赖漏洞 (Reachable SCA)",
          })}
          className="space-y-3 border-t border-border/50 pt-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
              <h3 className="text-sm font-semibold text-foreground">
                {translate("agent:stageBaselineScaTitle", {
                  defaultValue: "可达依赖漏洞 (Reachable SCA)",
                })}
              </h3>
              <span
                data-sca-summary=""
                className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-xs tabular-nums"
              >
                <span
                  className={cn(
                    "inline-flex items-center gap-1.5",
                    scaSummary.reachable > 0
                      ? "font-semibold text-severity-critical"
                      : "text-muted-foreground",
                  )}
                >
                  <span
                    aria-hidden="true"
                    className={cn(
                      "size-1.5 rounded-full",
                      scaSummary.reachable > 0 ? "bg-severity-critical" : "bg-muted-foreground/40",
                    )}
                  />
                  {translate("agent:stageBaselineScaReachable", { defaultValue: "可达" })}{" "}
                  {scaSummary.reachable}
                </span>
                <span aria-hidden="true" className="text-border-strong">
                  ·
                </span>
                <span
                  className={cn(
                    "inline-flex items-center gap-1.5",
                    scaSummary.importedOnly > 0
                      ? "font-medium text-warning"
                      : "text-muted-foreground",
                  )}
                >
                  <span
                    aria-hidden="true"
                    className={cn(
                      "size-1.5 rounded-full",
                      scaSummary.importedOnly > 0 ? "bg-warning" : "bg-muted-foreground/40",
                    )}
                  />
                  {translate("agent:stageBaselineScaImportedOnly", { defaultValue: "仅导入" })}{" "}
                  {scaSummary.importedOnly}
                </span>
                <span aria-hidden="true" className="text-border-strong">
                  ·
                </span>
                <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                  <span aria-hidden="true" className="size-1.5 rounded-full bg-muted-foreground/45" />
                  {translate("agent:stageBaselineScaUnreachable", { defaultValue: "未调用" })}{" "}
                  {scaSummary.unreachable}
                </span>
              </span>
            </div>

            {dependencyCves.length > 0 && (
              <button
                type="button"
                aria-expanded={expandScaList}
                onClick={() => setExpandScaList((prev) => !prev)}
                className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
              >
                <span>
                  {expandScaList
                    ? translate("agent:stageBaselineScaCollapseList", {
                        defaultValue: "收起依赖 CVE 明细",
                      })
                    : translate("agent:stageBaselineScaExpandList", {
                        count: dependencyCves.length,
                        defaultValue: "展开依赖 CVE 明细 ({{count}})",
                      })}
                </span>
                <ChevronDown
                  className={cn("size-3.5 transition-transform", expandScaList && "rotate-180")}
                />
              </button>
            )}
          </div>

          {expandScaList && dependencyCves.length > 0 && (
            <>
              <ul className="divide-y divide-border/40 border-y border-border/60 text-xs">
                {visibleCves.map((cve, idx) => {
                  const status = normalizeReachability(cve.reachability);
                  const sev = (cve.severity || "medium").toLowerCase();
                  const evidenceList = Array.isArray(cve.reachability_evidence)
                    ? cve.reachability_evidence.filter(
                        (item): item is string => typeof item === "string" && item.trim().length > 0,
                      )
                    : [];
                  const statusMeta =
                    status === "reachable"
                      ? {
                          label: translate("agent:stageBaselineScaReachable", {
                            defaultValue: "可达",
                          }),
                          dot: "bg-severity-critical",
                          text: "font-semibold text-severity-critical",
                        }
                      : status === "imported_only"
                        ? {
                            label: translate("agent:stageBaselineScaImportedOnly", {
                              defaultValue: "仅导入",
                            }),
                            dot: "bg-warning",
                            text: "font-medium text-warning",
                          }
                        : status === "unreachable"
                          ? {
                              label: translate("agent:stageBaselineScaUnreachable", {
                                defaultValue: "未调用",
                              }),
                              dot: "bg-muted-foreground/45",
                              text: "text-muted-foreground",
                            }
                          : {
                              label: translate("agent:stageBaselineScaUnknown", {
                                defaultValue: "未分类",
                              }),
                              dot: "bg-muted-foreground/35",
                              text: "text-muted-foreground",
                            };

                  return (
                    <li
                      key={`${cve.id || "cve"}-${cve.package || idx}-${idx}`}
                      data-reachability={status ?? "unknown"}
                      className="space-y-1.5 py-2.5 transition-colors hover:bg-surface-hover/40"
                    >
                      <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
                        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
                          <span
                            className={cn(
                              "inline-flex shrink-0 items-center gap-1.5 text-[11px]",
                              statusMeta.text,
                            )}
                          >
                            <span
                              aria-hidden="true"
                              className={cn("size-1.5 rounded-full", statusMeta.dot)}
                            />
                            {statusMeta.label}
                          </span>
                          <span
                            className={cn(
                              "inline-flex shrink-0 items-center gap-1 font-mono text-[11px] font-semibold uppercase",
                              SEVERITY_TEXT_CLASS[sev] ?? SEVERITY_TEXT_CLASS.info,
                            )}
                          >
                            <span
                              aria-hidden="true"
                              className={cn(
                                "size-1.5 rounded-full",
                                SEVERITY_DOT_CLASS[sev] ?? SEVERITY_DOT_CLASS.info,
                              )}
                            />
                            {sev}
                          </span>
                          <span className="font-mono font-semibold text-primary">
                            {cve.id || "—"}
                          </span>
                          <span className="break-all font-mono text-foreground">
                            {cve.package || "—"}
                            {cve.installed_version ? `@${cve.installed_version}` : ""}
                          </span>
                          {cve.fixed_version && (
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {translate("agent:reconFixedVersion", {
                                version: cve.fixed_version,
                                defaultValue: "修复版本 {{version}}",
                              })}
                            </span>
                          )}
                        </div>
                        {cve.manifest_path && (
                          <span className="break-all font-mono text-[11px] text-muted-foreground">
                            {cve.manifest_path}
                          </span>
                        )}
                      </div>

                      {cve.reachability_reason && (
                        <p className="pl-3 text-[11px] text-muted-foreground">
                          {cve.reachability_reason}
                        </p>
                      )}

                      {evidenceList.length > 0 && (
                        <div className="ml-3 flex flex-wrap items-center gap-x-2.5 gap-y-1 border-l-2 border-border/60 pl-2.5 font-mono text-[11px] text-foreground/85">
                          <span className="font-sans text-muted-foreground">
                            {translate("agent:stageBaselineScaEvidenceHeading", {
                              defaultValue: "可达性证据",
                            })}
                            :
                          </span>
                          {evidenceList.map((ref, refIdx) => (
                            <span key={`${ref}-${refIdx}`} className="break-all">
                              {ref}
                            </span>
                          ))}
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>

              {(hiddenCvesCount > 0 || (showAllSca && dependencyCves.length > DEFAULT_SCA_ROWS)) && (
                <button
                  type="button"
                  onClick={() => setShowAllSca((prev) => !prev)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
                >
                  <span>
                    {showAllSca
                      ? translate("agent:stageCollapseList", { defaultValue: "收起" })
                      : translate("agent:stageExpandRemaining", {
                          count: hiddenCvesCount,
                          defaultValue: "展开其余 {{count}} 项",
                        })}
                  </span>
                  <ChevronDown
                    className={cn("size-3.5 transition-transform", showAllSca && "rotate-180")}
                  />
                </button>
              )}
            </>
          )}
        </section>
      )}
    </>
  );
}
