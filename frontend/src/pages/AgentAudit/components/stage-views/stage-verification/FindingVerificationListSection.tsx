import { ArrowUpRight } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { AgentFinding } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../../../utils";
import { locationLabel, tierLabel } from "../../../workbench";
import {
  extractVerificationTemplates,
  hasFrameworkCaveat,
  isLiveBlindVerifiedFinding,
  isReportIncompleteFinding,
  isSandboxExecutedFinding,
  isStaticVerificationTemplate,
  isUnreproducibleFinding,
  VerificationPacketCard,
} from "../../VerificationPacketCard";
import { Empty, Severity } from "../../WorkbenchUI";
import type { VerifyFilter } from "./verificationSelectors";

export interface FindingVerificationListSectionProps {
  taskId: string;
  findings: AgentFinding[];
  filter: VerifyFilter;
  filterCounts: Record<VerifyFilter, number>;
  onFilterChange: (next: VerifyFilter) => void;
  onSelectFinding: (id: string) => void;
}

function ProvenanceBadge({ finding }: { finding: AgentFinding }) {
  const { t: translate } = useTranslation();

  let label: string;
  let textClass: string;
  let dotClass: string;

  if (isLiveBlindVerifiedFinding(finding)) {
    label = translate("agent:verificationProvenanceLiveBlind");
    textClass = "font-medium text-success";
    dotClass = "bg-success";
  } else if (isUnreproducibleFinding(finding)) {
    label = translate("agent:verificationProvenanceUnreproducible");
    textClass = "font-medium text-severity-critical";
    dotClass = "bg-severity-critical";
  } else if (isReportIncompleteFinding(finding)) {
    label = translate("agent:verificationProvenanceReportIncomplete");
    textClass = "font-medium text-warning";
    dotClass = "bg-warning";
  } else if (isSandboxExecutedFinding(finding)) {
    label = translate("agent:verificationProvenanceSandbox", {
      defaultValue: "沙箱动态实测",
    });
    textClass = "font-medium text-success";
    dotClass = "bg-success";
  } else if (isStaticVerificationTemplate(finding)) {
    label = translate("agent:verificationProvenanceStatic", {
      defaultValue: "静态推导模板 · 未执行",
    });
    textClass = "font-medium text-warning";
    dotClass = "bg-warning";
  } else {
    label = translate("agent:awaitingVerification", { defaultValue: "待验证" });
    textClass = "text-muted-foreground";
    dotClass = "bg-muted-foreground/50";
  }

  return (
    <span className={cn("inline-flex items-center gap-1.5", textClass)}>
      <span aria-hidden="true" className={cn("size-1.5 rounded-full", dotClass)} />
      {label}
    </span>
  );
}

/**
 * Renders the filterable list of finding verification rows and collapsible
 * VerificationPacketCard previews.
 */
export function FindingVerificationListSection({
  taskId,
  findings,
  filter,
  filterCounts,
  onFilterChange,
  onSelectFinding,
}: FindingVerificationListSectionProps) {
  const { t: translate } = useTranslation();

  const filterTabs: Array<{ key: VerifyFilter; label: string; count: number }> = [
    {
      key: "all",
      label: translate("agent:stageCriticFilterAll", { defaultValue: "全部" }),
      count: filterCounts.all,
    },
    {
      key: "live",
      label: translate("agent:stageVerifyFilterLive", { defaultValue: "实弹盲测" }),
      count: filterCounts.live,
    },
    {
      key: "dynamic",
      label: translate("agent:stageVerifyFilterDynamic", { defaultValue: "动态实测 (A/B)" }),
      count: filterCounts.dynamic,
    },
    {
      key: "static",
      label: translate("agent:stageVerifyFilterStatic", { defaultValue: "静态模板 (C)" }),
      count: filterCounts.static,
    },
    {
      key: "unreproducible",
      label: translate("agent:stageVerifyFilterUnreproducible", { defaultValue: "无法复现" }),
      count: filterCounts.unreproducible,
    },
    {
      key: "unverified",
      label: translate("agent:stageVerifyUnverified", { defaultValue: "待验证" }),
      count: filterCounts.unverified,
    },
  ];

  return (
    <section className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60">
        <h3 className="pb-2 text-sm font-semibold text-foreground">
          {translate("agent:stageVerifyListTitle", { defaultValue: "漏洞验证清单" })}
        </h3>
        <div
          role="group"
          aria-label={translate("agent:verification", { defaultValue: "验证" })}
          className="flex flex-wrap items-center gap-3 text-xs"
        >
          {filterTabs.map((tab) => {
            const active = filter === tab.key;
            return (
              <button
                key={tab.key}
                type="button"
                aria-pressed={active}
                onClick={() => onFilterChange(tab.key)}
                className={cn(
                  "-mb-px border-b-2 pb-2 transition-colors",
                  active
                    ? "border-primary font-semibold text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
              >
                {tab.label}
                <span className="ml-1 font-mono text-[11px] tabular-nums">{tab.count}</span>
              </button>
            );
          })}
        </div>
      </div>

      {findings.length === 0 ? (
        <Empty>
          {translate("agent:stageVerifyNoItems", {
            defaultValue: "当前筛选下暂无待验证或已验证漏洞。",
          })}
        </Empty>
      ) : (
        <ul className="divide-y divide-border/50">
          {findings.map((item) => {
            const loc = locationLabel(item.file_path, item.line_start, item.line_end);
            const templates = extractVerificationTemplates(item);
            const hasPacket = Boolean(
              templates.curlCommand ||
                templates.httpRaw ||
                templates.rawScript ||
                templates.steps.length > 0 ||
                templates.expectedObservation ||
                templates.sandboxOutput ||
                item.blind_repro ||
                isLiveBlindVerifiedFinding(item) ||
                isUnreproducibleFinding(item) ||
                isReportIncompleteFinding(item) ||
                hasFrameworkCaveat(item),
            );
            const formats: string[] = [];
            if (templates.curlCommand) {
              formats.push(translate("agent:verificationTabCurl", { defaultValue: "curl" }));
            }
            if (templates.httpRaw) {
              formats.push(translate("agent:verificationTabBurp", { defaultValue: "Burp HTTP" }));
            }
            if (templates.steps.length > 0) {
              formats.push(
                `${translate("agent:verificationSteps", { defaultValue: "验证步骤" })} (${templates.steps.length})`,
              );
            }

            return (
              <li key={item.id} className="space-y-2 py-3.5 first:pt-1">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                      <Severity value={item.severity} />
                      <button
                        type="button"
                        onClick={() => onSelectFinding(item.id)}
                        className="group inline-flex min-w-0 items-center gap-1 text-left text-sm font-medium text-foreground hover:text-primary focus-visible:outline-none"
                      >
                        <span className="break-words">{formatTitle(item.title)}</span>
                        <ArrowUpRight className="size-3.5 shrink-0 text-muted-foreground group-hover:text-primary" />
                      </button>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
                      {loc && <span className="break-all font-mono text-[11px]">{loc}</span>}
                      <span className="font-mono text-[11px]">
                        {tierLabel(item.verification_tier)}
                      </span>
                      {formats.length > 0 && (
                        <span className="font-mono text-[11px] text-primary">
                          {formats.join(" · ")}
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-3 text-xs">
                    <ProvenanceBadge finding={item} />

                    <button
                      type="button"
                      onClick={() => onSelectFinding(item.id)}
                      className="font-medium text-primary hover:underline"
                    >
                      {translate("agent:stageVerifyOpenPacket", { defaultValue: "定位漏洞" })}
                    </button>
                  </div>
                </div>

                {hasPacket && (
                  <details className="text-xs">
                    <summary className="w-fit cursor-pointer font-medium text-muted-foreground hover:text-foreground">
                      {translate("agent:stageVerifyPreviewPacket", { defaultValue: "展开验证包" })}
                    </summary>
                    <div className="mt-2">
                      <VerificationPacketCard finding={item} taskId={taskId} />
                    </div>
                  </details>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
