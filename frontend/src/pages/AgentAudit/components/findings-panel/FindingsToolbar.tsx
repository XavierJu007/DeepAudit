import { useTranslation } from "react-i18next";
import { Download, GitCompare, GitPullRequest, Languages, Loader2 } from "lucide-react";
import { BaselineDiffPanel, type BaselineTaskCandidate } from "@/components/audit/BaselineDiffPanel";
import { issueStatusLabel } from "@/components/audit/IssueStatusMenu";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { AgentFinding, IssueDomain } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { groupLabels, severityLabels, statusLabels } from "../../workbench";
import { FilterSelect } from "../WorkbenchUI";
import { triageActions, type FindingsFilters, type FindingsTabGroup } from "./helpers";

export interface FindingsToolbarProps {
  focusId: string | null;
  focused: AgentFinding | undefined;
  refresh: () => void;
  showDomainUI: boolean;
  domainFilter: "all" | IssueDomain;
  domainCounts: { all: number; security: number; quality: number; performance: number };
  onChangeDomainFilter: (next: "all" | IssueDomain) => void;
  available: FindingsTabGroup[];
  group: FindingsTabGroup;
  groups: Record<FindingsTabGroup, AgentFinding[]>;
  legacy: boolean;
  onSelectGroup: (key: FindingsTabGroup) => void;
  filters: FindingsFilters;
  onChangeFilter: (key: keyof FindingsFilters, value: string) => void;
  vulnerabilityTypes: string[];
  hasFilters: boolean;
  onClearFilters: () => void;
  canTriage: boolean;
  resolvedTaskId?: string;
  projectId?: string;
  activeLang: "zh" | "en";
  untranslatedCount: number;
  translating: boolean;
  onLocalizeFindings: () => void;
  exportingPatch: boolean;
  onExportPatch: () => void;
  onOpenPrModal: () => void;
  diffOpen: boolean;
  onToggleDiff: () => void;
  baselineCandidates?: BaselineTaskCandidate[];
}

export function FindingsToolbar({
  focusId,
  focused,
  refresh,
  showDomainUI,
  domainFilter,
  domainCounts,
  onChangeDomainFilter,
  available,
  group,
  groups,
  legacy,
  onSelectGroup,
  filters,
  onChangeFilter,
  vulnerabilityTypes,
  hasFilters,
  onClearFilters,
  canTriage,
  resolvedTaskId,
  projectId,
  activeLang,
  untranslatedCount,
  translating,
  onLocalizeFindings,
  exportingPatch,
  onExportPatch,
  onOpenPrModal,
  diffOpen,
  onToggleDiff,
  baselineCandidates,
}: FindingsToolbarProps) {
  const { t: translate } = useTranslation();
  const { search, severity, vulnerabilityType, status } = filters;

  return (
    <>
      {focusId && !focused && (
        <div role="status" className="flex items-center gap-2 text-xs text-muted-foreground">
          {translate("agent:linkedFindingHasNotLoaded")}
          <button type="button" onClick={refresh} className="rounded px-1 text-primary hover:underline">
            {translate("agent:refreshFindings")}
          </button>
        </div>
      )}
      {showDomainUI && (
        <div
          role="group"
          aria-label={translate("agent:findingsDomainFilterLabel")}
          data-domain-filter-tabs=""
          className="flex flex-wrap items-center gap-4 border-b border-border/70 text-xs"
        >
          {(
            [
              { key: "all", label: translate("agent:findingsDomainAll"), count: domainCounts.all },
              {
                key: "security",
                label: translate("agent:findingsDomainSecurity"),
                count: domainCounts.security,
              },
              {
                key: "quality",
                label: translate("agent:findingsDomainQuality"),
                count: domainCounts.quality,
              },
              {
                key: "performance",
                label: translate("agent:findingsDomainPerformance"),
                count: domainCounts.performance,
              },
            ] as const
          ).map((tab) => (
            <button
              key={tab.key}
              type="button"
              data-domain-tab={tab.key}
              aria-pressed={domainFilter === tab.key}
              onClick={() => onChangeDomainFilter(tab.key)}
              className={cn(
                "-mb-px border-b-2 border-transparent pb-2 transition-colors hover:text-foreground",
                domainFilter === tab.key
                  ? "border-primary font-semibold text-foreground"
                  : "text-muted-foreground",
              )}
            >
              {tab.label} <span className="ml-1 font-mono tabular-nums">{tab.count}</span>
            </button>
          ))}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <div
          aria-label={translate("agent:findingGroups")}
          role="group"
          className="flex flex-wrap items-center gap-1 border-b border-border"
        >
          {available.map((key) => (
            <button
              key={key}
              type="button"
              data-finding-group={key}
              aria-pressed={group === key}
              className={cn(
                "-mb-px border-b-2 border-transparent px-3 py-1.5 text-xs text-muted-foreground transition-colors hover:text-foreground",
                group === key && "border-primary font-semibold text-foreground",
              )}
              onClick={() => onSelectGroup(key)}
            >
              {key === "suppressed"
                ? translate("agent:findingsGroupSuppressed")
                : legacy && key === "confirmed"
                  ? translate("common:verified")
                  : groupLabels[key]}{" "}
              <span className="ml-1 font-mono tabular-nums">{groups[key].length}</span>
            </button>
          ))}
        </div>
        <Input
          type="search"
          aria-label={translate("agent:searchFindings")}
          placeholder={translate("agent:searchFindings")}
          value={search}
          onChange={(e) => onChangeFilter("search", e.target.value)}
          className="h-9 flex-[1_1_12rem] px-3 py-1 text-sm"
        />
        <FilterSelect
          aria-label={translate("agent:severity")}
          value={severity}
          onValueChange={(value) => onChangeFilter("severity", value)}
          options={[
            { value: "", label: translate("agent:allSeverities") },
            ...Object.entries(severityLabels).map(([key, label]) => ({ value: key, label })),
          ]}
        />
        <FilterSelect
          aria-label={translate("agent:vulnerabilityType")}
          value={vulnerabilityType}
          onValueChange={(value) => onChangeFilter("vulnerabilityType", value)}
          options={[
            { value: "", label: translate("audit:allTypes") },
            ...vulnerabilityTypes.map((type) => ({ value: type, label: type })),
          ]}
        />
        <FilterSelect
          aria-label={translate("audit:triageStatus")}
          value={status}
          onValueChange={(value) => onChangeFilter("status", value)}
          options={[
            { value: "", label: translate("agent:allTriageStatuses") },
            { value: "new", label: translate("agent:newOrOpen") },
            ...triageActions.map((action) => ({
              value: action.status,
              label: statusLabels[action.status],
            })),
            { value: "accepted_risk", label: issueStatusLabel("accepted_risk") },
            { value: "closed", label: issueStatusLabel("closed") },
          ]}
        />
        {hasFilters && (
          <Button type="button" size="sm" variant="ghost" onClick={onClearFilters}>
            {translate("agent:clearFilters")}
          </Button>
        )}
        {!legacy && canTriage && resolvedTaskId && untranslatedCount > 0 && (
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={translating}
            onClick={onLocalizeFindings}
            className="h-9 gap-1.5 border-border bg-transparent px-2.5 text-xs font-medium text-muted-foreground hover:text-foreground"
          >
            {translating ? (
              <Loader2 className="size-3.5 motion-safe:animate-spin" />
            ) : (
              <Languages className="size-3.5" />
            )}
            {translating
              ? translate("agent:translatingFindings")
              : translate(
                  activeLang === "zh" ? "agent:translateFindingsToZh" : "agent:translateFindingsToEn",
                )}
          </Button>
        )}
        {projectId && resolvedTaskId && !legacy && (
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={exportingPatch}
            onClick={onExportPatch}
            className="h-9 gap-1.5 border-border bg-transparent px-2.5 text-xs font-medium text-muted-foreground hover:text-foreground"
          >
            {exportingPatch ? (
              <Loader2 className="size-3.5 motion-safe:animate-spin" />
            ) : (
              <Download className="size-3.5" />
            )}
            {exportingPatch
              ? translate("audit:exportingPatch", { defaultValue: "Exporting .patch…" })
              : translate("audit:exportPatch", { defaultValue: "Export .patch" })}
          </Button>
        )}
        {resolvedTaskId && !legacy && (
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={onOpenPrModal}
            className="h-9 gap-1.5 border-border bg-transparent px-2.5 text-xs font-medium text-muted-foreground hover:text-foreground"
          >
            <GitPullRequest className="size-3.5" />
            {translate("agent:prReviewButton")}
          </Button>
        )}
        {resolvedTaskId && (
          <Button
            type="button"
            size="sm"
            variant="outline"
            aria-expanded={diffOpen}
            onClick={onToggleDiff}
            className={cn(
              "h-9 gap-1.5 border-border bg-transparent px-2.5 text-xs font-medium text-muted-foreground hover:text-foreground",
              diffOpen && "border-primary/50 text-foreground",
            )}
          >
            <GitCompare className="size-3.5" />
            {translate("audit:compareBaseline")}
          </Button>
        )}
      </div>
      {diffOpen && resolvedTaskId && (
        <BaselineDiffPanel
          kind="agent"
          taskId={resolvedTaskId}
          candidates={baselineCandidates}
          className="border-t border-border/60 pt-4"
        />
      )}
    </>
  );
}
