import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useParams } from "react-router-dom";
import { isAxiosError } from "axios";
import { toast } from "sonner";
import type { BaselineTaskCandidate } from "@/components/audit/BaselineDiffPanel";
import { uiLocale } from "@/i18n";
import {
  localizeAgentFindings,
  type AgentFinding,
  type AuditDomain,
  type IssueDomain,
} from "@/shared/api/agentTasks";
import { deleteProjectSuppression } from "@/shared/api/governance";
import { exportTaskPatch } from "@/shared/api/researchWorkbench";
import { useVirtualList } from "@/shared/hooks/useVirtualList";
import { cn, downloadBlob } from "@/shared/utils/utils";
import { findingGroup, localizeFinding, needsFindingLocalization } from "../workbench";
import { Empty } from "./WorkbenchUI";
import { FindingCard } from "./findings-panel/FindingCard";
import { FindingsToolbar } from "./findings-panel/FindingsToolbar";
import {
  emptyFilters,
  extractErrorDetail,
  resolveIssueDomain,
  type FindingsFilters,
  type FindingsTabGroup,
} from "./findings-panel/helpers";
import { PrReviewDialog } from "./findings-panel/PrReviewDialog";

export { CriticReviewCard, EvidenceChainViewer } from "./findings-panel/EvidenceAndCriticSections";

export function FindingsPanel({
  findings,
  legacy,
  canTriage,
  focusId,
  refresh,
  taskId,
  projectId,
  canVerify,
  baselineCandidates,
  auditDomain,
  onOpenSource,
}: {
  findings: AgentFinding[];
  legacy: boolean;
  canTriage: boolean;
  focusId: string | null;
  refresh: () => void;
  taskId?: string;
  projectId?: string;
  canVerify?: boolean;
  baselineCandidates?: BaselineTaskCandidate[];
  auditDomain?: AuditDomain;
  onOpenSource?: (loc: { filePath: string; lineStart?: number; lineEnd?: number }) => void;
}) {
  const { t: translate, i18n } = useTranslation();
  const activeLang: "zh" | "en" = i18n.resolvedLanguage === "en" ? "en" : "zh";
  const params = useParams<{ taskId?: string }>();
  const resolvedTaskId = taskId ?? findings[0]?.task_id ?? params.taskId;
  const [localizedById, setLocalizedById] = useState<Record<string, AgentFinding>>({});
  const [translating, setTranslating] = useState(false);

  useEffect(() => {
    setLocalizedById({});
  }, [findings]);

  const mergedFindings = useMemo(
    () => findings.map((item) => localizeFinding(localizedById[item.id] ?? item, activeLang)),
    [findings, localizedById, activeLang],
  );
  const untranslatedCount = useMemo(
    () => mergedFindings.filter((item) => needsFindingLocalization(item, activeLang)).length,
    [mergedFindings, activeLang],
  );

  const focused = focusId
    ? mergedFindings.find((item) => item.id === focusId || item.candidate_id === focusId)
    : undefined;
  const linked = useRef<HTMLElement>(null);
  useEffect(() => {
    linked.current?.scrollIntoView?.({ block: "nearest" });
  }, [focused?.id]);

  const [chosenGroup, setGroup] = useState<FindingsTabGroup | null>(null);
  const [domainFilter, setDomainFilter] = useState<"all" | IssueDomain>("all");
  const [filters, setFilters] = useState<FindingsFilters>(emptyFilters);
  const [openId, setOpenId] = useState<string | null>();
  const [diffOpen, setDiffOpen] = useState(false);
  const [exportingPatch, setExportingPatch] = useState(false);
  const [revokingRuleId, setRevokingRuleId] = useState<string | null>(null);
  const [prModalOpen, setPrModalOpen] = useState(false);

  const activeCount = useMemo(
    () => mergedFindings.filter((item) => item.suppressed !== true).length,
    [mergedFindings],
  );
  const domainCounts = useMemo(() => {
    const counts = { all: activeCount, security: 0, quality: 0, performance: 0 };
    for (const item of mergedFindings) {
      if (item.suppressed === true) continue;
      counts[resolveIssueDomain(item)] += 1;
    }
    return counts;
  }, [mergedFindings, activeCount]);
  const showDomainUI =
    domainCounts.quality > 0 ||
    domainCounts.performance > 0 ||
    (auditDomain != null && auditDomain !== "security");

  const { search, severity, vulnerabilityType, status } = filters;
  const keyword = search.trim().toLowerCase();
  const hasFilters = Boolean(
    keyword || severity || vulnerabilityType || status || chosenGroup || domainFilter !== "all",
  );
  const vulnerabilityTypes = useMemo(
    () =>
      [...new Set(mergedFindings.map((finding) => finding.vulnerability_type).filter(Boolean))].sort(
        (a, b) => a.localeCompare(b),
      ),
    [mergedFindings],
  );

  async function handleRevokeSuppression(ruleId: string) {
    if (!projectId || !canTriage || revokingRuleId) return;
    setRevokingRuleId(ruleId);
    try {
      await deleteProjectSuppression(projectId, ruleId);
      toast.success(translate("agent:suppressionRevoked"));
      refresh();
    } catch (err) {
      toast.error(await extractErrorDetail(err, translate("agent:suppressionRevokeFailed")));
    } finally {
      setRevokingRuleId(null);
    }
  }

  function changeFilter(key: keyof FindingsFilters, value: string) {
    setFilters((previous) => ({ ...previous, [key]: value }));
    setOpenId(undefined);
  }

  function changeDomainFilter(next: "all" | IssueDomain) {
    setDomainFilter(next);
    setGroup(null);
    setOpenId(undefined);
  }

  function clearFilters() {
    setFilters(emptyFilters);
    setDomainFilter("all");
    setGroup(null);
    setOpenId(undefined);
  }

  async function handleExportPatch() {
    if (!projectId || !resolvedTaskId || exportingPatch) return;
    setExportingPatch(true);
    try {
      const { blob, filename } = await exportTaskPatch(projectId, resolvedTaskId);
      if (blob.size === 0) {
        toast.error(translate("agent:patchExportNoDiff"));
        return;
      }
      downloadBlob(blob, filename);
      toast.success(translate("audit:patchExported", { defaultValue: "Patch bundle exported" }));
    } catch (err) {
      const fallback =
        isAxiosError(err) && err.response?.status === 404
          ? translate("agent:patchExportNoDiff")
          : translate("audit:patchExportFailed", { defaultValue: "Could not export patch bundle" });
      toast.error(await extractErrorDetail(err, fallback));
    } finally {
      setExportingPatch(false);
    }
  }

  async function handleLocalizeFindings() {
    if (!resolvedTaskId || translating || legacy || !canTriage) return;
    setTranslating(true);
    try {
      const res = await localizeAgentFindings(resolvedTaskId, { locale: uiLocale() });
      const nextMap: Record<string, AgentFinding> = {};
      for (const item of res.findings) {
        nextMap[item.id] = item;
      }
      setLocalizedById(nextMap);
      if (res.translated_count > 0) {
        toast.success(translate("agent:findingsTranslated", { count: res.translated_count }));
      } else {
        toast.info(translate("agent:findingsAlreadyLocalized"));
      }
      refresh();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : translate("agent:findingsTranslateFailed"));
    } finally {
      setTranslating(false);
    }
  }

  const groups = useMemo(() => {
    const result: Record<FindingsTabGroup, AgentFinding[]> = {
      confirmed: [],
      review: [],
      rejected: [],
      suppressed: [],
    };
    for (const finding of mergedFindings) {
      if (domainFilter !== "all" && resolveIssueDomain(finding) !== domainFilter) continue;
      if (severity && severity !== finding.severity) continue;
      if (vulnerabilityType && vulnerabilityType !== finding.vulnerability_type) continue;
      if (status && status !== (finding.status === "open" ? "new" : finding.status)) continue;
      if (
        keyword &&
        ![
          finding.title,
          finding.file_path,
          finding.cwe_id,
          finding.vulnerability_type,
          finding.description,
        ].some((field) => field?.toLowerCase().includes(keyword))
      ) {
        continue;
      }
      if (finding.suppressed === true) {
        result.suppressed.push(finding);
      } else {
        result[findingGroup(finding, legacy)].push(finding);
      }
    }
    return result;
  }, [mergedFindings, legacy, domainFilter, severity, vulnerabilityType, status, keyword]);

  const available: FindingsTabGroup[] = legacy
    ? ["confirmed", "review", ...(groups.suppressed.length > 0 ? ["suppressed" as const] : [])]
    : ["confirmed", "review", "rejected", "suppressed"];
  const activeTabCandidates: FindingsTabGroup[] = legacy
    ? ["confirmed", "review"]
    : ["confirmed", "review", "rejected"];
  const focusedTab = focused ? available.find((key) => groups[key].includes(focused)) : undefined;
  const group: FindingsTabGroup =
    chosenGroup ?? focusedTab ?? activeTabCandidates.find((key) => groups[key].length) ?? "confirmed";
  const items = groups[group];
  const initial =
    focusId && !focused && !chosenGroup
      ? undefined
      : (items.find((item) => item.id === focused?.id) ?? items[0]);
  const expanded = openId === undefined ? initial?.id : openId;
  const expandedIndex = expanded ? items.findIndex((item) => item.id === expanded) : -1;
  const focusedItemIndex = focused ? items.findIndex((item) => item.id === focused.id) : -1;
  const useScrollableFindings = items.length > 50;
  const findingsVirtual = useVirtualList<HTMLDivElement>({
    count: items.length,
    estimateSize: 88,
    overscan: 6,
    fallbackCount: Math.max(50, focusedItemIndex + 1),
  });
  const virtualItems = findingsVirtual.virtualItems;
  const firstVirtualIndex = virtualItems[0]?.index ?? 0;
  const lastVirtualIndex = virtualItems[virtualItems.length - 1]?.index ?? -1;
  const pinExpandedBefore =
    useScrollableFindings && expandedIndex >= 0 && expandedIndex < firstVirtualIndex;
  const pinExpandedAfter =
    useScrollableFindings && expandedIndex >= 0 && expandedIndex > lastVirtualIndex;
  const adjustedPaddingTop = pinExpandedBefore
    ? Math.max(0, findingsVirtual.paddingTop - 88)
    : findingsVirtual.paddingTop;
  const adjustedPaddingBottom = pinExpandedAfter
    ? Math.max(0, findingsVirtual.paddingBottom - 88)
    : findingsVirtual.paddingBottom;

  useEffect(() => {
    if (focusedItemIndex >= 0 && useScrollableFindings) {
      findingsVirtual.scrollToIndex(focusedItemIndex, "auto");
    }
  }, [focusedItemIndex, useScrollableFindings, findingsVirtual.scrollToIndex]);

  const renderedEntries: Array<number | "pad-top" | "pad-bottom"> = [];
  if (pinExpandedBefore) renderedEntries.push(expandedIndex);
  if (adjustedPaddingTop > 0) renderedEntries.push("pad-top");
  for (const v of virtualItems) renderedEntries.push(v.index);
  if (adjustedPaddingBottom > 0) renderedEntries.push("pad-bottom");
  if (pinExpandedAfter) renderedEntries.push(expandedIndex);

  return (
    <div className="space-y-4">
      <FindingsToolbar
        focusId={focusId}
        focused={focused}
        refresh={refresh}
        showDomainUI={showDomainUI}
        domainFilter={domainFilter}
        domainCounts={domainCounts}
        onChangeDomainFilter={changeDomainFilter}
        available={available}
        group={group}
        groups={groups}
        legacy={legacy}
        onSelectGroup={(key) => {
          setGroup(key);
          setOpenId(undefined);
        }}
        filters={filters}
        onChangeFilter={changeFilter}
        vulnerabilityTypes={vulnerabilityTypes}
        hasFilters={hasFilters}
        onClearFilters={clearFilters}
        canTriage={canTriage}
        resolvedTaskId={resolvedTaskId}
        projectId={projectId}
        activeLang={activeLang}
        untranslatedCount={untranslatedCount}
        translating={translating}
        onLocalizeFindings={() => void handleLocalizeFindings()}
        exportingPatch={exportingPatch}
        onExportPatch={() => void handleExportPatch()}
        onOpenPrModal={() => setPrModalOpen(true)}
        diffOpen={diffOpen}
        onToggleDiff={() => setDiffOpen((prev) => !prev)}
        baselineCandidates={baselineCandidates}
      />
      {items.length === 0 && (
        <Empty>
          {group === "suppressed"
            ? translate("agent:noSuppressedFindings")
            : mergedFindings.length
              ? translate("agent:noFindingsMatchTheseFilters")
              : translate("agent:noFindingsYet")}
        </Empty>
      )}
      <div
        ref={useScrollableFindings ? findingsVirtual.containerRef : undefined}
        className={cn("space-y-2", useScrollableFindings && "custom-scrollbar max-h-[75vh] overflow-y-auto pr-1")}
      >
        {renderedEntries.map((entry) => {
          if (entry === "pad-top") {
            return <div key="pad-top" aria-hidden="true" style={{ height: adjustedPaddingTop }} />;
          }
          if (entry === "pad-bottom") {
            return <div key="pad-bottom" aria-hidden="true" style={{ height: adjustedPaddingBottom }} />;
          }
          const item = items[entry];
          if (!item) return null;
          const open = expanded === item.id;
          return (
            <FindingCard
              key={item.id}
              ref={item.id === focused?.id ? linked : undefined}
              item={item}
              open={open}
              onToggleOpen={() => setOpenId(open ? null : item.id)}
              legacy={legacy}
              canTriage={canTriage}
              resolvedTaskId={resolvedTaskId}
              projectId={projectId}
              canVerify={canVerify}
              showDomainUI={showDomainUI}
              revokingRuleId={revokingRuleId}
              onRevokeSuppression={(ruleId) => void handleRevokeSuppression(ruleId)}
              onOpenSource={onOpenSource}
              refresh={refresh}
            />
          );
        })}
      </div>
      <PrReviewDialog
        open={prModalOpen}
        onOpenChange={setPrModalOpen}
        taskId={resolvedTaskId}
        canTriage={canTriage}
      />
    </div>
  );
}
