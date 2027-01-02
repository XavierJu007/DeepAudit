import { Info } from "lucide-react";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import { localizeFinding } from "../../workbench";
import { extractLiveAuthzPanelData } from "./helpers";
import { FindingVerificationListSection } from "./stage-verification/FindingVerificationListSection";
import { LiveAuthzProbeSection } from "./stage-verification/LiveAuthzProbeSection";
import { VerificationBreakdownSection } from "./stage-verification/VerificationBreakdownSection";
import {
  computeVerificationBreakdown,
  countVerifyFilters,
  matchesVerifyFilter,
  type VerifyFilter,
} from "./stage-verification/verificationSelectors";

// ============ 3. StageVerificationView ============

export interface StageVerificationViewProps {
  task: AgentTask;
  findings: AgentFinding[] | null;
  onSelectFinding: (id: string) => void;
}

export function StageVerificationView({
  task,
  findings,
  onSelectFinding,
}: StageVerificationViewProps) {
  const { t: translate, i18n } = useTranslation();
  const activeLang: "zh" | "en" = i18n.resolvedLanguage === "en" ? "en" : "zh";
  const [filter, setFilter] = useState<VerifyFilter>("all");

  const liveAuthzData = useMemo(() => extractLiveAuthzPanelData(task), [task]);

  const activeFindings = useMemo(
    () =>
      (findings ?? [])
        .filter((f) => f.critic_verdict !== "rejected_fp")
        .map((f) => localizeFinding(f, activeLang)),
    [findings, activeLang],
  );

  // Verification tier breakdown with automatic historical fallback
  const breakdown = useMemo(
    () => computeVerificationBreakdown(task, activeFindings),
    [task, activeFindings],
  );

  const filtered = useMemo(
    () => activeFindings.filter((item) => matchesVerifyFilter(item, filter)),
    [activeFindings, filter],
  );

  const filterCounts = useMemo(
    () => countVerifyFilters(activeFindings),
    [activeFindings],
  );

  return (
    <div className="space-y-6">
      {task.audit_profile === "quick" && (
        <div
          role="status"
          className="flex items-start gap-2 border-l-2 border-border-strong bg-surface-sunken/70 px-3 py-2 text-xs text-muted-foreground"
        >
          <Info className="mt-0.5 size-3.5 shrink-0 text-primary" />
          <span>
            {translate("agent:stageVerifyQuickNotice", {
              defaultValue: "快审模式默认跳过独立动态验证阶段。",
            })}
          </span>
        </div>
      )}

      {/* Tier A Live / A / B / C / Unreproducible / Unverified + Dual-Proof Breakdown */}
      <VerificationBreakdownSection breakdown={breakdown} />

      {/* v15 Live Multi-Role Authz Probe & Provisioned Roles Strip */}
      {liveAuthzData && <LiveAuthzProbeSection data={liveAuthzData} />}

      {/* Compact Finding Verification List */}
      <FindingVerificationListSection
        taskId={task.id}
        findings={filtered}
        filter={filter}
        filterCounts={filterCounts}
        onFilterChange={setFilter}
        onSelectFinding={onSelectFinding}
      />
    </div>
  );
}
