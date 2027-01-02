import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { ArrowUpRight, ChevronDown, Info } from "lucide-react";
import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import { cn } from "@/shared/utils/utils";
import { formatTitle } from "../../utils";
import {
  localizeFinding,
  locationLabel,
  tierLabel,
} from "../../workbench";
import {
  extractVerificationTemplates,
  hasFrameworkCaveat,
  isLiveBlindVerifiedFinding,
  isReportIncompleteFinding,
  isSandboxExecutedFinding,
  isStaticVerificationTemplate,
  isUnreproducibleFinding,
  VerificationPacketCard,
} from "../VerificationPacketCard";
import { Empty, Severity } from "../WorkbenchUI";
import {
  asObject,
  asStageTelemetry,
  extractLiveAuthzPanelData,
} from "./helpers";

// ============ 3. StageVerificationView ============

type VerifyFilter = "all" | "live" | "dynamic" | "static" | "unreproducible" | "unverified";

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
  const [expandAuthzAnomalies, setExpandAuthzAnomalies] = useState(false);

  const liveAuthzData = useMemo(() => extractLiveAuthzPanelData(task), [task]);

  const activeFindings = useMemo(
    () =>
      (findings ?? [])
        .filter((f) => f.critic_verdict !== "rejected_fp")
        .map((f) => localizeFinding(f, activeLang)),
    [findings, activeLang],
  );

  // Verification tier breakdown with automatic historical fallback
  const breakdown = useMemo(() => {
    const raw = asStageTelemetry(task.repo_stats)?.verification_breakdown;
    const tierALive =
      typeof raw?.tier_a_live_verified === "number"
        ? raw.tier_a_live_verified
        : activeFindings.filter((f) => f.verification_tier === "tier_a_live_verified").length;
    const tierA =
      typeof raw?.tier_a_poc === "number"
        ? raw.tier_a_poc
        : activeFindings.filter((f) => f.verification_tier === "tier_a_poc").length;
    const tierB =
      typeof raw?.tier_b_script === "number"
        ? raw.tier_b_script
        : activeFindings.filter((f) => f.verification_tier === "tier_b_script").length;
    const tierC =
      typeof raw?.tier_c_static === "number"
        ? raw.tier_c_static
        : activeFindings.filter((f) => f.verification_tier === "tier_c_static").length;
    const unreproducible =
      typeof raw?.unreproducible === "number"
        ? raw.unreproducible
        : activeFindings.filter((f) => f.verification_tier === "unreproducible").length;
    const unverified =
      typeof raw?.unverified === "number"
        ? raw.unverified
        : activeFindings.filter(
            (f) => !f.verification_tier || f.verification_tier === "unverified",
          ).length;
    const dualProofSummary = asObject(task.repo_stats?.dual_proof_summary);
    const dualProof =
      typeof raw?.dual_proof_verified === "number"
        ? raw.dual_proof_verified
        : typeof dualProofSummary?.verified_fix === "number"
          ? dualProofSummary.verified_fix
          : typeof task.repo_stats?.dual_proof_verified === "number"
            ? task.repo_stats.dual_proof_verified
            : 0;
    return { tierALive, tierA, tierB, tierC, unreproducible, unverified, dualProof };
  }, [task.repo_stats, activeFindings]);

  const sandboxDynamicCount = breakdown.tierA + breakdown.tierB;
  const totalCount = Math.max(
    1,
    breakdown.tierALive +
      sandboxDynamicCount +
      breakdown.tierC +
      breakdown.unreproducible +
      breakdown.unverified,
  );

  const filtered = useMemo(() => {
    return activeFindings.filter((item) => {
      if (filter === "all") return true;
      if (filter === "live") return isLiveBlindVerifiedFinding(item);
      if (filter === "dynamic") return isSandboxExecutedFinding(item);
      if (filter === "static") return isStaticVerificationTemplate(item);
      if (filter === "unreproducible") return isUnreproducibleFinding(item);
      return (
        !isLiveBlindVerifiedFinding(item) &&
        !isSandboxExecutedFinding(item) &&
        !isStaticVerificationTemplate(item) &&
        !isUnreproducibleFinding(item)
      );
    });
  }, [activeFindings, filter]);

  const filterTabs: Array<{ key: VerifyFilter; label: string; count: number }> = [
    {
      key: "all",
      label: translate("agent:stageCriticFilterAll", { defaultValue: "全部" }),
      count: activeFindings.length,
    },
    {
      key: "live",
      label: translate("agent:stageVerifyFilterLive", { defaultValue: "实弹盲测" }),
      count: activeFindings.filter((f) => isLiveBlindVerifiedFinding(f)).length,
    },
    {
      key: "dynamic",
      label: translate("agent:stageVerifyFilterDynamic", { defaultValue: "动态实测 (A/B)" }),
      count: activeFindings.filter((f) => isSandboxExecutedFinding(f)).length,
    },
    {
      key: "static",
      label: translate("agent:stageVerifyFilterStatic", { defaultValue: "静态模板 (C)" }),
      count: activeFindings.filter((f) => isStaticVerificationTemplate(f)).length,
    },
    {
      key: "unreproducible",
      label: translate("agent:stageVerifyFilterUnreproducible", { defaultValue: "无法复现" }),
      count: activeFindings.filter((f) => isUnreproducibleFinding(f)).length,
    },
    {
      key: "unverified",
      label: translate("agent:stageVerifyUnverified", { defaultValue: "待验证" }),
      count: activeFindings.filter(
        (f) =>
          !isLiveBlindVerifiedFinding(f) &&
          !isSandboxExecutedFinding(f) &&
          !isStaticVerificationTemplate(f) &&
          !isUnreproducibleFinding(f),
      ).length,
    },
  ];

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
      <section className="space-y-3">
        <h3 className="text-sm font-semibold text-foreground">
          {translate("agent:stageVerifyBreakdownTitle", { defaultValue: "验证分层统计" })}
        </h3>

        <dl className="grid grid-cols-2 gap-x-4 gap-y-3 border-y border-border/60 py-3 sm:grid-cols-4 xl:grid-cols-7 xl:gap-x-0 xl:gap-y-0 xl:divide-x xl:divide-border/50">
          <div data-breakdown-tier="tier_a_live_verified" className="min-w-0 py-1 xl:py-0 xl:pr-3">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyTierALive", { defaultValue: "Tier A · 实弹盲测" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-success">
              {breakdown.tierALive}
            </dd>
          </div>
          <div data-breakdown-tier="tier_a_poc" className="min-w-0 py-1 xl:px-3 xl:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyTierA", { defaultValue: "Tier A · 动态 PoC" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-success">
              {breakdown.tierA}
            </dd>
          </div>
          <div data-breakdown-tier="tier_b_script" className="min-w-0 py-1 xl:px-3 xl:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyTierB", { defaultValue: "Tier B · 脚本实测" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-foreground">
              {breakdown.tierB}
            </dd>
          </div>
          <div data-breakdown-tier="tier_c_static" className="min-w-0 py-1 xl:px-3 xl:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyTierC", { defaultValue: "Tier C · 静态模板" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-warning">
              {breakdown.tierC}
            </dd>
          </div>
          <div data-breakdown-tier="unreproducible" className="min-w-0 py-1 xl:px-3 xl:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyUnreproducible", { defaultValue: "无法复现" })}
            </dt>
            <dd
              className={cn(
                "mt-1 font-mono text-xl font-semibold tabular-nums",
                breakdown.unreproducible > 0 ? "text-severity-critical" : "text-muted-foreground",
              )}
            >
              {breakdown.unreproducible}
            </dd>
          </div>
          <div data-breakdown-tier="unverified" className="min-w-0 py-1 xl:px-3 xl:py-0">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyUnverified", { defaultValue: "待验证" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-muted-foreground">
              {breakdown.unverified}
            </dd>
          </div>
          <div data-breakdown-tier="dual_proof_verified" className="min-w-0 py-1 xl:py-0 xl:pl-3">
            <dt className="text-[11px] text-muted-foreground">
              {translate("agent:stageVerifyDualProof", { defaultValue: "双证验证" })}
            </dt>
            <dd className="mt-1 font-mono text-xl font-semibold tabular-nums text-primary">
              {breakdown.dualProof}
            </dd>
          </div>
        </dl>

        {(breakdown.tierALive > 0 ||
          sandboxDynamicCount > 0 ||
          breakdown.tierC > 0 ||
          breakdown.unreproducible > 0 ||
          breakdown.unverified > 0) && (
          <div aria-hidden="true" className="flex h-1 w-full overflow-hidden bg-border/40">
            {breakdown.tierALive > 0 && (
              <div
                className="bg-success"
                style={{ width: `${(breakdown.tierALive / totalCount) * 100}%` }}
              />
            )}
            {sandboxDynamicCount > 0 && (
              <div
                className="bg-success/65"
                style={{ width: `${(sandboxDynamicCount / totalCount) * 100}%` }}
              />
            )}
            {breakdown.tierC > 0 && (
              <div
                className="bg-warning"
                style={{ width: `${(breakdown.tierC / totalCount) * 100}%` }}
              />
            )}
            {breakdown.unreproducible > 0 && (
              <div
                className="bg-severity-critical/70"
                style={{ width: `${(breakdown.unreproducible / totalCount) * 100}%` }}
              />
            )}
            {breakdown.unverified > 0 && (
              <div
                className="bg-muted-foreground/35"
                style={{ width: `${(breakdown.unverified / totalCount) * 100}%` }}
              />
            )}
          </div>
        )}

        {breakdown.tierC > 0 && (
          <p className="flex items-start gap-1.5 text-[11px] text-muted-foreground">
            <Info className="mt-0.5 size-3.5 shrink-0 text-warning" />
            <span>
              {translate("agent:verificationStaticDualProofNote", {
                defaultValue:
                  "静态推导模板仅用于人工复核，未在沙箱执行，不会触发自动 Dual-Proof。",
              })}
            </span>
          </p>
        )}
      </section>

      {/* v15 Live Multi-Role Authz Probe & Provisioned Roles Strip */}
      {liveAuthzData && (
        <section
          data-live-authz-panel=""
          aria-label={translate("agent:v15LiveAuthzPanelTitle")}
          className="space-y-3 border-b border-border/60 pb-5"
        >
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-sm font-semibold text-foreground">
              {translate("agent:v15LiveAuthzPanelTitle")}
            </h3>
            {liveAuthzData.hasProbe && (
              <span className="font-mono text-[11px] text-muted-foreground">
                {liveAuthzData.mutationsAllowed
                  ? translate("agent:v14AuthzMutationsAllowed")
                  : translate("agent:v14AuthzReadOnly")}
              </span>
            )}
          </div>

          {liveAuthzData.hasProbe && (
            <dl className="grid grid-cols-2 border-y border-border/60 py-3 sm:grid-cols-4 sm:divide-x sm:divide-border/50">
              <div data-authz-metric="routes_probed" className="py-1 sm:py-0 sm:pr-4">
                <dt className="text-[11px] text-muted-foreground">
                  {translate("agent:v15LiveAuthzRoutesProbed")}
                </dt>
                <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-foreground">
                  {liveAuthzData.routesProbed}
                </dd>
              </div>
              <div data-authz-metric="guarded_routes" className="py-1 sm:px-4 sm:py-0">
                <dt className="text-[11px] text-muted-foreground">
                  {translate("agent:v15LiveAuthzGuardedRoutes")}
                </dt>
                <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-success">
                  {liveAuthzData.guardedCount}
                </dd>
              </div>
              <div data-authz-metric="anomalies" className="py-1 sm:px-4 sm:py-0">
                <dt className="text-[11px] text-muted-foreground">
                  {translate("agent:v15LiveAuthzAnomalies")}
                </dt>
                <dd
                  className={cn(
                    "mt-1 font-mono text-lg font-semibold tabular-nums",
                    liveAuthzData.anomaliesCount > 0
                      ? "text-severity-critical"
                      : "text-muted-foreground",
                  )}
                >
                  {liveAuthzData.anomaliesCount}
                </dd>
              </div>
              <div data-authz-metric="inconclusive" className="py-1 sm:py-0 sm:pl-4">
                <dt className="text-[11px] text-muted-foreground">
                  {translate("agent:v15LiveAuthzInconclusive")}
                </dt>
                <dd className="mt-1 font-mono text-lg font-semibold tabular-nums text-muted-foreground">
                  {liveAuthzData.inconclusiveCount}
                </dd>
              </div>
            </dl>
          )}

          {/* Provisioned role labels only — never cookies, tokens, or passwords */}
          {(liveAuthzData.provisionedRoles.length > 0 ||
            liveAuthzData.skippedRoles.length > 0) && (
            <div
              data-live-authz-roles=""
              className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-xs"
            >
              <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                <span className="text-[11px] text-muted-foreground">
                  {translate("agent:v15LiveAuthzProvisionedRoles")}
                </span>
                {liveAuthzData.provisionedRoles.length > 0 ? (
                  <span className="inline-flex flex-wrap items-center gap-x-2.5 gap-y-0.5 font-mono text-[11px] font-medium text-success">
                    {liveAuthzData.provisionedRoles.map((role) => (
                      <span key={role} className="inline-flex items-center gap-1">
                        <span aria-hidden="true" className="size-1.5 rounded-full bg-success" />
                        {role}
                      </span>
                    ))}
                  </span>
                ) : (
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {translate("agent:v15LiveAuthzNoRolesProvisioned")}
                  </span>
                )}
              </div>

              {liveAuthzData.skippedRoles.length > 0 && (
                <>
                  <span aria-hidden="true" className="text-border-strong">·</span>
                  <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
                    <span className="text-[11px] text-muted-foreground">
                      {translate("agent:v15LiveAuthzSkippedRoles")}
                    </span>
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {liveAuthzData.skippedRoles.join(" · ")}
                    </span>
                  </div>
                </>
              )}
            </div>
          )}

          {/* ManagedLiveStack status / degradation line */}
          {liveAuthzData.stack && (
            <div
              data-live-stack-status={liveAuthzData.stack.status}
              className={cn(
                "space-y-1.5 border-l-2 pl-3 text-xs",
                liveAuthzData.stack.status === "booted"
                  ? "border-success/60"
                  : liveAuthzData.stack.status === "degraded"
                    ? "border-warning/75"
                    : "border-border",
              )}
            >
              <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span
                    aria-hidden="true"
                    className={cn(
                      "size-1.5 shrink-0 rounded-full",
                      liveAuthzData.stack.status === "booted"
                        ? "bg-success"
                        : liveAuthzData.stack.status === "degraded"
                          ? "bg-warning"
                          : "bg-muted-foreground/60",
                    )}
                  />
                  <span className="font-mono text-[11px] font-semibold text-foreground">
                    {liveAuthzData.stack.mode === "external_staging"
                      ? translate("agent:v15LiveStackExternalLabel")
                      : translate("agent:v15LiveStackLabel")}
                  </span>
                  <span
                    className={cn(
                      "text-[11px] font-medium",
                      liveAuthzData.stack.status === "booted"
                        ? "text-success"
                        : liveAuthzData.stack.status === "degraded"
                          ? "text-warning"
                          : "text-muted-foreground",
                    )}
                  >
                    {liveAuthzData.stack.status === "booted"
                      ? translate("agent:v15LiveStackBooted")
                      : liveAuthzData.stack.status === "degraded"
                        ? translate("agent:v15LiveStackDegraded")
                        : translate("agent:skipped")}
                  </span>
                </div>
                <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                  {translate("agent:v15LiveStackStats", {
                    attempted: liveAuthzData.stack.attempted,
                    reproduced: liveAuthzData.stack.liveReproduced,
                    unrepro: liveAuthzData.stack.unreproducible,
                    envError: liveAuthzData.stack.envError,
                  })}
                </span>
              </div>

              {liveAuthzData.stack.reason && (
                <p className="break-words text-[11px] text-muted-foreground">
                  {liveAuthzData.stack.reason}
                </p>
              )}

              {liveAuthzData.stack.errorHeadline && (
                <div className="space-y-1">
                  <p className="break-words font-mono text-[11px] text-muted-foreground">
                    {liveAuthzData.stack.errorHeadline}
                  </p>
                  {liveAuthzData.stack.errorDetail && (
                    <details className="text-[11px]">
                      <summary className="w-fit cursor-pointer font-medium text-muted-foreground hover:text-foreground">
                        {translate("agent:v15LiveStackDetailsToggle")}
                      </summary>
                      <pre className="mt-1 max-h-40 overflow-auto whitespace-pre-wrap break-all border border-border/50 bg-surface-sunken/70 p-2 font-mono text-[11px] text-muted-foreground">
                        {liveAuthzData.stack.errorDetail}
                      </pre>
                    </details>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Optional expandable anomaly route list (route & verdict only — zero raw HTTP headers/cookies/bodies) */}
          {liveAuthzData.anomalies.length > 0 && (
            <div className="space-y-2">
              <button
                type="button"
                aria-expanded={expandAuthzAnomalies}
                onClick={() => setExpandAuthzAnomalies((prev) => !prev)}
                className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground"
              >
                <span>
                  {expandAuthzAnomalies
                    ? translate("agent:v15LiveAuthzCollapseAnomalies")
                    : translate("agent:v15LiveAuthzExpandAnomalies", {
                        value: liveAuthzData.anomalies.length,
                      })}
                </span>
                <ChevronDown
                  className={cn(
                    "size-3.5 transition-transform",
                    expandAuthzAnomalies && "rotate-180",
                  )}
                />
              </button>

              {expandAuthzAnomalies && (
                <ul className="divide-y divide-border/40 border-y border-border/50 text-xs">
                  {liveAuthzData.anomalies.map((row, idx) => {
                    const verdictText =
                      row.verdict === "confirmed_vertical_privesc"
                        ? translate("agent:v14AuthzVerticalPrivesc")
                        : row.verdict === "confirmed_horizontal_idor"
                          ? translate("agent:v14AuthzHorizontalIdor")
                          : row.verdict === "confirmed_unauth_exposure"
                            ? translate("agent:v14AuthzUnauthExposure")
                            : row.verdict;
                    return (
                      <li key={`${row.verdict}-${row.method}-${row.route}-${idx}`} className="space-y-0.5 py-2">
                        <div className="flex flex-wrap items-baseline justify-between gap-2">
                          <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-0.5">
                            <span className="inline-flex shrink-0 items-center gap-1.5 font-medium text-severity-critical">
                              <span
                                aria-hidden="true"
                                className="size-1.5 rounded-full bg-severity-critical"
                              />
                              {verdictText}
                            </span>
                            <span className="break-all font-mono font-semibold text-foreground">
                              {[row.method, row.route].filter(Boolean).join(" ")}
                            </span>
                          </div>
                          {row.loc && (
                            <span className="break-all font-mono text-[11px] text-muted-foreground">
                              {row.loc}
                            </span>
                          )}
                        </div>
                        {row.reason && (
                          <p className="pl-3 text-[11px] text-muted-foreground">{row.reason}</p>
                        )}
                      </li>
                    );
                  })}
                </ul>
              )}
            </div>
          )}
        </section>
      )}

      {/* Compact Finding Verification List */}
      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60">
          <h3 className="pb-2 text-sm font-semibold text-foreground">
            {translate("agent:stageVerifyListTitle", { defaultValue: "漏洞验证清单" })}
          </h3>
          <div role="group" aria-label={translate("agent:verification", { defaultValue: "验证" })} className="flex flex-wrap items-center gap-3 text-xs">
            {filterTabs.map((tab) => {
              const active = filter === tab.key;
              return (
                <button
                  key={tab.key}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setFilter(tab.key)}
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

        {filtered.length === 0 ? (
          <Empty>
            {translate("agent:stageVerifyNoItems", {
              defaultValue: "当前筛选下暂无待验证或已验证漏洞。",
            })}
          </Empty>
        ) : (
          <ul className="divide-y divide-border/50">
            {filtered.map((item) => {
              const loc = locationLabel(item.file_path, item.line_start, item.line_end);
              const isLive = isLiveBlindVerifiedFinding(item);
              const isUnrepro = isUnreproducibleFinding(item);
              const isIncomplete = isReportIncompleteFinding(item);
              const isStatic = isStaticVerificationTemplate(item);
              const isSandbox = isSandboxExecutedFinding(item);
              const templates = extractVerificationTemplates(item);
              const hasPacket = Boolean(
                templates.curlCommand ||
                  templates.httpRaw ||
                  templates.rawScript ||
                  templates.steps.length > 0 ||
                  templates.expectedObservation ||
                  templates.sandboxOutput ||
                  item.blind_repro ||
                  isLive ||
                  isUnrepro ||
                  isIncomplete ||
                  hasFrameworkCaveat(item),
              );
              const formats: string[] = [];
              if (templates.curlCommand) formats.push(translate("agent:verificationTabCurl", { defaultValue: "curl" }));
              if (templates.httpRaw) formats.push(translate("agent:verificationTabBurp", { defaultValue: "Burp HTTP" }));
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
                        <span className="font-mono text-[11px]">{tierLabel(item.verification_tier)}</span>
                        {formats.length > 0 && (
                          <span className="font-mono text-[11px] text-primary">
                            {formats.join(" · ")}
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-3 text-xs">
                      {isLive ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-success">
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-success" />
                          {translate("agent:verificationProvenanceLiveBlind")}
                        </span>
                      ) : isUnrepro ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-severity-critical">
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-severity-critical" />
                          {translate("agent:verificationProvenanceUnreproducible")}
                        </span>
                      ) : isIncomplete ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-warning">
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-warning" />
                          {translate("agent:verificationProvenanceReportIncomplete")}
                        </span>
                      ) : isSandbox ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-success">
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-success" />
                          {translate("agent:verificationProvenanceSandbox", {
                            defaultValue: "沙箱动态实测",
                          })}
                        </span>
                      ) : isStatic ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-warning">
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-warning" />
                          {translate("agent:verificationProvenanceStatic", {
                            defaultValue: "静态推导模板 · 未执行",
                          })}
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                          <span aria-hidden="true" className="size-1.5 rounded-full bg-muted-foreground/50" />
                          {translate("agent:awaitingVerification", { defaultValue: "待验证" })}
                        </span>
                      )}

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
                        <VerificationPacketCard finding={item} taskId={task.id} />
                      </div>
                    </details>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}

