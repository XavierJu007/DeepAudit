import { ShieldAlert } from "lucide-react";
import { useTranslation } from "react-i18next";
import { cn } from "@/shared/utils/utils";
import type {
  AttackSurfaceDriftResult,
  DriftDetailTab,
  DriftTabItem,
  ResolvedFindingDrift,
} from "./types";
import {
  SEVERITY_DOT_CLASS,
  SEVERITY_TEXT_CLASS,
  UNPROTECTED_GUARD_STATUSES,
  formatLoc,
} from "./utils";

interface DriftKpiStripProps {
  surfaceDrift: AttackSurfaceDriftResult;
  findingDrift: ResolvedFindingDrift;
}

export function DriftKpiStrip({ surfaceDrift, findingDrift }: DriftKpiStripProps) {
  const { t: translate } = useTranslation();

  return (
    <dl className="grid grid-cols-2 divide-y divide-border/50 border-y border-border/60 sm:grid-cols-5 sm:divide-x sm:divide-y-0">
      <div className="py-3 sm:pr-4" data-drift-metric="new_exposed_routes">
        <dt className="text-[11px] text-muted-foreground">
          {translate("agent:driftNewExposedRoutes", { defaultValue: "新增暴露入口" })}
        </dt>
        <dd
          className={cn(
            "mt-1 font-mono text-xl font-semibold tabular-nums",
            surfaceDrift.hasRouteData && surfaceDrift.newExposedRoutes.length > 0
              ? "text-severity-high"
              : "text-muted-foreground",
          )}
        >
          {surfaceDrift.hasRouteData ? `+${surfaceDrift.newExposedRoutes.length}` : "—"}
        </dd>
      </div>

      <div className="py-3 sm:px-4" data-drift-metric="removed_auth_protections">
        <dt className="text-[11px] text-muted-foreground">
          {translate("agent:driftRemovedAuthProtections", {
            defaultValue: "移除的权限保护",
          })}
        </dt>
        <dd
          className={cn(
            "mt-1 font-mono text-xl font-semibold tabular-nums",
            surfaceDrift.hasDefenseData && surfaceDrift.removedAuthProtections.length > 0
              ? "text-severity-critical"
              : "text-muted-foreground",
          )}
        >
          {surfaceDrift.hasDefenseData ? `-${surfaceDrift.removedAuthProtections.length}` : "—"}
        </dd>
      </div>

      <div className="py-3 sm:px-4" data-drift-metric="new_findings">
        <dt className="text-[11px] text-muted-foreground">
          {translate("agent:driftNewFindings", { defaultValue: "新增漏洞" })}
        </dt>
        <dd
          className={cn(
            "mt-1 font-mono text-xl font-semibold tabular-nums",
            findingDrift.hasData && findingDrift.newFindings.length > 0
              ? "text-severity-critical"
              : "text-muted-foreground",
          )}
        >
          {findingDrift.hasData ? `+${findingDrift.newFindings.length}` : "—"}
        </dd>
      </div>

      <div className="py-3 sm:px-4" data-drift-metric="fixed_findings">
        <dt className="text-[11px] text-muted-foreground">
          {translate("agent:driftFixedFindings", { defaultValue: "已修复" })}
        </dt>
        <dd
          className={cn(
            "mt-1 font-mono text-xl font-semibold tabular-nums",
            findingDrift.hasData && findingDrift.fixedFindings.length > 0
              ? "text-success"
              : "text-muted-foreground",
          )}
        >
          {findingDrift.hasData ? `-${findingDrift.fixedFindings.length}` : "—"}
        </dd>
      </div>

      <div className="py-3 sm:pl-4" data-drift-metric="regressed_findings">
        <dt className="text-[11px] text-muted-foreground">
          {translate("agent:driftRegressedFindings", { defaultValue: "回归漏洞" })}
        </dt>
        <dd
          className={cn(
            "mt-1 font-mono text-xl font-semibold tabular-nums",
            findingDrift.hasData && findingDrift.regressedFindings.length > 0
              ? "text-warning"
              : "text-muted-foreground",
          )}
        >
          {findingDrift.hasData ? findingDrift.regressedFindings.length : "—"}
        </dd>
      </div>
    </dl>
  );
}

interface DriftDetailSectionProps {
  tabs: DriftTabItem[];
  activeTab: DriftDetailTab;
  onSelectTab: (tab: DriftDetailTab) => void;
  surfaceDrift: AttackSurfaceDriftResult;
  findingDrift: ResolvedFindingDrift;
}

export function DriftDetailSection({
  tabs,
  activeTab,
  onSelectTab,
  surfaceDrift,
  findingDrift,
}: DriftDetailSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      <div
        role="tablist"
        aria-label={translate("agent:driftRoutesSectionTitle", {
          defaultValue: "攻击面变化明细",
        })}
        className="flex flex-wrap items-center gap-4 border-b border-border/60"
      >
        {tabs.map((tab) => {
          const selected = tab.key === activeTab;
          return (
            <button
              key={tab.key}
              type="button"
              role="tab"
              aria-selected={selected}
              onClick={() => onSelectTab(tab.key)}
              className={cn(
                "-mb-px border-b-2 border-transparent px-1 py-2 text-xs font-medium text-muted-foreground transition-colors hover:text-foreground",
                selected && tab.activeBorder,
              )}
            >
              <span>{tab.label}</span>
              <span className="ml-1.5 font-mono tabular-nums text-muted-foreground">
                {tab.count}
              </span>
            </button>
          );
        })}
        {findingDrift.hasData && findingDrift.persistentCount > 0 && (
          <span className="ml-auto font-mono text-[11px] tabular-nums text-muted-foreground">
            {translate("agent:driftPersistentFindings", { defaultValue: "持续存在" })}{" "}
            {findingDrift.persistentCount}
          </span>
        )}
      </div>

      <div role="tabpanel">
        {activeTab === "newRoutes" &&
          (surfaceDrift.newExposedRoutes.length === 0 ? (
            <p className="py-4 text-center text-xs text-muted-foreground">
              {translate("agent:driftNoNewRoutes", {
                defaultValue: "未检测到新增暴露入口。",
              })}
            </p>
          ) : (
            <ul className="divide-y divide-border/40 text-xs">
              {surfaceDrift.newExposedRoutes.map((route) => {
                const loc = formatLoc(route.file_path, route.line);
                return (
                  <li
                    key={route.key}
                    className="flex flex-wrap items-baseline justify-between gap-2 py-2.5"
                  >
                    <div className="flex min-w-0 flex-wrap items-baseline gap-2">
                      <span
                        className="font-mono font-semibold text-severity-high"
                        aria-hidden="true"
                      >
                        +
                      </span>
                      <span className="font-mono font-semibold text-foreground">
                        {route.method}
                      </span>
                      <span className="break-all font-mono text-foreground">{route.path}</span>
                      {route.guard_status && (
                        <span
                          className={cn(
                            "font-mono text-[11px]",
                            UNPROTECTED_GUARD_STATUSES.has(route.guard_status)
                              ? "text-severity-critical"
                              : "text-muted-foreground",
                          )}
                        >
                          {route.guard_status}
                        </span>
                      )}
                    </div>
                    {loc && (
                      <span className="break-all font-mono text-[11px] text-muted-foreground">
                        {loc}
                      </span>
                    )}
                  </li>
                );
              })}
            </ul>
          ))}

        {activeTab === "removedAuth" &&
          (surfaceDrift.removedAuthProtections.length === 0 ? (
            <p className="py-4 text-center text-xs text-muted-foreground">
              {translate("agent:driftNoRemovedAuth", {
                defaultValue: "未检测到被移除的权限保护或鉴权注解。",
              })}
            </p>
          ) : (
            <ul className="divide-y divide-border/40 text-xs">
              {surfaceDrift.removedAuthProtections.map((prot) => {
                const loc = formatLoc(prot.file_path, prot.line);
                return (
                  <li
                    key={prot.key}
                    className="flex flex-wrap items-baseline justify-between gap-2 py-2.5"
                  >
                    <div className="flex min-w-0 flex-wrap items-center gap-2">
                      <ShieldAlert
                        className="size-3.5 shrink-0 text-severity-critical"
                        aria-hidden="true"
                      />
                      <span className="font-mono font-semibold text-severity-critical">
                        {prot.name}
                      </span>
                      {prot.scope && (
                        <span className="break-all font-mono text-foreground">{prot.scope}</span>
                      )}
                    </div>
                    {loc && (
                      <span className="break-all font-mono text-[11px] text-muted-foreground">
                        {loc}
                      </span>
                    )}
                  </li>
                );
              })}
            </ul>
          ))}

        {(activeTab === "newFindings" ||
          activeTab === "fixedFindings" ||
          activeTab === "regressedFindings") &&
          (() => {
            const items =
              activeTab === "newFindings"
                ? findingDrift.newFindings
                : activeTab === "fixedFindings"
                  ? findingDrift.fixedFindings
                  : findingDrift.regressedFindings;
            const marker =
              activeTab === "newFindings" ? "+" : activeTab === "fixedFindings" ? "-" : "!";
            const markerClass =
              activeTab === "newFindings"
                ? "text-severity-critical"
                : activeTab === "fixedFindings"
                  ? "text-success"
                  : "text-warning";

            if (items.length === 0) {
              return (
                <p className="py-4 text-center text-xs text-muted-foreground">
                  {translate("agent:driftNoTabItems", {
                    defaultValue: "该分类下无变化项。",
                  })}
                </p>
              );
            }

            return (
              <ul className="divide-y divide-border/40 text-xs">
                {items.map((item) => {
                  const sev = (item.severity || "info").toLowerCase();
                  const loc = formatLoc(item.file_path, item.line_start);
                  return (
                    <li
                      key={`${activeTab}-${item.fingerprint}-${item.id}`}
                      className="flex flex-wrap items-baseline justify-between gap-2 py-2.5"
                    >
                      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                        <span
                          className={cn("font-mono font-semibold", markerClass)}
                          aria-hidden="true"
                        >
                          {marker}
                        </span>
                        <span
                          className={cn(
                            "inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase",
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
                        <span className="min-w-0 break-words font-medium text-foreground">
                          {item.title}
                        </span>
                        {item.cwe_id && (
                          <span className="font-mono text-[11px] text-muted-foreground">
                            {item.cwe_id}
                          </span>
                        )}
                      </div>
                      {loc && (
                        <span className="break-all font-mono text-[11px] text-muted-foreground">
                          {loc}
                        </span>
                      )}
                    </li>
                  );
                })}
              </ul>
            );
          })()}
      </div>
    </>
  );
}
