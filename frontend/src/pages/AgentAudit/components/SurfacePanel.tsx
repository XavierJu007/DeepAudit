import { useTranslation } from "react-i18next";
import i18n from "@/i18n";
import { useMemo, useState } from "react";
import { ArrowRight, Braces, FileSearch, Fingerprint, Network, ShieldCheck } from "lucide-react";
import type { AgentTask, AuditBlackboardNote, AuditSastSignal, ComposedAttackChain } from "@/shared/api/agentTasks";
import { locationLabel } from "../workbench";
import { formatTitle } from "../utils";
import { AttackPathGraph, ComposedAttackChainsSection, type CallChainItem } from "./AttackPathGraph";
import { Empty, RecordFields, Severity, Tag } from "./WorkbenchUI";

interface ReconSummary {
  files_indexed?: number;
  entrypoints_count?: number;
  routes_count?: number;
  authz_anomalies_count?: number;
  offline_hits_count?: number;
  cve_hits_count?: number;
  defenses_count?: number;
  candidate_paths_count?: number;
}

interface ReconRouteAnomaly {
  method?: string;
  path?: string;
  file_path?: string;
  line?: number;
  guard_status?: string;
  anomaly_reason?: string;
}

interface ReconOfflineHit {
  pattern_id?: string;
  title?: string;
  title_zh?: string;
  cwe_id?: string;
  severity?: string;
  category?: string;
  file_path?: string;
  line?: number;
  snippet?: string;
  remediation?: string;
}

interface ReconDependencyCve {
  id?: string;
  ecosystem?: string;
  package?: string;
  installed_version?: string;
  fixed_version?: string;
  severity?: string;
  cvss?: number | null;
  cwe_ids?: string[];
  manifest_path?: string;
  summary?: string;
  remediation?: string;
}

interface ReconDefense {
  category?: string;
  name?: string;
  file_path?: string;
  line?: number;
  scope?: string;
}

interface ReconCandidatePath {
  entrypoint?: string;
  file_path?: string;
  sink_file?: string;
  sink_line?: number;
  pattern_id?: string;
  cwe_id?: string;
  hops?: string[];
}

interface ReconModel {
  generated_at?: string;
  languages?: string[];
  frameworks?: string[];
  summary?: ReconSummary;
  route_anomalies?: ReconRouteAnomaly[];
  offline_hits?: ReconOfflineHit[];
  dependency_cves?: ReconDependencyCve[];
  defenses?: ReconDefense[];
  candidate_paths?: ReconCandidatePath[];
}

interface CoverageLedger {
  total_registered?: number;
  first_party_analyzed?: number;
  first_party_pending?: number;
  deferred_by_budget?: number;
  skipped_generated?: number;
  skipped_vendor?: number;
  skipped_test?: number;
  skipped_asset?: number;
  deferred_samples?: string[];
  skipped_samples?: Record<string, string[]>;
  reasons?: Record<string, string>;
}

function asReconModel(value: unknown): ReconModel | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as ReconModel;
}

function asCoverageLedger(value: unknown): CoverageLedger | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as CoverageLedger;
}

function asCallChains(value: unknown): CallChainItem[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is CallChainItem => !!item && typeof item === "object" && !Array.isArray(item));
}

function asComposedAttackChains(value: unknown): ComposedAttackChain[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (item): item is ComposedAttackChain =>
      !!item && typeof item === "object" && !Array.isArray(item) && typeof (item as ComposedAttackChain).title === "string",
  );
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  return value as Record<string, unknown>;
}

function CoverageLedgerSection({ ledger }: { ledger: CoverageLedger }) {
  const { t: translate } = useTranslation();
  const deferredSamples = Array.isArray(ledger.deferred_samples)
    ? ledger.deferred_samples.filter((sample): sample is string => typeof sample === "string" && sample.length > 0)
    : [];
  const reasons = ledger.reasons && typeof ledger.reasons === "object" && !Array.isArray(ledger.reasons)
    ? ledger.reasons
    : {};
  const stats = [
    { label: translate("agent:coverageFirstPartyAnalyzed"), value: ledger.first_party_analyzed ?? 0 },
    { label: translate("agent:coverageDeferredByBudget"), value: ledger.deferred_by_budget ?? 0 },
    { label: translate("agent:coverageSkippedGenerated"), value: ledger.skipped_generated ?? 0 },
    { label: translate("agent:coverageSkippedVendor"), value: ledger.skipped_vendor ?? 0 },
    { label: translate("agent:coverageSkippedTest"), value: ledger.skipped_test ?? 0 },
    { label: translate("agent:coverageSkippedAsset"), value: ledger.skipped_asset ?? 0 },
  ];

  return (
    <section aria-label={translate("agent:coverageLedgerTitle")} className="space-y-3 border-b border-border/70 pb-5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold text-foreground">{translate("agent:coverageLedgerTitle")}</h3>
        {typeof ledger.total_registered === "number" && (
          <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
            {translate("agent:coverageTotalRegistered", { count: ledger.total_registered })}
          </span>
        )}
      </div>

      <dl className="grid grid-cols-2 gap-y-3 border-y border-border/60 py-3 sm:grid-cols-3 lg:grid-cols-6 lg:gap-y-0 lg:divide-x lg:divide-border/50">
        {stats.map((item) => (
          <div key={item.label} className="min-w-0 lg:px-3 lg:first:pl-0 lg:last:pr-0">
            <dt className="truncate text-[11px] text-muted-foreground">{item.label}</dt>
            <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">{item.value}</dd>
          </div>
        ))}
      </dl>

      {deferredSamples.length > 0 && (
        <details className="space-y-2">
          <summary className="cursor-pointer text-xs text-muted-foreground hover:text-foreground">
            {translate("agent:coverageDeferredSamples", { count: deferredSamples.length })}
          </summary>
          <ul className="mt-2 divide-y divide-border/50 border-t border-border/50">
            {deferredSamples.map((sample) => (
              <li key={sample} className="flex flex-wrap items-baseline justify-between gap-2 py-1.5 font-mono text-[11px]">
                <span className="break-all text-foreground">{sample}</span>
                {typeof reasons[sample] === "string" && (
                  <span className="text-muted-foreground">{reasons[sample]}</span>
                )}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

function CallChainsSection({
  chains,
  compositionalSummaries,
}: {
  chains: CallChainItem[];
  compositionalSummaries?: Record<string, unknown>;
}) {
  const { t: translate } = useTranslation();
  const [viewMode, setViewMode] = useState<"list" | "graph">("list");

  return (
    <section aria-label={translate("agent:callChainsTitle")} className="space-y-3 border-b border-border/70 pb-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-foreground">
          {translate("agent:callChainsTitle")}
          <Tag>{chains.length}</Tag>
        </h3>
        <div role="group" aria-label={translate("agent:callChainsTitle")} className="flex items-center gap-3 text-xs">
          {(["list", "graph"] as const).map((mode) => {
            const active = viewMode === mode;
            return (
              <button
                key={mode}
                type="button"
                aria-pressed={active}
                onClick={() => setViewMode(mode)}
                className={`border-b-2 pb-0.5 font-medium transition-colors ${
                  active
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground"
                }`}
              >
                {translate(mode === "list" ? "agent:callChainViewList" : "agent:callChainViewGraph")}
              </button>
            );
          })}
        </div>
      </div>

      {viewMode === "graph" ? (
        <AttackPathGraph chains={chains} compositionalSummaries={compositionalSummaries} />
      ) : (
        <ul className="divide-y divide-border/50 border-t border-border/50">
        {chains.map((chain, i) => {
          const hops = Array.isArray(chain.hops) ? chain.hops : [];
          const edgeKinds = Array.isArray(chain.edge_kinds)
            ? [...new Set(chain.edge_kinds.filter((kind): kind is string => typeof kind === "string" && kind.length > 0))]
            : [];
          const guards = Array.isArray(chain.guards_along_chain) ? chain.guards_along_chain : [];
          const hopCount = typeof chain.hop_count === "number" ? chain.hop_count : hops.length;
          const sinkLoc = locationLabel(
            chain.sink_file ?? null,
            typeof chain.sink_line === "number" ? chain.sink_line : null,
          );
          const key = chain.chain_id || `${chain.entrypoint_label ?? "ep"}-${chain.sink_file ?? "sink"}-${i}`;

          return (
            <li key={key} className="py-2.5 text-xs">
              <details>
                <summary className="flex cursor-pointer flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1">
                    <Severity value={(chain.severity || "high").toLowerCase()} />
                    <span className="font-mono tabular-nums text-muted-foreground">
                      {translate("agent:callChainHops", { count: hopCount })}
                    </span>
                    <span className="inline-flex min-w-0 flex-wrap items-center gap-1 font-mono text-foreground">
                      <span className="break-all">{chain.entrypoint_label || chain.entrypoint_file || "—"}</span>
                      <ArrowRight className="inline size-3 shrink-0 text-muted-foreground" />
                      <span className="break-all text-primary">{chain.sink_label || "—"}</span>
                    </span>
                    {edgeKinds.length > 0 && (
                      <span className="font-mono text-[11px] text-muted-foreground">
                        {edgeKinds.join(" · ")}
                      </span>
                    )}
                    {guards.length > 0 && (
                      <span className="text-[11px] text-muted-foreground">
                        {translate("agent:callChainGuards", { count: guards.length })}
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 font-mono text-muted-foreground">
                    {chain.cwe_id && <span>{chain.cwe_id}</span>}
                    {chain.pattern_id && <span>{chain.pattern_id}</span>}
                    {sinkLoc && <span className="break-all">{sinkLoc}</span>}
                  </div>
                </summary>

                {(hops.length > 0 || guards.length > 0) && (
                  <div className="ml-1 mt-2.5 space-y-2.5 border-l-2 border-border pl-3">
                    {hops.length > 0 && (
                      <div className="space-y-1">
                        <h4 className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                          {translate("agent:callChainHopsHeading")}
                        </h4>
                        <ol className="space-y-1 font-mono text-[11px]">
                          {hops.map((hop, hopIdx) => {
                            const hopLine = typeof hop.line === "number"
                              ? hop.line
                              : typeof hop.line_start === "number"
                                ? hop.line_start
                                : null;
                            const hopLoc = locationLabel(hop.file_path ?? null, hopLine);
                            const hopName = hop.symbol || hop.label || hop.name || "—";
                            return (
                              <li key={hop.symbol_id || `${hopName}-${hopIdx}`} className="flex flex-wrap items-baseline justify-between gap-2">
                                <span className="flex flex-wrap items-baseline gap-2">
                                  <span className="tabular-nums text-muted-foreground">{hopIdx + 1}.</span>
                                  <span className="break-all text-foreground">{hopName}</span>
                                  {typeof hop.edge_kind === "string" && hop.edge_kind.length > 0 && (
                                    <span className="text-muted-foreground">{hop.edge_kind}</span>
                                  )}
                                </span>
                                {hopLoc && <span className="break-all text-muted-foreground">{hopLoc}</span>}
                              </li>
                            );
                          })}
                        </ol>
                      </div>
                    )}

                    {guards.length > 0 && (
                      <div className="space-y-1">
                        <h4 className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                          {translate("agent:callChainGuardsHeading")}
                        </h4>
                        <ul className="space-y-1 font-mono text-[11px] text-muted-foreground">
                          {guards.map((guard, guardIdx) => {
                            if (typeof guard === "string") {
                              return <li key={guardIdx} className="break-all">{guard}</li>;
                            }
                            const guardLoc = locationLabel(
                              typeof guard.file_path === "string" ? guard.file_path : null,
                              typeof guard.line === "number" ? guard.line : null,
                            );
                            const guardText = guard.detail || guard.symbol || guard.kind || "—";
                            return (
                              <li key={guardIdx} className="flex flex-wrap items-baseline justify-between gap-2">
                                <span className="flex flex-wrap items-baseline gap-2">
                                  {typeof guard.kind === "string" && guard.kind.length > 0 && (
                                    <span className="text-foreground">{guard.kind}</span>
                                  )}
                                  <span className="break-all">{guardText}</span>
                                </span>
                                {guardLoc && <span className="break-all">{guardLoc}</span>}
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </details>
            </li>
          );
        })}
      </ul>
      )}
    </section>
  );
}

function ReconModelSection({ recon }: { recon: ReconModel }) {
  const { t: translate, i18n: i18nInstance } = useTranslation();
  const isZh = (i18nInstance.language || "").toLowerCase().startsWith("zh");
  const summary = recon.summary ?? {};
  const routeAnomalies = Array.isArray(recon.route_anomalies) ? recon.route_anomalies : [];
  const offlineHits = Array.isArray(recon.offline_hits) ? recon.offline_hits : [];
  const dependencyCves = Array.isArray(recon.dependency_cves) ? recon.dependency_cves : [];
  const candidatePaths = Array.isArray(recon.candidate_paths) ? recon.candidate_paths : [];
  const defenses = Array.isArray(recon.defenses) ? recon.defenses : [];
  const languages = Array.isArray(recon.languages) ? recon.languages : [];
  const frameworks = Array.isArray(recon.frameworks) ? recon.frameworks : [];

  const stats = [
    { label: translate("agent:reconFilesIndexed"), value: summary.files_indexed ?? 0 },
    { label: translate("agent:reconEntrypoints"), value: summary.entrypoints_count ?? 0 },
    { label: translate("agent:reconRoutes"), value: summary.routes_count ?? 0 },
    { label: translate("agent:reconAuthzAnomalies"), value: summary.authz_anomalies_count ?? routeAnomalies.length },
    { label: translate("agent:reconOfflineHits"), value: summary.offline_hits_count ?? offlineHits.length },
    { label: translate("agent:reconCveHits"), value: summary.cve_hits_count ?? dependencyCves.length },
    { label: translate("agent:reconDefenses"), value: summary.defenses_count ?? defenses.length },
    { label: translate("agent:reconCandidatePaths"), value: summary.candidate_paths_count ?? candidatePaths.length },
  ];

  return (
    <section aria-label={translate("agent:reconModelTitle")} className="space-y-5 border-b border-border/70 pb-5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
          <h3 className="text-sm font-semibold text-foreground">{translate("agent:reconModelTitle")}</h3>
          {(languages.length > 0 || frameworks.length > 0) && (
            <span className="font-mono text-xs text-muted-foreground">
              {[...languages, ...frameworks].join(" · ")}
            </span>
          )}
        </div>
        {recon.generated_at && (
          <span className="font-mono text-[11px] text-muted-foreground">
            {translate("agent:reconGeneratedAt", { time: recon.generated_at })}
          </span>
        )}
      </div>

      {/* Compact hairline summary strip */}
      <dl className="grid grid-cols-2 gap-y-3 border-y border-border/60 py-3 sm:grid-cols-4 lg:grid-cols-8 lg:gap-y-0 lg:divide-x lg:divide-border/50">
        {stats.map((item) => (
          <div key={item.label} className="min-w-0 lg:px-3 lg:first:pl-0 lg:last:pr-0">
            <dt className="truncate text-[11px] text-muted-foreground">{item.label}</dt>
            <dd className="mt-0.5 font-mono text-sm font-semibold tabular-nums text-foreground">{item.value}</dd>
          </div>
        ))}
      </dl>

      {/* Route Authz Anomalies */}
      {routeAnomalies.length > 0 && (
        <div className="space-y-2">
          <h4 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-amber-500" />
            {translate("agent:reconRouteAnomaliesHeading")}
            <Tag>{routeAnomalies.length}</Tag>
          </h4>
          <ul className="divide-y divide-border/50 border-t border-border/50">
            {routeAnomalies.map((item, i) => (
              <li key={i} className="flex flex-wrap items-start justify-between gap-2 py-2.5 text-xs">
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span aria-hidden="true" className="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-500" />
                    <span className="font-mono font-semibold text-foreground">{item.method || "ANY"}</span>
                    <span className="break-all font-mono text-foreground">{item.path || "—"}</span>
                    {item.guard_status && (
                      <span className="text-amber-700 dark:text-amber-400">
                        {translate("agent:reconGuardStatus", { status: item.guard_status })}
                      </span>
                    )}
                  </div>
                  {item.anomaly_reason && (
                    <p className="pl-3.5 text-muted-foreground">{item.anomaly_reason}</p>
                  )}
                </div>
                <span className="break-all font-mono text-muted-foreground">
                  {locationLabel(item.file_path ?? null, typeof item.line === "number" ? item.line : null) || "—"}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Dangerous Sinks / Offline Vuln DB Hits */}
      {offlineHits.length > 0 && (
        <div className="space-y-2">
          <h4 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            {translate("agent:reconOfflineHitsHeading")}
            <Tag>{offlineHits.length}</Tag>
          </h4>
          <ul className="divide-y divide-border/50 border-t border-border/50">
            {offlineHits.map((hit, i) => {
              const title = isZh && hit.title_zh ? hit.title_zh : (hit.title || hit.pattern_id || "—");
              return (
                <li key={i} className="space-y-1 py-2.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                      <Severity value={(hit.severity || "medium").toLowerCase()} />
                      {hit.pattern_id && <span className="font-mono text-primary">{hit.pattern_id}</span>}
                      <span className="font-medium text-foreground">{title}</span>
                      {hit.cwe_id && <span className="font-mono text-muted-foreground">{hit.cwe_id}</span>}
                    </div>
                    <span className="break-all font-mono text-muted-foreground">
                      {locationLabel(hit.file_path ?? null, typeof hit.line === "number" ? hit.line : null) || "—"}
                    </span>
                  </div>
                  {hit.snippet && (
                    <pre className="overflow-x-auto border-l-2 border-border pl-2.5 font-mono text-[11px] text-muted-foreground">
                      <code>{hit.snippet}</code>
                    </pre>
                  )}
                  {hit.remediation && <p className="text-muted-foreground">{hit.remediation}</p>}
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {/* Dependency CVEs */}
      {dependencyCves.length > 0 && (
        <div className="space-y-2">
          <h4 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            {translate("agent:reconDependencyCvesHeading")}
            <Tag>{dependencyCves.length}</Tag>
          </h4>
          <ul className="divide-y divide-border/50 border-t border-border/50">
            {dependencyCves.map((cve, i) => (
              <li key={i} className="space-y-1 py-2.5 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                    <Severity value={(cve.severity || "medium").toLowerCase()} />
                    <span className="font-mono font-medium text-primary">{cve.id || "—"}</span>
                    {cve.ecosystem && <span className="font-mono text-muted-foreground">{cve.ecosystem}</span>}
                    <span className="font-mono text-foreground">
                      {cve.package || "—"}
                      {cve.installed_version ? `@${cve.installed_version}` : ""}
                    </span>
                    {cve.fixed_version && (
                      <span className="font-mono text-muted-foreground">
                        {translate("agent:reconFixedVersion", { version: cve.fixed_version })}
                      </span>
                    )}
                    {Array.isArray(cve.cwe_ids) && cve.cwe_ids.length > 0 && (
                      <span className="font-mono text-muted-foreground">{cve.cwe_ids.join(", ")}</span>
                    )}
                  </div>
                  {cve.manifest_path && (
                    <span className="break-all font-mono text-muted-foreground">{cve.manifest_path}</span>
                  )}
                </div>
                {cve.summary && <p className="text-muted-foreground">{cve.summary}</p>}
                {cve.remediation && <p className="text-muted-foreground">{cve.remediation}</p>}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Entrypoint -> Sink Candidate Paths */}
      {candidatePaths.length > 0 && (
        <div className="space-y-2">
          <h4 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            {translate("agent:reconCandidatePathsHeading")}
            <Tag>{candidatePaths.length}</Tag>
          </h4>
          <ul className="divide-y divide-border/50 border-t border-border/50">
            {candidatePaths.map((cp, i) => {
              const hops = Array.isArray(cp.hops) ? cp.hops : [];
              const sinkLoc = locationLabel(cp.sink_file ?? null, typeof cp.sink_line === "number" ? cp.sink_line : null);
              return (
                <li key={i} className="flex flex-wrap items-center justify-between gap-2 py-2.5 text-xs">
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5 font-mono">
                    <span className="text-foreground">{cp.entrypoint || cp.file_path || "—"}</span>
                    {hops.map((hop, hopIdx) => (
                      <span key={hopIdx} className="inline-flex items-center gap-1 text-muted-foreground">
                        <ArrowRight className="inline size-3 shrink-0" />
                        <span>{hop}</span>
                      </span>
                    ))}
                    {sinkLoc && (
                      <span className="inline-flex items-center gap-1 text-primary">
                        <ArrowRight className="inline size-3 shrink-0" />
                        <span className="break-all">{sinkLoc}</span>
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 font-mono text-muted-foreground">
                    {cp.pattern_id && <span>{cp.pattern_id}</span>}
                    {cp.cwe_id && <span>{cp.cwe_id}</span>}
                  </div>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {/* Detected Defenses */}
      {defenses.length > 0 && (
        <div className="space-y-2">
          <h4 className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            <ShieldCheck size={14} />
            {translate("agent:reconDefensesHeading")}
            <Tag>{defenses.length}</Tag>
          </h4>
          <ul className="divide-y divide-border/50 border-t border-border/50">
            {defenses.map((defense, i) => (
              <li key={i} className="flex flex-wrap items-center justify-between gap-2 py-2 text-xs">
                <span className="flex flex-wrap items-center gap-2">
                  {defense.category && <span className="font-mono text-muted-foreground">{defense.category}</span>}
                  <span className="font-medium text-foreground">{defense.name || "—"}</span>
                  {defense.scope && <span className="text-muted-foreground">{defense.scope}</span>}
                </span>
                <span className="break-all font-mono text-muted-foreground">
                  {locationLabel(defense.file_path ?? null, typeof defense.line === "number" ? defense.line : null) || "—"}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

const categories = [
  { key: "defense_primitive", get title() { return i18n.t("agent:globalSecurityControls"); }, icon: ShieldCheck },
  { key: "taint_spec", get title() { return i18n.t("agent:customTaintSpecifications"); }, icon: Fingerprint },
  { key: "function_summary", get title() { return i18n.t("agent:functionSummaries"); }, icon: Braces },
  { key: "custom_rule", get title() { return i18n.t("agent:customRulesAndMatches"); }, icon: FileSearch },
];

function Entrypoints({ notes, extracted }: { notes: AuditBlackboardNote[]; extracted: unknown[] }) {
  const { t: translate } = useTranslation();
  const entries = notes.map(note => ({ title: note.note_key, payload: note.payload, agent: note.author_agent_id }));
  for (const value of extracted) {
    if (value == null) continue;
    const payload: Record<string, unknown> = typeof value === "object" && !Array.isArray(value)
      ? value as Record<string, unknown> : { name: String(value) };
    const title = String(payload.name ?? payload.route ?? payload.path ?? payload.file_path ?? translate("agent:entryPoints"));
    entries.push({ title, payload, agent: null });
  }
  if (!entries.length) return null;
  return <section className="space-y-2">
    <h3 className="flex items-center gap-2 text-sm font-semibold"><Network size={15} />{translate("agent:endpointList")}<Tag>{entries.length}</Tag></h3>
    <div className="overflow-x-auto rounded-lg border border-border">
      <table className="w-full text-left text-sm">
        <thead className="bg-muted/60 text-xs text-muted-foreground"><tr><th scope="col" className="p-2.5">{translate("agent:entryPoints")}</th><th scope="col" className="p-2.5">{translate("agent:sourceLocation")}</th><th scope="col" className="p-2.5">Agent</th></tr></thead>
        <tbody className="divide-y divide-border">{entries.map(({ title, payload, agent }, i) => {
          const path = payload.file_path ?? payload.path;
          const location = locationLabel(typeof path === "string" ? path : null, typeof payload.line_start === "number" ? payload.line_start : null);
          return <tr key={i} className="align-top"><td className="p-2.5">
            <details><summary className="cursor-pointer break-all rounded font-mono text-xs">{formatTitle(title)}</summary><RecordFields record={payload} /></details>
          </td><td className="break-all p-2.5 font-mono text-xs">{location || "—"}</td><td className="break-all p-2.5 text-xs text-muted-foreground">{agent || "—"}</td></tr>;
        })}</tbody>
      </table>
    </div>
  </section>;
}

export function SurfacePanel({ task, notes, signals, onSignal, onSelectFinding }: {
  task: AgentTask;
  notes: AuditBlackboardNote[];
  signals: AuditSastSignal[] | null;
  onSignal: (id: string) => void;
  onSelectFinding?: (id: string) => void;
}) {
  const { t: translate } = useTranslation();
  const reconModel = asReconModel(task.repo_stats?.recon_model) ?? asReconModel(task.attack_surface_summary?.recon_model);
  const coverageLedger = asCoverageLedger(task.repo_stats?.coverage_ledger);
  const callChains = asCallChains(task.repo_stats?.call_chains);
  const composedChains = asComposedAttackChains(task.repo_stats?.composed_attack_chains);
  const compositionalSummaries = asRecord(task.repo_stats?.compositional_summaries);
  const summary = { ...task.attack_surface_summary };
  const extracted = summary.entrypoints ?? summary.entry_points;
  if (Array.isArray(extracted)) {
    delete summary.entrypoints;
    delete summary.entry_points;
  }
  if (reconModel && "recon_model" in summary) {
    delete summary.recon_model;
  }
  const repoStats = task.repo_stats ? { ...task.repo_stats } : null;
  if (repoStats) {
    if (reconModel && "recon_model" in repoStats) {
      delete repoStats.recon_model;
    }
    if (coverageLedger && "coverage_ledger" in repoStats) {
      delete repoStats.coverage_ledger;
    }
    if (callChains.length > 0 && "call_chains" in repoStats) {
      delete repoStats.call_chains;
    }
    if (composedChains.length > 0 && "composed_attack_chains" in repoStats) {
      delete repoStats.composed_attack_chains;
    }
  }
  const otherTypes = [...new Set(notes.map(n => n.note_type))].filter(type => type !== "entrypoint" && !categories.some(c => c.key === type));
  const sections = [...categories, ...otherTypes.map(key => ({ key, title: key, icon: Braces }))];
  const hitsByRule = useMemo(() => {
    const rules = new Map<string, AuditSastSignal[]>();
    for (const signal of signals ?? []) {
      const matches = rules.get(signal.rule_id);
      if (matches) matches.push(signal);
      else rules.set(signal.rule_id, [signal]);
    }
    return rules;
  }, [signals]);

  return <div className="space-y-4">
    {reconModel && <ReconModelSection recon={reconModel} />}
    {coverageLedger && <CoverageLedgerSection ledger={coverageLedger} />}
    {composedChains.length > 0 && (
      <ComposedAttackChainsSection chains={composedChains} onSelectFinding={onSelectFinding} />
    )}
    {callChains.length > 0 && (
      <CallChainsSection chains={callChains} compositionalSummaries={compositionalSummaries} />
    )}
    {Object.keys(summary).length > 0 && <section className="rounded-lg border border-border p-4">
      <h3 className="mb-1 text-sm font-semibold">{translate("agent:attackSurfaceOverview")}</h3><RecordFields record={summary} />
    </section>}
    {repoStats && Object.keys(repoStats).length > 0 && <details className="rounded-lg border border-border p-3">
      <summary className="cursor-pointer rounded text-sm font-medium">{translate("agent:repositoryStatistics")}</summary><RecordFields record={repoStats} />
    </details>}
    <Entrypoints notes={notes.filter(note => note.note_type === "entrypoint")} extracted={Array.isArray(extracted) ? extracted : []} />
    {!notes.length ? <Empty>{translate("agent:noSharedBlackboardEntriesYet")}</Empty> : sections.map(({ key, title, icon: Icon }) => {
      const entries = notes.filter(note => note.note_type === key);
      if (!entries.length) return null;
      return <section key={key} className="space-y-2">
        <h3 className="flex items-center gap-2 text-sm font-semibold"><Icon size={15} />{title}<Tag>{entries.length}</Tag></h3>
        {entries.map(note => {
          const ruleId = String(note.payload.rule_id ?? note.note_key);
          const hits = key === "custom_rule" && signals ? hitsByRule.get(ruleId) ?? [] : null;
          return <details key={note.id} className="rounded-lg border border-border bg-card p-3">
            <summary className="cursor-pointer rounded text-sm">
              <strong className="break-all font-medium">{formatTitle(note.note_key)}</strong>
              {hits && <span className="ml-2 text-xs text-muted-foreground">{hits.length} {translate("agent:linkedSignals")}</span>}
              {note.author_agent_id && <span className="ml-2 break-all text-xs text-muted-foreground">{note.author_agent_id}</span>}
            </summary>
            <RecordFields record={note.payload} />
            {!!hits?.length && <ul className="space-y-1 border-t border-border pt-2 text-xs">{hits.map(hit =>
              <li key={hit.id}><button type="button" onClick={() => onSignal(hit.id)} className="rounded py-1 text-left text-primary hover:underline">
                <code className="break-all">{locationLabel(hit.file_path, hit.line_start, hit.line_end)}</code> {formatTitle(hit.message)} <ArrowRight className="inline size-3" />
              </button></li>)}</ul>}
          </details>;
        })}
      </section>;
    })}
  </div>;
}
