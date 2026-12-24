import { useTranslation } from "react-i18next";
import i18n from "@/i18n";
import { useMemo } from "react";
import { ArrowRight, Braces, FileSearch, Fingerprint, Network, ShieldCheck } from "lucide-react";
import type { AgentTask, AuditBlackboardNote, AuditSastSignal } from "@/shared/api/agentTasks";
import { locationLabel } from "../workbench";
import { formatTitle } from "../utils";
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

function asReconModel(value: unknown): ReconModel | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  return value as ReconModel;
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

export function SurfacePanel({ task, notes, signals, onSignal }: {
  task: AgentTask; notes: AuditBlackboardNote[]; signals: AuditSastSignal[] | null; onSignal: (id: string) => void;
}) {
  const { t: translate } = useTranslation();
  const reconModel = asReconModel(task.repo_stats?.recon_model) ?? asReconModel(task.attack_surface_summary?.recon_model);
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
  if (reconModel && repoStats && "recon_model" in repoStats) {
    delete repoStats.recon_model;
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
