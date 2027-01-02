import i18n from "@/i18n";
import { marked } from "marked";
import type { AgentFinding, AuditDomain, ComposedAttackChain, IssueDomain } from "@/shared/api/agentTasks";
import { apiClient } from "@/shared/api/serverClient";
import { downloadBlob } from "@/shared/utils/utils";
import { downloadTaskSarif } from "@/shared/api/diffAndSarif";
import {
  extractVerificationTemplates,
  isSandboxExecutedFinding,
  isStaticVerificationTemplate,
} from "./components/VerificationPacketCard";
import { locationLabel } from "./workbench";

export async function exportAgentSarif(taskId: string): Promise<void> {
  await downloadTaskSarif("agent", taskId);
}

export type BackendReportDownloadFormat = "html" | "slides" | "pdf" | "csv" | "bundle";

const BACKEND_REPORT_META: Record<
  BackendReportDownloadFormat,
  { mime: string; prefix: string; ext: string }
> = {
  html: { mime: "text/html; charset=utf-8", prefix: "shadowlens-report-", ext: ".html" },
  slides: { mime: "text/html; charset=utf-8", prefix: "shadowlens-slides-", ext: ".html" },
  pdf: { mime: "application/pdf", prefix: "shadowlens-report-", ext: ".pdf" },
  csv: { mime: "text/csv; charset=utf-8", prefix: "shadowlens-findings-", ext: ".csv" },
  bundle: { mime: "application/zip", prefix: "shadowlens-deliverable-", ext: ".zip" },
};

export function isHtmlDocument(content: string): boolean {
  const trimmed = content.trimStart().toLowerCase();
  return trimmed.startsWith("<!doctype html") || trimmed.startsWith("<html");
}

export async function downloadAgentReportFormat(
  taskId: string,
  format: BackendReportDownloadFormat,
  locale: string = i18n.language || "zh",
): Promise<void> {
  const meta = BACKEND_REPORT_META[format];
  const response = await apiClient.get<Blob>(
    `/agent-tasks/${encodeURIComponent(taskId)}/report`,
    {
      params: { format, locale },
      responseType: "blob",
    },
  );
  const blob =
    response.data instanceof Blob && response.data.type
      ? response.data
      : new Blob([response.data], { type: meta.mime });
  const safeId = taskId.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 8) || "task";
  downloadBlob(blob, `${meta.prefix}${safeId}${meta.ext}`);
}

export function resolveReportDomain(raw?: string | null): AuditDomain {
  if (raw === "quality" || raw === "performance" || raw === "all" || raw === "security") {
    return raw;
  }
  return "security";
}

function resolveFindingDomain(finding: Partial<AgentFinding>): IssueDomain {
  if (finding.issue_domain === "quality" || finding.issue_domain === "performance") {
    return finding.issue_domain;
  }
  return "security";
}

export function reportDomainTitle(domain: AuditDomain): string {
  switch (domain) {
    case "quality":
      return i18n.t("agent:qualityAuditReport");
    case "performance":
      return i18n.t("agent:performanceAuditReport");
    case "all":
      return i18n.t("agent:fullStackAuditReport");
    default:
      return i18n.t("agent:securityAuditReport");
  }
}

export function reportDomainSummary(domain: AuditDomain): string {
  switch (domain) {
    case "quality":
      return i18n.t("agent:reportSummaryQuality");
    case "performance":
      return i18n.t("agent:reportSummaryPerformance");
    case "all":
      return i18n.t("agent:reportSummaryAll");
    default:
      return i18n.t("agent:reportSummarySecurity");
  }
}

function issueDomainLabel(domain: IssueDomain): string {
  switch (domain) {
    case "quality":
      return i18n.t("agent:findingsDomainQuality");
    case "performance":
      return i18n.t("agent:findingsDomainPerformance");
    default:
      return i18n.t("agent:findingsDomainSecurity");
  }
}

function suppressionStatusLabel(status?: string | null): string {
  switch (status) {
    case "false_positive":
      return i18n.t("agent:suppressionStatusFalsePositive");
    case "accepted_risk":
      return i18n.t("agent:suppressionStatusAcceptedRisk");
    case "wont_fix":
      return i18n.t("agent:suppressionStatusWontFix");
    default:
      return status || "—";
  }
}

function formatDomainMetricsLine(
  domain: IssueDomain,
  metrics: Record<string, unknown> | null | undefined,
): string | null {
  if (domain === "security" || !metrics || typeof metrics !== "object") return null;
  const parts: string[] = [];
  const num = (key: string) =>
    typeof metrics[key] === "number" && Number.isFinite(metrics[key]) ? (metrics[key] as number) : null;
  const str = (key: string) =>
    typeof metrics[key] === "string" && (metrics[key] as string).trim()
      ? (metrics[key] as string).trim()
      : null;

  if (domain === "quality") {
    const cc = num("cyclomatic_complexity");
    const cog = num("cognitive_complexity");
    const depth = num("nesting_depth");
    const loc = num("loc");
    const params = num("param_count");
    const cloneLines = num("clone_lines");
    if (cc != null) parts.push(i18n.t("agent:metricCyclomatic", { value: cc }));
    if (cog != null) parts.push(i18n.t("agent:metricCognitive", { value: cog }));
    if (depth != null) parts.push(i18n.t("agent:metricNestingDepth", { value: depth }));
    if (loc != null) parts.push(i18n.t("agent:metricLoc", { value: loc }));
    if (params != null) parts.push(i18n.t("agent:metricParams", { value: params }));
    if (cloneLines != null) parts.push(i18n.t("agent:metricCloneLines", { value: cloneLines }));
    if (Array.isArray(metrics.peer_locations) && metrics.peer_locations.length > 0) {
      parts.push(i18n.t("agent:metricClonePeers", { value: metrics.peer_locations.length }));
    }
    if (Array.isArray(metrics.cycle_path) && metrics.cycle_path.length > 0) {
      parts.push(i18n.t("agent:metricCyclePath", { path: metrics.cycle_path.join(" → ") }));
    } else {
      const cycle = str("cycle_path");
      if (cycle) parts.push(i18n.t("agent:metricCyclePath", { path: cycle }));
    }
  } else if (domain === "performance") {
    const kind = str("bottleneck_kind");
    const before = str("complexity_before");
    const after = str("complexity_after");
    const gain = str("expected_gain");
    if (kind) parts.push(i18n.t("agent:metricBottleneckKind", { kind }));
    if (before && after) {
      parts.push(i18n.t("agent:metricComplexityTransition", { before, after }));
    } else if (before) {
      parts.push(before);
    }
    if (gain) parts.push(i18n.t("agent:metricExpectedGain", { gain }));
  }

  return parts.length > 0 ? parts.join(" · ") : null;
}

export interface ExportOptions {
  includeCodeSnippets: boolean;
  includeRemediation: boolean;
  includeMetadata: boolean;
  compactMode: boolean;
}

export const DEFAULT_EXPORT_OPTIONS: ExportOptions = {
  includeCodeSnippets: true,
  includeRemediation: true,
  includeMetadata: true,
  compactMode: false,
};

const codeFields = new Set([
  "code", "snippet", "codesnippet", "fixcode", "patch", "diff",
  "poccode", "pocscript", "pocoutput", "curlcommand", "httpraw",
]);
const remediationFields = new Set([
  "suggestion", "suggestions", "remediation", "recommendation", "recommendations", "fixdescription", "fixcode", "patch", "diff",
]);
const metadataFields = new Set([
  "id", "task", "taskid", "project", "projectid", "projectname", "system", "systeminfo", "candidateid", "sliceid", "signalid",
  "file", "filepath", "filename", "location", "linestart", "lineend", "linenumber", "columnnumber", "symbol", "createdat", "updatedat",
]);

function extractComposedAttackChains(report: Record<string, unknown>): ComposedAttackChain[] {
  const direct = report.composed_attack_chains;
  if (Array.isArray(direct) && direct.length > 0) {
    return direct.filter(
      (item): item is ComposedAttackChain => !!item && typeof item === "object" && !Array.isArray(item),
    );
  }
  const repoStats = report.repo_stats;
  if (repoStats && typeof repoStats === "object" && !Array.isArray(repoStats)) {
    const nested = (repoStats as Record<string, unknown>).composed_attack_chains;
    if (Array.isArray(nested) && nested.length > 0) {
      return nested.filter(
        (item): item is ComposedAttackChain => !!item && typeof item === "object" && !Array.isArray(item),
      );
    }
  }
  return [];
}

function confidenceLabel(confidence: ComposedAttackChain["chain_confidence"] | undefined): string {
  switch (confidence) {
    case "confirmed":
      return i18n.t("agent:composedChainConfidenceConfirmed");
    case "supported":
      return i18n.t("agent:composedChainConfidenceSupported");
    default:
      return i18n.t("agent:composedChainConfidenceCandidate");
  }
}

function stripCodeFences(text: string): string {
  if (!text.includes("```") && !text.includes("~~~")) return text;
  let fence = "";
  return text.split(/\r?\n/).filter(line => {
    const marker = /^\s*(?:>\s*)*(?:(?:[-+*]|\d+[.)])\s+)?(`{3,}|~{3,})(.*)$/.exec(line);
    if (fence) {
      if (marker && marker[1].startsWith(fence) && !marker[2].trim()) fence = "";
      return false;
    }
    if (!marker) return true;
    fence = marker[1];
    return false;
  }).join("\n");
}

// Use the report endpoint's structured fields so text inside a snippet or a
// multiline suggestion cannot masquerade as a new Markdown section.
export function serializeReportJson(data: unknown, options: ExportOptions): string {
  let report = typeof data === "string" ? JSON.parse(data) : data;
  if (!report || typeof report !== "object" || Array.isArray(report)) throw new Error("Invalid report");
  const composedChains = extractComposedAttackChains(report as Record<string, unknown>);
  if (!options.includeMetadata) {
    const {
      security_score,
      total_findings,
      active_findings_count,
      verified_findings,
      findings_rejected_fp,
      suppressed_findings,
      suppressed_count,
      by_domain,
      severity_distribution,
    } = report.summary ?? {};
    const auditDomain = report.report_metadata?.audit_domain;
    const resolvedSuppressed = suppressed_count ?? suppressed_findings;
    report = {
      ...(auditDomain ? { report_metadata: { audit_domain: auditDomain } } : {}),
      summary: {
        security_score,
        total_findings,
        ...(active_findings_count != null ? { active_findings_count } : {}),
        verified_findings,
        findings_rejected_fp,
        ...(resolvedSuppressed != null ? { suppressed_count: resolvedSuppressed } : {}),
        ...(by_domain ? { by_domain } : {}),
        severity_distribution,
      },
      ...(composedChains.length > 0 ? { composed_attack_chains: composedChains } : {}),
      findings: report.findings,
      ...(Array.isArray(report.suppressed_findings) ? { suppressed_findings: report.suppressed_findings } : {}),
    };
  } else if (composedChains.length > 0 && !Array.isArray((report as Record<string, unknown>).composed_attack_chains)) {
    report = { ...report, composed_attack_chains: composedChains };
  }
  return JSON.stringify(report, (key, value) => {
    const field = key.replace(/_/g, "").toLowerCase();
    if (!options.includeMetadata && (metadataFields.has(field) || (key !== "report_metadata" && field.endsWith("metadata")))) return undefined;
    if (!options.includeRemediation && remediationFields.has(field)) return undefined;
    if (!options.includeCodeSnippets) {
      if (codeFields.has(field)) return undefined;
      if (typeof value === "string") return stripCodeFences(value);
    }
    return value;
  }, options.compactMode ? undefined : 2);
}

interface FilteredReport {
  report_metadata?: {
    project_name?: string;
    task_id?: string;
    engine_version?: string;
    engine_mode?: string;
    task_status?: string;
    audit_domain?: AuditDomain | string;
  };
  summary?: {
    security_score?: number;
    total_findings?: number;
    active_findings_count?: number;
    verified_findings?: number;
    findings_rejected_fp?: number;
    suppressed_findings?: number;
    suppressed_count?: number;
    by_domain?: Record<string, number>;
    slices_completed?: number;
    slices_total?: number;
  };
  repo_stats?: {
    composed_attack_chains?: ComposedAttackChain[];
    [key: string]: unknown;
  } | null;
  composed_attack_chains?: ComposedAttackChain[];
  findings: Partial<AgentFinding>[];
  suppressed_findings?: Partial<AgentFinding>[];
}

function fenced(code: string, language = "") {
  let longest = 2;
  for (const match of code.matchAll(/`+/g)) longest = Math.max(longest, match[0].length);
  const fence = "`".repeat(longest + 1);
  return [fence + language, code, fence].join("\n");
}

export function filteredReportMarkdown(
  json: string,
  options?: { composedAttackChains?: ComposedAttackChain[]; auditDomain?: AuditDomain },
): string {
  const parsed: FilteredReport = JSON.parse(json);
  const { report_metadata: meta, summary, findings } = parsed;
  if (!Array.isArray(findings)) throw new Error("Missing report findings");

  const auditDomain = resolveReportDomain(meta?.audit_domain ?? options?.auditDomain);
  const activeFindings = findings.filter(item => item.suppressed !== true);
  const inlineSuppressed = findings.filter(item => item.suppressed === true);
  const extraSuppressed = Array.isArray(parsed.suppressed_findings)
    ? parsed.suppressed_findings.filter(item => item && typeof item === "object")
    : [];
  const seenSuppressedKeys = new Set<string>();
  const suppressedFindings: Partial<AgentFinding>[] = [];
  for (const item of [...inlineSuppressed, ...extraSuppressed]) {
    const dedupeKey =
      typeof item.id === "string" && item.id
        ? `id:${item.id}`
        : `sig:${JSON.stringify([
            item.severity ?? "",
            item.title ?? "",
            item.file_path ?? "",
            item.line_start ?? null,
            item.suppression_rule?.status ?? item.status ?? "",
            item.suppression_rule?.reason ?? "",
            item.suppression_rule?.expires_at ?? "",
          ])}`;
    if (seenSuppressedKeys.has(dedupeKey)) continue;
    seenSuppressedKeys.add(dedupeKey);
    suppressedFindings.push(item);
  }

  const composedChains =
    options?.composedAttackChains?.length
      ? options.composedAttackChains
      : extractComposedAttackChains(parsed as unknown as Record<string, unknown>);
  const blocks = [`# ShadowLens — ${reportDomainTitle(auditDomain)}${meta?.project_name ? " — " + meta.project_name : ""}`];
  blocks.push(reportDomainSummary(auditDomain));

  function field(label: string, value: unknown) {
    if (value != null && value !== "") blocks.push(`**${label}**: ${value}`);
  }
  field("ID", meta?.task_id);
  field(i18n.t("agent:reportDomainLabel"), reportDomainTitle(auditDomain));
  field(i18n.t("agent:analysisEngine"), [meta?.engine_version, meta?.engine_mode].filter(Boolean).join(" / "));
  field(i18n.t("common:uiStatus"), meta?.task_status);
  if (auditDomain === "security" || auditDomain === "all") {
    field(i18n.t("common:securityScore"), summary?.security_score);
  }
  const totalSuppressedCount = Math.max(
    suppressedFindings.length,
    summary?.suppressed_count ?? summary?.suppressed_findings ?? 0,
  );
  const displayActiveCount = summary?.active_findings_count ?? activeFindings.length;
  field(
    auditDomain === "security" ? i18n.t("agent:findings") : i18n.t("agent:reportTotalFindings"),
    totalSuppressedCount > 0
      ? i18n.t("agent:reportActiveVsSuppressed", {
          active: displayActiveCount,
          suppressed: totalSuppressedCount,
        })
      : (summary?.total_findings ?? activeFindings.length),
  );
  if (auditDomain === "security" || auditDomain === "all") {
    field(i18n.t("common:verified"), summary?.verified_findings);
  }
  field(i18n.t("agent:criticRejectedFalsePositives"), summary?.findings_rejected_fp);
  if (summary?.slices_total != null) field(i18n.t("agent:sliceCoverage"), `${summary.slices_completed ?? 0}/${summary.slices_total}`);

  if (composedChains.length > 0 && (auditDomain === "security" || auditDomain === "all")) {
    blocks.push(`## ${i18n.t("agent:composedChainsTitle")}`);
    for (const [chainIndex, chain] of composedChains.entries()) {
      const confText = confidenceLabel(chain.chain_confidence);
      blocks.push(`### ${chainIndex + 1}. [${(chain.composite_severity ?? "").toUpperCase()}] ${chain.title ?? ""} (${confText})`);
      field(i18n.t("agent:composedChainConfidence"), confText);
      if (chain.primitives?.length) {
        field(i18n.t("agent:composedChainPrimitives"), chain.primitives.join(" → "));
      }
      if (chain.narrative) blocks.push(chain.narrative);
      if (chain.steps?.length) {
        blocks.push(`**${i18n.t("agent:composedChainSteps")}**`);
        const orderedSteps = [...chain.steps].sort((a, b) => a.step - b.step);
        for (const step of orderedSteps) {
          const loc = locationLabel(step.file_path ?? null, step.line_start ?? null);
          const idTag = step.finding_id ? `(\`${step.finding_id}\`)` : "";
          blocks.push(
            [`${step.step}. **[${step.primitive}]**`, `[${(step.severity ?? "").toUpperCase()}]`, step.title, loc, idTag]
              .filter(Boolean)
              .join(" "),
          );
        }
      }
      if (chain.shared_assets?.length) {
        field(i18n.t("agent:composedChainSharedAssets"), chain.shared_assets.join(", "));
      }
      if (chain.unproven_assumptions?.length) {
        blocks.push(`**${i18n.t("agent:composedChainUnprovenAssumptions")}**`);
        blocks.push(chain.unproven_assumptions.map(item => `- ${item}`).join("\n"));
      }
    }
  }

  blocks.push(`## ${i18n.t("agent:vulnerabilityFindings")}`);
  for (const [index, finding] of activeFindings.entries()) {
    const issueDomain = resolveFindingDomain(finding);
    const isSecurity = issueDomain === "security";
    blocks.push(`### ${index + 1}. [${(finding.severity ?? "").toUpperCase()}] ${finding.title ?? ""}`);
    field(i18n.t("agent:reportIssueDomainLabel"), issueDomainLabel(issueDomain));
    if (isSecurity) {
      field("CWE", [finding.vulnerability_type, finding.cwe_id].filter(Boolean).join(" / "));
    } else if (finding.vulnerability_type) {
      field(i18n.t("agent:vulnerabilityType"), finding.vulnerability_type);
    }
    const metricsLine = formatDomainMetricsLine(issueDomain, finding.domain_metrics);
    field(i18n.t("agent:metricDomainSummaryTitle"), metricsLine);
    field(i18n.t("agent:sourceLocation"), locationLabel(finding.file_path ?? null, finding.line_start, finding.line_end));
    if (isSecurity) {
      field(i18n.t("agent:verification"), finding.verification_tier);
      const provenance = isStaticVerificationTemplate(finding)
        ? i18n.t("agent:verificationProvenanceStatic")
        : isSandboxExecutedFinding(finding)
          ? i18n.t("agent:verificationProvenanceSandbox")
          : undefined;
      field(i18n.t("agent:verificationProvenanceLabel"), provenance);
    }
    field(i18n.t("agent:criticReview"), finding.critic_verdict);
    if (finding.description) blocks.push(finding.description);
    field(i18n.t("agent:verdictRationale"), finding.critic_reasoning);
    if (finding.evidence_chain?.length) {
      blocks.push(`**${i18n.t("agent:crossFileEvidenceChain")}**`);
      for (const step of finding.evidence_chain) {
        blocks.push([`${step.step}. **[${step.role}]**`, locationLabel(step.file_path, step.line_start, step.line_end), step.symbol, step.explanation].filter(Boolean).join(" "));
        if (step.code_snippet) blocks.push(fenced(step.code_snippet));
      }
    } else if (finding.code_snippet) blocks.push(fenced(finding.code_snippet));

    if (isSecurity) {
      const { curlCommand, httpRaw, rawScript, steps, expectedObservation, sandboxOutput } =
        extractVerificationTemplates(finding);
      if (curlCommand) {
        blocks.push(`**${i18n.t("agent:verificationTabCurl")}**`);
        blocks.push(fenced(curlCommand, "bash"));
      }
      if (httpRaw) {
        blocks.push(`**${i18n.t("agent:verificationTabBurp")}**`);
        blocks.push(fenced(httpRaw, "http"));
      }
      if (rawScript) {
        blocks.push(`**${i18n.t("agent:verificationScriptPoc")}**`);
        blocks.push(fenced(rawScript));
      }
      if (steps.length > 0) {
        blocks.push(`**${i18n.t("agent:verificationSteps")}**`);
        blocks.push(steps.map((step, stepIdx) => `${stepIdx + 1}. ${step}`).join("\n"));
      }
      if (expectedObservation) {
        field(i18n.t("agent:expectedObservationHeading"), expectedObservation);
      }
      if (sandboxOutput) {
        blocks.push(`**${i18n.t("agent:sandboxExecutedOutputHeading")}**`);
        blocks.push(fenced(sandboxOutput));
      }
    }

    field(i18n.t("common:remediation"), finding.suggestion);
    if (finding.fix_code) blocks.push(fenced(finding.fix_code, "diff"));
  }

  if (suppressedFindings.length > 0) {
    const appendixHeading = i18n.t("agent:reportSuppressedAppendix", { count: suppressedFindings.length });
    blocks.push(`## ${appendixHeading}`);
    blocks.push(`<details>\n<summary>${appendixHeading}</summary>`);
    for (const [index, finding] of suppressedFindings.entries()) {
      const rule = finding.suppression_rule;
      const issueDomain = resolveFindingDomain(finding);
      blocks.push(`### ${index + 1}. [${(finding.severity ?? "").toUpperCase()}] ${finding.title ?? ""}`);
      field(i18n.t("agent:reportIssueDomainLabel"), issueDomainLabel(issueDomain));
      field(i18n.t("agent:sourceLocation"), locationLabel(finding.file_path ?? null, finding.line_start, finding.line_end));
      field(i18n.t("agent:reportSuppressionStatus"), suppressionStatusLabel(rule?.status ?? finding.status));
      if (rule?.reason) field(i18n.t("agent:reportSuppressionReason"), rule.reason);
      field(
        i18n.t("agent:reportSuppressionExpires"),
        rule?.expires_at ? rule.expires_at : i18n.t("agent:reportNoExpiry"),
      );
    }
    blocks.push(`</details>`);
  }
  return blocks.join("\n\n") + "\n";
}

// Remove layout separators while preserving paragraph boundaries and code whitespace.
export function compactMarkdown(markdown: string): string {
  const blocks = marked.lexer(markdown).filter(token => token.type !== "space" && token.type !== "hr");
  return blocks.map((token, index) => {
    const gap = index && token.type === "paragraph" && blocks[index - 1].type === "paragraph" ? "\n" : "";
    return gap + token.raw.trimEnd();
  }).join("\n") + "\n";
}
