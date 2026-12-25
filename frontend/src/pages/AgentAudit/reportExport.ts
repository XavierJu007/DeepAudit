import i18n from "@/i18n";
import { marked } from "marked";
import type { AgentFinding, ComposedAttackChain } from "@/shared/api/agentTasks";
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
    const { security_score, total_findings, verified_findings, findings_rejected_fp, severity_distribution } = report.summary ?? {};
    report = {
      summary: { security_score, total_findings, verified_findings, findings_rejected_fp, severity_distribution },
      ...(composedChains.length > 0 ? { composed_attack_chains: composedChains } : {}),
      findings: report.findings,
    };
  } else if (composedChains.length > 0 && !Array.isArray((report as Record<string, unknown>).composed_attack_chains)) {
    report = { ...report, composed_attack_chains: composedChains };
  }
  return JSON.stringify(report, (key, value) => {
    const field = key.replace(/_/g, "").toLowerCase();
    if (!options.includeMetadata && (metadataFields.has(field) || field.endsWith("metadata"))) return undefined;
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
  };
  summary?: {
    security_score?: number;
    total_findings?: number;
    verified_findings?: number;
    findings_rejected_fp?: number;
    slices_completed?: number;
    slices_total?: number;
  };
  repo_stats?: {
    composed_attack_chains?: ComposedAttackChain[];
    [key: string]: unknown;
  } | null;
  composed_attack_chains?: ComposedAttackChain[];
  findings: Partial<AgentFinding>[];
}

function fenced(code: string, language = "") {
  let longest = 2;
  for (const match of code.matchAll(/`+/g)) longest = Math.max(longest, match[0].length);
  const fence = "`".repeat(longest + 1);
  return [fence + language, code, fence].join("\n");
}

export function filteredReportMarkdown(
  json: string,
  options?: { composedAttackChains?: ComposedAttackChain[] },
): string {
  const parsed: FilteredReport = JSON.parse(json);
  const { report_metadata: meta, summary, findings } = parsed;
  if (!Array.isArray(findings)) throw new Error("Missing report findings");
  const composedChains =
    options?.composedAttackChains?.length
      ? options.composedAttackChains
      : extractComposedAttackChains(parsed as unknown as Record<string, unknown>);
  const blocks = [`# ShadowLens — ${i18n.t("agent:securityAuditReport")}${meta?.project_name ? " — " + meta.project_name : ""}`];
  function field(label: string, value: unknown) {
    if (value != null && value !== "") blocks.push(`**${label}**: ${value}`);
  }
  field("ID", meta?.task_id);
  field(i18n.t("agent:analysisEngine"), [meta?.engine_version, meta?.engine_mode].filter(Boolean).join(" / "));
  field(i18n.t("common:uiStatus"), meta?.task_status);
  field(i18n.t("common:securityScore"), summary?.security_score);
  field(i18n.t("agent:findings"), summary?.total_findings ?? findings.length);
  field(i18n.t("common:verified"), summary?.verified_findings);
  field(i18n.t("agent:criticRejectedFalsePositives"), summary?.findings_rejected_fp);
  if (summary?.slices_total != null) field(i18n.t("agent:sliceCoverage"), `${summary.slices_completed ?? 0}/${summary.slices_total}`);

  if (composedChains.length > 0) {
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
  for (const [index, finding] of findings.entries()) {
    blocks.push(`### ${index + 1}. [${(finding.severity ?? "").toUpperCase()}] ${finding.title ?? ""}`);
    field("CWE", [finding.vulnerability_type, finding.cwe_id].filter(Boolean).join(" / "));
    field(i18n.t("agent:sourceLocation"), locationLabel(finding.file_path ?? null, finding.line_start, finding.line_end));
    field(i18n.t("agent:verification"), finding.verification_tier);
    const provenance = isStaticVerificationTemplate(finding)
      ? i18n.t("agent:verificationProvenanceStatic")
      : isSandboxExecutedFinding(finding)
        ? i18n.t("agent:verificationProvenanceSandbox")
        : undefined;
    field(i18n.t("agent:verificationProvenanceLabel"), provenance);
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

    field(i18n.t("common:remediation"), finding.suggestion);
    if (finding.fix_code) blocks.push(fenced(finding.fix_code, "diff"));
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
