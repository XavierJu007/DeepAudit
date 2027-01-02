import type { TFunction } from "i18next";
import type {
  DeterministicInstantFinding,
  InstantAnalysisApiResult,
  InstantAuditDomain,
} from "@/shared/api/database";

export const DOMAIN_OPTIONS: InstantAuditDomain[] = [
  "security",
  "quality",
  "performance",
  "all",
];

export const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export type SeverityFilter = "all" | "critical" | "high" | "medium" | "deterministic";

export interface UnifiedInstantItem {
  key: string;
  source: "deterministic" | "llm";
  severity: string;
  domain: string;
  engineLabel: string;
  title: string;
  description: string;
  lineStart: number;
  lineEnd?: number;
  column?: number;
  ruleId?: string;
  cweId?: string;
  codeSnippet?: string;
  remediation?: string;
  aiExplanation?: string;
}

export interface SeverityMeta {
  text: string;
  dot: string;
  label: string;
}

export const EXAMPLE_CODES = {
  javascript: `var userName = "admin";
var password = "123456"; // Hardcoded password

function executeCode(userInput) {
  eval(userInput); // Unsafe eval
}

function processItems(items) {
  for (var i = 0; i < items.length; i++) {
    for (var j = 0; j < items.length; j++) {
      console.log(items[i] + items[j]);
    }
  }
}`,
  python: `password = "secret123"  # Hardcoded password

def process_data(data):
    try:
        result = []
        for item in data:
            print(item)
            result.append(item * 2)
        return result
    except:
        pass`,
  java: `public class Example {
    private String password = "admin123";

    public void processData() {
        try {
            String data = getData();
        } catch (Exception e) {
            // Empty catch block
        }
    }
}`,
} as const;

export type ExampleLanguage = keyof typeof EXAMPLE_CODES;

export const EXAMPLE_LANGUAGES: readonly ExampleLanguage[] = [
  "javascript",
  "python",
  "java",
];

const FILE_EXTENSION_LANGUAGE_MAP: Record<string, string> = {
  js: "javascript",
  jsx: "javascript",
  ts: "typescript",
  tsx: "typescript",
  py: "python",
  java: "java",
  go: "go",
  rs: "rust",
  cpp: "cpp",
  c: "cpp",
  cs: "csharp",
  php: "php",
  rb: "ruby",
  swift: "swift",
  kt: "kotlin",
};

export function detectLanguageFromFilename(fileName: string): string | undefined {
  const ext = fileName.split(".").pop()?.toLowerCase();
  return ext ? FILE_EXTENSION_LANGUAGE_MAP[ext] : undefined;
}

export function domainSegmentLabel(
  domain: InstantAuditDomain,
  translate: TFunction,
): string {
  switch (domain) {
    case "quality":
      return translate("audit:domainQuality");
    case "performance":
      return translate("audit:domainPerformance");
    case "all":
      return translate("audit:domainAll");
    default:
      return translate("audit:domainSecurity");
  }
}

export function issueDomainLabel(domain: string, translate: TFunction): string {
  switch (domain) {
    case "quality":
      return translate("audit:domainQuality");
    case "performance":
      return translate("audit:domainPerformance");
    case "security":
      return translate("audit:domainSecurity");
    default:
      return domain;
  }
}

export function engineDisplayLabel(engine: string, translate: TFunction): string {
  switch (engine) {
    case "semantic":
      return translate("audit:instantEngineSemantic");
    case "quality_ast":
      return translate("audit:instantEngineQualityAst");
    case "performance_ast":
      return translate("audit:instantEnginePerfAst");
    default:
      return translate("audit:instantEngineDeterministic");
  }
}

export function getSeverityMeta(severity: string, translate: TFunction): SeverityMeta {
  switch ((severity || "").toLowerCase()) {
    case "critical":
      return {
        text: "text-severity-critical",
        dot: "bg-severity-critical",
        label: translate("common:critical"),
      };
    case "high":
      return {
        text: "text-severity-high",
        dot: "bg-severity-high",
        label: translate("common:high"),
      };
    case "medium":
      return {
        text: "text-severity-medium",
        dot: "bg-severity-medium",
        label: translate("common:medium"),
      };
    default:
      return {
        text: "text-severity-low",
        dot: "bg-severity-low",
        label: translate("common:low"),
      };
  }
}

export function buildUnifiedFindings(
  result: InstantAnalysisApiResult | null,
  isZh: boolean,
  translate: TFunction,
): UnifiedInstantItem[] {
  if (!result) return [];

  const detItems: UnifiedInstantItem[] = (result.deterministic_findings ?? []).map(
    (item: DeterministicInstantFinding, idx: number) => ({
      key: `det-${item.rule_id || idx}-${item.line_start}-${idx}`,
      source: "deterministic",
      severity: (item.severity || "medium").toLowerCase(),
      domain: item.issue_domain || result.audit_domain || "security",
      engineLabel: engineDisplayLabel(item.engine, translate),
      title: isZh ? item.title_zh || item.title : item.title || item.title_zh || item.rule_id,
      description: item.description || "",
      lineStart: item.line_start || item.line || 1,
      lineEnd: item.line_end && item.line_end > item.line_start ? item.line_end : undefined,
      ruleId: item.rule_id || undefined,
      cweId: item.cwe_id || undefined,
      codeSnippet: item.code_snippet || undefined,
      remediation: item.remediation || undefined,
    }),
  );

  const llmItems: UnifiedInstantItem[] = (result.issues ?? []).map((issue, idx) => ({
    key: `llm-${idx}-${issue.line}`,
    source: "llm",
    severity: (issue.severity || "medium").toLowerCase(),
    domain: issue.type || result.audit_domain || "security",
    engineLabel: translate("audit:instantEngineLlm"),
    title: issue.title,
    description: issue.description || "",
    lineStart: issue.line || 1,
    column: issue.column,
    codeSnippet: issue.code_snippet || undefined,
    remediation: issue.suggestion || undefined,
    aiExplanation: issue.ai_explanation || undefined,
  }));

  return [...detItems, ...llmItems].sort(
    (a, b) =>
      (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9) ||
      a.lineStart - b.lineStart,
  );
}

export function filterUnifiedFindings(
  unifiedFindings: UnifiedInstantItem[],
  severityFilter: SeverityFilter,
): UnifiedInstantItem[] {
  if (severityFilter === "all") return unifiedFindings;
  if (severityFilter === "deterministic") {
    return unifiedFindings.filter((item) => item.source === "deterministic");
  }
  return unifiedFindings.filter((item) => item.severity === severityFilter);
}
