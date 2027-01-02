import { isAxiosError } from "axios";
import type { AgentFinding, IssueDomain } from "@/shared/api/agentTasks";
import type { PRReviewResponse } from "@/shared/api/automation";
import type { FindingGroup } from "../../workbench";

export const roles: Record<string, string> = {
  source: "Source",
  propagator: "Propagator",
  sanitizer_bypass: "Sanitizer Bypass",
  sink: "Sink",
};

export const triageActions = [
  { status: "confirmed", label: "agent:confirmVulnerability" },
  { status: "needs_review", label: "agent:suspiciousNeedsReview" },
  { status: "false_positive", label: "agent:markAsFalsePositive" },
  { status: "fixed", label: "agent:markAsFixed" },
] as const;

export const agentReviewStatuses = [
  "new",
  "needs_review",
  "confirmed",
  "verified",
  "false_positive",
  "accepted_risk",
  "fixed",
  "wont_fix",
  "closed",
] as const;

export const FP_TRIAGE_REASONS = [
  { value: "dead_code", labelKey: "agent:triageReasonDeadCode" },
  { value: "default_disabled", labelKey: "agent:triageReasonDefaultDisabled" },
  { value: "strict_allowlist", labelKey: "agent:triageReasonStrictAllowlist" },
  { value: "server_only_storage", labelKey: "agent:triageReasonServerOnlyStorage" },
] as const;

export const CONFIRMED_TRIAGE_REASONS = [
  { value: "true_exploit", labelKey: "agent:triageReasonTrueExploit" },
  { value: "authz_bypass", labelKey: "agent:triageReasonAuthzBypass" },
] as const;

export const CONFIRMED_REASON_SET = new Set<string>(CONFIRMED_TRIAGE_REASONS.map((r) => r.value));

export type FindingsTabGroup = FindingGroup | "suppressed";

export interface FindingsFilters {
  search: string;
  severity: string;
  vulnerabilityType: string;
  status: string;
}

export const emptyFilters: FindingsFilters = {
  search: "",
  severity: "",
  vulnerabilityType: "",
  status: "",
};

export interface ExtractedInlineComment {
  path: string;
  line: number | null;
  body: string;
}

export function extractInlineComments(preview: PRReviewResponse | null): ExtractedInlineComment[] {
  if (!preview?.requests) return [];
  const comments: ExtractedInlineComment[] = [];
  for (const req of preview.requests) {
    if (req.kind === "review" && Array.isArray(req.json.comments)) {
      for (const raw of req.json.comments) {
        if (!raw || typeof raw !== "object") continue;
        const entry = raw as Record<string, unknown>;
        if (typeof entry.body === "string") {
          comments.push({
            path: typeof entry.path === "string" ? entry.path : "",
            line: typeof entry.line === "number" ? entry.line : null,
            body: entry.body,
          });
        }
      }
    } else if (req.kind === "inline_discussion" && typeof req.json.body === "string") {
      const pos = (req.json.position && typeof req.json.position === "object"
        ? req.json.position
        : {}) as Record<string, unknown>;
      comments.push({
        path: typeof pos.new_path === "string" ? pos.new_path : "",
        line: typeof pos.new_line === "number" ? pos.new_line : null,
        body: req.json.body,
      });
    }
  }
  return comments;
}

export function formatSuppressionStatus(
  status: string | undefined,
  translate: (key: string) => string,
): string {
  switch (status) {
    case "false_positive":
      return translate("agent:suppressionStatusFalsePositive");
    case "accepted_risk":
      return translate("agent:suppressionStatusAcceptedRisk");
    case "wont_fix":
      return translate("agent:suppressionStatusWontFix");
    default:
      return status || "—";
  }
}

export async function extractErrorDetail(err: unknown, fallback: string): Promise<string> {
  if (isAxiosError(err)) {
    const data = err.response?.data;
    if (data instanceof Blob) {
      try {
        const text = await data.text();
        const parsed = JSON.parse(text) as { detail?: unknown };
        if (typeof parsed.detail === "string" && parsed.detail.trim()) return parsed.detail;
      } catch {
        // Ignore unparseable blob error body and fall back cleanly.
      }
    } else if (data && typeof data === "object" && "detail" in data) {
      const detail = (data as { detail?: unknown }).detail;
      if (typeof detail === "string" && detail.trim()) return detail;
    }
  }
  if (err instanceof Error && err.message.trim()) return err.message;
  return fallback;
}

export function resolveIssueDomain(finding: Pick<AgentFinding, "issue_domain">): IssueDomain {
  if (finding.issue_domain === "quality" || finding.issue_domain === "performance") {
    return finding.issue_domain;
  }
  return "security";
}

export function domainIndicatorMeta(domain: IssueDomain): {
  labelKey: string;
  dotClass: string;
  textClass: string;
} {
  switch (domain) {
    case "quality":
      return {
        labelKey: "agent:findingsDomainQuality",
        dotClass: "bg-primary",
        textClass: "text-primary",
      };
    case "performance":
      return {
        labelKey: "agent:findingsDomainPerformance",
        dotClass: "bg-amber-500",
        textClass: "text-amber-700 dark:text-amber-300",
      };
    default:
      return {
        labelKey: "agent:findingsDomainSecurity",
        dotClass: "bg-muted-foreground/70",
        textClass: "text-muted-foreground",
      };
  }
}

export function readMetricNumber(metrics: Record<string, unknown>, key: string): number | null {
  const raw = metrics[key];
  return typeof raw === "number" && Number.isFinite(raw) ? raw : null;
}

export function readMetricString(metrics: Record<string, unknown>, key: string): string | null {
  const raw = metrics[key];
  return typeof raw === "string" && raw.trim().length > 0 ? raw.trim() : null;
}

export function formatCounterEvidence(entry: Record<string, unknown> | string): {
  loc: string;
  filePath: string;
  lineStart?: number;
  text: string;
} {
  if (typeof entry === "string") return { loc: "", filePath: "", text: entry };
  const file =
    typeof entry.file_path === "string"
      ? entry.file_path
      : typeof entry.file === "string"
        ? entry.file
        : "";
  const rawLine = entry.line ?? entry.line_start;
  const parsedLine =
    typeof rawLine === "number"
      ? rawLine
      : typeof rawLine === "string" && /^\d+$/.test(rawLine)
        ? Number(rawLine)
        : undefined;
  const line = typeof rawLine === "number" || typeof rawLine === "string" ? String(rawLine) : "";
  const loc = file ? (line ? `${file}:${line}` : file) : "";
  const primary = [entry.check, entry.reason, entry.message, entry.detail, entry.summary].find(
    (val): val is string => typeof val === "string" && val.trim().length > 0,
  );
  if (primary) return { loc, filePath: file, lineStart: parsedLine, text: primary };
  const rest = Object.entries(entry)
    .filter(([key]) => !["file_path", "file", "line", "line_start"].includes(key))
    .map(
      ([key, value]) =>
        `${key}: ${typeof value === "object" && value !== null ? JSON.stringify(value) : String(value ?? "—")}`,
    );
  return { loc, filePath: file, lineStart: parsedLine, text: rest.join(" · ") || JSON.stringify(entry) };
}
