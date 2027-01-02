import { isAxiosError } from "axios";
import type { PocReplayMode } from "@/shared/api/interactiveWorkbench";

export const SCRIPT_LANGUAGES = ["python", "node", "go", "sh"] as const;
export type ScriptLanguage = (typeof SCRIPT_LANGUAGES)[number];

export const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] as const;
export type HttpMethod = (typeof HTTP_METHODS)[number];

export type WorkshopTab = PocReplayMode | "oast_proof" | "fuzz_proof" | "topology_proof";

export interface ParsedHttpTemplate {
  method: HttpMethod;
  url: string;
  headersText: string;
  body: string;
}

function normalizeMethod(raw: string | undefined | null): HttpMethod {
  const upper = (raw ?? "GET").trim().toUpperCase();
  return (HTTP_METHODS as readonly string[]).includes(upper) ? (upper as HttpMethod) : "GET";
}

export function inferScriptLanguage(code: string): ScriptLanguage {
  const trimmed = code.trim();
  if (/^#!\s*\/.*(?:ba|z|a)?sh\b/m.test(trimmed)) return "sh";
  if (/\bpackage\s+main\b/.test(trimmed) && /\bfunc\s+main\s*\(/.test(trimmed)) return "go";
  if (/^(?:import\s+.*from\s+['"]|const\s+\w+\s*=\s*require\()/m.test(trimmed)) return "node";
  return "python";
}

export function parseHttpRawTemplate(httpRaw: string): ParsedHttpTemplate {
  const lines = httpRaw.split(/\r?\n/);
  const firstLine = (lines[0] ?? "").trim();
  const reqMatch = firstLine.match(/^([A-Z]+)\s+(\S+)\s+HTTP\/\d(?:\.\d)?/i);
  const method = normalizeMethod(reqMatch?.[1]);
  const rawTarget = reqMatch?.[2] ?? "/";
  let host = "";
  const headerLines: string[] = [];
  let bodyStart = lines.length;

  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.trim() === "") {
      bodyStart = i + 1;
      break;
    }
    const colon = line.indexOf(":");
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim();
    const val = line.slice(colon + 1).trim();
    if (key.toLowerCase() === "host") {
      host = val;
    } else {
      headerLines.push(`${key}: ${val}`);
    }
  }

  const url = /^https?:\/\//i.test(rawTarget)
    ? rawTarget
    : host
      ? `http://${host}${rawTarget.startsWith("/") ? rawTarget : `/${rawTarget}`}`
      : rawTarget;
  const body = lines.slice(bodyStart).join("\n").trim();

  return {
    method,
    url,
    headersText: headerLines.join("\n"),
    body,
  };
}

function unquoteShellArg(raw: string): string {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith("'") && trimmed.endsWith("'")) ||
    (trimmed.startsWith('"') && trimmed.endsWith('"'))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

export function parseCurlTemplate(curlCommand: string): ParsedHttpTemplate {
  const joined = curlCommand.replace(/\\\r?\n/g, " ").trim();
  const methodMatch = joined.match(/(?:^|\s)(?:-X|--request)\s+(['"]?[A-Za-z]+['"]?)/);
  const urlMatch = joined.match(/(['"])(https?:\/\/[^'"]+)\1|\b(https?:\/\/\S+)/);
  const headerRegex = /(?:^|\s)(?:-H|--header)\s+('[^']*'|"[^"]*")/g;
  const headers: string[] = [];
  let hMatch: RegExpExecArray | null = headerRegex.exec(joined);
  while (hMatch) {
    headers.push(unquoteShellArg(hMatch[1]));
    hMatch = headerRegex.exec(joined);
  }
  const dataMatch = joined.match(
    /(?:^|\s)(?:-d|--data|--data-raw|--data-binary|--data-urlencode)\s+('[^']*'|"[^"]*"|\S+)/,
  );
  const body = dataMatch ? unquoteShellArg(dataMatch[1]) : "";
  const method = methodMatch
    ? normalizeMethod(unquoteShellArg(methodMatch[1]))
    : body
      ? "POST"
      : "GET";
  const url = urlMatch ? (urlMatch[2] ?? urlMatch[3] ?? "") : "";

  return {
    method,
    url,
    headersText: headers.join("\n"),
    body,
  };
}

export function parseHeadersInput(raw: string): { headers: Record<string, string>; error: boolean } {
  const trimmed = raw.trim();
  if (!trimmed) return { headers: {}, error: false };

  if (trimmed.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return { headers: {}, error: true };
      }
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
        const key = k.trim();
        if (!key) continue;
        headers[key] = typeof v === "string" ? v : String(v ?? "");
      }
      return { headers, error: false };
    } catch {
      return { headers: {}, error: true };
    }
  }

  const headers: Record<string, string> = {};
  for (const line of trimmed.split(/\r?\n/)) {
    const clean = line.trim();
    if (!clean) continue;
    const colon = clean.indexOf(":");
    if (colon <= 0) {
      return { headers: {}, error: true };
    }
    const key = clean.slice(0, colon).trim();
    const value = clean.slice(colon + 1).trim();
    if (!key) return { headers: {}, error: true };
    headers[key] = value;
  }
  return { headers, error: false };
}

const DUAL_PROOF_PASS_OUTCOMES = new Set(["VERIFIED_FIX", "PATCH_VERIFIED", "VERIFIED", "PASSED"]);
const DUAL_PROOF_FAIL_OUTCOMES = new Set([
  "FIX_INCOMPLETE",
  "REGRESSION_DETECTED",
  "STILL_VULNERABLE",
  "PATCH_NOT_APPLICABLE",
  "PATCH_FAILED",
  "PATCH_APPLY_ERROR",
  "TESTS_FAILED",
  "FAILED",
  "ERROR",
  "REJECTED",
]);

export function dualProofOutcomeTone(outcome: string): string {
  const norm = outcome.trim().toUpperCase();
  if (DUAL_PROOF_PASS_OUTCOMES.has(norm)) {
    return "border-emerald-500/60 bg-emerald-500/5 text-emerald-700 dark:text-emerald-300";
  }
  if (DUAL_PROOF_FAIL_OUTCOMES.has(norm)) {
    return "border-destructive/60 bg-destructive/5 text-destructive";
  }
  return "border-amber-500/60 bg-amber-500/5 text-amber-800 dark:text-amber-200";
}

export function isPrivateOrLoopbackTargetUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!/^https?:\/\//i.test(trimmed)) return false;
  let host: string;
  try {
    host = new URL(trimmed).hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  } catch {
    return false;
  }
  if (
    !host ||
    host === "localhost" ||
    host === "localhost.localdomain" ||
    host === "::1" ||
    host === "0:0:0:0:0:0:0:1" ||
    host.endsWith(".local") ||
    host.endsWith(".localhost") ||
    host.endsWith(".internal")
  ) {
    return true;
  }
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    );
  }
  return host.startsWith("fc") || host.startsWith("fd") || host.startsWith("fe80:");
}

export function extractApiError(error: unknown, fallback: string): string {
  if (isAxiosError(error)) {
    const detail = error.response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail.trim();
  }
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  return fallback;
}
