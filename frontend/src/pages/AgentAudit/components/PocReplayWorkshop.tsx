import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { isAxiosError } from "axios";
import {
  AlertTriangle,
  Bug,
  Check,
  Copy,
  Download,
  FileCode2,
  Globe,
  Info,
  Loader2,
  Network,
  PackageCheck,
  Play,
  Radio,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import type { AgentFinding } from "@/shared/api/agentTasks";
import {
  generateRegressionPack,
  replayFindingPoc,
  type PocReplayMode,
  type PocReplayResponse,
  type RegressionPackResponse,
} from "@/shared/api/interactiveWorkbench";
import { cn, copyToClipboard, downloadBlob } from "@/shared/utils/utils";
import { formatTitle } from "../utils";
import { locationLabel } from "../workbench";
import {
  extractVerificationTemplates,
  isStaticVerificationTemplate,
} from "./VerificationPacketCard";

const SCRIPT_LANGUAGES = ["python", "node", "go", "sh"] as const;
type ScriptLanguage = (typeof SCRIPT_LANGUAGES)[number];

const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] as const;
type HttpMethod = (typeof HTTP_METHODS)[number];

type WorkshopTab = PocReplayMode | "oast_proof" | "fuzz_proof" | "topology_proof";

interface OastPreviewEvent {
  protocol: string | null;
  peer: string | null;
  timestamp: string | null;
  detail: string | null;
}

interface OastPreviewProof {
  verified: boolean | null;
  tier: string | null;
  vulnKind: string | null;
  token: string | null;
  protocols: string[];
  hitCount: number;
  elapsedMs: number | null;
  networkIsolated: boolean | null;
  events: OastPreviewEvent[];
  error: string | null;
}

interface FuzzPreviewProof {
  triggered: boolean | null;
  engine: string | null;
  sanitizer: string | null;
  errorType: string | null;
  crashInputHex: string | null;
  crashInputPreview: string | null;
  minimizedLen: number | null;
  executions: number | null;
  coverageEdges: number | null;
  elapsedMs: number | null;
  frames: string[];
  error: string | null;
}

interface TopologyPreviewProof {
  verified: boolean | null;
  tier: string | null;
  scenario: string | null;
  servicesStarted: string[];
  statusCounts: Array<{ label: string; value: string }>;
  evidenceEntries: Array<{ label: string; value: string }>;
  observations: string[];
  networkIsolated: boolean | null;
  elapsedMs: number | null;
  error: string | null;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asText(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function extractProofRecord(finding: AgentFinding, key: string): Record<string, unknown> | null {
  const artifact = asRecord(finding.verification_artifact);
  const metadata = asRecord(finding.finding_metadata);
  return asRecord(artifact?.[key]) ?? asRecord(metadata?.[key]);
}

function extractOastPreview(finding: AgentFinding): OastPreviewProof | null {
  const raw = extractProofRecord(finding, "oast_proof");
  if (!raw) return null;

  const events: OastPreviewEvent[] = [];
  if (Array.isArray(raw.events)) {
    for (const item of raw.events) {
      const rec = asRecord(item);
      if (!rec) continue;
      events.push({
        protocol: asText(rec.protocol)?.toUpperCase() ?? null,
        peer: asText(rec.peer ?? rec.remote_addr ?? rec.source_ip),
        timestamp: asText(rec.timestamp ?? rec.at ?? rec.received_at),
        detail: asText(rec.path ?? rec.query ?? rec.qname ?? rec.detail),
      });
    }
  }

  const protocolSet = new Set<string>();
  const singleProto = asText(raw.protocol);
  if (singleProto) protocolSet.add(singleProto.toUpperCase());
  for (const listCandidate of [raw.protocols_observed, raw.protocols]) {
    if (!Array.isArray(listCandidate)) continue;
    for (const proto of listCandidate) {
      const text = asText(proto);
      if (text) protocolSet.add(text.toUpperCase());
    }
  }
  for (const evt of events) {
    if (evt.protocol) protocolSet.add(evt.protocol);
  }

  const rawHits = asNumber(raw.hit_count ?? raw.hits);
  const hitCount = rawHits !== null && rawHits >= 0 ? Math.floor(rawHits) : events.length;

  return {
    verified: typeof raw.verified === "boolean" ? raw.verified : null,
    tier: asText(raw.tier ?? raw.verification_tier) ?? asText(finding.verification_tier),
    vulnKind: asText(raw.vuln_kind),
    token: asText(raw.token ?? raw.canary),
    protocols: [...protocolSet],
    hitCount,
    elapsedMs: asNumber(raw.elapsed_ms),
    networkIsolated: typeof raw.network_isolated === "boolean" ? raw.network_isolated : null,
    events,
    error: asText(raw.error),
  };
}

function extractFuzzPreview(finding: AgentFinding): FuzzPreviewProof | null {
  const fuzz = extractProofRecord(finding, "fuzz_proof");
  const native = extractProofRecord(finding, "native_crash_proof");
  if (!fuzz && !native) return null;

  const frames: string[] = [];
  const seenFrames = new Set<string>();
  for (const source of [fuzz, native]) {
    if (!source) continue;
    const rawFrames = Array.isArray(source.crash_frames)
      ? source.crash_frames
      : Array.isArray(source.frames)
        ? source.frames
        : [];
    for (const item of rawFrames) {
      const text = asText(item);
      if (text && !seenFrames.has(text)) {
        seenFrames.add(text);
        frames.push(text);
      }
    }
  }

  const triggered =
    typeof fuzz?.triggered === "boolean"
      ? fuzz.triggered
      : typeof fuzz?.verified === "boolean"
        ? fuzz.verified
        : typeof native?.verified === "boolean"
          ? native.verified
          : typeof native?.triggered === "boolean"
            ? native.triggered
            : null;

  return {
    triggered,
    engine: asText(fuzz?.engine ?? native?.engine),
    sanitizer: asText(fuzz?.sanitizer ?? native?.sanitizer),
    errorType: asText(fuzz?.error_type ?? native?.error_type),
    crashInputHex: asText(fuzz?.crash_input_hex ?? native?.crash_input_hex),
    crashInputPreview: asText(fuzz?.crash_input_preview ?? native?.crash_input_preview),
    minimizedLen: asNumber(fuzz?.minimized_len ?? native?.minimized_len),
    executions: asNumber(fuzz?.executions ?? native?.executions),
    coverageEdges: asNumber(fuzz?.coverage_edges ?? native?.coverage_edges),
    elapsedMs: asNumber(fuzz?.elapsed_ms ?? native?.elapsed_ms),
    frames,
    error: asText(fuzz?.error ?? native?.error),
  };
}

function extractTopologyPreview(finding: AgentFinding): TopologyPreviewProof | null {
  const raw = extractProofRecord(finding, "topology_proof");
  if (!raw) return null;

  const servicesStarted = Array.isArray(raw.services_started)
    ? raw.services_started.map(asText).filter((s): s is string => s !== null)
    : [];
  const observations = Array.isArray(raw.observations)
    ? raw.observations.map(asText).filter((s): s is string => s !== null)
    : [];

  const statusCounts: Array<{ label: string; value: string }> = [];
  const evidenceEntries: Array<{ label: string; value: string }> = [];
  const evidence = asRecord(raw.evidence);
  if (evidence) {
    const countsObj = asRecord(evidence.status_counts ?? evidence.concurrent_status_counts);
    if (countsObj) {
      for (const [k, v] of Object.entries(countsObj)) {
        if (typeof v === "number" || typeof v === "string") {
          statusCounts.push({ label: k, value: String(v) });
        }
      }
    }
    for (const [k, v] of Object.entries(evidence)) {
      if (k === "status_counts" || k === "concurrent_status_counts") continue;
      if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
        const text = String(v).trim();
        if (text) evidenceEntries.push({ label: k, value: text });
      }
    }
  }

  return {
    verified: typeof raw.verified === "boolean" ? raw.verified : null,
    tier: asText(raw.tier),
    scenario: asText(raw.scenario),
    servicesStarted,
    statusCounts,
    evidenceEntries,
    observations,
    networkIsolated: typeof raw.network_isolated === "boolean" ? raw.network_isolated : null,
    elapsedMs: asNumber(raw.elapsed_ms),
    error: asText(raw.error),
  };
}

export interface PocReplayWorkshopProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  taskId: string;
  finding: AgentFinding;
  initialTab?: PocReplayMode;
  autoGenerateRegressionPack?: boolean;
}

interface ParsedHttpTemplate {
  method: HttpMethod;
  url: string;
  headersText: string;
  body: string;
}

function normalizeMethod(raw: string | undefined | null): HttpMethod {
  const upper = (raw ?? "GET").trim().toUpperCase();
  return (HTTP_METHODS as readonly string[]).includes(upper) ? (upper as HttpMethod) : "GET";
}

function inferScriptLanguage(code: string): ScriptLanguage {
  const trimmed = code.trim();
  if (/^#!\s*\/.*(?:ba|z|a)?sh\b/m.test(trimmed)) return "sh";
  if (/\bpackage\s+main\b/.test(trimmed) && /\bfunc\s+main\s*\(/.test(trimmed)) return "go";
  if (/^(?:import\s+.*from\s+['"]|const\s+\w+\s*=\s*require\()/m.test(trimmed)) return "node";
  return "python";
}

function parseHttpRawTemplate(httpRaw: string): ParsedHttpTemplate {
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

function parseCurlTemplate(curlCommand: string): ParsedHttpTemplate {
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

function dualProofOutcomeTone(outcome: string): string {
  const norm = outcome.trim().toUpperCase();
  if (DUAL_PROOF_PASS_OUTCOMES.has(norm)) {
    return "border-emerald-500/60 bg-emerald-500/5 text-emerald-700 dark:text-emerald-300";
  }
  if (DUAL_PROOF_FAIL_OUTCOMES.has(norm)) {
    return "border-destructive/60 bg-destructive/5 text-destructive";
  }
  return "border-amber-500/60 bg-amber-500/5 text-amber-800 dark:text-amber-200";
}

function isPrivateOrLoopbackTargetUrl(raw: string): boolean {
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

function extractApiError(error: unknown, fallback: string): string {
  if (isAxiosError(error)) {
    const detail = error.response?.data?.detail;
    if (typeof detail === "string" && detail.trim()) return detail.trim();
  }
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  return fallback;
}

function diffLineStyle(line: string): string {
  if (line.startsWith("---") || line.startsWith("+++")) {
    return "border-l-2 border-transparent bg-muted/40 font-semibold text-muted-foreground";
  }
  if (line.startsWith("@@")) {
    return "border-l-2 border-primary/50 bg-primary/10 font-medium text-primary";
  }
  if (line.startsWith("+")) {
    return "border-l-2 border-[hsl(var(--diff-add))] bg-[hsl(var(--diff-add-bg))] text-emerald-700 dark:text-emerald-300";
  }
  if (line.startsWith("-")) {
    return "border-l-2 border-[hsl(var(--diff-remove))] bg-[hsl(var(--diff-remove-bg))] text-rose-700 dark:text-rose-300";
  }
  return "border-l-2 border-transparent text-foreground/85";
}

function DiffCodeBlock({ diff }: { diff: string }) {
  return (
    <pre
      className="custom-scrollbar max-h-64 overflow-auto border border-border/70 bg-surface-sunken py-2 font-mono text-xs leading-6"
      tabIndex={0}
    >
      <code>
        {diff.split(/\r?\n/).map((line, index) => (
          <span key={index} className={cn("block min-w-max whitespace-pre px-3", diffLineStyle(line))}>
            {line}
          </span>
        ))}
      </code>
    </pre>
  );
}

export function PocReplayWorkshop({
  open,
  onOpenChange,
  taskId,
  finding,
  initialTab,
  autoGenerateRegressionPack = false,
}: PocReplayWorkshopProps) {
  const { t: translate } = useTranslation();

  const isStatic = isStaticVerificationTemplate(finding);
  const templates = useMemo(() => extractVerificationTemplates(finding), [finding]);
  const oastProof = useMemo(() => extractOastPreview(finding), [finding]);
  const fuzzProof = useMemo(() => extractFuzzPreview(finding), [finding]);
  const topologyProof = useMemo(() => extractTopologyPreview(finding), [finding]);

  // Never pre-populate a static curl template into the isolated sandbox script runner.
  const initialExecutableScript = useMemo(() => {
    if (isStatic) return "";
    return (finding.poc_script ?? finding.poc_code ?? "").trim();
  }, [finding.poc_code, finding.poc_script, isStatic]);

  const initialHttp = useMemo<ParsedHttpTemplate>(() => {
    if (templates.httpRaw) return parseHttpRawTemplate(templates.httpRaw);
    if (templates.curlCommand) return parseCurlTemplate(templates.curlCommand);
    return { method: "GET", url: "", headersText: "", body: "" };
  }, [templates.curlCommand, templates.httpRaw]);

  const [activeTab, setActiveTab] = useState<WorkshopTab>(initialTab ?? "sandbox");
  const effectiveTab: WorkshopTab =
    (activeTab === "oast_proof" && !oastProof) ||
    (activeTab === "fuzz_proof" && !fuzzProof) ||
    (activeTab === "topology_proof" && !topologyProof)
      ? "sandbox"
      : activeTab;
  const [scriptLanguage, setScriptLanguage] = useState<ScriptLanguage>(() =>
    inferScriptLanguage(initialExecutableScript),
  );
  const [scriptContent, setScriptContent] = useState<string>(initialExecutableScript);

  const [httpMethod, setHttpMethod] = useState<HttpMethod>(initialHttp.method);
  const [httpUrl, setHttpUrl] = useState<string>(initialHttp.url);
  const [httpHeadersText, setHttpHeadersText] = useState<string>(initialHttp.headersText);
  const [httpBody, setHttpBody] = useState<string>(initialHttp.body);
  const [baselineBody, setBaselineBody] = useState<string>("");
  const [followRedirects, setFollowRedirects] = useState<boolean>(false);

  const [runningReplay, setRunningReplay] = useState<boolean>(false);
  const [replayError, setReplayError] = useState<string | null>(null);
  const [replayResult, setReplayResult] = useState<PocReplayResponse | null>(null);

  const canRunDualProofInPack = Boolean(
    !isStatic && initialExecutableScript && finding.fix_code?.trim(),
  );
  const [verifyPackInSandbox, setVerifyPackInSandbox] = useState<boolean>(false);
  const [generatingPack, setGeneratingPack] = useState<boolean>(false);
  const [packError, setPackError] = useState<string | null>(null);
  const [regressionPack, setRegressionPack] = useState<RegressionPackResponse | null>(null);
  const [packTab, setPackTab] = useState<"test" | "diff" | "pr">("test");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const autoTriggeredRef = useRef(false);

  useEffect(() => {
    if (!open) {
      autoTriggeredRef.current = false;
      return;
    }
    if (initialTab) {
      setActiveTab(initialTab);
    }
  }, [open, initialTab]);

  useEffect(() => {
    if (!open || !autoGenerateRegressionPack || autoTriggeredRef.current) return;
    autoTriggeredRef.current = true;
    void handleGenerateRegressionPack(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, autoGenerateRegressionPack]);

  async function handleCopyText(key: string, value: string, successMessage: string) {
    try {
      await copyToClipboard(value);
      setCopiedKey(key);
      toast.success(successMessage);
      setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1600);
    } catch {
      toast.error(translate("agent:copyFailed", { defaultValue: "复制失败" }));
    }
  }

  async function handleRunSandboxReplay() {
    const trimmedScript = scriptContent.trim();
    if (!trimmedScript) {
      setReplayError(
        translate("agent:replayScriptRequired", { defaultValue: "请输入要执行的验证脚本" }),
      );
      return;
    }
    setRunningReplay(true);
    setReplayError(null);
    try {
      const response = await replayFindingPoc(taskId, finding.id, {
        mode: "sandbox",
        script_language: scriptLanguage,
        script_content: trimmedScript,
      });
      setReplayResult(response);
    } catch (error) {
      const msg = extractApiError(
        error,
        translate("agent:replayFailed", { defaultValue: "重放执行失败" }),
      );
      setReplayError(msg);
      toast.error(msg);
    } finally {
      setRunningReplay(false);
    }
  }

  async function handleRunHttpReplay() {
    const trimmedUrl = httpUrl.trim();
    if (!/^https?:\/\/\S+/i.test(trimmedUrl)) {
      setReplayError(
        translate("agent:replayUrlRequired", {
          defaultValue: "请输入合法的 http:// 或 https:// 目标 URL",
        }),
      );
      return;
    }
    const { headers, error: headersError } = parseHeadersInput(httpHeadersText);
    if (headersError) {
      setReplayError(
        translate("agent:replayHttpHeadersInvalid", {
          defaultValue: "请求头格式无效：请使用合法 JSON 对象或每行 Key: Value 格式。",
        }),
      );
      return;
    }
    setRunningReplay(true);
    setReplayError(null);
    try {
      const response = await replayFindingPoc(taskId, finding.id, {
        mode: "http_target",
        method: httpMethod,
        url: trimmedUrl,
        headers,
        body: httpBody,
        ...(baselineBody.trim() ? { baseline_body: baselineBody } : {}),
        follow_redirects: followRedirects,
      });
      setReplayResult(response);
    } catch (error) {
      const msg = extractApiError(
        error,
        translate("agent:replayFailed", { defaultValue: "重放执行失败" }),
      );
      setReplayError(msg);
      toast.error(msg);
    } finally {
      setRunningReplay(false);
    }
  }

  async function handleGenerateRegressionPack(overrideVerify?: boolean) {
    if (generatingPack) return;
    // Hard guard: never invoke Python Dual-Proof sandbox against tier_c_static templates.
    const shouldVerify =
      canRunDualProofInPack && (overrideVerify ?? verifyPackInSandbox);
    setGeneratingPack(true);
    setPackError(null);
    try {
      const result = await generateRegressionPack(taskId, finding.id, {
        verify_in_sandbox: shouldVerify,
      });
      setRegressionPack(result);
      if (result.test_code?.trim()) {
        setPackTab("test");
      } else if (result.fix_diff?.trim()) {
        setPackTab("diff");
      } else {
        setPackTab("pr");
      }
    } catch (error) {
      const msg = extractApiError(
        error,
        translate("agent:regressionPackFailed", { defaultValue: "生成回归补丁包失败" }),
      );
      setPackError(msg);
      toast.error(msg);
    } finally {
      setGeneratingPack(false);
    }
  }

  const responseHeaders = replayResult?.headers ?? replayResult?.response_headers ?? null;
  const responseBody = replayResult?.body ?? replayResult?.response_body ?? "";
  const isTruncated = Boolean(replayResult?.truncated ?? replayResult?.body_truncated);
  const provenanceEntries = useMemo(() => {
    const prov = replayResult?.sandbox_provenance;
    if (!prov || typeof prov !== "object") return [];
    const items: Array<{ label: string; value: string }> = [];
    if (typeof prov.image === "string" && prov.image) {
      items.push({ label: "image", value: prov.image });
    }
    if (typeof prov.network_mode === "string" && prov.network_mode) {
      items.push({ label: "network", value: prov.network_mode });
    }
    if (typeof prov.user === "string" && prov.user) {
      items.push({ label: "user", value: prov.user });
    }
    if (Array.isArray(prov.cap_drop) && prov.cap_drop.length > 0) {
      items.push({ label: "cap_drop", value: prov.cap_drop.join(",") });
    }
    if (Array.isArray(prov.command) && prov.command.length > 0) {
      items.push({ label: "cmd", value: prov.command.join(" ") });
    }
    return items;
  }, [replayResult?.sandbox_provenance]);

  const activePackContent = useMemo(() => {
    if (!regressionPack) return { filename: "", content: "", mime: "text/plain;charset=utf-8" };
    const safeId = finding.id.replace(/[^a-zA-Z0-9._-]/g, "_").slice(0, 48) || "finding";
    if (packTab === "test") {
      return {
        filename: regressionPack.test_filename || `test_regression_${safeId}.py`,
        content: regressionPack.test_code || "",
        mime: "text/plain;charset=utf-8",
      };
    }
    if (packTab === "diff") {
      return {
        filename: `shadowlens-${safeId}.patch`,
        content: regressionPack.fix_diff || "",
        mime: "text/x-patch;charset=utf-8",
      };
    }
    return {
      filename: `shadowlens-${safeId}-pr.md`,
      content: regressionPack.pr_markdown || "",
      mime: "text/markdown;charset=utf-8",
    };
  }, [finding.id, packTab, regressionPack]);

  const findingLocation = locationLabel(finding.file_path, finding.line_start, finding.line_end);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] max-w-4xl gap-0 border-border bg-card p-0 text-card-foreground">
        <DialogHeader className="border-b border-border/70 px-6 py-4">
          <div className="flex flex-wrap items-start justify-between gap-3 pr-8">
            <div className="min-w-0 space-y-1">
              <DialogTitle className="flex items-center gap-2 text-base font-semibold text-foreground">
                <Terminal className="size-4 shrink-0 text-primary" />
                <span>
                  {translate("agent:replayWorkshopTitle", { defaultValue: "PoC 重放验证工坊" })}
                </span>
              </DialogTitle>
              <DialogDescription className="text-xs text-muted-foreground">
                {translate("agent:replayWorkshopSubtitle", {
                  defaultValue:
                    "在隔离沙箱或授权目标上交互式验证漏洞，并一键生成回归测试与补丁包。",
                })}
              </DialogDescription>
            </div>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={generatingPack}
              onClick={() => void handleGenerateRegressionPack()}
              className="h-8 shrink-0 gap-1.5 border-border/70 bg-transparent px-2.5 text-xs font-medium"
            >
              {generatingPack ? (
                <Loader2 className="size-3.5 motion-safe:animate-spin" />
              ) : (
                <PackageCheck className="size-3.5 text-primary" />
              )}
              {generatingPack
                ? translate("agent:regressionPackGenerating", { defaultValue: "正在生成补丁包…" })
                : translate("agent:regressionPackGenerate", { defaultValue: "生成回归补丁包" })}
            </Button>
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 pt-1 font-mono text-[11px] text-muted-foreground">
            <span className="truncate font-sans font-medium text-foreground">
              {formatTitle(finding.title)}
            </span>
            {findingLocation && <span className="break-all">{findingLocation}</span>}
            {finding.cwe_id && <span>{finding.cwe_id}</span>}
          </div>
        </DialogHeader>

        <div className="custom-scrollbar max-h-[calc(90vh-9.5rem)] space-y-5 overflow-y-auto px-6 py-4">
          {/* Hairline mode tab switcher */}
          <div
            role="tablist"
            aria-label={translate("agent:replayWorkshopTitle", {
              defaultValue: "PoC 重放验证工坊",
            })}
            className="flex flex-wrap items-center gap-5 border-b border-border/60 text-xs"
          >
            <button
              type="button"
              role="tab"
              aria-selected={effectiveTab === "sandbox"}
              onClick={() => {
                setActiveTab("sandbox");
                setReplayError(null);
              }}
              className={cn(
                "-mb-px inline-flex items-center gap-1.5 border-b-2 pb-2 font-medium transition-colors",
                effectiveTab === "sandbox"
                  ? "border-primary text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground",
              )}
            >
              <Terminal className="size-3.5" />
              {translate("agent:replayTabSandbox", {
                defaultValue: "沙箱隔离重放 (--network none)",
              })}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={effectiveTab === "http_target"}
              onClick={() => {
                setActiveTab("http_target");
                setReplayError(null);
              }}
              className={cn(
                "-mb-px inline-flex items-center gap-1.5 border-b-2 pb-2 font-medium transition-colors",
                effectiveTab === "http_target"
                  ? "border-primary text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground",
              )}
            >
              <Globe className="size-3.5" />
              {translate("agent:replayTabHttpTarget", { defaultValue: "HTTP 目标重放" })}
            </button>
            {oastProof && (
              <button
                type="button"
                role="tab"
                aria-selected={effectiveTab === "oast_proof"}
                onClick={() => {
                  setActiveTab("oast_proof");
                  setReplayError(null);
                }}
                className={cn(
                  "-mb-px inline-flex items-center gap-1.5 border-b-2 pb-2 font-medium transition-colors",
                  effectiveTab === "oast_proof"
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
              >
                <Radio className="size-3.5" />
                {translate("agent:replayTabOastProof", { defaultValue: "OAST Multi-Protocol" })}
              </button>
            )}
            {fuzzProof && (
              <button
                type="button"
                role="tab"
                aria-selected={effectiveTab === "fuzz_proof"}
                onClick={() => {
                  setActiveTab("fuzz_proof");
                  setReplayError(null);
                }}
                className={cn(
                  "-mb-px inline-flex items-center gap-1.5 border-b-2 pb-2 font-medium transition-colors",
                  effectiveTab === "fuzz_proof"
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
              >
                <Bug className="size-3.5" />
                {translate("agent:replayTabFuzzProof", { defaultValue: "libFuzzer / ASan" })}
              </button>
            )}
            {topologyProof && (
              <button
                type="button"
                role="tab"
                aria-selected={effectiveTab === "topology_proof"}
                onClick={() => {
                  setActiveTab("topology_proof");
                  setReplayError(null);
                }}
                className={cn(
                  "-mb-px inline-flex items-center gap-1.5 border-b-2 pb-2 font-medium transition-colors",
                  effectiveTab === "topology_proof"
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
              >
                <Network className="size-3.5" />
                {translate("agent:replayTabTopologyProof", {
                  defaultValue: "Microservice Race / Chain",
                })}
              </button>
            )}
          </div>

          {/* Sandbox tab */}
          {effectiveTab === "sandbox" && (
            <div className="space-y-3">
              {isStatic && (
                <div
                  role="status"
                  className="flex items-start gap-2 border-l-2 border-amber-500/70 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200"
                >
                  <Info className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
                  <span>
                    {translate("agent:replayStaticSandboxNotice", {
                      defaultValue:
                        "当前发现为静态推导模板，未自动填充静态 curl 到脚本编辑器，请编写独立可执行脚本或切换至 HTTP 目标重放。",
                    })}
                  </span>
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <label
                    htmlFor="replay-script-language"
                    className="text-xs font-medium text-muted-foreground"
                  >
                    {translate("agent:replayScriptLanguage", { defaultValue: "脚本语言" })}
                  </label>
                  <select
                    id="replay-script-language"
                    aria-label={translate("agent:replayScriptLanguage", {
                      defaultValue: "脚本语言",
                    })}
                    value={scriptLanguage}
                    onChange={(e) => setScriptLanguage(e.target.value as ScriptLanguage)}
                    className="h-8 border border-border/70 bg-background px-2.5 font-mono text-xs text-foreground outline-none focus-visible:border-primary"
                  >
                    {SCRIPT_LANGUAGES.map((lang) => (
                      <option key={lang} value={lang}>
                        {lang}
                      </option>
                    ))}
                  </select>
                </div>

                <Button
                  type="button"
                  size="sm"
                  disabled={runningReplay}
                  onClick={() => void handleRunSandboxReplay()}
                  className="h-8 gap-1.5 px-3 text-xs"
                >
                  {runningReplay ? (
                    <Loader2 className="size-3.5 motion-safe:animate-spin" />
                  ) : (
                    <Play className="size-3.5" />
                  )}
                  {runningReplay
                    ? translate("agent:replayRunning", { defaultValue: "执行中…" })
                    : translate("agent:replayRunSandbox", { defaultValue: "运行沙箱重放" })}
                </Button>
              </div>

              <div className="space-y-1.5">
                <label
                  htmlFor="replay-script-editor"
                  className="block text-xs font-medium text-muted-foreground"
                >
                  {translate("agent:replayScriptEditor", { defaultValue: "验证脚本" })}
                </label>
                <Textarea
                  id="replay-script-editor"
                  aria-label={translate("agent:replayScriptEditor", {
                    defaultValue: "验证脚本",
                  })}
                  value={scriptContent}
                  onChange={(e) => setScriptContent(e.target.value)}
                  placeholder={translate("agent:replayScriptPlaceholder", {
                    defaultValue: "输入可在无网络隔离沙箱中执行的 PoC 脚本…",
                  })}
                  rows={8}
                  className="min-h-40 border-border/70 bg-surface-sunken px-3 py-2 font-mono text-xs leading-relaxed text-foreground"
                />
              </div>
            </div>
          )}

          {/* HTTP target replay tab */}
          {effectiveTab === "http_target" && (
            <div className="space-y-3.5">
              {/* Explicit amber hairline authorized-target / SSRF reminder strip */}
              <div
                role="note"
                data-testid="http-replay-warning-strip"
                className="flex items-start gap-2.5 border-l-2 border-amber-500/80 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-800 dark:text-amber-200"
              >
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-amber-600 dark:text-amber-400" />
                <div className="space-y-0.5">
                  <p className="font-semibold">
                    {translate("agent:replayHttpWarningTitle", {
                      defaultValue: "授权目标与 SSRF 安全提醒",
                    })}
                  </p>
                  <p className="leading-relaxed text-foreground/85">
                    {translate("agent:replayHttpWarningBody", {
                      defaultValue:
                        "仅允许向您拥有明确测试授权的目标地址发起重放。请求由 ShadowLens 服务端发出（请注意内网/SSRF 风险），Authorization / Cookie / X-API-Key 等敏感请求头在审计日志中自动脱敏。",
                    })}
                  </p>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-[8rem_1fr]">
                <div className="space-y-1">
                  <label
                    htmlFor="replay-http-method"
                    className="block text-xs font-medium text-muted-foreground"
                  >
                    {translate("agent:replayHttpMethod", { defaultValue: "请求方法" })}
                  </label>
                  <select
                    id="replay-http-method"
                    aria-label={translate("agent:replayHttpMethod", { defaultValue: "请求方法" })}
                    value={httpMethod}
                    onChange={(e) => setHttpMethod(e.target.value as HttpMethod)}
                    className="h-9 w-full border border-border/70 bg-background px-2.5 font-mono text-xs text-foreground outline-none focus-visible:border-primary"
                  >
                    {HTTP_METHODS.map((m) => (
                      <option key={m} value={m}>
                        {m}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="space-y-1">
                  <label
                    htmlFor="replay-http-url"
                    className="block text-xs font-medium text-muted-foreground"
                  >
                    {translate("agent:replayHttpUrl", { defaultValue: "目标 URL" })}
                  </label>
                  <Input
                    id="replay-http-url"
                    aria-label={translate("agent:replayHttpUrl", { defaultValue: "目标 URL" })}
                    value={httpUrl}
                    onChange={(e) => setHttpUrl(e.target.value)}
                    placeholder={translate("agent:replayHttpUrlPlaceholder", {
                      defaultValue: "https://authorized-staging.example.com/api/endpoint",
                    })}
                    className="h-9 border-border/70 bg-background font-mono text-xs"
                  />
                  {isPrivateOrLoopbackTargetUrl(httpUrl) && (
                    <p
                      role="note"
                      data-testid="http-replay-private-target-warning"
                      className="flex items-start gap-1.5 text-[11px] text-amber-800 dark:text-amber-200"
                    >
                      <AlertTriangle className="mt-0.5 size-3 shrink-0 text-amber-600 dark:text-amber-400" />
                      <span>
                        {translate("agent:replayHttpWarningTitle", {
                          defaultValue: "授权目标与 SSRF 安全提醒",
                        })}
                        : {httpUrl.trim()}
                      </span>
                    </p>
                  )}
                </div>
              </div>

              <div className="space-y-1">
                <label
                  htmlFor="replay-http-headers"
                  className="block text-xs font-medium text-muted-foreground"
                >
                  {translate("agent:replayHttpHeaders", {
                    defaultValue: "请求头（JSON 或 Key: Value 逐行）",
                  })}
                </label>
                <Textarea
                  id="replay-http-headers"
                  aria-label={translate("agent:replayHttpHeaders", {
                    defaultValue: "请求头（JSON 或 Key: Value 逐行）",
                  })}
                  value={httpHeadersText}
                  onChange={(e) => setHttpHeadersText(e.target.value)}
                  placeholder={translate("agent:replayHttpHeadersPlaceholder", {
                    defaultValue: "Content-Type: application/json\nCookie: session=...",
                  })}
                  rows={3}
                  className="min-h-20 border-border/70 bg-surface-sunken px-3 py-2 font-mono text-xs"
                />
              </div>

              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <div className="space-y-1">
                  <label
                    htmlFor="replay-http-body"
                    className="block text-xs font-medium text-muted-foreground"
                  >
                    {translate("agent:replayHttpBody", { defaultValue: "请求体 (Body)" })}
                  </label>
                  <Textarea
                    id="replay-http-body"
                    aria-label={translate("agent:replayHttpBody", {
                      defaultValue: "请求体 (Body)",
                    })}
                    value={httpBody}
                    onChange={(e) => setHttpBody(e.target.value)}
                    placeholder={translate("agent:replayHttpBodyPlaceholder", {
                      defaultValue: "可选请求载荷…",
                    })}
                    rows={4}
                    className="min-h-24 border-border/70 bg-surface-sunken px-3 py-2 font-mono text-xs"
                  />
                </div>

                <div className="space-y-1">
                  <label
                    htmlFor="replay-http-baseline"
                    className="block text-xs font-medium text-muted-foreground"
                  >
                    {translate("agent:replayHttpBaselineBody", {
                      defaultValue: "对照基线请求体（可选，用于响应 Diff）",
                    })}
                  </label>
                  <Textarea
                    id="replay-http-baseline"
                    aria-label={translate("agent:replayHttpBaselineBody", {
                      defaultValue: "对照基线请求体（可选，用于响应 Diff）",
                    })}
                    value={baselineBody}
                    onChange={(e) => setBaselineBody(e.target.value)}
                    placeholder={translate("agent:replayHttpBaselinePlaceholder", {
                      defaultValue: "输入正常/对照载荷以生成响应 Diff…",
                    })}
                    rows={4}
                    className="min-h-24 border-border/70 bg-surface-sunken px-3 py-2 font-mono text-xs"
                  />
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                  <ChoiceIndicator
                    type="checkbox"
                    checked={followRedirects}
                    aria-label={translate("agent:replayHttpFollowRedirects", {
                      defaultValue: "跟随 HTTP 重定向（默认关闭）",
                    })}
                    onChange={(e) => setFollowRedirects(e.target.checked)}
                  />
                  <span>
                    {translate("agent:replayHttpFollowRedirects", {
                      defaultValue: "跟随 HTTP 重定向（默认关闭）",
                    })}
                  </span>
                </label>

                <Button
                  type="button"
                  size="sm"
                  disabled={runningReplay}
                  onClick={() => void handleRunHttpReplay()}
                  className="h-8 gap-1.5 px-3 text-xs"
                >
                  {runningReplay ? (
                    <Loader2 className="size-3.5 motion-safe:animate-spin" />
                  ) : (
                    <Play className="size-3.5" />
                  )}
                  {runningReplay
                    ? translate("agent:replayRunning", { defaultValue: "执行中…" })
                    : translate("agent:replayRunHttp", { defaultValue: "发送 HTTP 重放" })}
                </Button>
              </div>
            </div>
          )}

          {/* OAST Multi-Protocol live proof preview tab */}
          {effectiveTab === "oast_proof" && oastProof && (
            <section
              data-testid="replay-oast-proof-panel"
              aria-label={translate("agent:replayTabOastProof", {
                defaultValue: "OAST Multi-Protocol",
              })}
              className="space-y-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  {oastProof.verified !== null && (
                    <span
                      className={cn(
                        "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium",
                        oastProof.verified
                          ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                          : "border-border bg-muted/60 text-muted-foreground",
                      )}
                    >
                      <ShieldCheck aria-hidden="true" className="size-3" />
                      {oastProof.verified
                        ? translate("agent:replayProofVerified", { defaultValue: "Verified" })
                        : translate("agent:replayProofNotVerified", {
                            defaultValue: "Not verified",
                          })}
                    </span>
                  )}
                  {oastProof.networkIsolated && (
                    <span
                      data-testid="oast-network-isolated-badge"
                      className="inline-flex items-center gap-1 rounded border border-sky-500/40 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-sky-700 dark:text-sky-300"
                    >
                      {translate("agent:replayNetworkIsolated", {
                        defaultValue: "Network isolated",
                      })}
                    </span>
                  )}
                  {oastProof.vulnKind && (
                    <span className="font-mono text-[11px] text-muted-foreground">
                      {oastProof.vulnKind}
                    </span>
                  )}
                </div>
                {oastProof.elapsedMs !== null && (
                  <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                    {translate("agent:replayElapsedMs", {
                      ms: oastProof.elapsedMs,
                      defaultValue: `耗时 ${oastProof.elapsedMs} ms`,
                    })}
                  </span>
                )}
              </div>

              <dl className="grid grid-cols-1 gap-x-4 gap-y-2 border-y border-border/60 py-2.5 font-mono text-xs sm:grid-cols-3">
                <div>
                  <dt className="font-sans text-[11px] text-muted-foreground">
                    {translate("agent:replayOastToken", { defaultValue: "Token" })}
                  </dt>
                  <dd className="break-all text-foreground">{oastProof.token ?? "—"}</dd>
                </div>
                <div>
                  <dt className="font-sans text-[11px] text-muted-foreground">
                    {translate("agent:replayOastHits", { defaultValue: "Hits" })}
                  </dt>
                  <dd className="tabular-nums text-foreground">{oastProof.hitCount}</dd>
                </div>
                <div>
                  <dt className="font-sans text-[11px] text-muted-foreground">
                    {translate("agent:replayOastProtocols", { defaultValue: "Protocols" })}
                  </dt>
                  <dd className="flex flex-wrap gap-1 pt-0.5">
                    {oastProof.protocols.length > 0 ? (
                      oastProof.protocols.map((proto) => (
                        <span
                          key={proto}
                          data-oast-protocol={proto}
                          className="rounded border border-primary/35 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-primary"
                        >
                          {proto}
                        </span>
                      ))
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </dd>
                </div>
              </dl>

              {oastProof.error && (
                <p role="alert" className="border-l-2 border-destructive bg-destructive/5 px-3 py-2 text-xs text-destructive">
                  {oastProof.error}
                </p>
              )}

              <div className="space-y-1.5">
                <h4 className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                  {translate("agent:replayOastTimeline", { defaultValue: "Callback hit timeline" })}
                </h4>
                {oastProof.events.length > 0 ? (
                  <ol className="divide-y divide-border/50 border border-border/70 bg-surface-sunken px-3 py-1 font-mono text-[11px]">
                    {oastProof.events.map((evt, idx) => (
                      <li
                        key={`${evt.protocol ?? "evt"}-${evt.timestamp ?? idx}-${idx}`}
                        className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 py-1.5"
                      >
                        <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-primary" />
                        {evt.protocol && (
                          <span className="font-semibold uppercase text-foreground">
                            {evt.protocol}
                          </span>
                        )}
                        {evt.peer && <span className="break-all text-foreground/85">{evt.peer}</span>}
                        {evt.detail && (
                          <span className="break-all text-muted-foreground">{evt.detail}</span>
                        )}
                        {evt.timestamp && (
                          <span className="ml-auto tabular-nums text-muted-foreground">
                            {evt.timestamp}
                          </span>
                        )}
                      </li>
                    ))}
                  </ol>
                ) : (
                  <p className="border border-dashed border-border/60 px-3 py-3 text-center text-xs text-muted-foreground">
                    {translate("agent:replayOastNoEvents", {
                      defaultValue: "No callback events recorded.",
                    })}
                  </p>
                )}
              </div>
            </section>
          )}

          {/* libFuzzer / ASan proof preview tab */}
          {effectiveTab === "fuzz_proof" && fuzzProof && (
            <section
              data-testid="replay-fuzz-proof-panel"
              aria-label={translate("agent:replayTabFuzzProof", {
                defaultValue: "libFuzzer / ASan",
              })}
              className="space-y-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  {fuzzProof.triggered !== null && (
                    <span
                      className={cn(
                        "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium",
                        fuzzProof.triggered
                          ? "border-rose-500/45 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                          : "border-border bg-muted/60 text-muted-foreground",
                      )}
                    >
                      {fuzzProof.triggered
                        ? translate("agent:replayProofVerified", { defaultValue: "Verified" })
                        : translate("agent:replayProofNotVerified", {
                            defaultValue: "Not verified",
                          })}
                    </span>
                  )}
                  {(fuzzProof.sanitizer || fuzzProof.engine) && (
                    <span className="rounded border border-rose-500/40 bg-rose-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium uppercase text-rose-700 dark:text-rose-300">
                      {fuzzProof.sanitizer ?? fuzzProof.engine}
                    </span>
                  )}
                  {fuzzProof.errorType && (
                    <span className="break-all font-mono text-[11px] text-foreground">
                      {fuzzProof.errorType}
                    </span>
                  )}
                </div>
                {fuzzProof.elapsedMs !== null && (
                  <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                    {translate("agent:replayElapsedMs", {
                      ms: fuzzProof.elapsedMs,
                      defaultValue: `耗时 ${fuzzProof.elapsedMs} ms`,
                    })}
                  </span>
                )}
              </div>

              <dl className="grid grid-cols-2 gap-x-4 gap-y-2 border-y border-border/60 py-2.5 font-mono text-xs sm:grid-cols-3">
                <div>
                  <dt className="font-sans text-[11px] text-muted-foreground">
                    {translate("agent:replayFuzzMinimizedLen", {
                      defaultValue: "Minimized length",
                    })}
                  </dt>
                  <dd className="tabular-nums text-foreground">
                    {fuzzProof.minimizedLen !== null ? `${fuzzProof.minimizedLen} B` : "—"}
                  </dd>
                </div>
                <div>
                  <dt className="font-sans text-[11px] text-muted-foreground">
                    {translate("agent:replayFuzzExecutions", { defaultValue: "Executions" })}
                  </dt>
                  <dd className="tabular-nums text-foreground">
                    {fuzzProof.executions !== null ? fuzzProof.executions : "—"}
                  </dd>
                </div>
                <div>
                  <dt className="font-sans text-[11px] text-muted-foreground">
                    {translate("agent:replayFuzzCoverageEdges", { defaultValue: "Coverage edges" })}
                  </dt>
                  <dd className="tabular-nums text-foreground">
                    {fuzzProof.coverageEdges !== null ? fuzzProof.coverageEdges : "—"}
                  </dd>
                </div>
              </dl>

              {fuzzProof.error && (
                <p role="alert" className="border-l-2 border-destructive bg-destructive/5 px-3 py-2 text-xs text-destructive">
                  {fuzzProof.error}
                </p>
              )}

              {fuzzProof.crashInputPreview && (
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <h4 className="font-mono text-[11px] font-medium text-muted-foreground">
                      {translate("agent:replayFuzzCrashInputPreview", {
                        defaultValue: "Crash input preview",
                      })}
                    </h4>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-6 gap-1 border-border/70 bg-transparent px-2 text-[11px]"
                      onClick={() =>
                        void handleCopyText(
                          "fuzz-input-preview",
                          fuzzProof.crashInputPreview!,
                          translate("agent:copied", { defaultValue: "Copied" }),
                        )
                      }
                    >
                      {copiedKey === "fuzz-input-preview" ? (
                        <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <Copy className="size-3" />
                      )}
                      {translate("agent:replayFuzzCopyInput", { defaultValue: "Copy crash input" })}
                    </Button>
                  </div>
                  <pre className="custom-scrollbar max-h-36 overflow-auto whitespace-pre-wrap break-all border border-border/70 bg-surface-sunken p-3 font-mono text-xs text-foreground">
                    {fuzzProof.crashInputPreview}
                  </pre>
                </div>
              )}

              {fuzzProof.crashInputHex && (
                <div className="space-y-1">
                  <h4 className="font-mono text-[11px] font-medium text-muted-foreground">
                    {translate("agent:replayFuzzCrashInputHex", {
                      defaultValue: "Crash input (hex)",
                    })}
                  </h4>
                  <pre className="custom-scrollbar max-h-32 overflow-auto whitespace-pre-wrap break-all border border-border/70 bg-surface-sunken p-3 font-mono text-[11px] text-foreground">
                    {fuzzProof.crashInputHex}
                  </pre>
                </div>
              )}

              {fuzzProof.frames.length > 0 && (
                <div className="space-y-1">
                  <h4 className="font-mono text-[11px] font-medium text-muted-foreground">
                    {translate("agent:replayFuzzCrashFrames", { defaultValue: "Crash frames" })}
                  </h4>
                  <ol className="custom-scrollbar max-h-44 space-y-0.5 overflow-auto border border-border/70 bg-surface-sunken px-3 py-2 font-mono text-[11px] text-foreground">
                    {fuzzProof.frames.map((frame, idx) => (
                      <li key={`${frame}-${idx}`} className="break-all">
                        <span className="mr-2 select-none text-muted-foreground">#{idx}</span>
                        {frame}
                      </li>
                    ))}
                  </ol>
                </div>
              )}

              {!fuzzProof.crashInputPreview &&
                !fuzzProof.crashInputHex &&
                fuzzProof.frames.length === 0 &&
                !fuzzProof.error && (
                  <p className="border border-dashed border-border/60 px-3 py-3 text-center text-xs text-muted-foreground">
                    {translate("agent:replayFuzzNoDetails", {
                      defaultValue: "No crash input or stack frames recorded.",
                    })}
                  </p>
                )}
            </section>
          )}

          {/* Microservice Race / Chain topology proof preview tab */}
          {effectiveTab === "topology_proof" && topologyProof && (
            <section
              data-testid="replay-topology-proof-panel"
              aria-label={translate("agent:replayTabTopologyProof", {
                defaultValue: "Microservice Race / Chain",
              })}
              className="space-y-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 text-xs">
                  {topologyProof.verified !== null && (
                    <span
                      className={cn(
                        "inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-medium",
                        topologyProof.verified
                          ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                          : "border-border bg-muted/60 text-muted-foreground",
                      )}
                    >
                      <ShieldCheck aria-hidden="true" className="size-3" />
                      {topologyProof.verified
                        ? translate("agent:replayProofVerified", { defaultValue: "Verified" })
                        : translate("agent:replayProofNotVerified", {
                            defaultValue: "Not verified",
                          })}
                    </span>
                  )}
                  {topologyProof.networkIsolated && (
                    <span className="inline-flex items-center gap-1 rounded border border-sky-500/40 bg-sky-500/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-sky-700 dark:text-sky-300">
                      {translate("agent:replayNetworkIsolated", {
                        defaultValue: "Network isolated",
                      })}
                    </span>
                  )}
                  {topologyProof.scenario && (
                    <span className="font-mono text-[11px] text-foreground">
                      {translate("agent:replayTopologyScenario", { defaultValue: "Scenario" })}:{" "}
                      {topologyProof.scenario}
                    </span>
                  )}
                </div>
                {topologyProof.elapsedMs !== null && (
                  <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                    {translate("agent:replayElapsedMs", {
                      ms: topologyProof.elapsedMs,
                      defaultValue: `耗时 ${topologyProof.elapsedMs} ms`,
                    })}
                  </span>
                )}
              </div>

              {topologyProof.servicesStarted.length > 0 && (
                <div className="space-y-1">
                  <h4 className="font-mono text-[11px] font-medium text-muted-foreground">
                    {translate("agent:replayTopologyServices", {
                      defaultValue: "Services started",
                    })}
                  </h4>
                  <div className="flex flex-wrap gap-1.5">
                    {topologyProof.servicesStarted.map((svc) => (
                      <span
                        key={svc}
                        className="rounded border border-border/70 bg-surface-sunken px-2 py-0.5 font-mono text-[11px] text-foreground"
                      >
                        {svc}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {topologyProof.statusCounts.length > 0 && (
                <div className="space-y-1">
                  <h4 className="font-mono text-[11px] font-medium text-muted-foreground">
                    {translate("agent:replayTopologyStatusCounts", {
                      defaultValue: "Concurrent status counts",
                    })}
                  </h4>
                  <dl className="flex flex-wrap gap-3 border-y border-border/60 py-2 font-mono text-xs">
                    {topologyProof.statusCounts.map((entry) => (
                      <div key={entry.label} className="inline-flex items-baseline gap-1.5">
                        <dt className="text-muted-foreground">{entry.label}:</dt>
                        <dd className="font-semibold tabular-nums text-foreground">{entry.value}</dd>
                      </div>
                    ))}
                  </dl>
                </div>
              )}

              {topologyProof.evidenceEntries.length > 0 && (
                <dl className="grid grid-cols-1 gap-x-4 gap-y-1.5 border-y border-border/60 py-2 font-mono text-[11px] sm:grid-cols-2">
                  {topologyProof.evidenceEntries.map((entry) => (
                    <div key={entry.label} className="flex min-w-0 items-baseline gap-1.5">
                      <dt className="shrink-0 text-muted-foreground">{entry.label}:</dt>
                      <dd className="break-all text-foreground">{entry.value}</dd>
                    </div>
                  ))}
                </dl>
              )}

              {topologyProof.error && (
                <p role="alert" className="border-l-2 border-destructive bg-destructive/5 px-3 py-2 text-xs text-destructive">
                  {topologyProof.error}
                </p>
              )}

              <div className="space-y-1.5">
                <h4 className="font-mono text-[11px] font-medium text-muted-foreground">
                  {translate("agent:replayTopologyObservations", {
                    defaultValue: "Observations",
                  })}
                </h4>
                {topologyProof.observations.length > 0 ? (
                  <ul className="space-y-1 border border-border/70 bg-surface-sunken px-3 py-2 font-mono text-[11px] text-foreground">
                    {topologyProof.observations.map((obs, idx) => (
                      <li key={`${obs}-${idx}`} className="flex items-baseline gap-2 break-all">
                        <span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-primary" />
                        <span>{obs}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="border border-dashed border-border/60 px-3 py-3 text-center text-xs text-muted-foreground">
                    {translate("agent:replayTopologyNoObservations", {
                      defaultValue: "No topology observations recorded.",
                    })}
                  </p>
                )}
              </div>
            </section>
          )}

          {replayError && (
            <div
              role="alert"
              className="border-l-2 border-destructive bg-destructive/5 px-3 py-2 text-xs text-destructive"
            >
              {replayError}
            </div>
          )}

          {/* Real Replay Output Section */}
          {(effectiveTab === "sandbox" || effectiveTab === "http_target") && replayResult && (
            <section className="space-y-3 border-t border-border/70 pt-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs">
                  <h4 className="font-semibold text-foreground">
                    {translate("agent:replayResultHeading", { defaultValue: "重放结果" })}
                  </h4>
                  <span
                    className={cn(
                      "inline-flex items-center gap-1.5 font-medium",
                      replayResult.ok
                        ? "text-emerald-700 dark:text-emerald-300"
                        : "text-destructive",
                    )}
                  >
                    <span
                      aria-hidden="true"
                      className={cn(
                        "size-1.5 rounded-full",
                        replayResult.ok ? "bg-emerald-500" : "bg-destructive",
                      )}
                    />
                    {replayResult.ok
                      ? translate("agent:replayStatusOk", { defaultValue: "执行成功" })
                      : translate("agent:replayStatusFailed", { defaultValue: "执行未通过" })}
                  </span>
                  {typeof replayResult.exit_code === "number" && (
                    <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                      {translate("agent:replayExitCode", {
                        code: replayResult.exit_code,
                        defaultValue: `退出码 ${replayResult.exit_code}`,
                      })}
                    </span>
                  )}
                  {typeof replayResult.status_code === "number" && (
                    <span className="font-mono text-[11px] font-semibold tabular-nums text-foreground">
                      {translate("agent:replayHttpStatusCode", {
                        code: replayResult.status_code,
                        defaultValue: `状态码 ${replayResult.status_code}`,
                      })}
                    </span>
                  )}
                  {typeof replayResult.baseline_status_code === "number" && (
                    <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                      {translate("agent:replayBaselineStatusCode", {
                        code: replayResult.baseline_status_code,
                        defaultValue: `基线 ${replayResult.baseline_status_code}`,
                      })}
                    </span>
                  )}
                  {typeof replayResult.elapsed_ms === "number" && (
                    <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                      {translate("agent:replayElapsedMs", {
                        ms: replayResult.elapsed_ms,
                        defaultValue: `耗时 ${replayResult.elapsed_ms} ms`,
                      })}
                    </span>
                  )}
                  {isTruncated && (
                    <span className="font-mono text-[11px] text-amber-700 dark:text-amber-300">
                      {translate("agent:replayBodyTruncated", {
                        defaultValue: "响应体已截断 (256KB 上限)",
                      })}
                    </span>
                  )}
                </div>

                {(replayResult.stdout || responseBody) && (
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-7 gap-1 border-border/70 bg-transparent px-2 text-xs"
                    onClick={() =>
                      void handleCopyText(
                        "replay-output",
                        replayResult.mode === "sandbox"
                          ? [replayResult.stdout, replayResult.stderr].filter(Boolean).join("\n")
                          : responseBody,
                        translate("agent:replayCopiedOutput", { defaultValue: "已复制输出" }),
                      )
                    }
                  >
                    {copiedKey === "replay-output" ? (
                      <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
                    ) : (
                      <Copy className="size-3" />
                    )}
                    {translate("agent:replayCopyOutput", { defaultValue: "复制输出" })}
                  </Button>
                )}
              </div>

              {replayResult.warning && (
                <div
                  role="status"
                  className="flex items-start gap-2 border-l-2 border-amber-500/70 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-200"
                >
                  <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
                  <span>{replayResult.warning}</span>
                </div>
              )}

              {replayResult.error && (
                <p role="alert" className="text-xs text-destructive">
                  {replayResult.error}
                </p>
              )}

              {provenanceEntries.length > 0 && (
                <dl className="flex flex-wrap items-center gap-x-4 gap-y-1 border-y border-border/50 py-2 font-mono text-[11px] text-muted-foreground">
                  {provenanceEntries.map((item) => (
                    <div key={item.label} className="inline-flex items-baseline gap-1.5">
                      <dt className="text-muted-foreground/80">{item.label}:</dt>
                      <dd className="break-all text-foreground">{item.value}</dd>
                    </div>
                  ))}
                </dl>
              )}

              {replayResult.mode === "sandbox" && (
                <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                  <div className="space-y-1">
                    <h5 className="font-mono text-[11px] font-medium text-muted-foreground">
                      {translate("agent:replayStdout", { defaultValue: "标准输出 (stdout)" })}
                    </h5>
                    <pre className="custom-scrollbar max-h-56 overflow-auto whitespace-pre-wrap break-all border border-border/70 bg-surface-sunken p-3 font-mono text-xs text-foreground">
                      {replayResult.stdout ||
                        translate("agent:replayNoOutput", { defaultValue: "无输出" })}
                    </pre>
                  </div>
                  <div className="space-y-1">
                    <h5 className="font-mono text-[11px] font-medium text-muted-foreground">
                      {translate("agent:replayStderr", { defaultValue: "标准错误 (stderr)" })}
                    </h5>
                    <pre className="custom-scrollbar max-h-56 overflow-auto whitespace-pre-wrap break-all border border-border/70 bg-surface-sunken p-3 font-mono text-xs text-rose-700 dark:text-rose-300">
                      {replayResult.stderr ||
                        translate("agent:replayNoOutput", { defaultValue: "无输出" })}
                    </pre>
                  </div>
                </div>
              )}

              {replayResult.mode === "http_target" && (
                <div className="space-y-3">
                  {responseHeaders && Object.keys(responseHeaders).length > 0 && (
                    <div className="space-y-1">
                      <h5 className="font-mono text-[11px] font-medium text-muted-foreground">
                        {translate("agent:replayResponseHeaders", { defaultValue: "响应头" })}
                      </h5>
                      <dl className="max-h-36 divide-y divide-border/40 overflow-auto border border-border/70 bg-surface-sunken px-3 py-1 font-mono text-[11px]">
                        {Object.entries(responseHeaders).map(([k, v]) => (
                          <div key={k} className="flex flex-wrap gap-x-2 py-1">
                            <dt className="font-medium text-muted-foreground">{k}:</dt>
                            <dd className="break-all text-foreground">{v}</dd>
                          </div>
                        ))}
                      </dl>
                    </div>
                  )}

                  <div className="space-y-1">
                    <h5 className="font-mono text-[11px] font-medium text-muted-foreground">
                      {translate("agent:replayResponseBody", { defaultValue: "响应体" })}
                    </h5>
                    <pre className="custom-scrollbar max-h-56 overflow-auto whitespace-pre-wrap break-all border border-border/70 bg-surface-sunken p-3 font-mono text-xs text-foreground">
                      {responseBody ||
                        translate("agent:replayNoOutput", { defaultValue: "无输出" })}
                    </pre>
                  </div>

                  {replayResult.diff && replayResult.diff.trim() && (
                    <div className="space-y-1">
                      <h5 className="font-mono text-[11px] font-medium text-muted-foreground">
                        {translate("agent:replayResponseDiff", {
                          defaultValue: "基线响应 Diff",
                        })}
                      </h5>
                      <DiffCodeBlock diff={replayResult.diff} />
                    </div>
                  )}
                </div>
              )}
            </section>
          )}

          {/* Regression Pack Section */}
          <section className="space-y-3 border-t border-border/70 pt-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <FileCode2 className="size-4 text-primary" />
                <h4 className="text-xs font-semibold text-foreground">
                  {translate("agent:regressionPackSectionTitle", {
                    defaultValue: "回归测试与补丁包",
                  })}
                </h4>
              </div>

              <div className="flex flex-wrap items-center gap-3">
                {canRunDualProofInPack ? (
                  <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
                    <ChoiceIndicator
                      type="checkbox"
                      checked={verifyPackInSandbox}
                      aria-label={translate("agent:regressionPackVerifyDualProof", {
                        defaultValue: "同时在隔离沙箱执行双证校验",
                      })}
                      onChange={(e) => setVerifyPackInSandbox(e.target.checked)}
                    />
                    <span>
                      {translate("agent:regressionPackVerifyDualProof", {
                        defaultValue: "同时在隔离沙箱执行双证校验",
                      })}
                    </span>
                  </label>
                ) : isStatic ? (
                  <span className="text-[11px] text-muted-foreground">
                    {translate("agent:regressionPackStaticSkipNotice", {
                      defaultValue:
                        "静态推导模板（Tier C）不会自动传入 Python 双证沙箱，仅生成离线回归测试与补丁说明。",
                    })}
                  </span>
                ) : null}
              </div>
            </div>

            {packError && (
              <div
                role="alert"
                className="border-l-2 border-destructive bg-destructive/5 px-3 py-2 text-xs text-destructive"
              >
                {packError}
              </div>
            )}

            {regressionPack && (
              <div className="space-y-3 border border-border/70 bg-background/60 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border/60 pb-2">
                  <div
                    role="tablist"
                    aria-label={translate("agent:regressionPackSectionTitle", {
                      defaultValue: "回归测试与补丁包",
                    })}
                    className="flex flex-wrap items-center gap-4 text-xs"
                  >
                    {(
                      [
                        {
                          key: "test",
                          label: translate("agent:regressionPackTabTest", {
                            defaultValue: "回归测试",
                          }),
                        },
                        {
                          key: "diff",
                          label: translate("agent:regressionPackTabDiff", {
                            defaultValue: "修复补丁 Diff",
                          }),
                        },
                        {
                          key: "pr",
                          label: translate("agent:regressionPackTabPr", {
                            defaultValue: "PR 说明 (Markdown)",
                          }),
                        },
                      ] as const
                    ).map((item) => (
                      <button
                        key={item.key}
                        type="button"
                        role="tab"
                        aria-selected={packTab === item.key}
                        onClick={() => setPackTab(item.key)}
                        className={cn(
                          "-mb-[9px] border-b-2 pb-2 font-medium transition-colors",
                          packTab === item.key
                            ? "border-primary text-foreground"
                            : "border-transparent text-muted-foreground hover:text-foreground",
                        )}
                      >
                        {item.label}
                      </button>
                    ))}
                  </div>

                  <div className="flex flex-wrap items-center gap-1.5">
                    {activePackContent.filename && (
                      <span className="mr-1 font-mono text-[11px] text-muted-foreground">
                        {activePackContent.filename}
                      </span>
                    )}
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={!activePackContent.content}
                      className="h-7 gap-1 border-border/70 bg-transparent px-2 text-xs"
                      onClick={() =>
                        void handleCopyText(
                          `pack-${packTab}`,
                          activePackContent.content,
                          translate("agent:regressionPackCopied", {
                            defaultValue: "已复制到剪贴板",
                          }),
                        )
                      }
                    >
                      {copiedKey === `pack-${packTab}` ? (
                        <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <Copy className="size-3" />
                      )}
                      {translate("agent:regressionPackCopy", { defaultValue: "复制当前内容" })}
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={!activePackContent.content}
                      className="h-7 gap-1 border-border/70 bg-transparent px-2 text-xs"
                      onClick={() => {
                        const text = activePackContent.content.endsWith("\n")
                          ? activePackContent.content
                          : `${activePackContent.content}\n`;
                        downloadBlob(
                          new Blob([text], { type: activePackContent.mime }),
                          activePackContent.filename,
                        );
                      }}
                    >
                      <Download className="size-3" />
                      {translate("agent:regressionPackDownload", { defaultValue: "下载文件" })}
                    </Button>
                  </div>
                </div>

                {regressionPack.dual_proof_skipped_reason && (
                  <p className="border-l-2 border-amber-500/60 bg-amber-500/5 px-2.5 py-1.5 text-xs text-amber-800 dark:text-amber-200">
                    {regressionPack.dual_proof_skipped_reason}
                  </p>
                )}

                {regressionPack.dual_proof_result && (() => {
                  const dualProof = regressionPack.dual_proof_result as Record<string, unknown>;
                  const outcome =
                    typeof dualProof.outcome === "string" && dualProof.outcome.trim()
                      ? dualProof.outcome.trim()
                      : "unknown";
                  return (
                    <div
                      data-dual-proof-outcome={outcome}
                      className={cn(
                        "flex flex-wrap items-center gap-x-3 gap-y-1 border-l-2 px-2.5 py-1.5 font-mono text-xs",
                        dualProofOutcomeTone(outcome),
                      )}
                    >
                      <span className="font-sans font-semibold">
                        {translate("agent:regressionPackDualProofOutcome", {
                          defaultValue: "双证校验结果",
                        })}
                        :
                      </span>
                      <span>{outcome}</span>
                      {typeof dualProof.summary === "string" && (
                        <span className="font-sans text-foreground/85">{dualProof.summary}</span>
                      )}
                    </div>
                  );
                })()}

                {activePackContent.content ? (
                  packTab === "diff" ? (
                    <DiffCodeBlock diff={activePackContent.content} />
                  ) : (
                    <pre className="custom-scrollbar max-h-64 overflow-auto whitespace-pre-wrap break-words border border-border/70 bg-surface-sunken p-3 font-mono text-xs leading-relaxed text-foreground">
                      {activePackContent.content}
                    </pre>
                  )
                ) : (
                  <p className="py-3 text-center text-xs text-muted-foreground">
                    {translate("agent:regressionPackEmptyBlock", {
                      defaultValue: "此项暂无生成内容",
                    })}
                  </p>
                )}
              </div>
            )}
          </section>
        </div>
      </DialogContent>
    </Dialog>
  );
}
