import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";
import { isAxiosError } from "axios";
import {
  AlertTriangle,
  Check,
  Copy,
  Crosshair,
  Download,
  ExternalLink,
  Globe,
  Info,
  Loader2,
  PackageCheck,
  Play,
  Plus,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  blindReproduceAgentFinding,
  verifyFindingPatch,
  type AgentFinding,
  type BlindReproHttpStep,
  type BlindReproResult,
  type BlindReproduceRequest,
  type PatchVerificationOutcome,
  type RoleCredentialsMap,
  type RoleCredentialSlot,
} from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import { cn, copyToClipboard, downloadBlob } from "@/shared/utils/utils";
import { tierLabel } from "../workbench";
import { EvidenceCode } from "./WorkbenchUI";
import { PocReplayWorkshop } from "./PocReplayWorkshop";
import { VariantSweepDialog } from "./VariantSweepDialog";

export interface ResolvedExternalVerification {
  source: string;
  isNornelle: boolean;
  verifypackId: string | null;
  summary: string | null;
  verdict: string | null;
}

export interface ResolvedBrowserLiveProof {
  confirmed: boolean;
  mode: string | null;
  evidenceSummary: string | null;
  durationMs: number | null;
  probeDetails: Array<{ kind: "canary" | "dialog" | "dom"; value: string }>;
}

export interface ResolvedSanitizerPayload {
  payload: string;
  reason: string | null;
}

export interface ResolvedSanitizerProof {
  verdict: "bypassable" | "sound";
  functionName: string | null;
  sinkKind: string | null;
  reasoning: string | null;
  testedPayloadsCount: number | null;
  survivingPayloads: ResolvedSanitizerPayload[];
}

export type DiffRowKind = "header" | "hunk" | "context" | "add" | "remove" | "meta";

export interface UnifiedDiffRow {
  kind: DiffRowKind;
  text: string;
  oldLine: number | null;
  newLine: number | null;
}

export type SplitDiffRow =
  | { kind: "header" | "hunk" | "meta"; text: string }
  | {
      kind: "pair";
      left: { line: number | null; text: string; type: "context" | "remove" } | null;
      right: { line: number | null; text: string; type: "context" | "add" } | null;
    };

function asPlainRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asNonEmptyString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

export function extractExternalVerification(
  finding: Partial<Pick<AgentFinding, "finding_metadata">>,
): ResolvedExternalVerification | null {
  const meta = asPlainRecord(finding.finding_metadata);
  const ext = asPlainRecord(meta?.external_verification);
  if (!ext) return null;
  const source = asNonEmptyString(ext.source);
  if (!source) return null;
  return {
    source,
    isNornelle: source.toLowerCase() === "nornelle",
    verifypackId: asNonEmptyString(ext.verifypack_id),
    summary: asNonEmptyString(ext.summary),
    verdict: asNonEmptyString(ext.verdict),
  };
}

function stringifyProbeValue(value: unknown): string | null {
  if (typeof value === "string") return value.trim() || null;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return null;
}

export function extractBrowserLiveProof(
  finding: Partial<Pick<AgentFinding, "verification_artifact">>,
): ResolvedBrowserLiveProof | null {
  const artifact = asPlainRecord(finding.verification_artifact);
  if (!artifact) return null;
  const raw = asPlainRecord(artifact.browser_live_proof);
  const isMode = artifact.verification_mode === "browser_live_proof";
  if (!isMode && !raw) return null;

  const probe = asPlainRecord(raw?.probe_output);
  const probeDetails: ResolvedBrowserLiveProof["probeDetails"] = [];
  if (probe) {
    const canary = stringifyProbeValue(probe.canary ?? probe.canary_token ?? probe.marker);
    if (canary) probeDetails.push({ kind: "canary", value: canary });
    const dialog = stringifyProbeValue(probe.dialog ?? probe.dialog_message ?? probe.alert_text);
    if (dialog) probeDetails.push({ kind: "dialog", value: dialog });
    const domMatch = stringifyProbeValue(
      probe.dom_match ?? probe.matched_selector ?? probe.sink_match,
    );
    if (domMatch) probeDetails.push({ kind: "dom", value: domMatch });
  }

  const durationRaw = raw?.duration_ms;
  const durationMs =
    typeof durationRaw === "number" && Number.isFinite(durationRaw) && durationRaw >= 0
      ? durationRaw
      : null;

  return {
    confirmed: typeof raw?.confirmed === "boolean" ? raw.confirmed : isMode,
    mode: asNonEmptyString(raw?.mode),
    evidenceSummary:
      asNonEmptyString(raw?.evidence_summary) ??
      (isMode ? asNonEmptyString(artifact.evidence_summary) : null),
    durationMs,
    probeDetails,
  };
}

export function extractSanitizerProof(
  finding: Partial<Pick<AgentFinding, "verification_artifact" | "finding_metadata">>,
): ResolvedSanitizerProof | null {
  const artifact = asPlainRecord(finding.verification_artifact);
  const meta = asPlainRecord(finding.finding_metadata);
  const raw = asPlainRecord(artifact?.sanitizer_proof ?? meta?.sanitizer_proof);
  if (!raw) return null;

  const verdict = (asNonEmptyString(raw.verdict) ?? "").toLowerCase();
  if (verdict !== "bypassable" && verdict !== "sound") return null;

  const survivingPayloads: ResolvedSanitizerPayload[] = [];
  if (Array.isArray(raw.surviving_payloads)) {
    for (const item of raw.surviving_payloads) {
      if (typeof item === "string" && item.trim()) {
        survivingPayloads.push({ payload: item.trim(), reason: null });
        continue;
      }
      const rec = asPlainRecord(item);
      if (!rec) continue;
      const payload = asNonEmptyString(rec.payload ?? rec.input ?? rec.witness ?? rec.value);
      if (!payload) continue;
      survivingPayloads.push({
        payload,
        reason: asNonEmptyString(rec.reason ?? rec.note ?? rec.sink_effect),
      });
    }
  }

  const countRaw = raw.tested_payloads_count;
  const testedPayloadsCount =
    typeof countRaw === "number" && Number.isFinite(countRaw) && countRaw >= 0 ? countRaw : null;

  return {
    verdict,
    functionName: asNonEmptyString(raw.function_name),
    sinkKind: asNonEmptyString(raw.sink_kind),
    reasoning: asNonEmptyString(raw.reasoning ?? raw.summary),
    testedPayloadsCount,
    survivingPayloads,
  };
}

const HUNK_HEADER_RE = /^@@\s+-(\d+)(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/;

export function isUnifiedDiff(raw: string | null | undefined): boolean {
  if (typeof raw !== "string") return false;
  const trimmed = raw.trim();
  if (!trimmed) return false;
  return (
    HUNK_HEADER_RE.test(trimmed) ||
    /^@@\s+-\d+(?:,\d+)?\s+\+\d+(?:,\d+)?\s+@@/m.test(trimmed) ||
    (/^---\s+/m.test(trimmed) && /^\+\+\+\s+/m.test(trimmed))
  );
}

export function parseUnifiedDiff(raw: string): UnifiedDiffRow[] {
  const lines = raw.replace(/\r\n/g, "\n").split("\n");
  const rows: UnifiedDiffRow[] = [];
  let oldLine: number | null = null;
  let newLine: number | null = null;
  let inHunk = false;

  for (const line of lines) {
    if (line.startsWith("diff --git ") || line.startsWith("index ")) {
      inHunk = false;
      rows.push({ kind: "header", text: line, oldLine: null, newLine: null });
      continue;
    }
    if (line.startsWith("--- ") || line.startsWith("+++ ")) {
      inHunk = false;
      rows.push({ kind: "header", text: line, oldLine: null, newLine: null });
      continue;
    }
    const hunkMatch = HUNK_HEADER_RE.exec(line);
    if (hunkMatch) {
      oldLine = Number(hunkMatch[1]);
      newLine = Number(hunkMatch[2]);
      inHunk = true;
      rows.push({ kind: "hunk", text: line, oldLine: null, newLine: null });
      continue;
    }
    if (line.startsWith("\\ No newline")) {
      rows.push({ kind: "meta", text: line, oldLine: null, newLine: null });
      continue;
    }
    if (line.startsWith("+")) {
      rows.push({
        kind: "add",
        text: line.slice(1),
        oldLine: null,
        newLine: inHunk && newLine !== null ? newLine++ : null,
      });
      continue;
    }
    if (line.startsWith("-")) {
      rows.push({
        kind: "remove",
        text: line.slice(1),
        oldLine: inHunk && oldLine !== null ? oldLine++ : null,
        newLine: null,
      });
      continue;
    }
    rows.push({
      kind: "context",
      text: line.startsWith(" ") ? line.slice(1) : line,
      oldLine: inHunk && oldLine !== null ? oldLine++ : null,
      newLine: inHunk && newLine !== null ? newLine++ : null,
    });
  }
  return rows;
}

export function buildSplitDiffRows(rows: UnifiedDiffRow[]): SplitDiffRow[] {
  const result: SplitDiffRow[] = [];
  let i = 0;
  while (i < rows.length) {
    const row = rows[i];
    if (row.kind === "header" || row.kind === "hunk" || row.kind === "meta") {
      result.push({ kind: row.kind, text: row.text });
      i += 1;
      continue;
    }
    if (row.kind === "context") {
      result.push({
        kind: "pair",
        left: { line: row.oldLine, text: row.text, type: "context" },
        right: { line: row.newLine, text: row.text, type: "context" },
      });
      i += 1;
      continue;
    }
    const removes: UnifiedDiffRow[] = [];
    const adds: UnifiedDiffRow[] = [];
    while (i < rows.length && rows[i].kind === "remove") {
      removes.push(rows[i]);
      i += 1;
    }
    while (i < rows.length && rows[i].kind === "add") {
      adds.push(rows[i]);
      i += 1;
    }
    const maxLen = Math.max(removes.length, adds.length);
    for (let j = 0; j < maxLen; j += 1) {
      const rem = removes[j];
      const add = adds[j];
      result.push({
        kind: "pair",
        left: rem ? { line: rem.oldLine, text: rem.text, type: "remove" } : null,
        right: add ? { line: add.newLine, text: add.text, type: "add" } : null,
      });
    }
  }
  return result;
}

function sanitizePatchFilename(findingId?: string, filePath?: string | null): string {
  const base =
    (findingId || filePath?.split(/[\\/]/).pop() || "fix")
      .replace(/[^a-zA-Z0-9._-]/g, "_")
      .slice(0, 64) || "fix";
  return `shadowlens-${base}.patch`;
}

function VerifiedPatchDiffViewer({
  rawDiff,
  findingId,
  filePath,
  patchVerified,
  copied,
  onCopy,
}: {
  rawDiff: string;
  findingId?: string;
  filePath?: string | null;
  patchVerified: boolean;
  copied: boolean;
  onCopy: () => void;
}) {
  const { t: translate } = useTranslation();
  const [viewMode, setViewMode] = useState<"unified" | "split">("unified");
  const rows = parseUnifiedDiff(rawDiff);
  const splitRows = viewMode === "split" ? buildSplitDiffRows(rows) : [];

  function handleDownload() {
    const content = rawDiff.endsWith("\n") ? rawDiff : `${rawDiff}\n`;
    downloadBlob(
      new Blob([content], { type: "text/x-patch;charset=utf-8" }),
      sanitizePatchFilename(findingId, filePath),
    );
  }

  return (
    <div data-patch-diff-viewer="" className="space-y-1.5 border-t border-border/60 pt-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-foreground">{translate("agent:patchDiffTitle")}</span>
          {patchVerified && (
            <span
              data-patch-diff-verified="true"
              className="inline-flex items-center gap-1 border border-success/45 bg-success/10 px-1.5 py-0.5 text-[11px] font-medium text-success"
            >
              <ShieldCheck className="size-3" />
              {translate("agent:patchStatusVerified")}
            </span>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <div
            role="tablist"
            aria-label={translate("agent:patchDiffViewAria")}
            className="inline-flex items-center border-b border-border/70 text-[11px]"
          >
            {(["unified", "split"] as const).map((mode) => {
              const selected = viewMode === mode;
              return (
                <button
                  key={mode}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  onClick={() => setViewMode(mode)}
                  className={cn(
                    "-mb-px border-b-2 px-2 pb-1 font-mono transition-colors",
                    selected
                      ? "border-primary font-semibold text-foreground"
                      : "border-transparent text-muted-foreground hover:text-foreground",
                  )}
                >
                  {translate(
                    mode === "unified" ? "agent:patchDiffModeUnified" : "agent:patchDiffModeSplit",
                  )}
                </button>
              );
            })}
          </div>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-6 gap-1 border-border/70 bg-transparent px-2 text-[11px]"
            onClick={onCopy}
          >
            {copied ? (
              <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
            ) : (
              <Copy className="size-3" />
            )}
            {copied ? translate("agent:patchDiffCopied") : translate("agent:patchDiffCopy")}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-6 gap-1 border-border/70 bg-transparent px-2 text-[11px]"
            onClick={handleDownload}
          >
            <Download className="size-3" />
            {translate("agent:patchDiffDownload")}
          </Button>
        </div>
      </div>

      {viewMode === "unified" ? (
        <div
          data-patch-diff-mode="unified"
          className="custom-scrollbar max-h-72 overflow-auto border-y border-border/60 bg-surface-sunken/70 font-mono text-[11px] leading-5"
        >
          <table className="w-full border-collapse">
            <tbody>
              {rows.map((row, idx) => {
                if (row.kind === "header" || row.kind === "hunk" || row.kind === "meta") {
                  return (
                    <tr
                      key={idx}
                      className={cn(
                        row.kind === "hunk"
                          ? "bg-primary/10 text-primary"
                          : "bg-muted/40 text-muted-foreground",
                      )}
                    >
                      <td colSpan={3} className="whitespace-pre px-2.5 py-0.5">
                        {row.text}
                      </td>
                    </tr>
                  );
                }
                const marker = row.kind === "add" ? "+" : row.kind === "remove" ? "-" : " ";
                return (
                  <tr
                    key={idx}
                    className={cn(
                      row.kind === "add" &&
                        "bg-[hsl(var(--diff-add-bg))] text-emerald-800 dark:text-emerald-300",
                      row.kind === "remove" &&
                        "bg-[hsl(var(--diff-remove-bg))] text-rose-800 dark:text-rose-300",
                      row.kind === "context" && "text-foreground/85",
                    )}
                  >
                    <td className="w-9 select-none border-r border-border/40 px-1.5 text-right tabular-nums text-muted-foreground/75">
                      {row.oldLine ?? ""}
                    </td>
                    <td className="w-9 select-none border-r border-border/40 px-1.5 text-right tabular-nums text-muted-foreground/75">
                      {row.newLine ?? ""}
                    </td>
                    <td
                      className={cn(
                        "whitespace-pre px-2",
                        row.kind === "add" && "border-l-2 border-[hsl(var(--diff-add))]",
                        row.kind === "remove" && "border-l-2 border-[hsl(var(--diff-remove))]",
                      )}
                    >
                      <span className="mr-1.5 inline-block w-2 select-none opacity-75">
                        {marker}
                      </span>
                      {row.text}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <div
          data-patch-diff-mode="split"
          className="custom-scrollbar max-h-72 overflow-auto border-y border-border/60 bg-surface-sunken/70 font-mono text-[11px] leading-5"
        >
          <table className="w-full min-w-[34rem] table-fixed border-collapse">
            <thead>
              <tr className="border-b border-border/50 text-[10px] text-muted-foreground">
                <th scope="col" className="w-9 px-1.5 py-0.5 text-right font-normal">
                  #
                </th>
                <th scope="col" className="border-r border-border/60 px-2 py-0.5 text-left font-medium">
                  {translate("agent:patchDiffOriginalCol")}
                </th>
                <th scope="col" className="w-9 px-1.5 py-0.5 text-right font-normal">
                  #
                </th>
                <th scope="col" className="px-2 py-0.5 text-left font-medium">
                  {translate("agent:patchDiffPatchedCol")}
                </th>
              </tr>
            </thead>
            <tbody>
              {splitRows.map((row, idx) => {
                if (row.kind !== "pair") {
                  return (
                    <tr
                      key={idx}
                      className={cn(
                        row.kind === "hunk"
                          ? "bg-primary/10 text-primary"
                          : "bg-muted/40 text-muted-foreground",
                      )}
                    >
                      <td colSpan={4} className="whitespace-pre px-2.5 py-0.5">
                        {row.text}
                      </td>
                    </tr>
                  );
                }
                const leftRem = row.left?.type === "remove";
                const rightAdd = row.right?.type === "add";
                return (
                  <tr key={idx}>
                    <td
                      className={cn(
                        "select-none border-r border-border/30 px-1.5 text-right tabular-nums text-muted-foreground/75",
                        leftRem && "bg-[hsl(var(--diff-remove-bg))]",
                      )}
                    >
                      {row.left?.line ?? ""}
                    </td>
                    <td
                      className={cn(
                        "overflow-x-auto whitespace-pre border-r border-border/60 px-2",
                        leftRem
                          ? "border-l-2 border-l-[hsl(var(--diff-remove))] bg-[hsl(var(--diff-remove-bg))] text-rose-800 dark:text-rose-300"
                          : "text-foreground/85",
                      )}
                    >
                      {row.left ? row.left.text : ""}
                    </td>
                    <td
                      className={cn(
                        "select-none border-r border-border/30 px-1.5 text-right tabular-nums text-muted-foreground/75",
                        rightAdd && "bg-[hsl(var(--diff-add-bg))]",
                      )}
                    >
                      {row.right?.line ?? ""}
                    </td>
                    <td
                      className={cn(
                        "overflow-x-auto whitespace-pre px-2",
                        rightAdd
                          ? "border-l-2 border-l-[hsl(var(--diff-add))] bg-[hsl(var(--diff-add-bg))] text-emerald-800 dark:text-emerald-300"
                          : "text-foreground/85",
                      )}
                    >
                      {row.right ? row.right.text : ""}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export type VerificationFindingLike = Partial<
  Pick<
    AgentFinding,
    | "verification_tier"
    | "verification_status"
    | "framework_caveat"
    | "blind_repro"
    | "verification_artifact"
    | "poc_code"
    | "poc_script"
    | "poc_steps"
    | "poc_output"
    | "expected_observation"
  >
>;

export function isLiveBlindVerifiedFinding(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_status">,
): boolean {
  return (
    finding.verification_tier === "tier_a_live_verified" ||
    finding.verification_status === "live_confirmed"
  );
}

export function isUnreproducibleFinding(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_status" | "blind_repro">,
): boolean {
  if (isLiveBlindVerifiedFinding(finding)) return false;
  return (
    finding.verification_tier === "unreproducible" ||
    finding.verification_status === "unreproducible" ||
    finding.blind_repro?.verdict === "unreproducible_likely_fp"
  );
}

export function isReportIncompleteFinding(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_status" | "blind_repro">,
): boolean {
  if (isLiveBlindVerifiedFinding(finding) || isUnreproducibleFinding(finding)) return false;
  return (
    finding.verification_status === "report_incomplete" ||
    finding.blind_repro?.verdict === "report_incomplete"
  );
}

export function hasFrameworkCaveat(
  finding: Pick<
    VerificationFindingLike,
    "verification_tier" | "verification_status" | "framework_caveat" | "verification_artifact" | "blind_repro"
  >,
): boolean {
  if (isLiveBlindVerifiedFinding(finding) || isUnreproducibleFinding(finding)) return false;
  return (
    finding.framework_caveat === true ||
    finding.verification_artifact?.framework_caveat === true ||
    finding.verification_tier === "tier_b_script"
  );
}

export function isStaticVerificationTemplate(
  finding: Pick<VerificationFindingLike, "verification_tier" | "verification_status" | "verification_artifact">,
): boolean {
  if (
    isLiveBlindVerifiedFinding(finding) ||
    finding.verification_tier === "unreproducible"
  ) {
    return false;
  }
  return (
    finding.verification_tier === "tier_c_static" ||
    finding.verification_artifact?.kind === "static_request_template" ||
    finding.verification_artifact?.not_executed === true
  );
}

export function isSandboxExecutedFinding(
  finding: Pick<
    VerificationFindingLike,
    "verification_tier" | "verification_status" | "verification_artifact" | "blind_repro"
  >,
): boolean {
  if (isStaticVerificationTemplate(finding) || isUnreproducibleFinding(finding)) return false;
  return (
    isLiveBlindVerifiedFinding(finding) ||
    finding.verification_artifact?.kind === "sandbox_executed" ||
    finding.verification_tier === "tier_a_poc" ||
    finding.verification_tier === "tier_b_script"
  );
}

const CONFIRMED_PROOF_TIERS = new Set(["tier_a_live_verified", "tier_a_poc"]);

export function resolveConfirmationState(
  finding: Partial<
    Pick<
      AgentFinding,
      | "verification_tier"
      | "verification_status"
      | "critic_verdict"
      | "severity"
      | "finding_metadata"
      | "confirmation_state"
    >
  >,
): "confirmed" | "needs_review" | "rejected_fp" {
  const explicit = finding.finding_metadata?.confirmation_state ?? finding.confirmation_state;
  if (explicit === "rejected_fp" || finding.critic_verdict === "rejected_fp") {
    return "rejected_fp";
  }
  if (explicit === "needs_review") return "needs_review";
  const tier = String(finding.verification_tier ?? "unverified").trim().toLowerCase();
  const vStatus = String(finding.verification_status ?? "").trim().toLowerCase();
  if (
    tier === "unreproducible" ||
    vStatus === "unreproducible" ||
    vStatus === "report_incomplete" ||
    !CONFIRMED_PROOF_TIERS.has(tier)
  ) {
    return "needs_review";
  }
  if (explicit === "confirmed") return "confirmed";
  if (tier === "tier_a_live_verified") return "confirmed";
  return vStatus === "confirmed" || vStatus === "live_confirmed" || !vStatus
    ? "confirmed"
    : "needs_review";
}

export interface ResolvedPatchSummary {
  finding_id: string;
  patch_status: string;
  before_exploit_succeeded: boolean | null;
  after_exploit_blocked: boolean | null;
  tests_passed: boolean | null;
  duration_ms: number | null;
  summary_excerpt: string;
  language: string | null;
  repaired: boolean;
}

export function extractPatchSummary(
  finding: Partial<Pick<AgentFinding, "id" | "finding_metadata">>,
): ResolvedPatchSummary | null {
  const meta =
    finding.finding_metadata && typeof finding.finding_metadata === "object"
      ? (finding.finding_metadata as Record<string, unknown>)
      : null;
  if (!meta) return null;

  const rawPv =
    meta.patch_verification && typeof meta.patch_verification === "object"
      ? (meta.patch_verification as Record<string, unknown>)
      : null;

  const statusRaw = rawPv?.patch_status ?? meta.patch_status;
  const patchStatus = typeof statusRaw === "string" ? statusRaw.trim() : "";
  if (!patchStatus) return null;

  const toBoolOrNull = (val: unknown): boolean | null =>
    typeof val === "boolean" ? val : null;
  const durationRaw = rawPv?.duration_ms ?? meta.patch_duration_ms;
  const durationMs =
    typeof durationRaw === "number" && Number.isFinite(durationRaw) ? durationRaw : null;
  const summaryRaw = rawPv?.summary_excerpt ?? meta.patch_summary ?? meta.summary_excerpt;
  const summaryExcerpt = typeof summaryRaw === "string" ? summaryRaw.trim() : "";
  const langRaw = rawPv?.language ?? meta.patch_language;
  const language = typeof langRaw === "string" && langRaw.trim() ? langRaw.trim() : null;
  const repaired = Boolean(
    rawPv?.repaired === true ||
      rawPv?.patch_repaired === true ||
      meta.patch_repaired === true ||
      meta.repaired === true,
  );
  const fidRaw = rawPv?.finding_id ?? finding.id;

  return {
    finding_id: typeof fidRaw === "string" ? fidRaw : "",
    patch_status: patchStatus,
    before_exploit_succeeded: toBoolOrNull(
      rawPv?.before_exploit_succeeded ?? meta.before_exploit_succeeded,
    ),
    after_exploit_blocked: toBoolOrNull(
      rawPv?.after_exploit_blocked ?? meta.after_exploit_blocked,
    ),
    tests_passed: toBoolOrNull(rawPv?.tests_passed ?? meta.tests_passed),
    duration_ms: durationMs,
    summary_excerpt: summaryExcerpt,
    language,
    repaired,
  };
}

export function patchStatusMeta(
  status: string,
  translate: (key: string) => string,
): { label: string; toneClass: string; dotClass: string } {
  switch (status) {
    case "patch_verified":
      return {
        label: translate("agent:patchStatusVerified"),
        toneClass: "text-success",
        dotClass: "bg-success",
      };
    case "still_vulnerable":
      return {
        label: translate("agent:patchStatusStillVulnerable"),
        toneClass: "text-severity-critical",
        dotClass: "bg-severity-critical",
      };
    case "patch_apply_error":
      return {
        label: translate("agent:patchStatusApplyError"),
        toneClass: "text-severity-critical",
        dotClass: "bg-severity-critical",
      };
    case "tests_failed":
      return {
        label: translate("agent:patchStatusTestsFailed"),
        toneClass: "text-warning",
        dotClass: "bg-warning",
      };
    case "patch_failed":
      return {
        label: translate("agent:patchStatusFailed"),
        toneClass: "text-severity-critical",
        dotClass: "bg-severity-critical",
      };
    default:
      return {
        label: translate("agent:patchStatusSkipped"),
        toneClass: "text-muted-foreground",
        dotClass: "bg-muted-foreground/60",
      };
  }
}

const HTTP_REQUEST_LINE_RE = /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+\s+HTTP\/1\.[01]\b/i;

function extractCurlFromText(text: string): string | null {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trimStart();
    if (!/^curl\b/i.test(trimmed)) continue;
    const collected = [trimmed];
    while (i + 1 < lines.length && lines[i].trimEnd().endsWith("\\")) {
      i += 1;
      collected.push(lines[i]);
    }
    return collected.join("\n").trim();
  }
  return null;
}

function extractHttpRawFromText(text: string): string | null {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (!HTTP_REQUEST_LINE_RE.test(lines[i].trim())) continue;
    const collected: string[] = [lines[i].trimEnd()];
    let sawBlank = false;
    for (let j = i + 1; j < lines.length; j += 1) {
      const line = lines[j];
      const trimmed = line.trim();
      if (trimmed.startsWith("```") || /^curl\b/i.test(trimmed) || /^#\s/.test(trimmed)) break;
      if (trimmed === "") {
        if (sawBlank) break;
        sawBlank = true;
        collected.push("");
        continue;
      }
      if (!sawBlank && !/^[A-Za-z0-9-]+:\s*/.test(line)) break;
      collected.push(line);
    }
    return collected.join("\n").trim();
  }
  return null;
}

export interface ExtractedVerificationTemplates {
  curlCommand: string | null;
  httpRaw: string | null;
  rawScript: string | null;
  steps: string[];
  expectedObservation: string | null;
  sandboxOutput: string | null;
}

export function extractVerificationTemplates(
  finding: VerificationFindingLike,
): ExtractedVerificationTemplates {
  const artifact = finding.verification_artifact ?? null;
  const rawPoc = (finding.poc_code ?? finding.poc_script ?? "").trim();
  const curlCommand =
    artifact?.curl_command?.trim() || (rawPoc ? extractCurlFromText(rawPoc) : null);
  const httpRaw =
    artifact?.http_raw?.trim() || (rawPoc ? extractHttpRawFromText(rawPoc) : null);
  const rawScript = !curlCommand && !httpRaw && rawPoc ? rawPoc : null;
  const steps = (finding.poc_steps ?? [])
    .filter((step): step is string => typeof step === "string" && step.trim().length > 0)
    .map((step) => step.trim());
  const expectedObservation =
    artifact?.expected_observation?.trim() || finding.expected_observation?.trim() || null;
  const isStatic = isStaticVerificationTemplate(finding);
  const sandboxOutput = !isStatic && finding.poc_output?.trim() ? finding.poc_output.trim() : null;

  return {
    curlCommand,
    httpRaw,
    rawScript,
    steps,
    expectedObservation,
    sandboxOutput,
  };
}

function formatImageDigestShort(rawDigest: string): string {
  const trimmed = rawDigest.trim();
  if (!trimmed) return "";
  const atIdx = trimmed.lastIndexOf("@");
  const digestPart = atIdx >= 0 ? trimmed.slice(atIdx + 1) : trimmed;
  const colonIdx = digestPart.indexOf(":");
  if (colonIdx > 0) {
    return `@${digestPart.slice(0, colonIdx)}:${digestPart.slice(colonIdx + 1, colonIdx + 13)}`;
  }
  return `@${digestPart.slice(0, 12)}`;
}

export interface VerificationPacketCardProps {
  finding: AgentFinding;
  taskId?: string;
  legacy?: boolean;
  configuredRoles?: Array<RoleCredentialSlot | string> | null;
  hasRoleCredentials?: boolean;
  onOpenSource?: (loc: SourceLocationTarget) => void;
  onSlicesExpanded?: () => void;
  onFindingUpdated?: (updated: AgentFinding) => void;
}

interface CredEntry {
  id: string;
  key: string;
  value: string;
}

const ROLE_SLOTS: readonly RoleCredentialSlot[] = ["admin", "user_a", "user_b"];

type RoleCredentialInputs = Record<RoleCredentialSlot, { username: string; password: string }>;

function emptyRoleCredentialInputs(): RoleCredentialInputs {
  return {
    admin: { username: "", password: "" },
    user_a: { username: "", password: "" },
    user_b: { username: "", password: "" },
  };
}

function buildRoleCredentialsPayload(
  inputs: RoleCredentialInputs,
): { payload?: RoleCredentialsMap; incompleteRole?: RoleCredentialSlot } {
  const result: RoleCredentialsMap = {};
  for (const role of ROLE_SLOTS) {
    const username = inputs[role].username.trim();
    const password = inputs[role].password;
    if (!username && !password) continue;
    if (!username || !password) return { incompleteRole: role };
    result[role] = { username, password };
  }
  return Object.keys(result).length > 0 ? { payload: result } : {};
}

function normalizeConfiguredRoles(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

function ConfiguredRolesLabel({
  configuredRoles,
  hasRoleCredentials,
}: {
  configuredRoles?: unknown;
  hasRoleCredentials?: boolean;
}) {
  const { t: translate } = useTranslation();
  const roles = normalizeConfiguredRoles(configuredRoles);
  if (roles.length === 0 && !hasRoleCredentials) return null;
  return (
    <p
      data-configured-roles=""
      className="font-mono text-[11px] text-muted-foreground"
    >
      {roles.length > 0
        ? translate("agent:liveVerifyRoleCredsConfigured", { roles: roles.join(", ") })
        : translate("agent:liveVerifyRoleCredsConfiguredHidden")}
    </p>
  );
}

function isValidHttpUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return false;
  try {
    const parsed = new URL(trimmed);
    return (parsed.protocol === "http:" || parsed.protocol === "https:") && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

function extractApiErrorDetail(error: unknown, fallback: string): string {
  if (isAxiosError(error)) {
    const detail = (error.response?.data as { detail?: unknown } | undefined)?.detail;
    if (typeof detail === "string" && detail.trim()) return detail.trim();
  }
  if (error instanceof Error && error.message.trim()) return error.message.trim();
  return fallback;
}

function verdictText(
  verdict: string | undefined,
  translate: (key: string) => string,
): { label: string; toneClass: string; dotClass: string } {
  switch (verdict) {
    case "live_reproduced":
      return {
        label: translate("agent:blindReproVerdictLiveReproduced"),
        toneClass: "text-success",
        dotClass: "bg-success",
      };
    case "unreproducible_likely_fp":
      return {
        label: translate("agent:blindReproVerdictUnreproducible"),
        toneClass: "text-severity-critical",
        dotClass: "bg-severity-critical",
      };
    case "report_incomplete":
      return {
        label: translate("agent:blindReproVerdictReportIncomplete"),
        toneClass: "text-warning",
        dotClass: "bg-warning",
      };
    case "env_error":
      return {
        label: translate("agent:blindReproVerdictEnvError"),
        toneClass: "text-severity-critical",
        dotClass: "bg-severity-critical",
      };
    default:
      return {
        label: translate("agent:blindReproVerdictSkipped"),
        toneClass: "text-muted-foreground",
        dotClass: "bg-muted-foreground/60",
      };
  }
}

function statusTone(statusCode: number | undefined, error: string | null | undefined): string {
  if (error || !statusCode) return "text-severity-critical";
  if (statusCode >= 200 && statusCode < 300) return "text-success";
  if (statusCode >= 300 && statusCode < 400) return "text-primary";
  if (statusCode >= 400 && statusCode < 500) return "text-warning";
  return "text-severity-critical";
}

function formatCompactRecord(rec: Record<string, unknown> | undefined): string {
  if (!rec || typeof rec !== "object") return "";
  const entries = Object.entries(rec).filter(([, v]) => v !== undefined && v !== null && v !== "");
  if (entries.length === 0) return "";
  return entries
    .map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : String(v)}`)
    .join("\n");
}

function formatRequestBody(body: unknown): string {
  if (body === undefined || body === null || body === "") return "";
  return typeof body === "string" ? body : JSON.stringify(body, null, 2);
}

function BlindReproSummaryBlock({ result }: { result: BlindReproResult }) {
  const { t: translate } = useTranslation();
  const verdict = verdictText(result.verdict, translate);
  const attempts =
    typeof result.attempts === "number"
      ? result.attempts
      : typeof result.attempt_count === "number"
        ? result.attempt_count
        : undefined;
  const enriched = Boolean(result.enrichment_used || result.enriched);
  const missingList = [
    ...(Array.isArray(result.missing_info) ? result.missing_info : []),
    ...(Array.isArray(result.missing_preconditions) ? result.missing_preconditions : []),
  ].filter((item): item is string => typeof item === "string" && item.trim().length > 0);
  const dedupedMissing = [...new Set(missingList)];
  const transcript: BlindReproHttpStep[] = Array.isArray(result.http_transcript)
    ? result.http_transcript.filter((s): s is BlindReproHttpStep => Boolean(s && typeof s === "object"))
    : [];
  const evidenceSummary = typeof result.evidence_summary === "string" ? result.evidence_summary.trim() : "";
  const oracleNotes = [result.downgrade_reason, result.root_cause_notes]
    .filter((item): item is string => typeof item === "string" && item.trim().length > 0)
    .join(" · ");
  const errorText = typeof result.error === "string" ? result.error.trim() : "";
  const durationMs =
    typeof result.duration_ms === "number" && Number.isFinite(result.duration_ms)
      ? result.duration_ms
      : undefined;

  return (
    <div data-blind-repro-panel="" className="space-y-2.5 border-t border-border/60 pt-2.5 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="font-semibold text-foreground">
            {translate("agent:blindReproResultHeading")}
          </span>
          <span className={cn("inline-flex items-center gap-1.5 font-medium", verdict.toneClass)}>
            <span aria-hidden="true" className={cn("size-1.5 rounded-full", verdict.dotClass)} />
            {verdict.label}
          </span>
          {result.mode && result.mode !== "disabled" && (
            <span className="font-mono text-[11px] text-muted-foreground">{result.mode}</span>
          )}
          {result.target_origin && (
            <span className="break-all font-mono text-[11px] text-muted-foreground">
              {result.target_origin}
            </span>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
          {attempts !== undefined && attempts > 0 && (
            <span>{translate("agent:blindReproAttemptsMeta", { count: attempts })}</span>
          )}
          {durationMs !== undefined && durationMs >= 0 && (
            <span>{translate("agent:blindReproDurationMeta", { ms: durationMs })}</span>
          )}
          {result.model && <span className="break-all">{result.model}</span>}
        </div>
      </div>

      {enriched && (
        <p
          data-enrichment-retried=""
          className="flex items-start gap-1.5 border-l-2 border-primary/60 bg-primary/5 px-2.5 py-1.5 text-[11px] text-foreground/90"
        >
          <Info className="mt-0.5 size-3.5 shrink-0 text-primary" />
          <span>{translate("agent:blindReproEnrichmentRetriedNote")}</span>
        </p>
      )}

      {evidenceSummary && (
        <div
          className={cn(
            "space-y-1 border-l-2 px-3 py-1.5",
            result.verdict === "live_reproduced"
              ? "border-success/70 bg-success/5"
              : result.verdict === "unreproducible_likely_fp"
                ? "border-severity-critical/60 bg-severity-critical/5"
                : "border-warning/60 bg-warning/5",
          )}
        >
          <h5 className="text-[11px] font-semibold text-muted-foreground">
            {translate("agent:blindReproEvidenceSummaryHeading")}
          </h5>
          <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-xs leading-relaxed text-foreground">
            {evidenceSummary}
          </p>
        </div>
      )}

      {oracleNotes && (
        <p className="break-words [overflow-wrap:anywhere] text-[11px] text-muted-foreground">
          <span className="font-semibold text-foreground/85">
            {translate("agent:blindReproRootCauseHeading")}:{" "}
          </span>
          {oracleNotes}
        </p>
      )}

      <ConfiguredRolesLabel
        configuredRoles={result.configured_roles}
        hasRoleCredentials={result.has_role_credentials}
      />

      {errorText && (
        <p role="alert" className="break-words [overflow-wrap:anywhere] font-mono text-[11px] text-severity-critical">
          {errorText}
        </p>
      )}

      {dedupedMissing.length > 0 && (
        <div data-missing-preconditions="" className="space-y-1 border-l-2 border-warning/70 pl-3">
          <h5 className="text-[11px] font-semibold text-warning">
            {translate("agent:blindReproMissingPreconditionsHeading")}
          </h5>
          <ul className="list-disc space-y-0.5 pl-4 text-xs text-foreground/90">
            {dedupedMissing.map((item, idx) => (
              <li key={idx} className="break-words [overflow-wrap:anywhere]">
                {item}
              </li>
            ))}
          </ul>
        </div>
      )}

      {transcript.length > 0 && (
        <details data-http-transcript="" className="border-t border-border/50 pt-2">
          <summary className="flex w-fit cursor-pointer flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-xs font-medium text-primary hover:underline">
            <span>{translate("agent:blindReproTranscriptSummary", { count: transcript.length })}</span>
            <span className="font-sans text-[11px] font-normal text-muted-foreground">
              · {translate("agent:blindReproTranscriptRedactedHint")}
            </span>
          </summary>

          <ol className="mt-2 divide-y divide-border/50 border-y border-border/60 font-mono text-[11px]">
            {transcript.map((step, idx) => {
              const stepNum = step.step ?? idx + 1;
              const method = (step.request?.method ?? step.method ?? "GET").toUpperCase();
              const path = step.request?.path ?? step.path ?? "/";
              const statusCode = typeof step.status_code === "number" ? step.status_code : undefined;
              const stepDuration =
                typeof step.duration_ms === "number" && Number.isFinite(step.duration_ms)
                  ? step.duration_ms
                  : undefined;
              const reqHeadersText = formatCompactRecord(step.request?.headers);
              const reqBodyText = formatRequestBody(step.request?.body);
              const respHeadersText = formatCompactRecord(step.headers);
              const respBodyText = typeof step.body_preview === "string" ? step.body_preview.trim() : "";
              const hasStepPayload = Boolean(
                reqHeadersText || reqBodyText || respHeadersText || respBodyText || step.error,
              );

              return (
                <li key={`${stepNum}-${idx}`} data-transcript-step={stepNum} className="space-y-1.5 py-2">
                  <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1">
                    <div className="flex min-w-0 flex-1 flex-wrap items-baseline gap-x-2 gap-y-0.5">
                      <span className="shrink-0 text-muted-foreground">
                        {translate("agent:blindReproTranscriptStep", { step: stepNum })}
                      </span>
                      <span className="shrink-0 font-semibold text-foreground">{method}</span>
                      <span className="min-w-0 break-all text-foreground/90">{path}</span>
                    </div>
                    <div className="flex shrink-0 items-baseline gap-3 tabular-nums">
                      <span className={cn("font-semibold", statusTone(statusCode, step.error))}>
                        {statusCode && statusCode > 0 ? `HTTP ${statusCode}` : "ERR"}
                      </span>
                      {stepDuration !== undefined && (
                        <span className="text-muted-foreground">{stepDuration} ms</span>
                      )}
                    </div>
                  </div>

                  {step.error && (
                    <p className="break-words [overflow-wrap:anywhere] text-severity-critical">
                      {translate("agent:blindReproTranscriptError")}: {step.error}
                    </p>
                  )}

                  {hasStepPayload && (reqHeadersText || reqBodyText || respHeadersText || respBodyText) && (
                    <div className="grid gap-2 pt-1 md:grid-cols-2">
                      {(reqHeadersText || reqBodyText) && (
                        <div className="min-w-0 space-y-1 border-l border-border/70 pl-2.5">
                          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                            {translate("agent:blindReproTranscriptRequest")}
                          </div>
                          {reqHeadersText && (
                            <pre className="max-h-28 overflow-auto whitespace-pre-wrap break-all bg-surface-sunken/70 p-2 text-[11px] text-foreground/85">
                              {reqHeadersText}
                            </pre>
                          )}
                          {reqBodyText && (
                            <pre className="max-h-32 overflow-auto whitespace-pre-wrap break-all bg-surface-sunken/70 p-2 text-[11px] text-foreground/90">
                              {reqBodyText}
                            </pre>
                          )}
                        </div>
                      )}
                      {(respHeadersText || respBodyText) && (
                        <div className="min-w-0 space-y-1 border-l border-border/70 pl-2.5">
                          <div className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                            {translate("agent:blindReproTranscriptResponse")}
                          </div>
                          {respHeadersText && (
                            <pre className="max-h-28 overflow-auto whitespace-pre-wrap break-all bg-surface-sunken/70 p-2 text-[11px] text-foreground/85">
                              {respHeadersText}
                            </pre>
                          )}
                          {respBodyText && (
                            <pre className="max-h-36 overflow-auto whitespace-pre-wrap break-all bg-surface-sunken/70 p-2 text-[11px] text-foreground/90">
                              {respBodyText}
                            </pre>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </li>
              );
            })}
          </ol>
        </details>
      )}
    </div>
  );
}

function BlindReproduceDialog({
  open,
  onOpenChange,
  taskId,
  finding,
  configuredRoles,
  hasRoleCredentials,
  onCompleted,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  taskId: string;
  finding: AgentFinding;
  configuredRoles?: Array<RoleCredentialSlot | string> | null;
  hasRoleCredentials?: boolean;
  onCompleted: (updated: AgentFinding) => void;
}) {
  const { t: translate } = useTranslation();
  const [mode, setMode] = useState<"managed_stack" | "external_staging">("managed_stack");
  const [stagingUrl, setStagingUrl] = useState("");
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [allowDepCache, setAllowDepCache] = useState(false);
  const [enableEnrichment, setEnableEnrichment] = useState(true);
  const [credRows, setCredRows] = useState<CredEntry[]>([]);
  const [roleCreds, setRoleCreds] = useState<RoleCredentialInputs>(emptyRoleCredentialInputs);
  const [credSeq, setCredSeq] = useState(0);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");
  const [latestResult, setLatestResult] = useState<{
    tier: string;
    blindRepro: BlindReproResult;
  } | null>(null);

  function handleOpenChange(next: boolean) {
    if (!next) {
      setCredRows([]);
      setRoleCreds(emptyRoleCredentialInputs());
      setError("");
    }
    onOpenChange(next);
  }

  async function handleRun(event: FormEvent) {
    event.preventDefault();
    if (running) return;
    setError("");

    const builtRoles = buildRoleCredentialsPayload(roleCreds);
    if (builtRoles.incompleteRole) {
      setError(
        translate("agent:liveVerifyRoleCredsIncomplete", { role: builtRoles.incompleteRole }),
      );
      return;
    }

    const payload: BlindReproduceRequest = {
      mode,
      enable_enrichment_retry: enableEnrichment,
      ...(builtRoles.payload ? { role_credentials: builtRoles.payload } : {}),
    };

    if (mode === "external_staging") {
      const trimmed = stagingUrl.trim();
      if (!isValidHttpUrl(trimmed)) {
        setError(translate("agent:liveVerifyStagingUrlRequired"));
        return;
      }
      payload.staging_url = trimmed;
      payload.allow_private_staging = allowPrivate;
      const cleanedCreds: Record<string, string> = {};
      for (const row of credRows) {
        const k = row.key.trim();
        if (k) cleanedCreds[k] = row.value;
      }
      if (Object.keys(cleanedCreds).length > 0) {
        payload.staging_credentials = cleanedCreds;
      }
    } else {
      payload.allow_dependency_cache = allowDepCache;
    }

    setRoleCreds(emptyRoleCredentialInputs());
    setRunning(true);
    try {
      const res = await blindReproduceAgentFinding(taskId, finding.id, payload);
      setCredRows([]);
      const mergedFinding: AgentFinding = {
        ...finding,
        ...res.finding,
        verification_tier: (res.finding?.verification_tier ?? res.verification_tier) as AgentFinding["verification_tier"],
        status: res.finding?.status ?? res.status,
        is_verified: res.finding?.is_verified ?? res.is_verified,
        framework_caveat: res.finding?.framework_caveat ?? res.framework_caveat,
        blind_repro: res.finding?.blind_repro ?? res.blind_repro,
      };
      setLatestResult({
        tier: mergedFinding.verification_tier,
        blindRepro: mergedFinding.blind_repro ?? res.blind_repro,
      });
      const vLabel = verdictText(res.verdict, translate).label;
      toast.success(translate("agent:blindReproCompletedToast", { verdict: vLabel }));
      onCompleted(mergedFinding);
    } catch (err) {
      const detail = extractApiErrorDetail(err, translate("agent:blindReproFailed"));
      setError(detail);
      toast.error(detail);
    } finally {
      setRunning(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={handleOpenChange}>
      <DialogContent className="cyber-dialog flex max-h-[88dvh] w-[min(94vw,36rem)] max-w-none flex-col gap-0 overflow-hidden p-0">
        <DialogHeader className="cyber-dialog-header flex-shrink-0 px-5 py-4">
          <DialogTitle className="flex items-center gap-2 font-mono text-sm font-bold text-foreground">
            <Crosshair className="size-4 text-primary" />
            {translate("agent:blindReproDialogTitle")}
          </DialogTitle>
          <DialogDescription className="text-xs text-muted-foreground">
            {translate("agent:blindReproDialogSubtitle")}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleRun} className="flex min-h-0 flex-1 flex-col">
          <div className="min-h-0 flex-1 space-y-4 overflow-y-auto px-5 py-4 text-xs">
            <div className="space-y-1.5">
              <span className="block font-mono text-xs font-medium text-muted-foreground">
                {translate("agent:liveVerifyModeLabel")}
              </span>
              <div
                role="radiogroup"
                aria-label={translate("agent:liveVerifyModeLabel")}
                className="flex flex-wrap gap-4"
              >
                <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
                  <ChoiceIndicator
                    type="radio"
                    name="blind-repro-mode"
                    checked={mode === "managed_stack"}
                    disabled={running}
                    onChange={() => {
                      setMode("managed_stack");
                      setError("");
                    }}
                  />
                  <span>{translate("agent:liveVerifyModeManagedStack")}</span>
                </label>
                <label className="flex cursor-pointer items-center gap-2 text-xs text-foreground">
                  <ChoiceIndicator
                    type="radio"
                    name="blind-repro-mode"
                    checked={mode === "external_staging"}
                    disabled={running}
                    onChange={() => {
                      setMode("external_staging");
                      setError("");
                    }}
                  />
                  <span>{translate("agent:liveVerifyModeExternalStaging")}</span>
                </label>
              </div>
            </div>

            {mode === "managed_stack" ? (
              <div className="space-y-2.5 border-l-2 border-primary/50 pl-3">
                <p className="leading-relaxed text-muted-foreground">
                  {translate("agent:liveVerifyManagedStackNote")}
                </p>
                <label className="flex cursor-pointer items-start gap-2.5 text-xs text-muted-foreground">
                  <ChoiceIndicator
                    type="checkbox"
                    checked={allowDepCache}
                    disabled={running}
                    onChange={(e) => setAllowDepCache(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span className="font-medium text-foreground">
                    {translate("agent:liveVerifyAllowDepCacheLabel")}
                  </span>
                </label>
              </div>
            ) : (
              <div className="space-y-3 border-l-2 border-primary/50 pl-3">
                <div className="space-y-1">
                  <Label
                    htmlFor="blind-repro-staging-url"
                    className="block font-mono text-xs text-muted-foreground"
                  >
                    {translate("agent:liveVerifyStagingUrlLabel")}
                  </Label>
                  <Input
                    id="blind-repro-staging-url"
                    type="url"
                    value={stagingUrl}
                    disabled={running}
                    placeholder={translate("agent:liveVerifyStagingUrlPlaceholder")}
                    onChange={(e) => {
                      setStagingUrl(e.target.value);
                      if (error) setError("");
                    }}
                    className="h-9 cyber-input font-mono text-xs"
                  />
                </div>

                <label className="flex cursor-pointer items-start gap-2.5 text-xs text-muted-foreground">
                  <ChoiceIndicator
                    type="checkbox"
                    checked={allowPrivate}
                    disabled={running}
                    onChange={(e) => setAllowPrivate(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span className="space-y-0.5">
                    <span className="block font-medium text-foreground">
                      {translate("agent:liveVerifyAllowPrivateLabel")}
                    </span>
                    <span className="block leading-relaxed">
                      {translate("agent:liveVerifyAllowPrivateHint")}
                    </span>
                  </span>
                </label>

                <div className="space-y-2 border-t border-border/50 pt-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-xs text-muted-foreground">
                      {translate("agent:liveVerifyCredentialsLabel")}
                    </span>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      disabled={running}
                      onClick={() => {
                        const next = credSeq + 1;
                        setCredSeq(next);
                        setCredRows((prev) => [...prev, { id: `br-cred-${next}`, key: "", value: "" }]);
                      }}
                      className="h-7 gap-1 border-border/70 bg-transparent px-2 text-xs"
                    >
                      <Plus className="size-3" />
                      {translate("agent:liveVerifyAddCredential")}
                    </Button>
                  </div>
                  <p className="text-[11px] leading-relaxed text-muted-foreground">
                    {translate("agent:liveVerifyCredentialsNotice")}
                  </p>
                  {credRows.length > 0 && (
                    <div className="space-y-1.5">
                      {credRows.map((row, idx) => (
                        <div key={row.id} className="flex items-center gap-1.5">
                          <Input
                            type="text"
                            value={row.key}
                            disabled={running}
                            autoComplete="off"
                            aria-label={`${translate("agent:liveVerifyCredentialKeyPlaceholder")} ${idx + 1}`}
                            placeholder={translate("agent:liveVerifyCredentialKeyPlaceholder")}
                            onChange={(e) =>
                              setCredRows((prev) =>
                                prev.map((item) =>
                                  item.id === row.id ? { ...item, key: e.target.value } : item,
                                ),
                              )
                            }
                            className="h-8 flex-1 cyber-input font-mono text-xs"
                          />
                          <Input
                            type="password"
                            value={row.value}
                            disabled={running}
                            autoComplete="new-password"
                            aria-label={`${translate("agent:liveVerifyCredentialValuePlaceholder")} ${idx + 1}`}
                            placeholder={translate("agent:liveVerifyCredentialValuePlaceholder")}
                            onChange={(e) =>
                              setCredRows((prev) =>
                                prev.map((item) =>
                                  item.id === row.id ? { ...item, value: e.target.value } : item,
                                ),
                              )
                            }
                            className="h-8 flex-1 cyber-input font-mono text-xs"
                          />
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            disabled={running}
                            aria-label={translate("agent:liveVerifyRemoveCredential")}
                            onClick={() => setCredRows((prev) => prev.filter((item) => item.id !== row.id))}
                            className="h-8 w-8 shrink-0 p-0 text-muted-foreground hover:text-severity-critical"
                          >
                            <Trash2 className="size-3.5" />
                          </Button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            )}

            <details
              data-role-credentials-section=""
              className="border-t border-border/50 pt-2.5"
            >
              <summary className="flex cursor-pointer items-center justify-between gap-2 font-mono text-xs text-muted-foreground hover:text-foreground">
                <span>{translate("agent:liveVerifyRoleCredsTitle")}</span>
                {(() => {
                  const filledCount = ROLE_SLOTS.filter(
                    (role) => roleCreds[role].username.trim() || roleCreds[role].password,
                  ).length;
                  return filledCount > 0 ? (
                    <span className="font-normal tabular-nums text-muted-foreground">
                      {translate("agent:liveVerifyRoleCredsCount", { count: filledCount })}
                    </span>
                  ) : null;
                })()}
              </summary>
              <div className="mt-2.5 space-y-2">
                <ConfiguredRolesLabel
                  configuredRoles={configuredRoles}
                  hasRoleCredentials={hasRoleCredentials}
                />
                <p className="text-[11px] leading-relaxed text-muted-foreground">
                  {translate("agent:liveVerifyRoleCredsHint")}
                </p>
                <div className="divide-y divide-border/50 border-y border-border/50">
                  {ROLE_SLOTS.map((role) => (
                    <div
                      key={role}
                      className="grid grid-cols-1 items-center gap-2 py-2 sm:grid-cols-[4.5rem_1fr_1fr]"
                    >
                      <span className="font-mono text-xs text-foreground">{role}</span>
                      <Input
                        type="text"
                        value={roleCreds[role].username}
                        disabled={running}
                        autoComplete="off"
                        aria-label={translate("agent:liveVerifyRoleCredsUsernameAria", { role })}
                        placeholder={translate("agent:liveVerifyRoleCredsUsernamePlaceholder")}
                        onChange={(e) => {
                          const value = e.target.value;
                          setRoleCreds((prev) => ({
                            ...prev,
                            [role]: { ...prev[role], username: value },
                          }));
                          if (error) setError("");
                        }}
                        className="h-8 cyber-input font-mono text-xs"
                      />
                      <Input
                        type="password"
                        value={roleCreds[role].password}
                        disabled={running}
                        autoComplete="off"
                        aria-label={translate("agent:liveVerifyRoleCredsPasswordAria", { role })}
                        placeholder={translate("agent:liveVerifyRoleCredsPasswordPlaceholder")}
                        onChange={(e) => {
                          const value = e.target.value;
                          setRoleCreds((prev) => ({
                            ...prev,
                            [role]: { ...prev[role], password: value },
                          }));
                          if (error) setError("");
                        }}
                        className="h-8 cyber-input font-mono text-xs"
                      />
                    </div>
                  ))}
                </div>
              </div>
            </details>

            <label className="flex cursor-pointer items-start gap-2.5 border-t border-border/50 pt-3 text-xs text-muted-foreground">
              <ChoiceIndicator
                type="checkbox"
                checked={enableEnrichment}
                disabled={running}
                onChange={(e) => setEnableEnrichment(e.target.checked)}
                className="mt-0.5"
              />
              <span className="font-medium text-foreground">
                {translate("agent:blindReproEnableEnrichmentLabel")}
              </span>
            </label>

            {error && (
              <div
                role="alert"
                className="border-l-2 border-severity-critical/70 bg-severity-critical/5 px-3 py-2 text-xs text-severity-critical"
              >
                {error}
              </div>
            )}

            {latestResult && (
              <div className="space-y-2">
                <div className="flex items-center justify-between gap-2 font-mono text-[11px] text-muted-foreground">
                  <span>{translate("agent:verification")}</span>
                  <span className="font-semibold text-foreground">
                    {tierLabel(latestResult.tier as AgentFinding["verification_tier"])}
                  </span>
                </div>
                <BlindReproSummaryBlock result={latestResult.blindRepro} />
              </div>
            )}
          </div>

          <DialogFooter className="cyber-dialog-footer items-center bg-muted px-5 py-3">
            <Button
              type="button"
              size="sm"
              variant="ghost"
              disabled={running}
              onClick={() => handleOpenChange(false)}
              className="font-mono text-muted-foreground hover:text-foreground"
            >
              {translate("common:close")}
            </Button>
            <Button
              type="submit"
              size="sm"
              disabled={running}
              className="cyber-btn-primary gap-1.5 font-mono font-bold"
            >
              {running ? (
                <Loader2 className="size-3.5 motion-safe:animate-spin" />
              ) : (
                <Crosshair className="size-3.5" />
              )}
              {running
                ? translate("agent:blindReproRunning")
                : translate("agent:blindReproRunButton")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function VerificationPacketCard({
  finding,
  taskId,
  legacy = false,
  configuredRoles,
  hasRoleCredentials,
  onOpenSource,
  onSlicesExpanded,
  onFindingUpdated,
}: VerificationPacketCardProps) {
  const { t: translate } = useTranslation();
  const [activeTab, setActiveTab] = useState<"curl" | "http_raw">("curl");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [replayOpen, setReplayOpen] = useState(false);
  const [replayAutoPack, setReplayAutoPack] = useState(false);
  const [sweepOpen, setSweepOpen] = useState(false);
  const [blindReproOpen, setBlindReproOpen] = useState(false);
  const [liveOverride, setLiveOverride] = useState<AgentFinding | null>(null);
  const [verifyingPatch, setVerifyingPatch] = useState(false);
  const [patchOutcomeOverride, setPatchOutcomeOverride] = useState<PatchVerificationOutcome | null>(
    null,
  );
  const [patchError, setPatchError] = useState<string | null>(null);

  const effectiveFinding =
    liveOverride && liveOverride.id === finding.id ? liveOverride : finding;

  const confirmationState = resolveConfirmationState(effectiveFinding);
  const patchInfo: ResolvedPatchSummary | null =
    patchOutcomeOverride && patchOutcomeOverride.finding_id === effectiveFinding.id
      ? {
          finding_id: patchOutcomeOverride.finding_id,
          patch_status: patchOutcomeOverride.patch_status,
          before_exploit_succeeded: patchOutcomeOverride.before_exploit_succeeded ?? null,
          after_exploit_blocked: patchOutcomeOverride.after_exploit_blocked ?? null,
          tests_passed: patchOutcomeOverride.tests_passed ?? null,
          duration_ms:
            typeof patchOutcomeOverride.duration_ms === "number" &&
            Number.isFinite(patchOutcomeOverride.duration_ms)
              ? patchOutcomeOverride.duration_ms
              : null,
          summary_excerpt: patchOutcomeOverride.summary_excerpt ?? "",
          language: patchOutcomeOverride.language ?? null,
          repaired: Boolean(
            (patchOutcomeOverride as unknown as Record<string, unknown>).repaired === true ||
              (patchOutcomeOverride as unknown as Record<string, unknown>).patch_repaired === true,
          ),
        }
      : extractPatchSummary(effectiveFinding);

  const isLiveVerified = isLiveBlindVerifiedFinding(effectiveFinding);
  const isUnreproducible = isUnreproducibleFinding(effectiveFinding);
  const isReportIncomplete = isReportIncompleteFinding(effectiveFinding);
  const showFrameworkCaveat = hasFrameworkCaveat(effectiveFinding);
  const isStatic = isStaticVerificationTemplate(effectiveFinding);
  const isSandbox = isSandboxExecutedFinding(effectiveFinding);
  const externalVerification = extractExternalVerification(effectiveFinding);
  const browserLiveProof = extractBrowserLiveProof(effectiveFinding);
  const sanitizerProof = extractSanitizerProof(effectiveFinding);
  const patchDiffRaw =
    typeof effectiveFinding.fix_code === "string" && isUnifiedDiff(effectiveFinding.fix_code)
      ? effectiveFinding.fix_code.trim()
      : null;
  const artifact = effectiveFinding.verification_artifact ?? null;
  const artifactRecord =
    artifact && typeof artifact === "object"
      ? (artifact as unknown as Record<string, unknown>)
      : null;
  const rawSharedProof =
    artifactRecord?.shared_live_proof &&
    typeof artifactRecord.shared_live_proof === "object" &&
    !Array.isArray(artifactRecord.shared_live_proof)
      ? (artifactRecord.shared_live_proof as Record<string, unknown>)
      : null;
  const sharedProofMethod =
    typeof rawSharedProof?.method === "string" && rawSharedProof.method.trim()
      ? rawSharedProof.method.trim().toUpperCase()
      : null;
  const sharedProofUrl =
    typeof rawSharedProof?.url === "string" && rawSharedProof.url.trim()
      ? rawSharedProof.url.trim()
      : null;
  const sharedProofStatus =
    typeof rawSharedProof?.status_code === "number" && Number.isFinite(rawSharedProof.status_code)
      ? rawSharedProof.status_code
      : undefined;
  const sharedProofExcerpt =
    typeof rawSharedProof?.response_excerpt === "string" && rawSharedProof.response_excerpt.trim()
      ? rawSharedProof.response_excerpt.trim()
      : null;
  const burpRequest =
    typeof artifactRecord?.burp_request === "string" && artifactRecord.burp_request.trim()
      ? artifactRecord.burp_request
      : null;
  const burpResponse =
    typeof artifactRecord?.burp_response === "string" && artifactRecord.burp_response.trim()
      ? artifactRecord.burp_response
      : sharedProofExcerpt;
  const hasLiveProofBlock = Boolean(
    isLiveVerified && (rawSharedProof || burpRequest || burpResponse),
  );
  const blindRepro = effectiveFinding.blind_repro ?? null;
  const effectiveConfiguredRoles = normalizeConfiguredRoles(
    configuredRoles ?? blindRepro?.configured_roles,
  );
  const effectiveHasRoleCredentials = Boolean(
    hasRoleCredentials ?? blindRepro?.has_role_credentials ?? effectiveConfiguredRoles.length > 0,
  );
  const showCardConfiguredRoles = Boolean(
    !blindRepro && (effectiveConfiguredRoles.length > 0 || effectiveHasRoleCredentials),
  );
  const provenance = artifact?.sandbox_provenance ?? null;
  const evidenceRefs = Array.isArray(artifact?.evidence_refs)
    ? artifact.evidence_refs.filter((ref): ref is string => typeof ref === "string" && ref.trim().length > 0)
    : [];

  const {
    curlCommand,
    httpRaw,
    rawScript,
    steps,
    expectedObservation,
    sandboxOutput,
  } = extractVerificationTemplates(effectiveFinding);

  const blindReproEvidenceText =
    typeof blindRepro?.evidence_summary === "string" ? blindRepro.evidence_summary.trim() : "";
  const visibleSandboxOutput =
    sandboxOutput && sandboxOutput !== blindReproEvidenceText ? sandboxOutput : null;

  const effectiveTaskId = legacy ? undefined : (taskId ?? effectiveFinding.task_id) || undefined;
  const canRunInteractiveActions = Boolean(effectiveTaskId && effectiveFinding.id);

  const hasContent = Boolean(
    curlCommand ||
      httpRaw ||
      rawScript ||
      steps.length > 0 ||
      expectedObservation ||
      visibleSandboxOutput ||
      artifact ||
      hasLiveProofBlock ||
      blindRepro ||
      patchInfo ||
      externalVerification ||
      browserLiveProof ||
      sanitizerProof ||
      patchDiffRaw ||
      showCardConfiguredRoles ||
      (!legacy && confirmationState !== "rejected_fp") ||
      isLiveVerified ||
      isUnreproducible ||
      isReportIncomplete ||
      showFrameworkCaveat,
  );
  if (!hasContent && !canRunInteractiveActions) return null;

  const hasBothHttpFormats = Boolean(curlCommand && httpRaw);
  const resolvedTab: "curl" | "http_raw" =
    hasBothHttpFormats ? activeTab : curlCommand ? "curl" : "http_raw";
  const activeTemplateCode = resolvedTab === "curl" ? curlCommand : httpRaw;

  const provenanceMeta: Array<{ label: string; value: string }> = [];
  if (isSandbox && provenance) {
    if (provenance.image) {
      const digestShort = provenance.image_digest ? formatImageDigestShort(provenance.image_digest) : "";
      provenanceMeta.push({
        label: translate("agent:verificationProvenanceImage"),
        value: `${provenance.image}${digestShort}`,
      });
    }
    if (typeof provenance.exit_code === "number") {
      provenanceMeta.push({
        label: translate("agent:verificationProvenanceExitCode"),
        value: String(provenance.exit_code),
      });
    }
    if (provenance.network_mode) {
      provenanceMeta.push({
        label: translate("agent:verificationProvenanceNetwork"),
        value: provenance.network_mode,
      });
    }
    if (Array.isArray(provenance.commands_run) && provenance.commands_run.length > 0) {
      provenanceMeta.push({
        label: translate("agent:verificationProvenanceCommands"),
        value: provenance.commands_run.join(" ; "),
      });
    }
  }

  async function handleCopy(key: string, value: string, successKey: string) {
    try {
      await copyToClipboard(value);
      setCopiedKey(key);
      toast.success(translate(successKey));
      setTimeout(() => setCopiedKey((current) => (current === key ? null : current)), 1600);
    } catch {
      toast.error(translate("agent:copyFailed"));
    }
  }

  const formattedSteps = steps.map((step, idx) => `${idx + 1}. ${step}`).join("\n");

  async function handleVerifyPatch() {
    if (!effectiveTaskId || verifyingPatch) return;
    setVerifyingPatch(true);
    setPatchError(null);
    try {
      const outcome = await verifyFindingPatch(effectiveTaskId, effectiveFinding.id);
      setPatchOutcomeOverride(outcome);
      const merged: AgentFinding = {
        ...effectiveFinding,
        finding_metadata: {
          ...(effectiveFinding.finding_metadata ?? {}),
          patch_verification: outcome,
        },
      };
      setLiveOverride(merged);
      const meta = patchStatusMeta(outcome.patch_status, translate);
      toast.success(translate("agent:verifyPatchCompletedToast", { status: meta.label }));
      onFindingUpdated?.(merged);
    } catch (err) {
      const detail = extractApiErrorDetail(err, translate("agent:verifyPatchFailed"));
      setPatchError(detail);
      toast.error(detail);
    } finally {
      setVerifyingPatch(false);
    }
  }

  const hasHeaderStrip = Boolean(
    (!legacy && confirmationState !== "rejected_fp") ||
      isLiveVerified ||
      isUnreproducible ||
      isReportIncomplete ||
      isStatic ||
      isSandbox ||
      externalVerification ||
      browserLiveProof ||
      sanitizerProof ||
      provenanceMeta.length > 0 ||
      curlCommand ||
      httpRaw ||
      rawScript ||
      steps.length > 0,
  );

  return (
    <div className="space-y-3 border-y border-border/70 py-3">
      {/* Crisp hairline provenance header strip */}
      {hasHeaderStrip && (
        <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1 text-xs">
          {!legacy && confirmationState !== "rejected_fp" && (
            <span
              data-confirmation-state={confirmationState}
              className={cn(
                "inline-flex items-center gap-1.5 font-medium",
                confirmationState === "confirmed" ? "text-success" : "text-warning",
              )}
            >
              <span
                aria-hidden="true"
                className={cn(
                  "size-1.5 rounded-full",
                  confirmationState === "confirmed" ? "bg-success" : "bg-warning",
                )}
              />
              {confirmationState === "confirmed"
                ? translate("agent:confirmationStateConfirmed")
                : translate("agent:confirmationStateNeedsReview")}
            </span>
          )}
          {isLiveVerified ? (
            <span
              data-verification-status="tier_a_live_verified"
              className="inline-flex items-center gap-1.5 border border-success/45 bg-success/10 px-2 py-0.5 font-medium text-success"
            >
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-success" />
              {translate("agent:verificationProvenanceLiveBlind")}
            </span>
          ) : isUnreproducible ? (
            <span
              data-verification-status="unreproducible"
              className="inline-flex items-center gap-1.5 border border-severity-critical/45 bg-severity-critical/5 px-2 py-0.5 font-medium text-severity-critical"
            >
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-severity-critical" />
              {translate("agent:verificationProvenanceUnreproducible")}
            </span>
          ) : isStatic ? (
            <span className="inline-flex items-center gap-1.5 border border-amber-500/40 bg-amber-500/5 px-2 py-0.5 font-medium text-amber-800 dark:text-amber-200">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-amber-500" />
              {translate("agent:verificationProvenanceStatic")}
            </span>
          ) : isSandbox ? (
            <span className="inline-flex items-center gap-1.5 border border-emerald-500/40 bg-emerald-500/5 px-2 py-0.5 font-medium text-emerald-700 dark:text-emerald-300">
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
              {translate("agent:verificationProvenanceSandbox")}
            </span>
          ) : null}

          {isReportIncomplete && (
            <span
              data-verification-status="report_incomplete"
              className="inline-flex items-center gap-1.5 border border-warning/45 bg-warning/10 px-2 py-0.5 font-medium text-warning"
            >
              <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-warning" />
              {translate("agent:verificationProvenanceReportIncomplete")}
            </span>
          )}

          {externalVerification && (
            <span
              data-external-verification-source={externalVerification.source}
              className="inline-flex items-center gap-1.5 border border-primary/40 bg-primary/5 px-2 py-0.5 font-medium text-primary"
            >
              <ExternalLink aria-hidden="true" className="size-3" />
              <span>
                {externalVerification.isNornelle
                  ? translate("agent:nornelleVerifyPackLabel")
                  : translate("agent:externalVerifyPackLabel", {
                      source: externalVerification.source,
                    })}
              </span>
              {externalVerification.verifypackId && (
                <code className="font-mono text-[11px] text-foreground/85">
                  {externalVerification.verifypackId}
                </code>
              )}
            </span>
          )}

          {browserLiveProof && (
            <span
              data-browser-live-proof={browserLiveProof.mode ?? "browser"}
              className={cn(
                "inline-flex items-center gap-1.5 border px-2 py-0.5 font-medium",
                browserLiveProof.confirmed
                  ? "border-success/45 bg-success/10 text-success"
                  : "border-warning/45 bg-warning/10 text-warning",
              )}
            >
              <Globe aria-hidden="true" className="size-3" />
              <span>{translate("agent:browserLiveProofLabel")}</span>
              {browserLiveProof.mode && (
                <code className="font-mono text-[11px] opacity-90">{browserLiveProof.mode}</code>
              )}
            </span>
          )}

          {sanitizerProof && (
            <span
              data-sanitizer-proof={sanitizerProof.verdict}
              className={cn(
                "inline-flex items-center gap-1.5 border px-2 py-0.5 font-medium",
                sanitizerProof.verdict === "bypassable"
                  ? "border-rose-500/45 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                  : "border-emerald-500/45 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
              )}
            >
              {sanitizerProof.verdict === "bypassable" ? (
                <ShieldAlert aria-hidden="true" className="size-3" />
              ) : (
                <ShieldCheck aria-hidden="true" className="size-3" />
              )}
              <span>
                {sanitizerProof.verdict === "bypassable"
                  ? translate("agent:sanitizerBypassProvenLabel")
                  : translate("agent:sanitizerSoundLabel")}
              </span>
            </span>
          )}

          {provenanceMeta.length > 0 && (
            <dl className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
              {provenanceMeta.map((item) => (
                <div key={item.label} className="inline-flex items-baseline gap-1">
                  <dt className="text-muted-foreground/80">{item.label}:</dt>
                  <dd className="break-all text-foreground/90">{item.value}</dd>
                </div>
              ))}
            </dl>
          )}
        </div>

        {/* One-click copy action toolbar */}
        <div className="flex flex-wrap items-center gap-1.5">
          {curlCommand && !hasLiveProofBlock && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs"
              onClick={() => void handleCopy("curl", curlCommand, "agent:copiedCurl")}
            >
              {copiedKey === "curl" ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              {translate("agent:copyCurl")}
            </Button>
          )}
          {httpRaw && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs"
              onClick={() => void handleCopy("http_raw", httpRaw, "agent:copiedBurpHttp")}
            >
              {copiedKey === "http_raw" ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              {translate("agent:copyBurpHttp")}
            </Button>
          )}
          {rawScript && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs"
              onClick={() => void handleCopy("script", rawScript, "agent:copiedScript")}
            >
              {copiedKey === "script" ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              {translate("agent:copyScript")}
            </Button>
          )}
          {steps.length > 0 && (
            <Button
              type="button"
              size="sm"
              variant="outline"
              className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs"
              onClick={() => void handleCopy("steps", formattedSteps, "agent:copiedSteps")}
            >
              {copiedKey === "steps" ? (
                <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="size-3" />
              )}
              {translate("agent:copySteps")}
            </Button>
          )}
        </div>
        </div>
      )}

      {/* tier_a_live_verified HTTP proof block with one-click curl copy & collapsible Burp Repeater */}
      {externalVerification && (
        <div
          data-external-verification-detail=""
          className="space-y-1 border-l-2 border-primary/60 bg-primary/5 px-3 py-2 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
              <span className="font-semibold text-primary">
                {externalVerification.isNornelle
                  ? translate("agent:nornelleVerifyPackLabel")
                  : translate("agent:externalVerifyPackLabel", {
                      source: externalVerification.source,
                    })}
              </span>
              {externalVerification.verifypackId && (
                <code className="font-mono text-[11px] text-foreground">
                  {externalVerification.verifypackId}
                </code>
              )}
              {externalVerification.verdict && (
                <span className="font-mono text-[11px] text-muted-foreground">
                  {translate("agent:externalVerificationVerdict")}: {externalVerification.verdict}
                </span>
              )}
            </div>
            <Link
              to="/settings?tab=nornelle"
              className="inline-flex items-center gap-1 font-mono text-[11px] font-medium text-primary underline-offset-2 hover:underline"
            >
              {translate("agent:nornelleSettingsLink")}
              <ExternalLink aria-hidden="true" className="size-3" />
            </Link>
          </div>
          {externalVerification.summary && (
            <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-xs leading-relaxed text-foreground/90">
              {externalVerification.summary}
            </p>
          )}
        </div>
      )}

      {browserLiveProof && (
        <div
          data-browser-live-proof-detail=""
          className={cn(
            "space-y-1 border-l-2 px-3 py-2 text-xs",
            browserLiveProof.confirmed
              ? "border-success/70 bg-success/5"
              : "border-warning/70 bg-warning/5",
          )}
        >
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
            <span
              className={cn(
                "font-semibold",
                browserLiveProof.confirmed ? "text-success" : "text-warning",
              )}
            >
              {translate("agent:browserLiveProofLabel")}
            </span>
            {browserLiveProof.mode && (
              <code className="font-mono text-[11px] text-foreground">
                {browserLiveProof.mode}
              </code>
            )}
            <span className="font-mono text-[11px] text-muted-foreground">
              {browserLiveProof.confirmed
                ? translate("agent:browserLiveProofConfirmed")
                : translate("agent:browserLiveProofUnconfirmed")}
            </span>
            {browserLiveProof.durationMs !== null && (
              <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                {Math.round(browserLiveProof.durationMs)} ms
              </span>
            )}
          </div>
          {browserLiveProof.evidenceSummary && (
            <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-xs leading-relaxed text-foreground/90">
              {browserLiveProof.evidenceSummary}
            </p>
          )}
          {browserLiveProof.probeDetails.length > 0 && (
            <dl className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[11px]">
              {browserLiveProof.probeDetails.map((item) => (
                <div key={item.kind} className="inline-flex min-w-0 items-baseline gap-1.5">
                  <dt className="text-muted-foreground">
                    {translate(
                      item.kind === "canary"
                        ? "agent:browserLiveProofCanary"
                        : item.kind === "dialog"
                          ? "agent:browserLiveProofDialog"
                          : "agent:browserLiveProofDomMatch",
                    )}
                    :
                  </dt>
                  <dd className="break-all text-foreground">{item.value}</dd>
                </div>
              ))}
            </dl>
          )}
        </div>
      )}

      {sanitizerProof && (
        <div
          data-sanitizer-proof-detail={sanitizerProof.verdict}
          className={cn(
            "space-y-1.5 border-l-2 px-3 py-2 text-xs",
            sanitizerProof.verdict === "bypassable"
              ? "border-rose-500/70 bg-rose-500/5"
              : "border-emerald-500/70 bg-emerald-500/5",
          )}
        >
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
            <span
              className={cn(
                "font-semibold",
                sanitizerProof.verdict === "bypassable"
                  ? "text-rose-700 dark:text-rose-300"
                  : "text-emerald-700 dark:text-emerald-300",
              )}
            >
              {sanitizerProof.verdict === "bypassable"
                ? translate("agent:sanitizerBypassProvenLabel")
                : translate("agent:sanitizerSoundLabel")}
            </span>
            {sanitizerProof.functionName && (
              <code className="font-mono text-[11px] text-foreground">
                {sanitizerProof.functionName}
              </code>
            )}
            {sanitizerProof.sinkKind && (
              <span className="font-mono text-[11px] text-muted-foreground">
                {sanitizerProof.sinkKind}
              </span>
            )}
            {sanitizerProof.testedPayloadsCount !== null && (
              <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                {translate("agent:sanitizerTestedPayloads", {
                  count: sanitizerProof.testedPayloadsCount,
                })}
              </span>
            )}
          </div>
          {sanitizerProof.reasoning && (
            <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere] text-xs leading-relaxed text-foreground/90">
              {sanitizerProof.reasoning}
            </p>
          )}
          {sanitizerProof.verdict === "bypassable" &&
            sanitizerProof.survivingPayloads.length > 0 && (
              <div className="space-y-1">
                <p className="text-[11px] font-medium text-amber-800 dark:text-amber-200">
                  {translate("agent:sanitizerSurvivingPayloads", {
                    count: sanitizerProof.survivingPayloads.length,
                  })}
                </p>
                <ul className="space-y-1">
                  {sanitizerProof.survivingPayloads.map((entry, idx) => (
                    <li
                      key={idx}
                      className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5 text-[11px]"
                    >
                      <code className="break-all rounded bg-surface-sunken/80 px-1.5 py-0.5 font-mono text-rose-700 dark:text-rose-300">
                        {entry.payload}
                      </code>
                      {entry.reason && (
                        <span className="break-words text-muted-foreground">{entry.reason}</span>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}
        </div>
      )}

      {hasLiveProofBlock && (
        <div
          data-live-http-proof=""
          className="space-y-2 border-l-2 border-success/70 bg-success/5 px-3 py-2.5 text-xs"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex min-w-0 flex-wrap items-center gap-x-2.5 gap-y-1">
              <span className="font-semibold text-success">
                {translate("agent:liveHttpProofHeading")}
              </span>
              {sharedProofMethod && (
                <span className="font-mono text-[11px] font-semibold text-foreground">
                  {sharedProofMethod}
                </span>
              )}
              {sharedProofUrl && (
                <span className="min-w-0 break-all font-mono text-[11px] text-foreground/90">
                  {sharedProofUrl}
                </span>
              )}
              {sharedProofStatus !== undefined && (
                <span
                  data-live-proof-status={sharedProofStatus}
                  className={cn(
                    "font-mono text-[11px] font-semibold tabular-nums",
                    statusTone(sharedProofStatus, null),
                  )}
                >
                  HTTP {sharedProofStatus}
                </span>
              )}
            </div>
            {curlCommand && (
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-7 gap-1.5 border-success/40 bg-background/60 px-2 text-xs hover:border-success/70"
                onClick={() => void handleCopy("curl", curlCommand, "agent:copiedCurl")}
              >
                {copiedKey === "curl" ? (
                  <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
                ) : (
                  <Copy className="size-3" />
                )}
                {translate("agent:copyCurl")}
              </Button>
            )}
          </div>

          {(burpRequest || burpResponse) && (
            <details data-burp-repeater="" className="border-t border-success/25 pt-2">
              <summary className="w-fit cursor-pointer font-mono text-xs font-medium text-primary hover:underline">
                {translate("agent:burpRepeaterToggle")}
              </summary>
              <div className="mt-2 grid gap-2.5 md:grid-cols-2">
                {burpRequest && (
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                        {translate("agent:burpRepeaterRequestLabel")}
                      </span>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        className="h-6 gap-1 px-1.5 text-[11px]"
                        onClick={() =>
                          void handleCopy("burp_request", burpRequest, "agent:copiedBurpRequest")
                        }
                      >
                        {copiedKey === "burp_request" ? (
                          <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <Copy className="size-3" />
                        )}
                        {translate("agent:burpRepeaterCopyRequest")}
                      </Button>
                    </div>
                    <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded border border-border/70 bg-card p-2 font-mono text-[11px] text-foreground">
                      {burpRequest}
                    </pre>
                  </div>
                )}
                {burpResponse && (
                  <div className="min-w-0 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                        {translate("agent:burpRepeaterResponseLabel")}
                      </span>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        className="h-6 gap-1 px-1.5 text-[11px]"
                        onClick={() =>
                          void handleCopy("burp_response", burpResponse, "agent:copiedBurpResponse")
                        }
                      >
                        {copiedKey === "burp_response" ? (
                          <Check className="size-3 text-emerald-600 dark:text-emerald-400" />
                        ) : (
                          <Copy className="size-3" />
                        )}
                        {translate("agent:burpRepeaterCopyResponse")}
                      </Button>
                    </div>
                    <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-all rounded border border-border/70 bg-card p-2 font-mono text-[11px] text-foreground">
                      {burpResponse}
                    </pre>
                  </div>
                )}
              </div>
            </details>
          )}
        </div>
      )}

      {/* Request template block with curl / Burp HTTP tab switcher */}
      {activeTemplateCode && !(hasLiveProofBlock && resolvedTab === "curl" && !httpRaw) && (
        <div className="space-y-1.5">
          {hasBothHttpFormats ? (
            <div
              role="tablist"
              aria-label={translate("agent:verificationScriptPoc")}
              className="flex items-center gap-4 border-b border-border/60 text-xs"
            >
              {(["curl", "http_raw"] as const).map((tabKey) => {
                const selected = resolvedTab === tabKey;
                return (
                  <button
                    key={tabKey}
                    type="button"
                    role="tab"
                    aria-selected={selected}
                    onClick={() => setActiveTab(tabKey)}
                    className={cn(
                      "-mb-px border-b-2 pb-1.5 font-mono text-xs transition-colors",
                      selected
                        ? "border-primary font-semibold text-foreground"
                        : "border-transparent text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {translate(
                      tabKey === "curl" ? "agent:verificationTabCurl" : "agent:verificationTabBurp",
                    )}
                  </button>
                );
              })}
            </div>
          ) : (
            <h4 className="font-mono text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              {translate(
                resolvedTab === "curl" ? "agent:verificationTabCurl" : "agent:verificationTabBurp",
              )}
            </h4>
          )}
          <EvidenceCode code={activeTemplateCode} />
        </div>
      )}

      {/* Non-HTTP executable or code-level PoC script */}
      {rawScript && (
        <div className="space-y-1.5">
          <h4 className="flex items-center gap-1.5 text-xs font-semibold text-muted-foreground">
            <Terminal className="size-3.5" />
            {translate("agent:verificationScriptPoc")}
          </h4>
          <EvidenceCode code={rawScript} />
        </div>
      )}

      {/* Reproduction / verification steps */}
      {steps.length > 0 && (
        <div className="space-y-1">
          <h4 className="text-xs font-semibold text-muted-foreground">
            {translate("agent:verificationSteps")}
          </h4>
          <ol className="list-decimal space-y-1 pl-5 text-sm">
            {steps.map((step, idx) => (
              <li key={idx} className="whitespace-pre-wrap">
                {step}
              </li>
            ))}
          </ol>
        </div>
      )}

      {/* Expected observation — explicitly distinguished from dynamic execution output */}
      {expectedObservation && (
        <div className="space-y-1 border-l-2 border-amber-500/60 bg-amber-500/5 px-3 py-2">
          <h4 className="text-xs font-semibold text-amber-800 dark:text-amber-200">
            {translate("agent:expectedObservationHeading")}
          </h4>
          <p className="whitespace-pre-wrap text-xs leading-relaxed text-foreground/90">
            {expectedObservation}
          </p>
        </div>
      )}

      {/* Honest framework caveat notice strip on isolated tier_b_script findings */}
      {showFrameworkCaveat && (
        <div
          data-framework-caveat=""
          role="note"
          className="flex items-start gap-2 border-l-2 border-warning/70 bg-warning/5 px-3 py-2 text-xs text-foreground/90"
        >
          <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-warning" />
          <div className="space-y-0.5 leading-relaxed">
            <p>{translate("agent:verificationFrameworkCaveatNotice")}</p>
            {artifact?.framework_caveat_reason && (
              <p className="text-[11px] text-muted-foreground">
                {artifact.framework_caveat_reason}
              </p>
            )}
          </div>
        </div>
      )}

      {/* Real sandbox execution output — ONLY when dynamically executed and non-empty */}
      {visibleSandboxOutput && (
        <div className="space-y-1.5 border-l-2 border-emerald-500/60 pl-3">
          <h4 className="text-xs font-semibold text-emerald-700 dark:text-emerald-300">
            {translate("agent:sandboxExecutedOutputHeading")}
          </h4>
          <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-md border border-border bg-card p-3 font-mono text-xs text-foreground">
            {visibleSandboxOutput}
          </pre>
        </div>
      )}

      {/* Live blind reproduction summary & collapsible sanitized HTTP transcript */}
      {blindRepro && <BlindReproSummaryBlock result={blindRepro} />}
      {showCardConfiguredRoles && (
        <ConfiguredRolesLabel
          configuredRoles={effectiveConfiguredRoles}
          hasRoleCredentials={effectiveHasRoleCredentials}
        />
      )}

      {/* v14/v28 Automated Sandbox Red+Blue Patch Verification strip */}
      {patchInfo && (() => {
        const meta = patchStatusMeta(patchInfo.patch_status, translate);
        const boolText = (val: boolean | null | undefined) =>
          val == null
            ? "—"
            : val
              ? translate("agent:patchYes")
              : translate("agent:patchNo");
        return (
          <div
            data-patch-status={patchInfo.patch_status}
            className="space-y-1 border-t border-border/60 pt-2.5 text-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span
                  data-patch-badge={patchInfo.patch_status}
                  className={cn("inline-flex items-center gap-1.5 font-medium", meta.toneClass)}
                >
                  <span aria-hidden="true" className={cn("size-1.5 rounded-full", meta.dotClass)} />
                  {meta.label}
                </span>
                {patchInfo.repaired && (
                  <span
                    data-patch-repaired="true"
                    className="inline-flex items-center gap-1 border border-primary/40 bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-medium text-primary"
                  >
                    {translate("agent:patchAutoRepaired")}
                  </span>
                )}
              </div>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] tabular-nums text-muted-foreground">
                <span>
                  {translate("agent:patchBeforeExploit")}: {boolText(patchInfo.before_exploit_succeeded)}
                </span>
                <span>
                  {translate("agent:patchAfterBlocked")}: {boolText(patchInfo.after_exploit_blocked)}
                </span>
                <span>
                  {translate("agent:patchTestsPassed")}: {boolText(patchInfo.tests_passed)}
                </span>
                {patchInfo.language && <span>{patchInfo.language}</span>}
                {patchInfo.duration_ms !== null && <span>{patchInfo.duration_ms} ms</span>}
              </div>
            </div>
            {patchInfo.summary_excerpt && (
              <p className="break-words text-[11px] text-muted-foreground">
                {patchInfo.summary_excerpt}
              </p>
            )}
          </div>
        );
      })()}

      {patchDiffRaw && (
        <VerifiedPatchDiffViewer
          rawDiff={patchDiffRaw}
          findingId={effectiveFinding.id}
          filePath={effectiveFinding.file_path}
          patchVerified={patchInfo?.patch_status === "patch_verified"}
          copied={copiedKey === "patch_diff"}
          onCopy={() => void handleCopy("patch_diff", patchDiffRaw, "agent:patchDiffCopied")}
        />
      )}

      {patchError && (
        <p role="alert" className="text-[11px] text-severity-critical">
          {patchError}
        </p>
      )}

      {/* Grounded evidence references (compact single line) */}
      {evidenceRefs.length > 0 && (
        <p className="font-mono text-[11px] text-muted-foreground">
          <span className="mr-1.5 font-sans text-muted-foreground/80">
            {translate("agent:verificationEvidenceRefs")}:
          </span>
          <span className="break-all">{evidenceRefs.join(" · ")}</span>
        </p>
      )}

      {/* Static template Dual-Proof safety notice */}
      {isStatic && (
        <p className="flex items-start gap-1.5 text-[11px] text-muted-foreground">
          <Info className="mt-0.5 size-3.5 shrink-0 text-amber-600 dark:text-amber-400" />
          <span>{translate("agent:verificationStaticDualProofNote")}</span>
        </p>
      )}

      {/* Interactive Workbench hairline action bar */}
      {canRunInteractiveActions && effectiveTaskId && (
        <div className={cn("flex flex-wrap items-center gap-1.5", hasContent && "border-t border-border/60 pt-2.5")}>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
            onClick={() => setBlindReproOpen(true)}
          >
            <Crosshair className="size-3" />
            {translate("agent:verificationActionBlindReproduce")}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
            onClick={() => {
              setReplayAutoPack(false);
              setReplayOpen(true);
            }}
          >
            <Play className="size-3" />
            {translate("agent:verificationActionReplayWorkshop", { defaultValue: "重放验证工坊" })}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
            onClick={() => setSweepOpen(true)}
          >
            <Radar className="size-3" />
            {translate("agent:verificationActionVariantSweep", { defaultValue: "全仓变体狩猎" })}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
            onClick={() => {
              setReplayAutoPack(true);
              setReplayOpen(true);
            }}
          >
            <PackageCheck className="size-3" />
            {translate("agent:verificationActionRegressionPack", { defaultValue: "生成回归补丁包" })}
          </Button>
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={verifyingPatch}
            className="h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs text-foreground hover:border-primary/60 hover:text-primary"
            onClick={() => void handleVerifyPatch()}
          >
            {verifyingPatch ? (
              <Loader2 className="size-3 motion-safe:animate-spin" />
            ) : (
              <ShieldCheck className="size-3" />
            )}
            {verifyingPatch
              ? translate("agent:verifyPatchRunning")
              : translate("agent:verifyPatchInSandboxBtn")}
          </Button>
        </div>
      )}

      {blindReproOpen && effectiveTaskId && (
        <BlindReproduceDialog
          open={blindReproOpen}
          onOpenChange={setBlindReproOpen}
          taskId={effectiveTaskId}
          finding={effectiveFinding}
          configuredRoles={effectiveConfiguredRoles}
          hasRoleCredentials={effectiveHasRoleCredentials}
          onCompleted={(updated) => {
            setLiveOverride(updated);
            onFindingUpdated?.(updated);
            onSlicesExpanded?.();
          }}
        />
      )}

      {replayOpen && effectiveTaskId && (
        <PocReplayWorkshop
          open={replayOpen}
          onOpenChange={(next) => {
            setReplayOpen(next);
            if (!next) setReplayAutoPack(false);
          }}
          taskId={effectiveTaskId}
          finding={effectiveFinding}
          initialTab={isStatic && (curlCommand || httpRaw) ? "http_target" : "sandbox"}
          autoGenerateRegressionPack={replayAutoPack}
        />
      )}

      {sweepOpen && effectiveTaskId && (
        <VariantSweepDialog
          open={sweepOpen}
          onOpenChange={setSweepOpen}
          taskId={effectiveTaskId}
          finding={effectiveFinding}
          onOpenSource={onOpenSource}
          onSlicesExpanded={onSlicesExpanded}
        />
      )}
    </div>
  );
}
