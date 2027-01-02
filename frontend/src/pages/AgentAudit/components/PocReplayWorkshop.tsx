import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Loader2, PackageCheck, Terminal } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import type { AgentFinding } from "@/shared/api/agentTasks";
import {
  generateRegressionPack,
  replayFindingPoc,
  type PocReplayMode,
  type PocReplayResponse,
  type RegressionPackResponse,
} from "@/shared/api/interactiveWorkbench";
import { copyToClipboard } from "@/shared/utils/utils";
import { formatTitle } from "../utils";
import { locationLabel } from "../workbench";
import {
  extractVerificationTemplates,
  isStaticVerificationTemplate,
} from "./verification-packet/proofExtractors";
import { FuzzProofPanel } from "./poc-replay/FuzzProofPanel";
import {
  extractApiError,
  inferScriptLanguage,
  parseCurlTemplate,
  parseHeadersInput,
  parseHttpRawTemplate,
  type HttpMethod,
  type ParsedHttpTemplate,
  type ScriptLanguage,
  type WorkshopTab,
} from "./poc-replay/helpers";
import { OastProofPanel } from "./poc-replay/OastProofPanel";
import {
  extractFuzzPreview,
  extractOastPreview,
  extractTopologyPreview,
} from "./poc-replay/proofExtractors";
import {
  RegressionPackSection,
  type RegressionPackTab,
} from "./poc-replay/RegressionPackSection";
import { HttpReplayPanel, SandboxReplayPanel } from "./poc-replay/ReplayInputPanels";
import { ReplayResultSection } from "./poc-replay/ReplayResultSection";
import { TopologyProofPanel } from "./poc-replay/TopologyProofPanel";
import { WorkshopTabBar } from "./poc-replay/WorkshopTabBar";

export { parseHeadersInput } from "./poc-replay/helpers";

export interface PocReplayWorkshopProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  taskId: string;
  finding: AgentFinding;
  initialTab?: PocReplayMode;
  autoGenerateRegressionPack?: boolean;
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
  const [packTab, setPackTab] = useState<RegressionPackTab>("test");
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
          <WorkshopTabBar
            effectiveTab={effectiveTab}
            hasOastProof={Boolean(oastProof)}
            hasFuzzProof={Boolean(fuzzProof)}
            hasTopologyProof={Boolean(topologyProof)}
            onSelectTab={(tab) => {
              setActiveTab(tab);
              setReplayError(null);
            }}
          />

          {effectiveTab === "sandbox" && (
            <SandboxReplayPanel
              isStatic={isStatic}
              scriptLanguage={scriptLanguage}
              onScriptLanguageChange={setScriptLanguage}
              scriptContent={scriptContent}
              onScriptContentChange={setScriptContent}
              runningReplay={runningReplay}
              onRunSandboxReplay={() => void handleRunSandboxReplay()}
            />
          )}

          {effectiveTab === "http_target" && (
            <HttpReplayPanel
              httpMethod={httpMethod}
              onHttpMethodChange={setHttpMethod}
              httpUrl={httpUrl}
              onHttpUrlChange={setHttpUrl}
              httpHeadersText={httpHeadersText}
              onHttpHeadersTextChange={setHttpHeadersText}
              httpBody={httpBody}
              onHttpBodyChange={setHttpBody}
              baselineBody={baselineBody}
              onBaselineBodyChange={setBaselineBody}
              followRedirects={followRedirects}
              onFollowRedirectsChange={setFollowRedirects}
              runningReplay={runningReplay}
              onRunHttpReplay={() => void handleRunHttpReplay()}
            />
          )}

          {effectiveTab === "oast_proof" && oastProof && (
            <OastProofPanel oastProof={oastProof} />
          )}

          {effectiveTab === "fuzz_proof" && fuzzProof && (
            <FuzzProofPanel
              fuzzProof={fuzzProof}
              copiedKey={copiedKey}
              onCopyText={handleCopyText}
            />
          )}

          {effectiveTab === "topology_proof" && topologyProof && (
            <TopologyProofPanel topologyProof={topologyProof} />
          )}

          {replayError && (
            <div
              role="alert"
              className="border-l-2 border-destructive bg-destructive/5 px-3 py-2 text-xs text-destructive"
            >
              {replayError}
            </div>
          )}

          {(effectiveTab === "sandbox" || effectiveTab === "http_target") && replayResult && (
            <ReplayResultSection
              replayResult={replayResult}
              copiedKey={copiedKey}
              onCopyText={handleCopyText}
            />
          )}

          <RegressionPackSection
            findingId={finding.id}
            isStatic={isStatic}
            canRunDualProofInPack={canRunDualProofInPack}
            verifyPackInSandbox={verifyPackInSandbox}
            onVerifyPackInSandboxChange={setVerifyPackInSandbox}
            packError={packError}
            regressionPack={regressionPack}
            packTab={packTab}
            onPackTabChange={setPackTab}
            copiedKey={copiedKey}
            onCopyText={handleCopyText}
          />
        </div>
      </DialogContent>
    </Dialog>
  );
}
