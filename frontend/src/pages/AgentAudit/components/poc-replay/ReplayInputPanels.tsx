import { useTranslation } from "react-i18next";
import { AlertTriangle, Info, Loader2, Play } from "lucide-react";
import { Button } from "@/components/ui/button";
import { ChoiceIndicator } from "@/components/ui/ChoiceIndicator";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  HTTP_METHODS,
  SCRIPT_LANGUAGES,
  isPrivateOrLoopbackTargetUrl,
  type HttpMethod,
  type ScriptLanguage,
} from "./helpers";

export interface SandboxReplayPanelProps {
  isStatic: boolean;
  scriptLanguage: ScriptLanguage;
  onScriptLanguageChange: (language: ScriptLanguage) => void;
  scriptContent: string;
  onScriptContentChange: (content: string) => void;
  runningReplay: boolean;
  onRunSandboxReplay: () => void;
}

export function SandboxReplayPanel({
  isStatic,
  scriptLanguage,
  onScriptLanguageChange,
  scriptContent,
  onScriptContentChange,
  runningReplay,
  onRunSandboxReplay,
}: SandboxReplayPanelProps) {
  const { t: translate } = useTranslation();

  return (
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
            onChange={(e) => onScriptLanguageChange(e.target.value as ScriptLanguage)}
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
          onClick={onRunSandboxReplay}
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
          onChange={(e) => onScriptContentChange(e.target.value)}
          placeholder={translate("agent:replayScriptPlaceholder", {
            defaultValue: "输入可在无网络隔离沙箱中执行的 PoC 脚本…",
          })}
          rows={8}
          className="min-h-40 border-border/70 bg-surface-sunken px-3 py-2 font-mono text-xs leading-relaxed text-foreground"
        />
      </div>
    </div>
  );
}

export interface HttpReplayPanelProps {
  httpMethod: HttpMethod;
  onHttpMethodChange: (method: HttpMethod) => void;
  httpUrl: string;
  onHttpUrlChange: (url: string) => void;
  httpHeadersText: string;
  onHttpHeadersTextChange: (text: string) => void;
  httpBody: string;
  onHttpBodyChange: (body: string) => void;
  baselineBody: string;
  onBaselineBodyChange: (body: string) => void;
  followRedirects: boolean;
  onFollowRedirectsChange: (follow: boolean) => void;
  runningReplay: boolean;
  onRunHttpReplay: () => void;
}

export function HttpReplayPanel({
  httpMethod,
  onHttpMethodChange,
  httpUrl,
  onHttpUrlChange,
  httpHeadersText,
  onHttpHeadersTextChange,
  httpBody,
  onHttpBodyChange,
  baselineBody,
  onBaselineBodyChange,
  followRedirects,
  onFollowRedirectsChange,
  runningReplay,
  onRunHttpReplay,
}: HttpReplayPanelProps) {
  const { t: translate } = useTranslation();

  return (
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
            onChange={(e) => onHttpMethodChange(e.target.value as HttpMethod)}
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
            onChange={(e) => onHttpUrlChange(e.target.value)}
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
          onChange={(e) => onHttpHeadersTextChange(e.target.value)}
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
            onChange={(e) => onHttpBodyChange(e.target.value)}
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
            onChange={(e) => onBaselineBodyChange(e.target.value)}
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
            onChange={(e) => onFollowRedirectsChange(e.target.checked)}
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
          onClick={onRunHttpReplay}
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
  );
}
