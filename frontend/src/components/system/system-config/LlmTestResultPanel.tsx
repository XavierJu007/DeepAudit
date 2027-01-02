import { useTranslation } from "react-i18next";
import { AlertCircle, CheckCircle2 } from "lucide-react";
import type { LlmTestResult } from "./helpers";

interface LlmTestResultPanelProps {
  result: LlmTestResult;
  showDebugInfo: boolean;
  onToggleDebugInfo: () => void;
}

export function LlmTestResultPanel({
  result,
  showDebugInfo,
  onToggleDebugInfo,
}: LlmTestResultPanelProps) {
  const { t: translate } = useTranslation();
  const debug = result.debug;

  return (
    <div className={`border-l-2 pl-3 py-1 ${result.success ? "border-emerald-500/60" : "border-rose-500/60"}`}>
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-sm">
          {result.success ? (
            <CheckCircle2 className="h-4 w-4 text-emerald-700 dark:text-emerald-400" />
          ) : (
            <AlertCircle className="h-4 w-4 text-rose-700 dark:text-rose-400" />
          )}
          <span
            className={
              result.success
                ? "text-emerald-700 dark:text-emerald-300/90"
                : "text-rose-700 dark:text-rose-300/90"
            }
          >
            {result.message}
          </span>
        </div>
        {debug && (
          <button
            onClick={onToggleDebugInfo}
            className="text-xs text-muted-foreground hover:text-foreground underline"
          >
            {showDebugInfo
              ? translate("system:hideDebugInformation")
              : translate("system:showDebugInformation")}
          </button>
        )}
      </div>
      {showDebugInfo && debug && (
        <div className="mt-3 pt-3 border-t border-border/50">
          <div className="text-xs font-mono space-y-1 text-muted-foreground">
            <div className="font-bold text-foreground mb-2">{translate("system:connectionDetails")}</div>
            <div>
              {translate("common:uiProvider")} <span className="text-foreground">{String(debug.provider)}</span>
            </div>
            <div>
              {translate("common:uiModel")}{" "}
              <span className="text-foreground">{String(debug.model_used || debug.model_requested || "N/A")}</span>
            </div>
            <div>
              Base URL:{" "}
              <span className="text-foreground">
                {String(debug.base_url_used || debug.base_url_requested || "(default)")}
              </span>
            </div>
            <div>
              {translate("common:uiAdapter")}{" "}
              <span className="text-foreground">{String(debug.adapter_type || "N/A")}</span>
            </div>
            {typeof debug.api_key_length === "number" && (
              <div>{translate("system:explicitKeyLength", { length: debug.api_key_length })}</div>
            )}
            <div>
              {translate("system:elapsed")}{" "}
              <span className="text-foreground">{String(debug.elapsed_time_ms ?? "N/A")} ms</span>
            </div>

            {Boolean(debug.saved_config) && (
              <div className="mt-3 pt-2 border-t border-border/30">
                <div className="font-bold text-cyan-700 dark:text-cyan-400 mb-2">
                  {translate("system:savedSettings")}
                </div>
                <div className="grid grid-cols-2 gap-x-4 gap-y-1">
                  <div>
                    {translate("system:temperature")}{" "}
                    <span className="text-foreground">
                      {String((debug.saved_config as Record<string, unknown>).temperature ?? "N/A")}
                    </span>
                  </div>
                  <div>
                    {translate("system:maximumTokens")}{" "}
                    <span className="text-foreground">
                      {String((debug.saved_config as Record<string, unknown>).max_tokens ?? "N/A")}
                    </span>
                  </div>
                  <div>
                    {translate("system:timeout")}{" "}
                    <span className="text-foreground">
                      {String((debug.saved_config as Record<string, unknown>).timeout_ms ?? "N/A")} ms
                    </span>
                  </div>
                  <div>
                    {translate("system:requestInterval")}{" "}
                    <span className="text-foreground">
                      {String((debug.saved_config as Record<string, unknown>).gap_ms ?? "N/A")} ms
                    </span>
                  </div>
                  <div>
                    {translate("system:concurrency")}{" "}
                    <span className="text-foreground">
                      {String((debug.saved_config as Record<string, unknown>).concurrency ?? "N/A")}
                    </span>
                  </div>
                  <div>
                    {translate("system:maximumFiles")}{" "}
                    <span className="text-foreground">
                      {String((debug.saved_config as Record<string, unknown>).max_analyze_files ?? "N/A")}
                    </span>
                  </div>
                  <div>
                    {translate("system:outputLanguage")}{" "}
                    <span className="text-foreground">
                      {String((debug.saved_config as Record<string, unknown>).output_language ?? "N/A")}
                    </span>
                  </div>
                </div>
              </div>
            )}

            {Boolean(debug.test_params) && (
              <div className="mt-2 pt-2 border-t border-border/30">
                <div className="font-bold text-emerald-700 dark:text-emerald-400 mb-2">
                  {translate("system:testParameters")}
                </div>
                <div className="grid grid-cols-3 gap-x-4">
                  <div>
                    {translate("system:temperature")}{" "}
                    <span className="text-foreground">
                      {String((debug.test_params as Record<string, unknown>).temperature ?? "N/A")}
                    </span>
                  </div>
                  <div>
                    {translate("system:timeout")}{" "}
                    <span className="text-foreground">
                      {String((debug.test_params as Record<string, unknown>).timeout ?? "N/A")}s
                    </span>
                  </div>
                  <div>
                    {translate("common:uiMaxtokens")}{" "}
                    <span className="text-foreground">
                      {String((debug.test_params as Record<string, unknown>).max_tokens ?? "N/A")}
                    </span>
                  </div>
                </div>
              </div>
            )}

            {Boolean(debug.error_category) && (
              <div className="mt-2">
                {translate("system:errorCategory")}{" "}
                <span className="text-rose-700 dark:text-rose-400">{String(debug.error_category)}</span>
              </div>
            )}
            {Boolean(debug.error_type) && (
              <div>
                {translate("system:exceptionType")}{" "}
                <span className="text-rose-700 dark:text-rose-400">{String(debug.error_type)}</span>
              </div>
            )}
            {Boolean(debug.status_code) && (
              <div>
                {translate("system:httpStatus")}{" "}
                <span className="text-rose-700 dark:text-rose-400">{String(debug.status_code)}</span>
              </div>
            )}
            {Boolean(debug.api_response) && (
              <div className="mt-2">
                <div className="font-bold text-amber-700 dark:text-amber-400">{translate("system:apiResponse")}</div>
                <pre className="mt-1 p-2.5 bg-amber-500/10 border-l-2 border-amber-500/50 rounded-r text-xs overflow-x-auto">
                  {String(debug.api_response)}
                </pre>
              </div>
            )}
            {Boolean(debug.error_message) && (
              <div className="mt-2">
                <div className="font-bold text-foreground">{translate("system:fullErrorMessage")}</div>
                <pre className="mt-1 p-2 bg-background/50 rounded text-xs overflow-x-auto max-h-32 overflow-y-auto">
                  {String(debug.error_message)}
                </pre>
              </div>
            )}
            {Boolean(debug.traceback) && (
              <details className="mt-2">
                <summary className="cursor-pointer text-muted-foreground hover:text-foreground">
                  {translate("system:fullStackTrace")}
                </summary>
                <pre className="mt-1 p-2 bg-background/50 rounded text-xs overflow-x-auto max-h-48 overflow-y-auto whitespace-pre-wrap">
                  {String(debug.traceback)}
                </pre>
              </details>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
