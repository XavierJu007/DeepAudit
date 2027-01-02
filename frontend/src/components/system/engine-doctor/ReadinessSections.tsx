import { useTranslation } from "react-i18next";
import { AlertTriangle, Cpu, Puzzle, Terminal } from "lucide-react";
import type {
  CliToolHealth,
  ExtensionPackHealth,
  LlmProviderSummaryHealth,
} from "@/shared/api/systemHealth";
import { StatusDot } from "./StatusDot";
import { METRIC_CELL_CLASS, METRIC_GRID_CLASS } from "./helpers";

/** Lists host-side CLI security analysis tools and their availability. */
export function CliToolsSection({ tools }: { tools: CliToolHealth[] }) {
  const { t: translate } = useTranslation();

  return (
    <section className="py-6 space-y-4">
      <div className="flex items-center gap-2.5">
        <Terminal className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
        <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
          {translate("system:engineDoctorCliTitle")}
        </h4>
      </div>

      <ul className="divide-y divide-border/50">
        {tools.map((tool) => (
          <li key={tool.name} className="flex flex-wrap items-center gap-x-4 gap-y-1 py-2.5">
            <span className="font-mono text-sm font-medium text-foreground min-w-[120px]">
              {tool.name}
            </span>
            <span className="font-mono text-xs text-muted-foreground flex-1 truncate">
              {tool.version ?? "—"}
            </span>
            <span className="font-mono text-xs text-muted-foreground">
              {tool.source === "host"
                ? translate("system:engineDoctorCliSourceHost")
                : translate("system:engineDoctorCliSourceMissing")}
            </span>
            <StatusDot status={tool.status} />
          </li>
        ))}
      </ul>
    </section>
  );
}

/** Summarizes non-secret LLM provider configuration and endpoint readiness booleans. */
export function LlmProviderSummarySection({ summary }: { summary: LlmProviderSummaryHealth }) {
  const { t: translate } = useTranslation();

  return (
    <section data-llm-provider-summary="" className="py-6 space-y-4">
      <div className="flex flex-wrap items-center gap-2.5">
        <Cpu className="w-4 h-4 text-primary shrink-0" />
        <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
          {translate("system:engineDoctorLlmTitle")}
        </h4>
        <div className="ml-auto">
          <StatusDot
            status={
              summary.api_key_configured || summary.ollama_endpoint_configured
                ? "READY"
                : "DEGRADED"
            }
          />
        </div>
      </div>

      <div className={METRIC_GRID_CLASS}>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorLlmProvider")}</p>
          <p className="font-mono text-sm font-medium text-foreground mt-1 break-all">
            {summary.provider || "—"}
          </p>
        </div>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorLlmModel")}</p>
          <p className="font-mono text-sm font-medium text-foreground mt-1 break-all">
            {summary.model ?? "—"}
          </p>
        </div>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorLlmApiKey")}</p>
          <p
            className={`font-mono text-xs font-medium mt-1.5 ${
              summary.api_key_configured
                ? "text-emerald-700 dark:text-emerald-400"
                : "text-amber-700 dark:text-amber-400"
            }`}
          >
            {summary.api_key_configured
              ? translate("system:engineDoctorLlmConfigured")
              : translate("system:engineDoctorLlmNotConfigured")}
          </p>
        </div>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">
            {translate("system:engineDoctorLlmCustomEndpoint")}
          </p>
          <p className="font-mono text-xs font-medium text-foreground mt-1.5">
            {summary.custom_endpoint_configured
              ? translate("system:engineDoctorLlmConfigured")
              : translate("system:engineDoctorLlmNotConfigured")}
            {" · "}
            {summary.allow_custom_endpoints
              ? translate("system:engineDoctorLlmAllowed")
              : translate("system:engineDoctorLlmBlocked")}
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border/50 pt-3 font-mono text-xs text-muted-foreground">
        <span>
          {translate("system:engineDoctorLlmAllowlist")}:{" "}
          <span className="text-foreground">
            {summary.endpoint_allowlist_configured
              ? translate("system:engineDoctorLlmConfigured")
              : translate("system:engineDoctorLlmNotConfigured")}
          </span>
        </span>
        <span>
          {translate("system:engineDoctorLlmOllama")}:{" "}
          <span className="text-foreground">
            {summary.ollama_endpoint_configured
              ? translate("system:engineDoctorLlmConfigured")
              : translate("system:engineDoctorLlmNotConfigured")}
          </span>
        </span>
        <span>
          {translate("system:engineDoctorLlmConfiguredKeys")}:{" "}
          <span className="text-foreground">
            {summary.configured_provider_keys.length > 0
              ? summary.configured_provider_keys.join(", ")
              : translate("system:engineDoctorLlmNoKeys")}
          </span>
        </span>
      </div>
    </section>
  );
}

/** Displays loaded extension pack metadata, rule/prompt counts, compatibility, and warnings. */
export function ExtensionPackSection({ extensionPack }: { extensionPack: ExtensionPackHealth }) {
  const { t: translate } = useTranslation();

  const packCounts =
    typeof extensionPack.prompt_count === "number" || typeof extensionPack.rule_count === "number"
      ? `${extensionPack.prompt_count ?? 0} / ${extensionPack.rule_count ?? 0}`
      : "—";

  return (
    <section className="py-6 space-y-4">
      <div className="flex flex-wrap items-center gap-2.5">
        <Puzzle className="w-4 h-4 text-primary shrink-0" />
        <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
          {translate("system:engineDoctorPackTitle")}
        </h4>
        <span className="ml-auto inline-flex items-center gap-3 text-xs font-mono">
          <span className="inline-flex items-center gap-1.5">
            <span
              aria-hidden="true"
              className={`h-2 w-2 rounded-full ${extensionPack.loaded ? "bg-emerald-500" : "bg-muted-foreground/50"}`}
            />
            <span
              className={
                extensionPack.loaded
                  ? "text-emerald-700 dark:text-emerald-400"
                  : "text-muted-foreground"
              }
            >
              {extensionPack.loaded
                ? translate("system:engineDoctorPackLoaded")
                : translate("system:engineDoctorPackNotLoaded")}
            </span>
          </span>
          <span className="text-muted-foreground">
            {extensionPack.enabled
              ? translate("system:engineDoctorPackEnabled")
              : translate("system:engineDoctorPackDisabled")}
          </span>
        </span>
      </div>

      <div className={METRIC_GRID_CLASS}>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorPackId")}</p>
          <p className="font-mono text-sm font-medium text-foreground mt-1 break-all">
            {extensionPack.pack_id ?? "—"}
          </p>
        </div>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorPackVersion")}</p>
          <p className="font-mono text-sm font-medium text-foreground mt-1">
            {extensionPack.version ?? "—"}
          </p>
        </div>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorPackCounts")}</p>
          <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
            {packCounts}
          </p>
        </div>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorColStatus")}</p>
          <p
            className={`font-mono text-xs font-medium mt-1.5 ${
              extensionPack.compatible === false
                ? "text-amber-700 dark:text-amber-400"
                : "text-emerald-700 dark:text-emerald-400"
            }`}
          >
            {extensionPack.compatible === false
              ? translate("system:engineDoctorPackIncompatible", {
                  constraint: extensionPack.core_version ?? "?",
                })
              : translate("system:engineDoctorPackCompatible")}
          </p>
        </div>
      </div>

      {extensionPack.warnings && extensionPack.warnings.length > 0 && (
        <div className="border-l-2 border-amber-500/60 bg-amber-500/5 px-4 py-2.5 space-y-1">
          {extensionPack.warnings.map((warning) => (
            <p key={warning} className="text-xs text-amber-800 dark:text-amber-300/90 flex items-start gap-2">
              <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
              <span>{warning}</span>
            </p>
          ))}
        </div>
      )}
    </section>
  );
}
