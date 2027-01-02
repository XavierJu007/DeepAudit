import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Check, Copy, Database, Plug, ShieldAlert, Terminal, Wrench } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";

type ClientTabId = "cursor" | "claude" | "antigravity";

const TOKEN_PLACEHOLDER = "<YOUR_SHADOWLENS_TOKEN>";
const STDIO_TOKEN_PLACEHOLDER = "<YOUR_TOKEN>";

interface ToolCatalogItem {
  name: string;
  mode: "read" | "write";
  permission: string;
  noteKey: string;
  defaultNote?: string;
}

const MCP_TOOLS: ReadonlyArray<ToolCatalogItem> = [
  { name: "list_projects", mode: "read", permission: "VIEW", noteKey: "system:mcpToolListProjects" },
  { name: "get_project_findings", mode: "read", permission: "VIEW", noteKey: "system:mcpToolGetProjectFindings" },
  { name: "get_finding_evidence", mode: "read", permission: "VIEW", noteKey: "system:mcpToolGetFindingEvidence" },
  { name: "get_route_matrix", mode: "read", permission: "VIEW", noteKey: "system:mcpToolGetRouteMatrix" },
  { name: "get_task_diff", mode: "read", permission: "VIEW", noteKey: "system:mcpToolGetTaskDiff" },
  { name: "get_engine_health", mode: "read", permission: "Authenticated", noteKey: "system:mcpToolGetEngineHealth" },
  {
    name: "submit_finding_review",
    mode: "write",
    permission: "TRIAGE + optimistic lock",
    noteKey: "system:mcpToolSubmitFindingReview",
  },
  {
    name: "shadowlens_project_map",
    mode: "read",
    permission: "VIEW",
    noteKey: "system:mcpToolShadowlensProjectMap",
    defaultNote: "Return project map, entrypoint reconciliation, high-risk flows, and business logic anomalies.",
  },
  {
    name: "shadowlens_trace_call_chain",
    mode: "read",
    permission: "VIEW",
    noteKey: "system:mcpToolShadowlensTraceCallChain",
    defaultNote: "Trace bounded multi-hop call paths across CodeIndex and CallSupergraph.",
  },
  {
    name: "shadowlens_reachable_sca",
    mode: "read",
    permission: "VIEW",
    noteKey: "system:mcpToolShadowlensReachableSca",
    defaultNote: "Return Reachable SCA CVE classifications (reachable, imported_only, unreachable).",
  },
  {
    name: "shadowlens_variant_sweep",
    mode: "read",
    permission: "VIEW",
    noteKey: "system:mcpToolShadowlensVariantSweep",
    defaultNote: "Sweep authorized project archives for sibling vulnerability variants.",
  },
  {
    name: "shadowlens_export_report",
    mode: "read",
    permission: "VIEW",
    noteKey: "system:mcpToolShadowlensExportReport",
    defaultNote: "Export an Agent audit task report (markdown, json, html, slides, csv, pdf, or bundle).",
  },
  {
    name: "shadowlens_instant_scan",
    mode: "read",
    permission: "Authenticated",
    noteKey: "system:mcpToolShadowlensInstantScan",
    defaultNote: "Run deterministic AST and semantic 3-domain pre-analysis without invoking an LLM.",
  },
  {
    name: "shadowlens_governance_overview",
    mode: "read",
    permission: "Authenticated",
    noteKey: "system:mcpToolShadowlensGovernanceOverview",
    defaultNote: "Return global security, quality, and performance governance posture for accessible projects.",
  },
  {
    name: "shadowlens_get_verified_patches",
    mode: "read",
    permission: "VIEW",
    noteKey: "system:mcpToolShadowlensGetVerifiedPatches",
    defaultNote: "Return redacted unified diff patches and verification statuses for active findings.",
  },
  {
    name: "shadowlens_reverse_slice",
    mode: "read",
    permission: "VIEW",
    noteKey: "system:mcpToolShadowlensReverseSlice",
    defaultNote: "Compute a deterministic reverse slice (route, handler, guards, sinks) for an HTTP request.",
  },
  {
    name: "shadowlens_diff_cone",
    mode: "read",
    permission: "VIEW",
    noteKey: "system:mcpToolShadowlensDiffCone",
    defaultNote: "Compute the bidirectional impact cone for a unified diff against an authorized project.",
  },
  {
    name: "shadowlens_get_call_graph",
    mode: "read",
    permission: "VIEW",
    noteKey: "system:mcpToolShadowlensGetCallGraph",
    defaultNote: "Export the bounded symbol call graph (symbols, edges, routes, and sinks) for a project.",
  },
  {
    name: "shadowlens_compare_tasks",
    mode: "read",
    permission: "VIEW",
    noteKey: "system:mcpToolShadowlensCompareTasks",
    defaultNote: "Compare two Agent audit tasks and return regression lifecycle counts and structural diffs.",
  },
  {
    name: "shadowlens_prove_sanitizer_bypass",
    mode: "read",
    permission: "Authenticated",
    noteKey: "system:mcpToolShadowlensProveSanitizerBypass",
    defaultNote: "Run deterministic symbolic constraint proving (Z3 with AST fallback) for sanitizer bypasses.",
  },
];

interface ResourceCatalogItem {
  uri: string;
  noteKey: string;
}

const MCP_RESOURCES: ReadonlyArray<ResourceCatalogItem> = [
  { uri: "shadowlens://engines/status", noteKey: "system:mcpResourceEnginesStatus" },
  { uri: "shadowlens://projects", noteKey: "system:mcpResourceProjects" },
  { uri: "shadowlens://projects/{project_id}/route-matrix", noteKey: "system:mcpResourceRouteMatrix" },
  { uri: "shadowlens://projects/{project_id}/findings", noteKey: "system:mcpResourceFindings" },
];

const CLIENT_TABS: ReadonlyArray<{ id: ClientTabId; labelKey: string; filename: string }> = [
  { id: "cursor", labelKey: "system:mcpClientCursor", filename: "mcp.json" },
  { id: "claude", labelKey: "system:mcpClientClaude", filename: "claude_desktop_config.json" },
  { id: "antigravity", labelKey: "system:mcpClientAntigravity", filename: "mcp_config.json" },
];

function buildClientSnippet(client: ClientTabId, endpointUrl: string): string {
  if (client === "cursor") {
    return JSON.stringify(
      {
        mcpServers: {
          shadowlens: {
            url: endpointUrl,
            headers: {
              Authorization: `Bearer ${TOKEN_PLACEHOLDER}`,
            },
          },
        },
      },
      null,
      2,
    );
  }
  if (client === "claude") {
    return JSON.stringify(
      {
        mcpServers: {
          shadowlens: {
            command: "npx",
            args: [
              "-y",
              "mcp-remote",
              endpointUrl,
              "--header",
              `Authorization: Bearer ${TOKEN_PLACEHOLDER}`,
            ],
          },
        },
      },
      null,
      2,
    );
  }
  return JSON.stringify(
    {
      mcpServers: {
        shadowlens: {
          serverUrl: endpointUrl,
          headers: {
            Authorization: `Bearer ${TOKEN_PLACEHOLDER}`,
          },
        },
      },
    },
    null,
    2,
  );
}

function buildStdioSnippet(endpointUrl: string): string {
  return JSON.stringify(
    {
      mcpServers: {
        "shadowlens-stdio": {
          command: "python",
          args: ["-m", "app.mcp"],
          env: {
            SHADOWLENS_API_URL: endpointUrl,
            SHADOWLENS_API_TOKEN: STDIO_TOKEN_PLACEHOLDER,
          },
        },
      },
    },
    null,
    2,
  );
}

export function MCPConfigPanel() {
  const { t: translate } = useTranslation();
  const [activeClient, setActiveClient] = useState<ClientTabId>("cursor");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const endpointUrl = `${window.location.origin}/api/v1/mcp`;

  const clientSnippets = useMemo(
    () => ({
      cursor: buildClientSnippet("cursor", endpointUrl),
      claude: buildClientSnippet("claude", endpointUrl),
      antigravity: buildClientSnippet("antigravity", endpointUrl),
    }),
    [endpointUrl],
  );

  const stdioSnippet = useMemo(() => buildStdioSnippet(endpointUrl), [endpointUrl]);
  const activeTabMeta = CLIENT_TABS.find((tab) => tab.id === activeClient) ?? CLIENT_TABS[0];
  const activeSnippet = clientSnippets[activeClient];

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const handleCopy = async (key: string, value: string, successMessage: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = setTimeout(() => {
        setCopiedKey((current) => (current === key ? null : current));
      }, 2000);
      toast.success(successMessage);
    } catch {
      toast.error(translate("system:mcpCopyFailed"));
    }
  };

  return (
    <div className="divide-y divide-border/60">
      {/* 1. Live Streamable HTTP Endpoint */}
      <section className="pb-6 space-y-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <Plug className="w-4 h-4 text-primary shrink-0" />
          <h3 className="text-sm font-semibold uppercase tracking-wider text-foreground">
            {translate("system:mcpServerTitle")}
          </h3>
        </div>
        <p className="text-xs text-muted-foreground">
          {translate("system:mcpServerDescription")}
        </p>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-border/50">
          <div className="min-w-0 space-y-1">
            <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
              {translate("system:mcpHttpEndpointLabel")}
            </p>
            <code className="block font-mono text-sm font-medium text-foreground break-all">
              {endpointUrl}
            </code>
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() =>
              void handleCopy(
                "endpoint",
                endpointUrl,
                translate("system:mcpEndpointCopied"),
              )
            }
            className="cyber-btn-ghost h-8 shrink-0"
          >
            {copiedKey === "endpoint" ? (
              <Check className="h-3.5 w-3.5 mr-1.5 text-emerald-600 dark:text-emerald-400" />
            ) : (
              <Copy className="h-3.5 w-3.5 mr-1.5" />
            )}
            {translate("system:mcpCopyEndpoint")}
          </Button>
        </div>
      </section>

      {/* 2. Client Configuration Snippets */}
      <section className="py-6 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Terminal className="w-4 h-4 text-sky-700 dark:text-sky-400 shrink-0" />
            <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
              {translate("system:mcpClientsTitle")}
            </h4>
          </div>
          <span className="font-mono text-xs text-muted-foreground">{activeTabMeta.filename}</span>
        </div>

        <div
          role="tablist"
          aria-label={translate("system:mcpClientsTitle")}
          className="flex flex-wrap items-center gap-6 border-b border-border/60"
        >
          {CLIENT_TABS.map((tab) => {
            const isActive = activeClient === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={isActive}
                onClick={() => setActiveClient(tab.id)}
                className={`-mb-px pb-2.5 pt-1 px-1 text-xs font-medium border-b-2 transition-colors whitespace-nowrap ${
                  isActive
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground"
                }`}
              >
                {translate(tab.labelKey)}
              </button>
            );
          })}
        </div>

        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-muted-foreground">
              {translate("system:mcpTokenPlaceholderHint", { placeholder: TOKEN_PLACEHOLDER })}
            </p>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() =>
                void handleCopy(
                  `snippet-${activeClient}`,
                  activeSnippet,
                  translate("system:mcpSnippetCopied", { client: translate(activeTabMeta.labelKey) }),
                )
              }
              className="cyber-btn-ghost h-7 px-2.5 text-xs"
            >
              {copiedKey === `snippet-${activeClient}` ? (
                <Check className="h-3 w-3 mr-1.5 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="h-3 w-3 mr-1.5" />
              )}
              {translate("system:mcpCopySnippet")}
            </Button>
          </div>
          <pre
            data-testid="mcp-client-snippet"
            className="overflow-x-auto border-l-2 border-primary/50 bg-muted/40 px-4 py-3 font-mono text-xs leading-relaxed text-foreground"
          >
            {activeSnippet}
          </pre>
        </div>

        {/* stdio CLI Option Note */}
        <div className="pt-4 border-t border-border/50 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-muted-foreground">
              {translate("system:mcpStdioOptionNote")}
            </p>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() =>
                void handleCopy(
                  "snippet-stdio",
                  stdioSnippet,
                  translate("system:mcpStdioCopied"),
                )
              }
              className="cyber-btn-ghost h-7 px-2.5 text-xs"
            >
              {copiedKey === "snippet-stdio" ? (
                <Check className="h-3 w-3 mr-1.5 text-emerald-600 dark:text-emerald-400" />
              ) : (
                <Copy className="h-3 w-3 mr-1.5" />
              )}
              {translate("system:mcpCopyStdio")}
            </Button>
          </div>
          <pre className="overflow-x-auto border-l-2 border-border bg-muted/30 px-4 py-3 font-mono text-xs leading-relaxed text-muted-foreground">
            {stdioSnippet}
          </pre>
        </div>
      </section>

      {/* 3. Tool Catalog */}
      <section className="py-6 space-y-4">
        <div className="flex items-center gap-2.5">
          <Wrench className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
          <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
            {translate("system:mcpToolsTitle", { count: MCP_TOOLS.length })}
          </h4>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-border/60 text-xs font-medium uppercase tracking-wider text-muted-foreground">
                <th className="py-2 pr-4">{translate("system:mcpColTool")}</th>
                <th className="py-2 pr-4">{translate("system:mcpColMode")}</th>
                <th className="py-2 pr-4">{translate("system:mcpColPermission")}</th>
                <th className="py-2">{translate("system:mcpColPurpose")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/50">
              {MCP_TOOLS.map((tool) => (
                <tr key={tool.name} className="align-top">
                  <td className="py-2.5 pr-4 font-mono text-xs font-medium text-foreground whitespace-nowrap">
                    {tool.name}
                  </td>
                  <td className="py-2.5 pr-4 whitespace-nowrap">
                    <span className="inline-flex items-center gap-1.5 font-mono text-xs uppercase">
                      <span
                        aria-hidden="true"
                        className={`h-2 w-2 rounded-full ${
                          tool.mode === "write" ? "bg-amber-500" : "bg-emerald-500"
                        }`}
                      />
                      <span
                        className={
                          tool.mode === "write"
                            ? "text-amber-700 dark:text-amber-400"
                            : "text-emerald-700 dark:text-emerald-400"
                        }
                      >
                        {tool.mode === "write"
                          ? translate("system:mcpModeWrite")
                          : translate("system:mcpModeRead")}
                      </span>
                    </span>
                  </td>
                  <td className="py-2.5 pr-4 font-mono text-xs text-muted-foreground whitespace-nowrap">
                    {tool.permission}
                  </td>
                  <td className="py-2.5 text-xs text-muted-foreground">
                    {tool.defaultNote
                      ? translate(tool.noteKey, { defaultValue: tool.defaultNote })
                      : translate(tool.noteKey)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* 4. Resource Catalog */}
      <section className="py-6 space-y-4">
        <div className="flex items-center gap-2.5">
          <Database className="w-4 h-4 text-violet-700 dark:text-violet-400 shrink-0" />
          <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
            {translate("system:mcpResourcesTitle", { count: MCP_RESOURCES.length })}
          </h4>
        </div>

        <ul className="divide-y divide-border/50">
          {MCP_RESOURCES.map((resource) => (
            <li
              key={resource.uri}
              className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 py-2.5"
            >
              <code className="font-mono text-xs font-medium text-foreground break-all">
                {resource.uri}
              </code>
              <span className="text-xs text-muted-foreground">{translate(resource.noteKey)}</span>
            </li>
          ))}
        </ul>
      </section>

      {/* 5. Security Boundary Notice */}
      <section className="pt-6">
        <div className="border-l-2 border-amber-500/60 bg-amber-500/5 px-4 py-3 flex items-start gap-3">
          <ShieldAlert className="h-4 w-4 text-amber-700 dark:text-amber-400 mt-0.5 shrink-0" />
          <div className="space-y-1 text-xs text-amber-800 dark:text-amber-200/90">
            <p className="font-semibold uppercase tracking-wider">
              {translate("system:mcpSecurityTitle")}
            </p>
            <p className="leading-relaxed">
              {translate("system:mcpSecurityNotice")}
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
