import {
  Fingerprint,
  Layers,
  ListFilter,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import type { AgentFinding, AgentTask } from "@/shared/api/agentTasks";
import type { SourceLocationTarget } from "@/shared/api/interactiveWorkbench";
import { AuditSidebar } from "../components/AuditSidebar";
import { FindingsPanel } from "../components/FindingsPanel";
import { TraceSection } from "../components/LiveTrace";
import { SignalsPanel } from "../components/SignalsPanel";
import { StatsPanel } from "../components/StatsPanel";
import { SurfacePanel } from "../components/SurfacePanel";
import { ResourceView } from "../components/WorkbenchUI";
import type { AgentAuditStateHook } from "../hooks/useAgentAuditState";

const PANEL_CONTENT_CLASS =
  "custom-scrollbar min-h-0 min-w-0 overflow-y-auto p-4 lg:p-5";

interface DebugWorkbenchViewProps {
  task: AgentTask;
  audit: AgentAuditStateHook;
  tab: string;
  sideTab: string;
  agent: string;
  focusId: string | null;
  signalId: string | null;
  canTriage: boolean;
  canScan: boolean;
  findingsById: Map<string, AgentFinding>;
  onTabChange: (key: string) => void;
  onSelectAgent: (agentId: string) => void;
  onSelectSideTab: (key: string) => void;
  onSelectSignal: (signalId: string) => void;
  onSelectFinding: (findingId: string) => void;
  onOpenSource: (loc: SourceLocationTarget) => void;
  onEnterStagesView: () => void;
  onStatsFindings: () => void;
}

export function DebugWorkbenchView({
  task,
  audit,
  tab,
  sideTab,
  agent,
  focusId,
  signalId,
  canTriage,
  canScan,
  findingsById,
  onTabChange,
  onSelectAgent,
  onSelectSideTab,
  onSelectSignal,
  onSelectFinding,
  onOpenSource,
  onEnterStagesView,
  onStatsFindings,
}: DebugWorkbenchViewProps) {
  const { t: translate } = useTranslation();

  const panels = [
    { key: "trace", label: translate("agent:liveTrace"), icon: Terminal },
    {
      key: "findings",
      label: translate("agent:findingsAndEvidenceChains"),
      icon: ShieldCheck,
      count:
        audit.findings.data?.filter(
          (f) => !audit.v2 || f.critic_verdict !== "rejected_fp",
        ).length ?? task.findings_count,
    },
    ...(audit.v2
      ? [
          {
            key: "surface",
            label: translate("agent:attackSurfaceAndSharedBlackboard"),
            icon: Fingerprint,
          },
          {
            key: "signals",
            label: translate("agent:sastSignalPool"),
            icon: ListFilter,
            count: audit.signals.data?.length ?? task.signals_total,
          },
        ]
      : []),
  ];

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col lg:flex-row lg:overflow-hidden">
      <Tabs
        value={tab}
        onValueChange={onTabChange}
        className="audit-main min-h-0 min-w-0 flex-1 gap-0 border-border lg:overflow-hidden lg:border-r"
      >
        <TraceSection
          active={tab === "trace"}
          trace={audit.trace}
          tree={audit.treeNodes}
          findingsById={findingsById}
          task={task}
          running={audit.running}
          agent={agent}
          onAgent={onSelectAgent}
          onFinding={onSelectFinding}
        >
          <div className="audit-tab-strip flex min-w-0 items-center justify-between gap-3">
            <TabsList
              aria-label={translate("agent:auditWorkbench")}
              className="h-auto flex-1 flex-wrap items-center justify-start gap-x-4 gap-y-0 rounded-none border-0 bg-transparent p-0"
            >
              {panels.map(({ key, label, icon: Icon, count }) => (
                <TabsTrigger
                  key={key}
                  value={key}
                  aria-label={label}
                  className="h-10 flex-none gap-1.5 rounded-none border-0 border-b-2 border-transparent bg-transparent px-1 py-0 text-xs font-medium tracking-normal text-muted-foreground shadow-none transition-colors hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none [&_svg]:size-3.5"
                >
                  <Icon className="size-3.5 shrink-0" />
                  <span>{label}</span>
                  {count != null && (
                    <span
                      className={
                        key === "findings"
                          ? "font-mono text-[11px] tabular-nums text-severity-critical"
                          : "font-mono text-[11px] tabular-nums text-muted-foreground"
                      }
                    >
                      {count}
                    </span>
                  )}
                </TabsTrigger>
              ))}
            </TabsList>
            {audit.v2 && (
              <button
                type="button"
                onClick={onEnterStagesView}
                aria-pressed={false}
                className="inline-flex h-7 shrink-0 items-center gap-1.5 rounded border border-border/70 bg-transparent px-2.5 text-xs font-medium text-muted-foreground transition-colors hover:border-primary/60 hover:bg-surface-hover hover:text-foreground"
              >
                <Layers className="size-3.5 text-primary" />
                <span>
                  {translate("agent:stageViewStages", {
                    defaultValue: "阶段全景",
                  })}
                </span>
              </button>
            )}
          </div>
        </TraceSection>
        <TabsContent value="findings" className={PANEL_CONTENT_CLASS}>
          <ResourceView
            resource={audit.findings}
            label={translate("agent:vulnerabilityFindings")}
          >
            {(findings) => (
              <FindingsPanel
                key={focusId}
                findings={findings}
                legacy={!audit.v2}
                canTriage={canTriage}
                projectId={task.project_id}
                canVerify={canTriage || canScan}
                focusId={focusId}
                refresh={audit.findings.refresh}
                onOpenSource={onOpenSource}
              />
            )}
          </ResourceView>
        </TabsContent>
        {audit.v2 && (
          <>
            <TabsContent value="surface" className={PANEL_CONTENT_CLASS}>
              <ResourceView
                resource={audit.blackboard}
                label={translate("agent:sharedBlackboard")}
              >
                {(notes) => (
                  <SurfacePanel
                    task={task}
                    notes={notes}
                    signals={audit.signals.data}
                    onSignal={onSelectSignal}
                    onSelectFinding={onSelectFinding}
                  />
                )}
              </ResourceView>
            </TabsContent>
            <TabsContent value="signals" className={PANEL_CONTENT_CLASS}>
              <ResourceView
                resource={audit.signals}
                label={translate("agent:sastSignals")}
              >
                {(signals) => (
                  <SignalsPanel
                    key={signalId}
                    signals={signals}
                    focusId={signalId}
                    onFinding={onSelectFinding}
                  />
                )}
              </ResourceView>
            </TabsContent>
          </>
        )}
      </Tabs>
      <aside
        aria-label={translate("agent:auditNavigation")}
        className="flex min-h-0 w-full shrink-0 flex-col border-t border-border bg-background lg:w-[320px] lg:border-t-0 xl:w-[360px]"
      >
        <AuditSidebar
          audit={audit}
          agent={agent}
          onAgent={onSelectAgent}
          tab={sideTab}
          onTab={onSelectSideTab}
        />
        <StatsPanel
          task={task}
          findings={audit.findings.data}
          onFindings={onStatsFindings}
        />
      </aside>
    </div>
  );
}
