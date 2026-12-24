import { useTranslation } from "react-i18next";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useParams, useSearchParams } from "react-router-dom";
import { isAxiosError } from "axios";
import { AlertTriangle, ChevronDown, Fingerprint, ListFilter, ShieldCheck, Terminal } from "lucide-react";
import { toast } from "sonner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { cancelAgentTask, resumeAgentTask } from "@/shared/api/agentTasks";
import CreateAgentTaskDialog from "@/components/agent/CreateAgentTaskDialog";
import { AgentErrorBoundary } from "./components/AgentErrorBoundary";
import { SplashScreen } from "./components/SplashScreen";
import { Header } from "./components/Header";
import { StatsPanel } from "./components/StatsPanel";
import { FindingsPanel } from "./components/FindingsPanel";
import { AuditSidebar } from "./components/AuditSidebar";
import { TraceSection } from "./components/LiveTrace";
import { SurfacePanel } from "./components/SurfacePanel";
import { SignalsPanel } from "./components/SignalsPanel";
import { SteeringBar } from "./components/SteeringBar";
import { ResourceView } from "./components/WorkbenchUI";
import ReportExportDialog from "./components/LazyReportExportDialog";
import { useAuth } from "@/shared/context/AuthContext";
import { useTaskPermissions } from "@/shared/utils/permissions";
import { useAgentAuditState } from "./hooks/useAgentAuditState";
import { extractInterruptionReasons, statusLabels } from "./workbench";
import { formatTitle } from "./utils";
import "./workbench.css";

const LEGACY_PARTIAL_MSG = "审计尚未完整完成，可点击断点续跑继续审计。";

const ROLE_DISPLAY_LABELS: Record<string, string> = {
  architect: "Architect",
  hunter: "Hunter",
  critic: "Critic",
  verifier: "Verifier",
  orchestrator: "Orchestrator",
};

function formatRoleLabel(role: string): string {
  return ROLE_DISPLAY_LABELS[role.toLowerCase()] ?? formatTitle(role);
}

function Workbench({ taskId, onNew }: { taskId: string; onNew: () => void }) {
  const { t: translate } = useTranslation();
  const audit = useAgentAuditState(taskId);
  const { user } = useAuth();
  const { canCancel, canScan, canTriage } = useTaskPermissions(audit.task.data, user);
  const [tab, setTab] = useState("trace");
  const [sideTab, setSideTab] = useState("tree");
  const [signalId, setSignalId] = useState<string | null>(null);
  const [agent, setAgent] = useState("");
  const [focusId, setFocusId] = useState<string | null>(null);
  const [exportOpen, setExportOpen] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [resuming, setResuming] = useState(false);
  const [showInterruptDetails, setShowInterruptDetails] = useState(false);
  const selectAgent = useCallback((id: string) => {
    setAgent(id);
    setSideTab("tree");
    if (id) setTab("trace");
  }, []);
  const selectSideTab = (key: string) => { setAgent(""); setSideTab(key); };
  const selectSignal = (id: string) => { setSignalId(id); setTab("signals"); };
  const { data: findings, refresh: refreshFindings } = audit.findings;
  const findingsById = useMemo(() => {
    const byId = new Map(findings?.map(finding => [finding.id, finding]));
    for (const finding of findings ?? []) {
      if (finding.candidate_id) byId.set(finding.candidate_id, finding);
    }
    return byId;
  }, [findings]);
  const selectFinding = useCallback((id: string) => {
    const finding = findingsById.get(id);
    if (!finding) refreshFindings();
    setFocusId(finding?.id ?? id);
    setTab("findings");
  }, [findingsById, refreshFindings]);
  async function cancel() {
    if (!canCancel || !audit.v2 || cancelling) return;
    setCancelling(true);
    try {
      await cancelAgentTask(taskId);
      toast.success(translate("agent:stopRequested"));
      audit.task.refresh();
    } catch { toast.error(translate("agent:couldNotStopTask")); }
    finally { setCancelling(false); }
  }
  async function resume() {
    if (!canScan || !audit.v2 || audit.running || resuming) return;
    setResuming(true);
    try {
      await resumeAgentTask(taskId);
      toast.success(translate("agent:auditResumedFromTheLatestCheckpoint"));
      audit.task.refresh();
    } catch (error) {
      audit.task.refresh();
      audit.tree.refresh();
      audit.slices.refresh();
      if (isAxiosError(error) && error.response?.status === 409) {
        toast.info(translate("agent:taskAlreadyRunningSynced"));
      } else {
        const detail =
          isAxiosError(error) && typeof error.response?.data?.detail === "string"
            ? error.response.data.detail.trim()
            : "";
        toast.error(
          detail
            ? `${translate("agent:couldNotResumeFromCheckpoint")}: ${detail}`
            : translate("agent:couldNotResumeFromCheckpoint"),
        );
      }
    }
    finally { setResuming(false); }
  }
  const content = "custom-scrollbar min-h-0 min-w-0 overflow-y-auto p-4 lg:p-5";
  return <div className="audit-workbench flex min-h-screen min-w-0 flex-col bg-background text-foreground lg:h-dvh lg:min-h-0 lg:overflow-hidden">
    <ResourceView resource={audit.task} label={translate("common:auditTasks")}>{task => {
      const canResume = canScan && audit.v2 && !audit.running && (
        ["partial", "failed", "cancelled", "paused"].includes(task.status) || Boolean(task.error_message) ||
        (audit.slices.data?.some(s => s.status === "failed") ?? false) ||
        (task.slices_total > 0 && task.slices_completed === 0)
      );
      const panels = [
        { key: "trace", label: translate("agent:liveTrace"), icon: Terminal },
        { key: "findings", label: translate("agent:findingsAndEvidenceChains"), icon: ShieldCheck, count: audit.findings.data?.filter(f => !audit.v2 || f.critic_verdict !== "rejected_fp").length ?? task.findings_count },
        ...(audit.v2 ? [{ key: "surface", label: translate("agent:attackSurfaceAndSharedBlackboard"), icon: Fingerprint },
          { key: "signals", label: translate("agent:sastSignalPool"), icon: ListFilter, count: audit.signals.data?.length ?? task.signals_total }] : []),
      ];
      const interruptionReasons = extractInterruptionReasons(task, audit.treeNodes);
      const isLegacyPartial = task.error_message === LEGACY_PARTIAL_MSG;
      const primaryReason = interruptionReasons[0];
      const displayErrorMessage =
        isLegacyPartial && primaryReason
          ? `${task.error_message} ${translate("agent:interruptionReasonInline", {
              reason: primaryReason.agent_name
                ? `[${formatTitle(primaryReason.agent_name)}] ${primaryReason.reason}`
                : primaryReason.reason,
            })}`
          : task.error_message;
      return <>
        <Header task={task} isRunning={audit.running} canCancel={canCancel} isCancelling={cancelling} onCancel={cancel}
          canResume={canResume} isResuming={resuming} onResume={resume} onExport={() => setExportOpen(true)} onNewAudit={onNew} />
        {displayErrorMessage && <div role="alert" className="shrink-0 border-b border-destructive/30 bg-destructive/5 px-4 py-1.5 text-xs text-destructive">
          <div className="flex flex-wrap items-center gap-2">
            <AlertTriangle className="size-3.5 shrink-0" />
            <span className="max-h-20 min-w-0 flex-1 overflow-auto break-words">{displayErrorMessage}</span>
            {interruptionReasons.length > 0 && (
              <button
                type="button"
                aria-expanded={showInterruptDetails}
                onClick={() => setShowInterruptDetails(prev => !prev)}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-destructive/35 px-2 py-0.5 text-[11px] font-medium text-destructive transition-colors hover:bg-destructive/10"
              >
                <span>
                  {showInterruptDetails
                    ? translate("agent:hideInterruptionDetails")
                    : translate("agent:interruptionDetails", { count: interruptionReasons.length })}
                </span>
                <ChevronDown className={`size-3 transition-transform ${showInterruptDetails ? "rotate-180" : ""}`} />
              </button>
            )}
          </div>
          {showInterruptDetails && interruptionReasons.length > 0 && (
            <ul className="mt-2 space-y-1.5 border-t border-destructive/20 pt-2">
              {interruptionReasons.map((item, idx) => (
                <li key={`${item.agent_id ?? "warn"}-${idx}`} className="flex flex-wrap items-start gap-x-2 gap-y-1 text-[11px]">
                  <span className="font-mono font-semibold text-destructive">
                    {item.role ? `[${formatRoleLabel(item.role)}${item.agent_name ? ` · ${formatTitle(item.agent_name)}` : ""}]` : item.agent_name ? `[${formatTitle(item.agent_name)}]` : "•"}
                  </span>
                  {item.status && (
                    <span className="font-mono text-destructive/80">
                      {statusLabels[item.status] ?? item.status}
                    </span>
                  )}
                  <span className="min-w-0 flex-1 break-words text-foreground/90">{item.reason}</span>
                  {item.agent_id && (
                    <button
                      type="button"
                      onClick={() => selectAgent(item.agent_id!)}
                      className="shrink-0 rounded border border-destructive/30 px-1.5 py-0.5 font-mono text-[10px] text-destructive hover:bg-destructive/10"
                    >
                      {translate("agent:inspectFailedAgent")}
                    </button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>}
        {audit.v2 && (
          <SteeringBar
            taskId={taskId}
            status={task.status}
            engineMode={task.engine_mode}
            running={audit.running}
            canControl={canScan || canCancel}
            onRefresh={audit.task.refresh}
          />
        )}
        <div className="flex min-h-0 min-w-0 flex-1 flex-col lg:flex-row lg:overflow-hidden">
          <Tabs value={tab} onValueChange={key => { setTab(key); setFocusId(null); setSignalId(null); }}
            className="audit-main min-h-0 min-w-0 flex-1 gap-0 border-border lg:overflow-hidden lg:border-r">
            <TraceSection active={tab === "trace"} trace={audit.trace} tree={audit.treeNodes} findingsById={findingsById}
              task={task} running={audit.running} agent={agent} onAgent={selectAgent} onFinding={selectFinding}>
              <div className="audit-tab-strip min-w-0">
                <TabsList aria-label={translate("agent:auditWorkbench")} className="h-auto w-full flex-wrap items-center justify-start gap-x-4 gap-y-0 rounded-none border-0 bg-transparent p-0">
                  {panels.map(({ key, label, icon: Icon, count }) => <TabsTrigger key={key} value={key} aria-label={label}
                    className="h-10 flex-none gap-1.5 rounded-none border-0 border-b-2 border-transparent bg-transparent px-1 py-0 text-xs font-medium tracking-normal text-muted-foreground shadow-none transition-colors hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none [&_svg]:size-3.5">
                    <Icon className="size-3.5 shrink-0" /><span>{label}</span>
                    {count != null && <span className={key === "findings" ? "font-mono text-[11px] tabular-nums text-severity-critical" : "font-mono text-[11px] tabular-nums text-muted-foreground"}>{count}</span>}
                  </TabsTrigger>)}
                </TabsList>
              </div>
            </TraceSection>
            <TabsContent value="findings" className={content}>
              <ResourceView resource={audit.findings} label={translate("agent:vulnerabilityFindings")}>{findings => <FindingsPanel key={focusId} findings={findings} legacy={!audit.v2} canTriage={canTriage} projectId={task.project_id} canVerify={canTriage || canScan} focusId={focusId} refresh={audit.findings.refresh} />}</ResourceView>
            </TabsContent>
            {audit.v2 && <>
              <TabsContent value="surface" className={content}>
                <ResourceView resource={audit.blackboard} label={translate("agent:sharedBlackboard")}>{notes => <SurfacePanel task={task} notes={notes} signals={audit.signals.data} onSignal={selectSignal} />}</ResourceView>
              </TabsContent>
              <TabsContent value="signals" className={content}>
                <ResourceView resource={audit.signals} label={translate("agent:sastSignals")}>{signals => <SignalsPanel key={signalId} signals={signals} focusId={signalId} onFinding={selectFinding} />}</ResourceView>
              </TabsContent>
            </>}
          </Tabs>
          <aside aria-label={translate("agent:auditNavigation")} className="flex min-h-0 w-full shrink-0 flex-col border-t border-border bg-background lg:w-[320px] lg:border-t-0 xl:w-[360px]">
            <AuditSidebar audit={audit} agent={agent} onAgent={selectAgent} tab={sideTab} onTab={selectSideTab} />
            <StatsPanel task={task} findings={audit.findings.data} onFindings={() => { setFocusId(null); setTab("findings"); }} />
          </aside>
        </div>
        {exportOpen && <ReportExportDialog open={exportOpen} onOpenChange={setExportOpen} task={task} findings={audit.findings.data ?? []} />}
      </>;
    }}</ResourceView>
  </div>;
}

export default function AgentAuditPage() {
  const { taskId } = useParams<{ taskId: string }>();
  const [searchParams] = useSearchParams();
  const prefillProjectId = searchParams.get("projectId") || undefined;
  const prefillTargetFile = searchParams.get("targetFile") || undefined;
  const hasPrefill = !taskId && Boolean(prefillProjectId || prefillTargetFile);
  const prefillKey = hasPrefill ? `${prefillProjectId ?? ""}\0${prefillTargetFile ?? ""}` : "";
  const [creating, setCreating] = useState(hasPrefill);
  const autoOpenedKeyRef = useRef(hasPrefill ? prefillKey : "");

  useEffect(() => {
    if (prefillKey && autoOpenedKeyRef.current !== prefillKey) {
      autoOpenedKeyRef.current = prefillKey;
      setCreating(true);
    }
  }, [prefillKey]);

  const openCreate = () => setCreating(true);
  return <AgentErrorBoundary key={taskId} taskId={taskId} onRetry={() => window.location.reload()}>
    {taskId ? <Workbench taskId={taskId} onNew={openCreate} /> : <SplashScreen onComplete={openCreate} />}
    {creating && (
      <CreateAgentTaskDialog
        open={creating}
        onOpenChange={setCreating}
        initialProjectId={prefillProjectId}
        initialTargetFile={prefillTargetFile}
      />
    )}
  </AgentErrorBoundary>;
}
