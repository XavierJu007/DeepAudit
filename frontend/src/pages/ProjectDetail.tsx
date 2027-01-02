/**
 * Project Detail Page
 * Cyberpunk Terminal Aesthetic
 */

import { useCallback, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useParams } from "react-router-dom";
import { AlertTriangle, ArrowLeft } from "lucide-react";
import { toast } from "sonner";

import CreateTaskDialog from "@/components/audit/CreateTaskDialog";
import TerminalProgressDialog from "@/components/audit/TerminalProgressDialog";
import { TriageMemoryPanel } from "@/components/audit/TriageMemoryPanel";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { AutomationTab } from "@/pages/project-detail/components/AutomationTab";
import { GovernancePanel } from "@/pages/project-detail/components/GovernancePanel";
import { ProjectDetailHeader } from "@/pages/project-detail/components/ProjectDetailHeader";
import { ProjectDetailOverviewTab } from "@/pages/project-detail/components/ProjectDetailOverviewTab";
import { ProjectDetailSettingsTab } from "@/pages/project-detail/components/ProjectDetailSettingsTab";
import {
  renderTaskStatusBadge,
  renderTaskStatusIcon,
} from "@/pages/project-detail/components/ProjectDetailTaskStatus";
import { ProjectIssuesTab } from "@/pages/project-detail/components/ProjectIssuesTab";
import { ProjectMembersTab } from "@/pages/project-detail/components/ProjectMembersTab";
import { ProjectTasksTab } from "@/pages/project-detail/components/ProjectTasksTab";
import { ReachableScaPanel } from "@/pages/project-detail/components/ReachableScaPanel";
import { RouteMatrixTab } from "@/pages/project-detail/components/RouteMatrixTab";
import { useProjectDetailData } from "@/pages/project-detail/hooks/projectDetailDataHook";
import { useProjectDetailIssues } from "@/pages/project-detail/hooks/projectDetailIssuesHook";
import { useProjectDetailSettings } from "@/pages/project-detail/hooks/projectDetailSettingsHook";
import { formatProjectDate } from "@/pages/project-detail/hooks/projectDetailUtils";
import { useAuth } from "@/shared/context/AuthContext";
import { getProjectCapabilities } from "@/shared/utils/permissions";

export default function ProjectDetail() {
  const { t: translate } = useTranslation();
  const { id } = useParams<{ id: string }>();
  const { user } = useAuth();

  const {
    project,
    auditTasks,
    agentTasks,
    tasksProjectId,
    codeStats,
    codeStatsLoading,
    codeStatsError,
    loading,
    loadProjectData,
    unifiedTasks,
    combinedStats,
  } = useProjectDetailData(id);

  const caps = getProjectCapabilities(project, user);
  const currentTaskType = project?.source_type === "zip" ? "zip" : "repository";

  const [activeTab, setActiveTab] = useState("overview");
  const [showCreateTaskDialog, setShowCreateTaskDialog] = useState(false);
  const [showTerminalDialog, setShowTerminalDialog] = useState(false);
  const [currentTaskId, setCurrentTaskId] = useState<string | null>(null);

  useEffect(() => {
    setShowCreateTaskDialog(false);
    setShowTerminalDialog(false);
    setCurrentTaskId(null);
  }, [id]);

  const {
    loadingIssues,
    failedIssueFetches,
    issuesSummary,
    latestProblems,
    handleStatusChange,
  } = useProjectDetailIssues({
    id,
    tasksProjectId,
    activeTab,
    auditTasks,
    agentTasks,
  });

  const {
    editForm,
    setEditForm,
    handleOpenSettings,
    handleSaveSettings,
    handleToggleLanguage,
  } = useProjectDetailSettings({
    id,
    project,
    canEdit: caps.can_edit,
    activeTab,
    setActiveTab,
    onProjectUpdated: loadProjectData,
  });

  const openCreateTaskDialog = useCallback(() => {
    setShowCreateTaskDialog(true);
  }, []);

  const handleTaskCreated = useCallback(() => {
    toast.success(translate("projects:auditTaskCreated"), {
      description: translate("projects:auditsUsuallyTakeAtLeastAMinuteDependingOn"),
      duration: 5000,
    });
    void loadProjectData();
  }, [translate, loadProjectData]);

  const handleFastScanStarted = useCallback((taskId: string) => {
    setCurrentTaskId(taskId);
    setShowTerminalDialog(true);
  }, []);

  const renderStatusBadge = useCallback(
    (status: string) => renderTaskStatusBadge(status, translate),
    [translate],
  );

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="text-center space-y-4">
          <div className="loading-spinner mx-auto" />
          <p className="text-muted-foreground font-mono text-sm uppercase tracking-wider">
            {translate("projects:loadingProjectData")}
          </p>
        </div>
      </div>
    );
  }

  if (!project) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="p-8 text-center">
          <AlertTriangle className="w-16 h-16 text-rose-600 dark:text-rose-400 mx-auto mb-4" />
          <h2 className="text-2xl font-bold text-foreground mb-2 uppercase">
            {translate("projects:projectNotFound")}
          </h2>
          <p className="text-muted-foreground mb-4 font-mono">
            {translate("projects:checkTheProjectId")}
          </p>
          <Link to="/projects">
            <Button className="cyber-btn-primary">
              <ArrowLeft className="w-4 h-4 mr-2" />
              {translate("projects:backToProjects")}
            </Button>
          </Link>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6 lg:px-8 cyber-bg-elevated min-h-screen relative">
      {/* Grid background */}
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      <ProjectDetailHeader
        project={project}
        combinedStats={combinedStats}
        canScan={caps.can_scan}
        canEdit={caps.can_edit}
        onRunAudit={openCreateTaskDialog}
        onOpenSettings={handleOpenSettings}
      />

      {/* 主要内容 */}
      <Tabs
        value={activeTab}
        onValueChange={(tab) => (tab === "settings" ? handleOpenSettings() : setActiveTab(tab))}
        className="w-full relative z-10"
      >
        <div className="overflow-x-auto">
          <TabsList className="flex w-full min-w-max items-center justify-start gap-4 bg-transparent border-0 border-b border-border/60 p-0 h-auto rounded-none">
            {[
              ["overview", "common:projectOverview"],
              ["tasks", "common:auditTasks"],
              ["issues", "projects:issueManagement"],
              ["route-matrix", "projects:routeMatrix"],
              ["governance", "projects:governanceTab"],
              ["reachable-sca", "projects:reachableScaTab"],
              ["automation", "projects:automationTab"],
              ["members", "projects:members"],
              ...(caps.can_edit ? [["settings", "projects:projectSettings"]] : []),
            ].map(([value, label]) => (
              <TabsTrigger
                key={value}
                value={value}
                className="flex-none h-auto rounded-none border-0 border-b-2 border-transparent -mb-px px-3 pb-2.5 pt-1.5 text-xs sm:text-sm font-medium text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none motion-reduce:transition-none whitespace-nowrap"
              >
                {translate(label)}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>

        <TabsContent value="overview" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <ProjectDetailOverviewTab
            project={project}
            unifiedTasks={unifiedTasks}
            codeStats={codeStats}
            codeStatsLoading={codeStatsLoading}
            codeStatsError={codeStatsError}
          />
        </TabsContent>

        <TabsContent value="tasks" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <ProjectTasksTab
            unifiedTasks={unifiedTasks}
            canCreateTask={caps.can_scan}
            onCreateTask={openCreateTaskDialog}
            formatDate={formatProjectDate}
            renderStatusBadge={renderStatusBadge}
            renderStatusIcon={renderTaskStatusIcon}
          />
        </TabsContent>

        <TabsContent value="issues" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <ProjectIssuesTab
            hasAnyTasks={auditTasks.length > 0 || agentTasks.length > 0}
            issuesSummary={issuesSummary}
            loading={loadingIssues}
            failedTasksCount={failedIssueFetches}
            latestProblems={latestProblems}
            formatDate={formatProjectDate}
            onStatusChange={caps.can_triage ? handleStatusChange : undefined}
          />
        </TabsContent>

        <TabsContent value="route-matrix" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <RouteMatrixTab key={project.id} projectId={project.id} />
        </TabsContent>

        <TabsContent value="governance" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <GovernancePanel key={project.id} projectId={project.id} canTriage={caps.can_triage} />
          <div className="border-t border-border/60 pt-6">
            <TriageMemoryPanel key={project.id} projectId={project.id} canDelete={caps.can_edit} />
          </div>
        </TabsContent>

        <TabsContent value="reachable-sca" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <ReachableScaPanel key={project.id} projectId={project.id} />
        </TabsContent>

        <TabsContent value="automation" className="data-[state=active]:flex flex-col gap-6 mt-6">
          <AutomationTab
            key={project.id}
            projectId={project.id}
            canManage={caps.can_edit}
            defaultBranch={project.default_branch}
          />
        </TabsContent>

        <TabsContent value="members" className="mt-6">
          <ProjectMembersTab key={project.id} project={project} />
        </TabsContent>

        {caps.can_edit && (
          <TabsContent value="settings" className="data-[state=active]:flex flex-col gap-6 mt-6">
            <ProjectDetailSettingsTab
              projectId={project.id}
              editForm={editForm}
              onEditFormChange={setEditForm}
              onToggleLanguage={handleToggleLanguage}
              onSaveSettings={handleSaveSettings}
            />
          </TabsContent>
        )}
      </Tabs>

      {/* 创建任务对话框 */}
      {caps.can_scan && (
        <CreateTaskDialog
          open={showCreateTaskDialog}
          onOpenChange={setShowCreateTaskDialog}
          onTaskCreated={handleTaskCreated}
          onFastScanStarted={handleFastScanStarted}
          preselectedProjectId={id}
        />
      )}

      {/* 终端进度对话框 */}
      <TerminalProgressDialog
        open={showTerminalDialog}
        onOpenChange={setShowTerminalDialog}
        taskId={currentTaskId}
        taskType={currentTaskType}
      />
    </div>
  );
}
