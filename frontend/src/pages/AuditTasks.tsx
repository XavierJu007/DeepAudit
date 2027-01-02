/**
 * Audit Tasks Page
 * Cyberpunk Terminal Aesthetic
 * 支持普通审计任务和Agent审计任务
 */

import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";

import CreateTaskDialog from "@/components/audit/CreateTaskDialog";
import TerminalProgressDialog, { getTerminalTaskType } from "@/components/audit/TerminalProgressDialog";
import ExportReportDialog from "@/components/reports/ExportReportDialog";
import ReportExportDialog from "@/pages/AgentAudit/components/LazyReportExportDialog";
import type { AuditDomain } from "@/shared/api/agentTasks";

import { AgentTasksList } from "./audit-tasks/AgentTasksList";
import { AuditTasksControls } from "./audit-tasks/AuditTasksControls";
import { RegularTasksList } from "./audit-tasks/RegularTasksList";
import { computeTaskStats, resolveTaskDomain, type TaskTab } from "./audit-tasks/taskUtils";
import { useAuditTasksData } from "./audit-tasks/useAuditTasksData";

export default function AuditTasks() {
  const { t: translate } = useTranslation();
  const navigate = useNavigate();
  const [activeTab, setActiveTab] = useState<TaskTab>("agent"); // 默认显示Agent任务
  const [searchTerm, setSearchTerm] = useState("");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [domainFilter, setDomainFilter] = useState<"any" | AuditDomain>("any");
  const [showCreateDialog, setShowCreateDialog] = useState(false);
  const [showTerminal, setShowTerminal] = useState(false);
  const [currentTaskId, setCurrentTaskId] = useState<string | null>(null);

  const {
    tasks,
    loading,
    loadTasks,
    cancellingTaskId,
    handleCancelTask,
    agentTasks,
    agentLoading,
    cancellingAgentTaskId,
    handleCancelAgentTask,
    exportingTaskId,
    showExportDialog,
    setShowExportDialog,
    exportTask,
    exportIssues,
    handleOpenExportDialog,
    showAgentExportDialog,
    setShowAgentExportDialog,
    exportAgentTask,
    exportAgentFindings,
    handleOpenAgentExportDialog,
  } = useAuditTasksData();

  const currentTaskType = getTerminalTaskType(tasks.find((task) => task.id === currentTaskId)) ?? "repository";

  const handleFastScanStarted = (taskId: string) => {
    setCurrentTaskId(taskId);
    setShowTerminal(true);
  };

  const filteredTasks = tasks.filter((task) => {
    const matchesSearch =
      task.project?.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
      task.task_type.toLowerCase().includes(searchTerm.toLowerCase());
    const matchesStatus = statusFilter === "all" || task.status === statusFilter;
    return matchesSearch && matchesStatus;
  });

  const filteredAgentTasks = agentTasks.filter((task) => {
    const matchesSearch =
      (task.name || "").toLowerCase().includes(searchTerm.toLowerCase()) ||
      task.task_type.toLowerCase().includes(searchTerm.toLowerCase());
    const matchesStatus = statusFilter === "all" || task.status === statusFilter;
    const matchesDomain = domainFilter === "any" || resolveTaskDomain(task) === domainFilter;
    return matchesSearch && matchesStatus && matchesDomain;
  });

  // 统计数据
  const regularStats = computeTaskStats(tasks);
  const agentStats = computeTaskStats(agentTasks);
  const currentStats = activeTab === "agent" ? agentStats : regularStats;

  if ((activeTab === "regular" && loading) || (activeTab === "agent" && agentLoading)) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="text-center space-y-4">
          <div className="loading-spinner mx-auto" />
          <p className="text-muted-foreground font-mono text-sm uppercase tracking-wider">
            {translate("audit:loadingTaskData")}
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6 cyber-bg-elevated min-h-screen relative">
      {/* Grid background */}
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      <AuditTasksControls
        activeTab={activeTab}
        onTabChange={setActiveTab}
        agentStats={agentStats}
        regularStats={regularStats}
        currentStats={currentStats}
        searchTerm={searchTerm}
        onSearchTermChange={setSearchTerm}
        statusFilter={statusFilter}
        onStatusFilterChange={setStatusFilter}
        onNewRegularTask={() => setShowCreateDialog(true)}
        onNewAgentAudit={() => navigate("/")}
      />

      {/* Agent Task List */}
      {activeTab === "agent" && (
        <AgentTasksList
          tasks={filteredAgentTasks}
          searchTerm={searchTerm}
          statusFilter={statusFilter}
          domainFilter={domainFilter}
          onDomainFilterChange={setDomainFilter}
          cancellingAgentTaskId={cancellingAgentTaskId}
          exportingTaskId={exportingTaskId}
          onCancelTask={handleCancelAgentTask}
          onOpenExportDialog={handleOpenAgentExportDialog}
          onCreateAgentAudit={() => navigate("/")}
        />
      )}

      {/* Regular Task List */}
      {activeTab === "regular" && (
        <RegularTasksList
          tasks={filteredTasks}
          searchTerm={searchTerm}
          statusFilter={statusFilter}
          cancellingTaskId={cancellingTaskId}
          exportingTaskId={exportingTaskId}
          onCancelTask={handleCancelTask}
          onOpenExportDialog={handleOpenExportDialog}
          onCreateTask={() => setShowCreateDialog(true)}
        />
      )}

      {/* Create Task Dialog */}
      <CreateTaskDialog
        open={showCreateDialog}
        onOpenChange={setShowCreateDialog}
        onTaskCreated={loadTasks}
        onFastScanStarted={handleFastScanStarted}
      />

      {/* Terminal Progress Dialog for Fast Scan */}
      <TerminalProgressDialog
        open={showTerminal}
        onOpenChange={setShowTerminal}
        taskId={currentTaskId}
        taskType={currentTaskType}
      />

      {/* 快速扫描任务导出对话框 */}
      {exportTask && (
        <ExportReportDialog
          open={showExportDialog}
          onOpenChange={setShowExportDialog}
          task={exportTask}
          issues={exportIssues}
        />
      )}

      {/* Agent 任务导出对话框 */}
      {exportAgentTask && (
        <ReportExportDialog
          open={showAgentExportDialog}
          onOpenChange={setShowAgentExportDialog}
          task={exportAgentTask}
          findings={exportAgentFindings}
        />
      )}
    </div>
  );
}
