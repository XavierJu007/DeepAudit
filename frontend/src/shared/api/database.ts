import { isAxiosError } from "axios";
import { uiLocale } from "@/i18n";
import type {
  AuditIssue,
  AuditTask,
  CodeAnalysisResult,
  CreateAuditTaskForm, 
  CreateProjectForm,
  FindingReview,
  InstantAnalysis,
  Project,
  ProjectScope,
  UsageSummary
} from "../types/index";
import type {
  EndpointAllowlistResponse,
  FetchModelsRequest,
  FetchModelsResponse,
  LLMProvider,
  MaskingPreviewRequest,
  MaskingPreviewResponse,
  UserConfigResponse,
  UserConfigUpdate,
} from "./llmConfig";
import { apiClient } from "./serverClient";

export type InstantAuditDomain = "security" | "quality" | "performance" | "all";

export interface DeterministicInstantFinding {
  rule_id: string;
  issue_domain: "security" | "quality" | "performance" | string;
  category: string;
  severity: string;
  title: string;
  title_zh?: string;
  description: string;
  file_path: string;
  line: number;
  line_start: number;
  line_end: number;
  remediation: string;
  engine: string;
  cwe_id?: string;
  code_snippet?: string;
  symbol_name?: string;
  vulnerability_type?: string;
  domain_metrics?: Record<string, unknown>;
}

export type InstantAnalysisApiResult = CodeAnalysisResult & {
  audit_domain?: InstantAuditDomain;
  deterministic_findings?: DeterministicInstantFinding[];
};

interface ProjectFilters {
  search?: string;
  source_type?: string;
  scope?: ProjectScope;
}

interface ProjectListParams extends ProjectFilters {
  skip?: number;
  limit?: number;
}

export interface RetentionPolicyInput {
  task_days: number | null;
  recycle_bin_days: number | null;
  audit_log_days: number | null;
}

export interface RetentionCounts {
  audit_tasks: number;
  agent_tasks: number;
  recycle_bin_projects: number;
  audit_logs: number;
}

export interface RetentionPreviewResult extends RetentionCounts {
  total: number;
  thresholds: RetentionPolicyInput;
}

export interface RetentionExecuteResult {
  deleted: RetentionCounts;
  total_deleted: number;
  thresholds: RetentionPolicyInput;
}

export const api = {
  // ==================== Project 相关方法 ====================

  async getProjects(params?: ProjectListParams): Promise<Project[]> {
    return (await api.getProjectsPage(params)).items;
  },

  async getProjectsPage(params?: ProjectListParams): Promise<{ items: Project[]; total: number }> {
    const { data, headers } = params
      ? await apiClient.get<Project[]>('/projects/', { params })
      : await apiClient.get<Project[]>('/projects/');
    const total = Number(headers?.['x-total-count'] ?? headers?.['X-Total-Count'] ?? data.length);
    return { items: data, total: Number.isSafeInteger(total) && total >= 0 ? total : data.length };
  },

  async getAllProjects(params?: ProjectFilters): Promise<Project[]> {
    const projects: Project[] = [];
    while (true) {
      const { items, total } = await api.getProjectsPage({ ...params, skip: projects.length, limit: 500 });
      projects.push(...items);
      if (items.length === 0 || projects.length >= total) return projects;
    }
  },

  async getProjectById(id: string): Promise<Project | null> {
    try {
      const res = await apiClient.get(`/projects/${encodeURIComponent(id)}`);
      return res.data;
    } catch (error) {
      if (isAxiosError(error) && error.response?.status === 404) return null;
      throw error;
    }
  },

  async getProjectFiles(id: string, branch?: string, excludePatterns?: string[]): Promise<Array<{ path: string; size: number }>> {
    const params: Record<string, string> = {};
    if (branch) params.branch = branch;
    if (excludePatterns && excludePatterns.length > 0) {
      params.exclude_patterns = JSON.stringify(excludePatterns);
    }
    const res = await apiClient.get(`/projects/${encodeURIComponent(id)}/files`, { params });
    return res.data;
  },

  async getProjectBranches(id: string): Promise<{ branches: string[]; default_branch: string; error?: string }> {
    const res = await apiClient.get(`/projects/${encodeURIComponent(id)}/branches`);
    return res.data;
  },

  async uploadProjectZip(id: string, file: File): Promise<{ message: string; original_filename: string; file_size: number }> {
    const formData = new FormData();
    formData.append('file', file);
    const res = await apiClient.post(`/projects/${encodeURIComponent(id)}/zip`, formData, {
      headers: { 'Content-Type': 'multipart/form-data' }
    });
    return res.data;
  },

  async createProject(project: CreateProjectForm & { owner_id?: string }): Promise<Project> {
    const res = await apiClient.post('/projects/', {
      name: project.name,
      description: project.description,
      source_type: project.source_type || 'repository',
      repository_url: project.repository_url,
      repository_type: project.repository_type,
      default_branch: project.default_branch,
      programming_languages: project.programming_languages,
    });
    return res.data;
  },

  async updateProject(id: string, updates: Partial<CreateProjectForm>): Promise<Project> {
    const res = await apiClient.put(`/projects/${encodeURIComponent(id)}`, updates);
    return res.data;
  },

  async deleteProject(id: string): Promise<void> {
    await apiClient.delete(`/projects/${encodeURIComponent(id)}`);
  },

  async getDeletedProjects(): Promise<Project[]> {
    const res = await apiClient.get('/projects/deleted');
    return res.data;
  },

  async restoreProject(id: string): Promise<void> {
    await apiClient.post(`/projects/${encodeURIComponent(id)}/restore`);
  },

  async permanentlyDeleteProject(id: string): Promise<void> {
    await apiClient.delete(`/projects/${encodeURIComponent(id)}/permanent`);
  },

  // ==================== AuditTask 相关方法 ====================

  async getAuditTasks(projectId?: string): Promise<AuditTask[]> {
    const params = projectId ? { project_id: projectId } : {};
    const res = await apiClient.get('/tasks/', { params });
    return res.data;
  },

  async getAuditTaskById(id: string): Promise<AuditTask | null> {
    try {
      const res = await apiClient.get(`/tasks/${encodeURIComponent(id)}`);
      return res.data;
    } catch (error) {
      if (isAxiosError(error) && error.response?.status === 404) return null;
      throw error;
    }
  },

  async createAuditTask(task: CreateAuditTaskForm & { created_by?: string; diff_base?: string }): Promise<AuditTask> {
    // Trigger scan on the project
    const diffBase = task.diff_base?.trim();
    const scanRequest = {
      file_paths: task.scan_config?.file_paths,
      full_scan: !task.scan_config?.file_paths || task.scan_config.file_paths.length === 0,
      exclude_patterns: task.exclude_patterns || [],
      branch_name: task.branch_name,
      ...(diffBase ? { diff_base: diffBase } : {}),
      rule_set_id: task.scan_config?.rule_set_id,
      prompt_template_id: task.scan_config?.prompt_template_id,
    };
    const res = await apiClient.post(`/projects/${encodeURIComponent(task.project_id)}/scan`, scanRequest);
    // Fetch the created task
    const taskRes = await apiClient.get(`/tasks/${encodeURIComponent(res.data.task_id)}`);
    return taskRes.data;
  },

  async cancelAuditTask(id: string): Promise<void> {
    await apiClient.post(`/tasks/${encodeURIComponent(id)}/cancel`);
  },

  // ==================== AuditIssue 相关方法 ====================

  async getAuditIssues(taskId: string): Promise<AuditIssue[]> {
    const res = await apiClient.get(`/tasks/${encodeURIComponent(taskId)}/issues`);
    return res.data;
  },

  async updateAuditIssue(
    taskId: string,
    issueId: string,
    updates: Partial<AuditIssue> & { note?: string }
  ): Promise<AuditIssue> {
    const res = await apiClient.patch(`/tasks/${encodeURIComponent(taskId)}/issues/${encodeURIComponent(issueId)}`, updates);
    return res.data;
  },

  async getAuditIssueReviews(taskId: string, issueId: string): Promise<FindingReview[]> {
    const res = await apiClient.get<FindingReview[]>(`/tasks/${encodeURIComponent(taskId)}/issues/${encodeURIComponent(issueId)}/reviews`);
    return res.data;
  },

  // ==================== InstantAnalysis 相关方法 ====================

  async runInstantAnalysis(params: {
    code: string;
    language: string;
    prompt_template_id?: string;
    audit_domain?: InstantAuditDomain;
  }): Promise<InstantAnalysisApiResult> {
    const res = await apiClient.post<InstantAnalysisApiResult>("/scan/instant", {
      code: params.code,
      language: params.language,
      prompt_template_id: params.prompt_template_id || undefined,
      audit_domain: params.audit_domain || "security",
    });
    return res.data;
  },

  async getInstantAnalyses(_userId?: string): Promise<InstantAnalysis[]> {
    const res = await apiClient.get('/scan/instant/history');
    return res.data;
  },

  async deleteInstantAnalysis(analysisId: string): Promise<void> {
    await apiClient.delete(`/scan/instant/history/${encodeURIComponent(analysisId)}`);
  },

  async deleteAllInstantAnalyses(): Promise<void> {
    await apiClient.delete('/scan/instant/history');
  },

  // ==================== 报告导出方法 ====================

  async exportTaskReportMarkdown(taskId: string): Promise<Blob> {
    const res = await apiClient.get<Blob>(`/tasks/${encodeURIComponent(taskId)}/report/markdown`, {
      params: { locale: uiLocale() },
      responseType: 'blob'
    });
    return res.data;
  },

  async exportTaskReportPDF(taskId: string): Promise<Blob> {
    const res = await apiClient.get(`/tasks/${encodeURIComponent(taskId)}/report/pdf`, {
      params: { locale: uiLocale() },
      responseType: 'blob'
    });
    return res.data;
  },

  async exportInstantReportPDF(analysisId: string): Promise<Blob> {
    const res = await apiClient.get(`/scan/instant/history/${encodeURIComponent(analysisId)}/report/pdf`, {
      params: { locale: uiLocale() },
      responseType: 'blob'
    });
    return res.data;
  },

  // ==================== 统计相关方法 ====================

  async getTaskStats(): Promise<{ issues_by_type: Record<string, number> }> {
    const res = await apiClient.get('/tasks/stats');
    return res.data;
  },

  async getUsageSummary(): Promise<UsageSummary> {
    const res = await apiClient.get<UsageSummary>('/tasks/usage-summary');
    return res.data;
  },

  async getProjectStats(scope?: ProjectScope): Promise<{
    total_projects: number;
    active_projects: number;
    total_tasks: number;
    completed_tasks: number;
    total_issues: number;
    resolved_issues: number;
    avg_quality_score: number;
  }> {
    const res = scope
      ? await apiClient.get('/projects/stats', { params: { scope } })
      : await apiClient.get('/projects/stats');
    return res.data;
  },

  // ==================== 用户配置相关方法 ====================

  async getDefaultConfig(): Promise<{
    llmConfig: UserConfigResponse["llmConfig"];
    otherConfig: UserConfigResponse["otherConfig"];
  } | null> {
    try {
      const res = await apiClient.get('/config/defaults');
      return res.data;
    } catch (error) {
      if (isAxiosError(error) && error.response?.status === 404) return null;
      throw error;
    }
  },

  async getUserConfig(): Promise<UserConfigResponse | null> {
    try {
      const res = await apiClient.get('/config/me');
      return res.data;
    } catch (error) {
      if (isAxiosError(error) && error.response?.status === 404) return null;
      throw error;
    }
  },

  async updateUserConfig(config: UserConfigUpdate): Promise<UserConfigResponse> {
    const res = await apiClient.put('/config/me', config);
    return res.data;
  },

  async deleteUserConfig(): Promise<void> {
    await apiClient.delete('/config/me');
  },

  async testLLMConnection(params: {
    provider: string;
    apiKey?: string;
    topP?: number | null;
    reasoningEffort?: string;
    customHeaders?: string;
    model?: string;
    baseUrl?: string;
  }): Promise<{
    success: boolean;
    message: string;
    model?: string;
    response?: string;
    debug?: Record<string, unknown>;
  }> {
    const res = await apiClient.post('/config/test-llm', params);
    return res.data;
  },

  async getLLMProviders(): Promise<{ providers: LLMProvider[] }> {
    const res = await apiClient.get('/config/llm-providers');
    return res.data;
  },

  async fetchLLMModels(params: FetchModelsRequest): Promise<FetchModelsResponse> {
    const res = await apiClient.post('/config/fetch-models', params);
    return res.data;
  },

  async getEndpointAllowlist(): Promise<EndpointAllowlistResponse> {
    const res = await apiClient.get('/config/endpoint-allowlist');
    return res.data;
  },

  async updateEndpointAllowlist(endpoints: string[]): Promise<EndpointAllowlistResponse> {
    const res = await apiClient.put('/config/endpoint-allowlist', { endpoints });
    return res.data;
  },

  async previewMasking(payload: MaskingPreviewRequest): Promise<MaskingPreviewResponse> {
    const res = await apiClient.post('/config/masking-preview', payload);
    return res.data;
  },

  // ==================== 数据库管理相关方法 ====================

  async exportDatabase(): Promise<{
    export_date: string;
    user_id: string;
    data: unknown;
  }> {
    const res = await apiClient.get('/database/export');
    return res.data;
  },

  async importDatabase(file: File): Promise<{
    message: string;
    imported: {
      projects: number;
      tasks: number;
      issues: number;
      analyses: number;
      config: number;
    };
  }> {
    const formData = new FormData();
    formData.append('file', file);

    const res = await apiClient.post('/database/import', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
    });
    return res.data;
  },

  async clearDatabase(): Promise<{
    message: string;
    deleted: {
      projects: number;
      tasks: number;
      issues: number;
      analyses: number;
      config: number;
    };
  }> {
    const res = await apiClient.delete('/database/clear');
    return res.data;
  },

  async previewRetention(policy: RetentionPolicyInput): Promise<RetentionPreviewResult> {
    const res = await apiClient.post<RetentionPreviewResult>('/database/retention/preview', policy);
    return res.data;
  },

  async executeRetention(policy: RetentionPolicyInput): Promise<RetentionExecuteResult> {
    const res = await apiClient.post<RetentionExecuteResult>('/database/retention/execute', policy);
    return res.data;
  },

  // ==================== 数据库统计和健康检查 ====================

  async getDatabaseStats(): Promise<{
    total_projects: number;
    active_projects: number;
    total_tasks: number;
    completed_tasks: number;
    pending_tasks: number;
    running_tasks: number;
    failed_tasks: number;
    total_issues: number;
    open_issues: number;
    resolved_issues: number;
    critical_issues: number;
    high_issues: number;
    medium_issues: number;
    low_issues: number;
    total_analyses: number;
    total_members: number;
    has_config: boolean;
  }> {
    const res = await apiClient.get('/database/stats');
    return res.data;
  },

  async checkDatabaseHealth(): Promise<{
    status: 'healthy' | 'warning' | 'error';
    database_connected: boolean;
    total_records: number;
    last_backup_date: string | null;
    issues: string[];
    warnings: string[];
  }> {
    const res = await apiClient.get('/database/health');
    return res.data;
  }
};
