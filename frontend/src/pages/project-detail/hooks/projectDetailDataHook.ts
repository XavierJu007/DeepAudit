import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import type { AgentTask } from "@/shared/api/agentTasks";
import { getProjectCodeStats, type ProjectCodeStats } from "@/shared/api/projects";
import { api } from "@/shared/config/database";
import type { AuditTask, Project } from "@/shared/types";
import {
  buildUnifiedTasks,
  computeCombinedStats,
  fetchAllProjectAgentTasks,
} from "./projectDetailUtils";

export function useProjectDetailData(id: string | undefined) {
  const { t: translate } = useTranslation();
  const translateRef = useRef(translate);
  translateRef.current = translate;

  const [project, setProject] = useState<Project | null>(null);
  const [auditTasks, setAuditTasks] = useState<AuditTask[]>([]);
  const [agentTasks, setAgentTasks] = useState<AgentTask[]>([]);
  const [tasksProjectId, setTasksProjectId] = useState<string | null>(null);
  const [codeStats, setCodeStats] = useState<ProjectCodeStats | null>(null);
  const [codeStatsLoading, setCodeStatsLoading] = useState(false);
  const [codeStatsError, setCodeStatsError] = useState(false);
  const [loading, setLoading] = useState(true);
  const projectReqIdRef = useRef(0);

  const loadProjectData = useCallback(async () => {
    if (!id) return;
    const reqId = ++projectReqIdRef.current;

    try {
      setLoading(true);
      const [projectRes, auditTasksRes, agentTasksRes] = await Promise.allSettled([
        api.getProjectById(id),
        api.getAuditTasks(id),
        fetchAllProjectAgentTasks(id, () => reqId !== projectReqIdRef.current),
      ]);

      if (reqId !== projectReqIdRef.current) return;

      if (projectRes.status === "fulfilled") {
        setProject(projectRes.value);
      } else {
        console.error("Failed to load project:", projectRes.reason);
        setProject(null);
      }

      if (auditTasksRes.status === "fulfilled") {
        setAuditTasks(Array.isArray(auditTasksRes.value) ? auditTasksRes.value : []);
      } else {
        console.error("Failed to load audit tasks:", auditTasksRes.reason);
        setAuditTasks([]);
      }

      if (agentTasksRes.status === "fulfilled") {
        setAgentTasks(Array.isArray(agentTasksRes.value) ? agentTasksRes.value : []);
      } else {
        // do not silently swallow: log for debugging and degrade gracefully
        console.warn("Failed to load agent tasks:", agentTasksRes.reason);
        setAgentTasks([]);
      }
      setTasksProjectId(id);
    } catch (error) {
      if (reqId !== projectReqIdRef.current) return;
      console.error("Failed to load project data:", error);
      toast.error(translateRef.current("projects:couldNotLoadProjectData"));
    } finally {
      if (reqId === projectReqIdRef.current) {
        setLoading(false);
      }
    }
  }, [id]);

  useEffect(() => {
    setProject(null);
    setAuditTasks([]);
    setAgentTasks([]);
    setTasksProjectId(null);
    if (id) {
      void loadProjectData();
    }
    return () => {
      projectReqIdRef.current += 1;
    };
  }, [id, loadProjectData]);

  useEffect(() => {
    if (!id) return;
    let ignore = false;
    setCodeStats(null);
    setCodeStatsError(false);
    setCodeStatsLoading(true);
    getProjectCodeStats(id)
      .then((data) => {
        if (ignore) return;
        setCodeStats(data && typeof data === "object" && !Array.isArray(data) ? data : null);
      })
      .catch((error) => {
        if (ignore) return;
        console.warn("Failed to load project code stats:", error);
        setCodeStatsError(true);
      })
      .finally(() => {
        if (!ignore) setCodeStatsLoading(false);
      });
    return () => {
      ignore = true;
    };
  }, [id]);

  const unifiedTasks = useMemo(
    () => buildUnifiedTasks(auditTasks, agentTasks),
    [auditTasks, agentTasks],
  );

  const combinedStats = useMemo(
    () => computeCombinedStats(auditTasks, agentTasks),
    [auditTasks, agentTasks],
  );

  return {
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
  };
}
