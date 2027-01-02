import { type FormEvent, useCallback, useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  type AgentTask,
  compareAgentTasks,
  getAgentTasks,
  listProjectRegressions,
  type RegressionComparisonItem,
  type RegressionSnapshotSummary,
  type TaskComparisonResponse,
} from "@/shared/api/agentTasks";
import { buildBaselineOptions, pickDefaultBaselineId } from "./helpers";
import type { BaselineOption, RegressionLifecycleBucket } from "./types";

export interface UseRegressionCompareResult {
  snapshots: RegressionSnapshotSummary[];
  loadingMeta: boolean;
  baselineOptions: BaselineOption[];
  selectedBaselineId: string;
  setSelectedBaselineId: (baselineId: string) => void;
  manualBaselineId: string;
  setManualBaselineId: (value: string) => void;
  comparison: TaskComparisonResponse | null;
  loadingCompare: boolean;
  compareError: string | null;
  activeBucket: RegressionLifecycleBucket;
  setActiveBucket: (bucket: RegressionLifecycleBucket) => void;
  activeItems: RegressionComparisonItem[];
  handleManualSubmit: (event: FormEvent<HTMLFormElement>) => void;
  handleRefresh: () => void;
}

/** Manage baseline discovery, task comparison fetching, and lifecycle bucket selection. */
export function useRegressionCompare(
  taskId: string,
  projectId: string,
): UseRegressionCompareResult {
  const { t: translate } = useTranslation();
  const [tasks, setTasks] = useState<AgentTask[]>([]);
  const [snapshots, setSnapshots] = useState<RegressionSnapshotSummary[]>([]);
  const [loadingMeta, setLoadingMeta] = useState(true);
  const [selectedBaselineId, setSelectedBaselineId] = useState<string>("");
  const [manualBaselineId, setManualBaselineId] = useState<string>("");
  const [comparison, setComparison] = useState<TaskComparisonResponse | null>(null);
  const [loadingCompare, setLoadingCompare] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [activeBucket, setActiveBucket] = useState<RegressionLifecycleBucket>("new");
  const [reloadNonce, setReloadNonce] = useState(0);

  // Load candidate baseline tasks and historical regression snapshots for this project.
  useEffect(() => {
    if (!projectId) {
      setTasks([]);
      setSnapshots([]);
      setLoadingMeta(false);
      return;
    }

    const controller = new AbortController();
    setLoadingMeta(true);

    Promise.allSettled([
      getAgentTasks({ project_id: projectId, limit: 50 }),
      listProjectRegressions(projectId, controller.signal),
    ]).then(([tasksResult, regressionsResult]) => {
      if (controller.signal.aborted) return;

      const loadedTasks =
        tasksResult.status === "fulfilled" && Array.isArray(tasksResult.value)
          ? tasksResult.value.filter((item) => item.id !== taskId)
          : [];
      const loadedSnapshots =
        regressionsResult.status === "fulfilled" &&
        Array.isArray(regressionsResult.value?.items)
          ? regressionsResult.value.items
          : [];

      setTasks(loadedTasks);
      setSnapshots(loadedSnapshots);
      setSelectedBaselineId((prev) =>
        pickDefaultBaselineId(loadedSnapshots, loadedTasks, taskId, prev),
      );
      setLoadingMeta(false);
    });

    return () => controller.abort();
  }, [projectId, taskId]);

  const baselineOptions = useMemo<BaselineOption[]>(
    () => buildBaselineOptions(tasks, snapshots, selectedBaselineId, taskId),
    [tasks, snapshots, selectedBaselineId, taskId],
  );

  // Fetch comparison whenever selectedBaselineId changes (or user retries).
  useEffect(() => {
    const baseId = selectedBaselineId.trim();
    if (!taskId || !baseId || baseId === taskId) {
      setComparison(null);
      setCompareError(null);
      setLoadingCompare(false);
      return;
    }

    const controller = new AbortController();
    setLoadingCompare(true);
    setCompareError(null);

    compareAgentTasks(taskId, baseId, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        setComparison(res);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        const message =
          err instanceof Error && err.message.trim()
            ? err.message
            : translate("agent:compareLoadFailed", {
                defaultValue: "Failed to load regression comparison",
              });
        setCompareError(message);
        setComparison(null);
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoadingCompare(false);
        }
      });

    return () => controller.abort();
  }, [taskId, selectedBaselineId, reloadNonce, translate]);

  const handleManualSubmit = useCallback(
    (event: FormEvent<HTMLFormElement>) => {
      event.preventDefault();
      const trimmed = manualBaselineId.trim();
      if (!trimmed || trimmed === taskId) return;
      if (trimmed === selectedBaselineId) {
        setReloadNonce((n) => n + 1);
      } else {
        setSelectedBaselineId(trimmed);
      }
    },
    [manualBaselineId, selectedBaselineId, taskId],
  );

  const handleRefresh = useCallback(() => {
    if (!selectedBaselineId) return;
    setReloadNonce((n) => n + 1);
  }, [selectedBaselineId]);

  const activeItems: RegressionComparisonItem[] = useMemo(() => {
    if (!comparison) return [];
    const list = comparison[activeBucket];
    return Array.isArray(list) ? list : [];
  }, [comparison, activeBucket]);

  return {
    snapshots,
    loadingMeta,
    baselineOptions,
    selectedBaselineId,
    setSelectedBaselineId,
    manualBaselineId,
    setManualBaselineId,
    comparison,
    loadingCompare,
    compareError,
    activeBucket,
    setActiveBucket,
    activeItems,
    handleManualSubmit,
    handleRefresh,
  };
}
