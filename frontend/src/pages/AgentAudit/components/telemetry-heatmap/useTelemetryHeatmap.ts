import axios from "axios";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import {
  getTaskTelemetryHeatmap,
  type TaskTelemetryHeatmap,
} from "@/shared/api/observabilityLab";

export interface UseTelemetryHeatmapResult {
  data: TaskTelemetryHeatmap | null;
  loading: boolean;
  error: string | null;
  handleRefresh: () => void;
}

export function useTelemetryHeatmap(
  taskId: string,
  expanded: boolean,
): UseTelemetryHeatmapResult {
  const { t: translate } = useTranslation();
  const [data, setData] = useState<TaskTelemetryHeatmap | null>(null);
  const loadedKeyRef = useRef<string | null>(null);
  const prevTaskIdRef = useRef(taskId);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [reloadNonce, setReloadNonce] = useState(0);

  useEffect(() => {
    if (prevTaskIdRef.current !== taskId) {
      prevTaskIdRef.current = taskId;
      loadedKeyRef.current = null;
      setData(null);
      setError(null);
    }
    if (!expanded || !taskId) return;
    const requestKey = `${taskId}:${reloadNonce}`;
    if (loadedKeyRef.current === requestKey) return;

    const controller = new AbortController();
    setLoading(true);
    setError(null);

    getTaskTelemetryHeatmap(taskId, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        loadedKeyRef.current = requestKey;
        setData(res);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted || axios.isCancel(err)) return;
        const msg =
          axios.isAxiosError(err) && typeof err.response?.data?.detail === "string"
            ? err.response.data.detail
            : err instanceof Error && err.message
              ? err.message
              : translate("agent:telemetryHeatmapLoadFailed", {
                  defaultValue: "遥测热力图加载失败",
                });
        setError(msg);
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      });

    return () => {
      controller.abort();
    };
  }, [expanded, taskId, reloadNonce, translate]);

  const handleRefresh = () => {
    setReloadNonce((n) => n + 1);
  };

  return { data, loading, error, handleRefresh };
}
