import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import {
  type NornelleIntegrationStatus,
  type NornelleSelfCheckResult,
  nornelleIntegrationApi,
} from "@/shared/api/nornelleIntegration";
import {
  DEFAULT_ENDPOINTS,
  extractErrorMessage,
  type NornelleEndpointItem,
  resolveEndpointUrl,
} from "./helpers";

export function useNornelleIntegration(isAdmin: boolean) {
  const { t: translate } = useTranslation();

  const [status, setStatus] = useState<NornelleIntegrationStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);
  const [selfCheck, setSelfCheck] = useState<NornelleSelfCheckResult | null>(null);
  const [clearingCache, setClearingCache] = useState(false);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const requestIdRef = useRef(0);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const loadStatus = useCallback(async () => {
    const requestId = ++requestIdRef.current;
    setLoading(true);
    setLoadError(null);
    try {
      const data = await nornelleIntegrationApi.getStatus();
      if (requestId === requestIdRef.current) {
        setStatus(data);
      }
    } catch (error) {
      if (requestId === requestIdRef.current) {
        setLoadError(extractErrorMessage(error, translate("system:nornelleLoadFailed")));
      }
    } finally {
      if (requestId === requestIdRef.current) {
        setLoading(false);
      }
    }
  }, [translate]);

  useEffect(() => {
    void loadStatus();
    return () => {
      requestIdRef.current += 1;
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, [loadStatus]);

  const endpoints = useMemo<NornelleEndpointItem[]>(() => {
    const origin = window.location.origin;
    return [
      {
        key: "stream_ndjson",
        labelKey: "system:nornelleEndpointNdjson",
        url: resolveEndpointUrl(
          origin,
          status?.endpoints.stream_ndjson || DEFAULT_ENDPOINTS.stream_ndjson,
        ),
      },
      {
        key: "stream_grpc",
        labelKey: "system:nornelleEndpointGrpc",
        url: resolveEndpointUrl(
          origin,
          status?.endpoints.stream_grpc || DEFAULT_ENDPOINTS.stream_grpc,
        ),
      },
      {
        key: "mcp_http",
        labelKey: "system:nornelleEndpointMcp",
        url: resolveEndpointUrl(
          origin,
          status?.endpoints.mcp_http || DEFAULT_ENDPOINTS.mcp_http,
        ),
      },
    ];
  }, [status?.endpoints]);

  const handleCopy = async (key: string, label: string, url: string) => {
    try {
      await navigator.clipboard.writeText(url);
      setCopiedKey(key);
      if (copyTimerRef.current) {
        clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = setTimeout(() => {
        setCopiedKey((current) => (current === key ? null : current));
      }, 2000);
      toast.success(translate("system:nornelleEndpointCopied", { label }));
    } catch {
      toast.error(translate("system:nornelleCopyFailed"));
    }
  };

  const handleSelfCheck = async () => {
    if (checking) return;
    setChecking(true);
    try {
      const result = await nornelleIntegrationApi.runSelfCheck();
      setSelfCheck(result);
      if (result.ok) {
        toast.success(translate("system:nornelleSelfCheckPassed"));
      } else {
        toast.error(translate("system:nornelleSelfCheckFailed"));
      }
    } catch (error) {
      const message = extractErrorMessage(error, translate("common:unknown"));
      toast.error(translate("system:nornelleSelfCheckError", { message }));
    } finally {
      setChecking(false);
    }
  };

  const handleClearCache = async () => {
    if (!isAdmin || clearingCache) return;
    setClearingCache(true);
    try {
      const result = await nornelleIntegrationApi.clearCache();
      toast.success(translate("system:nornelleCacheCleared", { count: result.cleared }));
      setStatus((prev) => (prev ? { ...prev, cache: result.cache } : prev));
      await loadStatus();
    } catch (error) {
      const message = extractErrorMessage(error, translate("common:unknown"));
      toast.error(translate("system:nornelleCacheClearFailed", { message }));
    } finally {
      setClearingCache(false);
    }
  };

  return {
    status,
    loading,
    loadError,
    checking,
    selfCheck,
    clearingCache,
    copiedKey,
    endpoints,
    loadStatus,
    handleCopy,
    handleSelfCheck,
    handleClearCache,
  };
}
