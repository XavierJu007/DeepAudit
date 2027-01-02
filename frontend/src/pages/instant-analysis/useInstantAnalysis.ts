import axios from "axios";
import type React from "react";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { CodeAnalysisEngine } from "@/features/analysis/services";
import type {
  InstantAnalysisApiResult,
  InstantAuditDomain,
} from "@/shared/api/database";
import { getPromptTemplates, type PromptTemplate } from "@/shared/api/prompts";
import { api } from "@/shared/config/database";
import type { InstantAnalysis as InstantAnalysisType } from "@/shared/types";
import {
  buildUnifiedFindings,
  DOMAIN_OPTIONS,
  detectLanguageFromFilename,
  EXAMPLE_CODES,
  type ExampleLanguage,
  filterUnifiedFindings,
  type SeverityFilter,
} from "./instantAnalysisUtils";

export function useInstantAnalysis() {
  const { t: translate, i18n } = useTranslation();
  const isZh = (i18n.language || "").toLowerCase().startsWith("zh");

  const [code, setCode] = useState("");
  const [language, setLanguage] = useState("");
  const [auditDomain, setAuditDomain] = useState<InstantAuditDomain>("security");
  const [analyzing, setAnalyzing] = useState(false);
  const [result, setResult] = useState<InstantAnalysisApiResult | null>(null);
  const [analysisTime, setAnalysisTime] = useState(0);
  const [exportDialogOpen, setExportDialogOpen] = useState(false);
  const [currentAnalysisId, setCurrentAnalysisId] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>("all");

  const [showHistory, setShowHistory] = useState(false);
  const [historyRecords, setHistoryRecords] = useState<InstantAnalysisType[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [selectedHistoryId, setSelectedHistoryId] = useState<string | null>(null);

  const [promptTemplates, setPromptTemplates] = useState<PromptTemplate[]>([]);
  const [selectedPromptTemplateId, setSelectedPromptTemplateId] = useState<string>("");

  const supportedLanguages = CodeAnalysisEngine.getSupportedLanguages();

  useEffect(() => {
    let active = true;
    const loadTemplates = async () => {
      try {
        const res = await getPromptTemplates({ is_active: true });
        if (!active) return;
        setPromptTemplates(res.items);
        const defaultTemplate = res.items.find((t) => t.is_default);
        if (defaultTemplate) setSelectedPromptTemplateId(defaultTemplate.id);
        else if (res.items.length > 0) setSelectedPromptTemplateId(res.items[0].id);
      } catch {
        // Non-blocking: backend falls back to default prompt template
      }
    };
    void loadTemplates();
    return () => {
      active = false;
    };
  }, []);

  const loadHistory = async () => {
    setLoadingHistory(true);
    try {
      setHistoryRecords(await api.getInstantAnalyses());
    } catch {
      toast.error(translate("audit:couldNotLoadHistory"));
    } finally {
      setLoadingHistory(false);
    }
  };

  const toggleHistory = () => {
    if (!showHistory) void loadHistory();
    setShowHistory((prev) => !prev);
  };

  const viewHistoryRecord = (record: InstantAnalysisType) => {
    try {
      const parsed = JSON.parse(record.analysis_result) as InstantAnalysisApiResult;
      setResult(parsed);
      setLanguage(record.language);
      if (parsed.audit_domain && DOMAIN_OPTIONS.includes(parsed.audit_domain)) {
        setAuditDomain(parsed.audit_domain);
      }
      setAnalysisTime(record.analysis_time);
      setSelectedHistoryId(record.id);
      setCurrentAnalysisId(record.id);
      setSeverityFilter("all");
      setShowHistory(false);
      toast.success(translate("audit:previousAnalysisLoaded"));
    } catch {
      toast.error(translate("audit:couldNotReadAnalysisHistory"));
    }
  };

  const deleteHistoryRecord = async (e: React.MouseEvent, recordId: string) => {
    e.stopPropagation();
    try {
      await api.deleteInstantAnalysis(recordId);
      setHistoryRecords((prev) => prev.filter((r) => r.id !== recordId));
      if (selectedHistoryId === recordId) {
        setSelectedHistoryId(null);
        setResult(null);
      }
      toast.success(translate("common:deleted"));
    } catch {
      toast.error(translate("common:couldNotDelete"));
    }
  };

  const clearAllHistory = async () => {
    if (!confirm(translate("audit:permanentlyClearAllAnalysisHistory"))) return;
    try {
      await api.deleteAllInstantAnalyses();
      setHistoryRecords([]);
      setSelectedHistoryId(null);
      toast.success(translate("audit:analysisHistoryCleared"));
    } catch {
      toast.error(translate("audit:couldNotClearHistory"));
    }
  };

  const handleAnalyze = async () => {
    if (!code.trim()) {
      toast.error(translate("audit:enterTheCodeToAnalyze"));
      return;
    }
    if (!language) {
      toast.error(translate("audit:selectAProgrammingLanguage"));
      return;
    }

    setAnalyzing(true);
    try {
      const startTime = Date.now();
      const analysisResult = await api.runInstantAnalysis({
        code,
        language,
        prompt_template_id: selectedPromptTemplateId || undefined,
        audit_domain: auditDomain,
      });
      const duration = (Date.now() - startTime) / 1000;
      setResult(analysisResult);
      setAnalysisTime(analysisResult.analysis_time || duration);
      setCurrentAnalysisId(analysisResult.analysis_id || null);
      setSeverityFilter("all");
      const totalHits =
        (analysisResult.issues?.length ?? 0) +
        (analysisResult.deterministic_findings?.length ?? 0);
      toast.success(translate("audit:analysisCompleteFoundIssues", { length: totalHits }));
    } catch (error: unknown) {
      const message = axios.isAxiosError(error)
        ? error.response?.data?.detail || error.message
        : error instanceof Error
          ? error.message
          : translate("audit:analysisFailedTryAgainLater");
      toast.error(message);
    } finally {
      setAnalyzing(false);
    }
  };

  const handleFileUpload = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (e) => {
      setCode((e.target?.result as string) || "");
      const detected = detectLanguageFromFilename(file.name);
      if (detected) setLanguage(detected);
    };
    reader.readAsText(file);
  };

  const applyExampleCode = (lang: ExampleLanguage) => {
    setCode(EXAMPLE_CODES[lang]);
    setLanguage(lang);
  };

  const clearAnalysis = () => {
    setCode("");
    setLanguage("");
    setResult(null);
    setAnalysisTime(0);
    setSeverityFilter("all");
  };

  const unifiedFindings = useMemo(
    () => buildUnifiedFindings(result, isZh, translate),
    [result, isZh, translate],
  );

  const deterministicCount = useMemo(
    () => unifiedFindings.filter((item) => item.source === "deterministic").length,
    [unifiedFindings],
  );

  const filteredFindings = useMemo(
    () => filterUnifiedFindings(unifiedFindings, severityFilter),
    [unifiedFindings, severityFilter],
  );

  return {
    code,
    setCode,
    language,
    setLanguage,
    auditDomain,
    setAuditDomain,
    analyzing,
    result,
    analysisTime,
    exportDialogOpen,
    setExportDialogOpen,
    currentAnalysisId,
    severityFilter,
    setSeverityFilter,
    showHistory,
    setShowHistory,
    historyRecords,
    loadingHistory,
    selectedHistoryId,
    promptTemplates,
    selectedPromptTemplateId,
    setSelectedPromptTemplateId,
    supportedLanguages,
    unifiedFindings,
    deterministicCount,
    filteredFindings,
    toggleHistory,
    viewHistoryRecord,
    deleteHistoryRecord,
    clearAllHistory,
    handleAnalyze,
    handleFileUpload,
    applyExampleCode,
    clearAnalysis,
  };
}
