/**
 * Instant Analysis Page (v26 First-Principles Redesign)
 * Focal point: Code Input -> Immediate Findings & Fix.
 * Adds quiet domain segmented control (Security / Quality / Performance / All)
 * and renders deterministic AST/semantic hits cleanly alongside LLM findings.
 */

import { uiLocale } from "@/i18n";
import { useTranslation } from "react-i18next";
import { useState, useRef, useEffect, useMemo } from "react";
import axios from "axios";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { ScrollArea } from "@/components/ui/scroll-area";
import {
  CheckCircle,
  ChevronRight,
  Clock,
  Download,
  History,
  Lightbulb,
  Terminal,
  Upload,
  X,
  Zap,
} from "lucide-react";
import { toast } from "sonner";
import { CodeAnalysisEngine } from "@/features/analysis/services";
import { api } from "@/shared/config/database";
import type {
  DeterministicInstantFinding,
  InstantAnalysisApiResult,
  InstantAuditDomain,
} from "@/shared/api/database";
import type { InstantAnalysis as InstantAnalysisType } from "@/shared/types";
import InstantExportDialog from "@/components/reports/InstantExportDialog";
import { getPromptTemplates, type PromptTemplate } from "@/shared/api/prompts";
import { parseAiExplain } from "@/shared/utils/parseAiExplain";
import { cn } from "@/shared/utils/utils";

const DOMAIN_OPTIONS: InstantAuditDomain[] = ["security", "quality", "performance", "all"];

const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

interface UnifiedInstantItem {
  key: string;
  source: "deterministic" | "llm";
  severity: string;
  domain: string;
  engineLabel: string;
  title: string;
  description: string;
  lineStart: number;
  lineEnd?: number;
  column?: number;
  ruleId?: string;
  cweId?: string;
  codeSnippet?: string;
  remediation?: string;
  aiExplanation?: string;
}

const EXAMPLE_CODES = {
  javascript: `var userName = "admin";
var password = "123456"; // Hardcoded password

function executeCode(userInput) {
  eval(userInput); // Unsafe eval
}

function processItems(items) {
  for (var i = 0; i < items.length; i++) {
    for (var j = 0; j < items.length; j++) {
      console.log(items[i] + items[j]);
    }
  }
}`,
  python: `password = "secret123"  # Hardcoded password

def process_data(data):
    try:
        result = []
        for item in data:
            print(item)
            result.append(item * 2)
        return result
    except:
        pass`,
  java: `public class Example {
    private String password = "admin123";

    public void processData() {
        try {
            String data = getData();
        } catch (Exception e) {
            // Empty catch block
        }
    }
}`,
};

export default function InstantAnalysis() {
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
  const [severityFilter, setSeverityFilter] = useState<"all" | "critical" | "high" | "medium" | "deterministic">("all");
  const fileInputRef = useRef<HTMLInputElement>(null);

  const [showHistory, setShowHistory] = useState(false);
  const [historyRecords, setHistoryRecords] = useState<InstantAnalysisType[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [selectedHistoryId, setSelectedHistoryId] = useState<string | null>(null);

  const [promptTemplates, setPromptTemplates] = useState<PromptTemplate[]>([]);
  const [selectedPromptTemplateId, setSelectedPromptTemplateId] = useState<string>("");

  const supportedLanguages = CodeAnalysisEngine.getSupportedLanguages();

  useEffect(() => {
    const loadTemplates = async () => {
      try {
        const res = await getPromptTemplates({ is_active: true });
        setPromptTemplates(res.items);
        const defaultTemplate = res.items.find((t) => t.is_default);
        if (defaultTemplate) setSelectedPromptTemplateId(defaultTemplate.id);
        else if (res.items.length > 0) setSelectedPromptTemplateId(res.items[0].id);
      } catch {
        // Non-blocking: backend falls back to default prompt template
      }
    };
    void loadTemplates();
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
      const ext = file.name.split(".").pop()?.toLowerCase();
      const languageMap: Record<string, string> = {
        js: "javascript",
        jsx: "javascript",
        ts: "typescript",
        tsx: "typescript",
        py: "python",
        java: "java",
        go: "go",
        rs: "rust",
        cpp: "cpp",
        c: "cpp",
        cs: "csharp",
        php: "php",
        rb: "ruby",
        swift: "swift",
        kt: "kotlin",
      };
      if (ext && languageMap[ext]) setLanguage(languageMap[ext]);
    };
    reader.readAsText(file);
  };

  const domainSegmentLabel = (domain: InstantAuditDomain) => {
    switch (domain) {
      case "quality":
        return translate("audit:domainQuality");
      case "performance":
        return translate("audit:domainPerformance");
      case "all":
        return translate("audit:domainAll");
      default:
        return translate("audit:domainSecurity");
    }
  };

  const issueDomainLabel = (domain: string) => {
    switch (domain) {
      case "quality":
        return translate("audit:domainQuality");
      case "performance":
        return translate("audit:domainPerformance");
      case "security":
        return translate("audit:domainSecurity");
      default:
        return domain;
    }
  };

  const engineDisplayLabel = (engine: string) => {
    switch (engine) {
      case "semantic":
        return translate("audit:instantEngineSemantic");
      case "quality_ast":
        return translate("audit:instantEngineQualityAst");
      case "performance_ast":
        return translate("audit:instantEnginePerfAst");
      default:
        return translate("audit:instantEngineDeterministic");
    }
  };

  const getSeverityMeta = (severity: string) => {
    switch ((severity || "").toLowerCase()) {
      case "critical":
        return { text: "text-severity-critical", dot: "bg-severity-critical", label: translate("common:critical") };
      case "high":
        return { text: "text-severity-high", dot: "bg-severity-high", label: translate("common:high") };
      case "medium":
        return { text: "text-severity-medium", dot: "bg-severity-medium", label: translate("common:medium") };
      default:
        return { text: "text-severity-low", dot: "bg-severity-low", label: translate("common:low") };
    }
  };

  const unifiedFindings = useMemo<UnifiedInstantItem[]>(() => {
    if (!result) return [];
    const detItems: UnifiedInstantItem[] = (result.deterministic_findings ?? []).map(
      (item: DeterministicInstantFinding, idx: number) => ({
        key: `det-${item.rule_id || idx}-${item.line_start}-${idx}`,
        source: "deterministic",
        severity: (item.severity || "medium").toLowerCase(),
        domain: item.issue_domain || result.audit_domain || "security",
        engineLabel: engineDisplayLabel(item.engine),
        title: isZh ? item.title_zh || item.title : item.title || item.title_zh || item.rule_id,
        description: item.description || "",
        lineStart: item.line_start || item.line || 1,
        lineEnd: item.line_end && item.line_end > item.line_start ? item.line_end : undefined,
        ruleId: item.rule_id || undefined,
        cweId: item.cwe_id || undefined,
        codeSnippet: item.code_snippet || undefined,
        remediation: item.remediation || undefined,
      }),
    );

    const llmItems: UnifiedInstantItem[] = (result.issues ?? []).map((issue, idx) => ({
      key: `llm-${idx}-${issue.line}`,
      source: "llm",
      severity: (issue.severity || "medium").toLowerCase(),
      domain: issue.type || result.audit_domain || "security",
      engineLabel: translate("audit:instantEngineLlm"),
      title: issue.title,
      description: issue.description || "",
      lineStart: issue.line || 1,
      column: issue.column,
      codeSnippet: issue.code_snippet || undefined,
      remediation: issue.suggestion || undefined,
      aiExplanation: issue.ai_explanation || undefined,
    }));

    return [...detItems, ...llmItems].sort(
      (a, b) =>
        (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9) ||
        a.lineStart - b.lineStart,
    );
  }, [result, isZh, translate]);

  const deterministicCount = useMemo(
    () => unifiedFindings.filter((item) => item.source === "deterministic").length,
    [unifiedFindings],
  );

  const filteredFindings = useMemo(() => {
    if (severityFilter === "all") return unifiedFindings;
    if (severityFilter === "deterministic") {
      return unifiedFindings.filter((item) => item.source === "deterministic");
    }
    return unifiedFindings.filter((item) => item.severity === severityFilter);
  }, [unifiedFindings, severityFilter]);

  const clearAnalysis = () => {
    setCode("");
    setLanguage("");
    setResult(null);
    setAnalysisTime(0);
    setSeverityFilter("all");
  };

  return (
    <div className="min-h-screen bg-transparent px-6 py-8 lg:px-10 font-sans text-foreground">
      <div className="mx-auto max-w-5xl space-y-8">
        {/* Header */}
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-border/60 pb-4">
          <div className="flex items-center gap-2.5">
            <Terminal className="w-5 h-5 text-primary shrink-0" />
            <h1 className="text-xl font-semibold tracking-tight text-foreground">
              {translate("audit:codeAnalysis")}
            </h1>
          </div>

          <div className="flex items-center gap-2">
            <Button
              variant={showHistory ? "default" : "ghost"}
              size="sm"
              onClick={() => {
                if (!showHistory) void loadHistory();
                setShowHistory((prev) => !prev);
              }}
              className="h-8 text-xs"
            >
              <History className="w-3.5 h-3.5 mr-1.5" />
              {translate("audit:history")}
            </Button>
            {result && (
              <Button variant="ghost" size="sm" onClick={clearAnalysis} className="h-8 text-xs">
                <X className="w-3.5 h-3.5 mr-1.5" />
                {translate("audit:analyzeAgain")}
              </Button>
            )}
          </div>
        </header>

        {/* Optional History Drawer */}
        {showHistory && (
          <section className="space-y-3 border-b border-border/60 pb-6">
            <div className="flex items-center justify-between">
              <h2 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
                {translate("audit:analysisHistory")}
              </h2>
              <div className="flex items-center gap-2">
                {historyRecords.length > 0 && (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => void clearAllHistory()}
                    className="h-7 text-xs text-destructive hover:text-destructive"
                  >
                    {translate("audit:clearAll")}
                  </Button>
                )}
                <Button variant="ghost" size="sm" onClick={() => setShowHistory(false)} className="h-7 w-7 p-0">
                  <X className="w-3.5 h-3.5" />
                </Button>
              </div>
            </div>

            {loadingHistory ? (
              <p className="py-4 text-xs text-muted-foreground font-mono">{translate("common:loading")}</p>
            ) : historyRecords.length === 0 ? (
              <p className="py-4 text-xs text-muted-foreground">{translate("audit:noHistoryYet")}</p>
            ) : (
              <ScrollArea className="max-h-60">
                <div className="divide-y divide-border/40 pr-2">
                  {historyRecords.map((record) => (
                    <div
                      key={record.id}
                      onClick={() => viewHistoryRecord(record)}
                      className={cn(
                        "flex items-center justify-between gap-3 py-2.5 px-2 -mx-1 cursor-pointer transition-colors hover:bg-surface-hover/40",
                        selectedHistoryId === record.id && "bg-primary/5",
                      )}
                    >
                      <div className="flex items-center gap-3 text-xs font-mono">
                        <span className="uppercase font-medium text-foreground">{record.language}</span>
                        <span className="text-muted-foreground tabular-nums">
                          {new Date(record.created_at).toLocaleString(uiLocale(), {
                            month: "2-digit",
                            day: "2-digit",
                            hour: "2-digit",
                            minute: "2-digit",
                          })}
                        </span>
                      </div>
                      <div className="flex items-center gap-3 text-xs font-mono tabular-nums text-muted-foreground">
                        <span>{record.issues_count} {translate("audit:issues")}</span>
                        <span>{(record.quality_score ?? 0).toFixed(1)}</span>
                        <button
                          type="button"
                          aria-label={translate("common:delete")}
                          onClick={(e) => void deleteHistoryRecord(e, record.id)}
                          className="hover:text-destructive"
                        >
                          <X className="w-3.5 h-3.5" />
                        </button>
                        <ChevronRight className="w-3.5 h-3.5" />
                      </div>
                    </div>
                  ))}
                </div>
              </ScrollArea>
            )}
          </section>
        )}

        {/* Focal Step 1: Code Input */}
        <section className="space-y-4">
          {/* Quiet Domain Segmented Control + Controls */}
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div
              role="group"
              aria-label={translate("audit:instantDomainLabel")}
              className="inline-flex items-center border-b border-border/60"
            >
              {DOMAIN_OPTIONS.map((dom) => {
                const active = auditDomain === dom;
                return (
                  <button
                    key={dom}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setAuditDomain(dom)}
                    className={cn(
                      "-mb-px px-3 py-1.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap",
                      active
                        ? "border-primary text-foreground"
                        : "border-transparent text-muted-foreground hover:text-foreground",
                    )}
                  >
                    {domainSegmentLabel(dom)}
                  </button>
                );
              })}
            </div>

            <div className="flex flex-wrap items-center gap-2.5 text-xs">
              <span className="font-mono uppercase tracking-wider text-muted-foreground">
                {translate("audit:samples")}
              </span>
              {(["javascript", "python", "java"] as const).map((lang) => (
                <button
                  key={lang}
                  type="button"
                  disabled={analyzing}
                  onClick={() => {
                    setCode(EXAMPLE_CODES[lang]);
                    setLanguage(lang);
                  }}
                  className="text-muted-foreground hover:text-primary underline-offset-4 hover:underline transition-colors disabled:opacity-50"
                >
                  {lang.charAt(0).toUpperCase() + lang.slice(1)}
                </button>
              ))}
            </div>
          </div>

          {/* Language / Template / Upload inline row */}
          <div className="flex flex-wrap items-end gap-3">
            <div className="min-w-[160px] flex-1 max-w-[220px] space-y-1">
              <label className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
                {translate("common:programmingLanguage")}
              </label>
              <Select value={language} onValueChange={setLanguage}>
                <SelectTrigger className="h-9 text-xs">
                  <SelectValue placeholder={translate("audit:selectLanguage")} />
                </SelectTrigger>
                <SelectContent>
                  {supportedLanguages.map((lang) => (
                    <SelectItem key={lang} value={lang}>
                      {lang.charAt(0).toUpperCase() + lang.slice(1)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <div className="min-w-[200px] flex-1 max-w-[300px] space-y-1">
              <label className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
                {translate("common:promptTemplate")}
              </label>
              <Select value={selectedPromptTemplateId} onValueChange={setSelectedPromptTemplateId}>
                <SelectTrigger className="h-9 text-xs">
                  <SelectValue placeholder={translate("audit:selectPromptTemplate")} />
                </SelectTrigger>
                <SelectContent>
                  {promptTemplates.map((pt) => (
                    <SelectItem key={pt.id} value={pt.id}>
                      {pt.name} {pt.is_default && translate("audit:default")}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => fileInputRef.current?.click()}
              disabled={analyzing}
              className="h-9 text-xs"
            >
              <Upload className="w-3.5 h-3.5 mr-1.5" />
              {translate("audit:uploadFile")}
            </Button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".js,.jsx,.ts,.tsx,.py,.java,.go,.rs,.cpp,.c,.cc,.h,.hh,.cs,.php,.rb,.swift,.kt"
              onChange={handleFileUpload}
              className="hidden"
            />
          </div>

          {/* Code Editor */}
          <div className="space-y-1.5">
            <Textarea
              placeholder={translate("audit:pasteCodeOrUploadAFile")}
              value={code}
              onChange={(e) => setCode(e.target.value)}
              disabled={analyzing}
              className="min-h-[260px] font-mono text-sm bg-surface-sunken text-foreground border-border/70 p-4 focus-visible:ring-1 focus-visible:ring-primary/50"
            />
            <div className="flex items-center justify-between gap-3">
              <span className="text-[11px] font-mono tabular-nums text-muted-foreground">
                {translate("audit:editorSize", {
                  characters: code.length,
                  lines: code ? code.split("\n").length : 0,
                })}
              </span>
              <Button
                type="button"
                onClick={() => void handleAnalyze()}
                disabled={!code.trim() || !language || analyzing}
                className="h-9 px-6 bg-primary text-primary-foreground hover:bg-primary/90 text-xs font-medium"
              >
                <Zap className="w-3.5 h-3.5 mr-1.5" />
                {analyzing ? translate("common:analyzingProgress") : translate("audit:startAnalysis")}
              </Button>
            </div>
          </div>
        </section>

        {/* Analyzing State */}
        {analyzing && (
          <section className="border-t border-border/60 py-12 text-center space-y-2">
            <div className="loading-spinner w-8 h-8 mx-auto" />
            <p className="text-sm font-medium text-foreground">{translate("audit:aiIsAnalyzingYourCode")}</p>
            <p className="text-xs font-mono text-muted-foreground">
              {translate("audit:thisUsuallyTakesAtLeast30Seconds")}
            </p>
          </section>
        )}

        {/* Focal Step 2: Immediate Findings & Fix */}
        {result && !analyzing && (
          <section aria-label={translate("common:analysisResults")} className="space-y-5 border-t border-border/60 pt-6">
            {/* Compact One-Line Result Header */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
                <h2 className="text-sm font-semibold text-foreground inline-flex items-center gap-2">
                  <CheckCircle className="w-4 h-4 text-success shrink-0" />
                  <span>{translate("common:analysisResults")}</span>
                </h2>
                <span className="font-mono text-xs tabular-nums text-muted-foreground">
                  {translate("audit:instantResultsSummary", {
                    score: (result.quality_score ?? 0).toFixed(1),
                    total: unifiedFindings.length,
                    time: (analysisTime ?? 0).toFixed(2),
                  })}
                </span>
                <span className="font-mono text-[11px] uppercase text-muted-foreground">
                  {language} · {domainSegmentLabel(result.audit_domain || auditDomain)}
                </span>
              </div>

              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setExportDialogOpen(true)}
                className="h-8 text-xs"
              >
                <Download className="w-3.5 h-3.5 mr-1.5" />
                {translate("common:exportReport")}
              </Button>
            </div>

            {unifiedFindings.length > 0 ? (
              <div className="space-y-2">
                {/* Quiet Filter Strip */}
                <div className="flex items-center gap-4 overflow-x-auto border-b border-border/60 text-xs">
                  {(
                    [
                      { key: "all", label: `${translate("audit:all")} (${unifiedFindings.length})` },
                      ...(deterministicCount > 0
                        ? [
                            {
                              key: "deterministic" as const,
                              label: translate("audit:instantSourceDeterministic", {
                                count: deterministicCount,
                              }),
                            },
                          ]
                        : []),
                      {
                        key: "critical",
                        label: `${translate("common:critical")} (${unifiedFindings.filter((i) => i.severity === "critical").length})`,
                      },
                      {
                        key: "high",
                        label: `${translate("common:high")} (${unifiedFindings.filter((i) => i.severity === "high").length})`,
                      },
                      {
                        key: "medium",
                        label: `${translate("common:medium")} (${unifiedFindings.filter((i) => i.severity === "medium").length})`,
                      },
                    ] as const
                  ).map((tab) => {
                    const active = severityFilter === tab.key;
                    return (
                      <button
                        key={tab.key}
                        type="button"
                        aria-pressed={active}
                        onClick={() => setSeverityFilter(tab.key)}
                        className={cn(
                          "-mb-px border-b-2 pb-2 font-mono text-[11px] uppercase whitespace-nowrap transition-colors",
                          active
                            ? "border-primary text-foreground font-semibold"
                            : "border-transparent text-muted-foreground hover:text-foreground",
                        )}
                      >
                        {tab.label}
                      </button>
                    );
                  })}
                </div>

                {/* Hairline Findings List (Deterministic AST/Semantic + LLM unified) */}
                <ul className="divide-y divide-border/50">
                  {filteredFindings.map((item) => {
                    const sev = getSeverityMeta(item.severity);
                    const parsedExplain = item.aiExplanation ? parseAiExplain(item.aiExplanation) : null;
                    return (
                      <li
                        key={item.key}
                        data-finding-source={item.source}
                        data-finding-domain={item.domain}
                        className="py-5 space-y-3"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                              <span className={cn("inline-flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase", sev.text)}>
                                <span aria-hidden="true" className={cn("h-1.5 w-1.5 rounded-full", sev.dot)} />
                                {sev.label}
                              </span>
                              <h3 className="text-sm font-semibold text-foreground break-words">
                                {item.title}
                              </h3>
                            </div>
                            <p className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] font-mono tabular-nums text-muted-foreground">
                              <span>
                                L{item.lineStart}
                                {item.lineEnd ? `–${item.lineEnd}` : ""}
                                {item.column ? `:${item.column}` : ""}
                              </span>
                              <span aria-hidden="true" className="text-border">·</span>
                              <span>{issueDomainLabel(item.domain)}</span>
                              <span aria-hidden="true" className="text-border">·</span>
                              <span className={item.source === "deterministic" ? "text-primary" : ""}>
                                {item.engineLabel}
                              </span>
                              {item.ruleId && (
                                <>
                                  <span aria-hidden="true" className="text-border">·</span>
                                  <span>{item.ruleId}</span>
                                </>
                              )}
                              {item.cweId && (
                                <>
                                  <span aria-hidden="true" className="text-border">·</span>
                                  <span>{item.cweId}</span>
                                </>
                              )}
                            </p>
                          </div>
                        </div>

                        {item.description && (
                          <p className="text-xs leading-relaxed text-foreground/90">{item.description}</p>
                        )}

                        {item.codeSnippet && (
                          <pre className="rounded bg-surface-sunken px-3 py-2.5 text-xs font-mono text-foreground overflow-x-auto">
                            <code>{item.codeSnippet}</code>
                          </pre>
                        )}

                        {item.remediation && (
                          <div className="border-l-2 border-primary/50 pl-3.5 py-0.5 space-y-0.5">
                            <p className="inline-flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-primary">
                              <Lightbulb className="w-3 h-3" />
                              <span>{translate("common:remediation")}</span>
                            </p>
                            <p className="text-xs leading-relaxed text-muted-foreground">
                              {item.remediation}
                            </p>
                          </div>
                        )}

                        {parsedExplain && (
                          <div className="border-l-2 border-border pl-3.5 py-0.5 space-y-1 text-xs text-muted-foreground">
                            {typeof parsedExplain === "string" ? (
                              <p className="leading-relaxed">{parsedExplain}</p>
                            ) : (
                              <>
                                {parsedExplain.what && <p><strong className="text-foreground">{translate("audit:issue")}</strong> {parsedExplain.what}</p>}
                                {parsedExplain.why && <p><strong className="text-foreground">{translate("audit:cause")}</strong> {parsedExplain.why}</p>}
                                {parsedExplain.how && <p><strong className="text-foreground">{translate("audit:solution")}</strong> {parsedExplain.how}</p>}
                              </>
                            )}
                          </div>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </div>
            ) : (
              <div className="border-y border-border/60 py-12 text-center space-y-1.5">
                <CheckCircle className="w-8 h-8 mx-auto text-success" />
                <p className="text-sm font-medium text-foreground">
                  {translate("audit:excellentCodeQuality")}
                </p>
                <p className="text-xs text-muted-foreground">{translate("audit:noIssuesFound")}</p>
              </div>
            )}

            <div className="flex items-center gap-1.5 text-[11px] font-mono text-muted-foreground">
              <Clock className="w-3 h-3" />
              <span>{(analysisTime ?? 0).toFixed(2)}s</span>
            </div>
          </section>
        )}

        {result && (
          <InstantExportDialog
            open={exportDialogOpen}
            onOpenChange={setExportDialogOpen}
            analysisId={currentAnalysisId}
            analysisResult={result}
            language={language}
            analysisTime={analysisTime}
          />
        )}
      </div>
    </div>
  );
}
