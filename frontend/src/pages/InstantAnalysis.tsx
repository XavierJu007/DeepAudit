/**
 * Instant Analysis Page
 * Cyberpunk Terminal Aesthetic
 */

import { uiLocale } from "@/i18n";
import { useTranslation } from "react-i18next";
import { useState, useRef, useEffect } from "react";

import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Progress } from "@/components/ui/progress";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { ScrollArea } from "@/components/ui/scroll-area";
import {
  AlertTriangle,
  CheckCircle,
  Clock,
  Code,
  FileText,
  Info,
  Lightbulb,
  Shield,
  Target,
  TrendingUp,
  Upload,
  Zap,
  X,
  Download,
  History,
  ChevronRight,
  MessageSquare,
  Terminal
} from "lucide-react";
import { CodeAnalysisEngine } from "@/features/analysis/services";
import { api } from "@/shared/config/database";
import type { CodeAnalysisResult, InstantAnalysis as InstantAnalysisType } from "@/shared/types";
import { toast } from "sonner";
import InstantExportDialog from "@/components/reports/InstantExportDialog";
import { getPromptTemplates, type PromptTemplate } from "@/shared/api/prompts";
import { parseAiExplain } from "@/shared/utils/parseAiExplain";

export default function InstantAnalysis() {
  const { t: translate } = useTranslation();
  const [code, setCode] = useState("");
  const [language, setLanguage] = useState("");
  const [analyzing, setAnalyzing] = useState(false);
  const [result, setResult] = useState<CodeAnalysisResult | null>(null);
  const [analysisTime, setAnalysisTime] = useState(0);
  const [exportDialogOpen, setExportDialogOpen] = useState(false);
  const [currentAnalysisId, setCurrentAnalysisId] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const loadingCardRef = useRef<HTMLDivElement>(null);

  // History related state
  const [showHistory, setShowHistory] = useState(false);
  const [historyRecords, setHistoryRecords] = useState<InstantAnalysisType[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [selectedHistoryId, setSelectedHistoryId] = useState<string | null>(null);

  // Prompt templates
  const [promptTemplates, setPromptTemplates] = useState<PromptTemplate[]>([]);
  const [selectedPromptTemplateId, setSelectedPromptTemplateId] = useState<string>("");

  const supportedLanguages = CodeAnalysisEngine.getSupportedLanguages();

  // Load prompt templates
  useEffect(() => {
    const loadPromptTemplates = async () => {
      try {
        const res = await getPromptTemplates({ is_active: true });
        setPromptTemplates(res.items);
        const defaultTemplate = res.items.find(t => t.is_default);
        if (defaultTemplate) {
          setSelectedPromptTemplateId(defaultTemplate.id);
        } else if (res.items.length > 0) {
          setSelectedPromptTemplateId(res.items[0].id);
        }
      } catch (error) {
        console.error("Could not load prompt templates:", error);
      }
    };
    loadPromptTemplates();
  }, []);

  // Load history
  const loadHistory = async () => {
    setLoadingHistory(true);
    try {
      const records = await api.getInstantAnalyses();
      setHistoryRecords(records);
    } catch (error) {
      console.error('Failed to load history:', error);
      toast.error(translate("audit:couldNotLoadHistory"));
    } finally {
      setLoadingHistory(false);
    }
  };

  // View history record details
  const viewHistoryRecord = (record: InstantAnalysisType) => {
    try {
      const analysisResult = JSON.parse(record.analysis_result) as CodeAnalysisResult;
      setResult(analysisResult);
      setLanguage(record.language);
      setAnalysisTime(record.analysis_time);
      setSelectedHistoryId(record.id);
      setCurrentAnalysisId(record.id);
      setShowHistory(false);
      toast.success(translate("audit:previousAnalysisLoaded"));
    } catch (error) {
      console.error('Failed to parse history record:', error);
      toast.error(translate("audit:couldNotReadAnalysisHistory"));
    }
  };

  // Format date
  const formatDate = (dateStr: string) => {
    const date = new Date(dateStr);
    return date.toLocaleString(uiLocale(), {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit'
    });
  };

  // Delete single history record
  const deleteHistoryRecord = async (e: React.MouseEvent, recordId: string) => {
    e.stopPropagation();
    try {
      await api.deleteInstantAnalysis(recordId);
      setHistoryRecords(prev => prev.filter(r => r.id !== recordId));
      if (selectedHistoryId === recordId) {
        setSelectedHistoryId(null);
        setResult(null);
      }
      toast.success(translate("common:deleted"));
    } catch (error) {
      console.error('Failed to delete history:', error);
      toast.error(translate("common:couldNotDelete"));
    }
  };

  // Clear all history
  const clearAllHistory = async () => {
    if (!confirm(translate("audit:permanentlyClearAllAnalysisHistory"))) return;
    try {
      await api.deleteAllInstantAnalyses();
      setHistoryRecords([]);
      setSelectedHistoryId(null);
      toast.success(translate("audit:analysisHistoryCleared"));
    } catch (error) {
      console.error('Failed to clear history:', error);
      toast.error(translate("audit:couldNotClearHistory"));
    }
  };

  // Toggle history panel
  const toggleHistory = () => {
    if (!showHistory) {
      loadHistory();
    }
    setShowHistory(!showHistory);
  };

  // Auto scroll to loading card when analyzing
  useEffect(() => {
    if (analyzing && loadingCardRef.current) {
      requestAnimationFrame(() => {
        setTimeout(() => {
          if (loadingCardRef.current) {
            loadingCardRef.current.scrollIntoView({
              behavior: 'smooth',
              block: 'center'
            });
          }
        }, 50);
      });
    }
  }, [analyzing]);

  // Example codes
  const exampleCodes = {
    javascript: `// Sample JavaScript with multiple issues
var userName = "admin";
var password = "123456"; // Hardcoded password

function validateUser(input) {
    if (input == userName) { // Loose equality comparison
        console.log("User validated"); // Console output in production
        return true;
    }
    return false;
}

// Performance: repeated length checks
function processItems(items) {
    for (var i = 0; i < items.length; i++) {
        for (var j = 0; j < items.length; j++) {
            console.log(items[i] + items[j]);
        }
    }
}

// Security: dynamic evaluation
function executeCode(userInput) {
    eval(userInput); // Unsafe eval
}`,
    python: `# Sample Python with multiple issues
import *  # Wildcard import

password = "secret123"  # Hardcoded password

def process_data(data):
    try:
        result = []
        for item in data:
            print(item)  # Print instead of logging
            result.append(item * 2)
        return result
    except:  # Bare except clause
        pass`,
    java: `// Sample Java with multiple issues
public class Example {
    private String password = "admin123"; // Hardcoded password

    public void processData() {
        System.out.println("Processing..."); // Console output

        try {
            String data = getData();
        } catch (Exception e) {
            // Empty exception handler
        }
    }
}`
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

    try {
      setAnalyzing(true);
      setTimeout(() => {
        window.scrollTo({ top: document.body.scrollHeight, behavior: 'smooth' });
      }, 100);

      const startTime = Date.now();
      const analysisResult = await CodeAnalysisEngine.analyzeCode(code, language, selectedPromptTemplateId || undefined);
      const endTime = Date.now();
      const duration = (endTime - startTime) / 1000;

      setResult(analysisResult);
      setAnalysisTime(analysisResult.analysis_time || duration);
      setCurrentAnalysisId(analysisResult.analysis_id || null);

      toast.success(translate("audit:analysisCompleteFoundIssues", { length: analysisResult.issues.length }));
    } catch (error: any) {
      console.error('Analysis failed:', error);
      toast.error(error?.message || translate("audit:analysisFailedTryAgainLater"));
    } finally {
      setAnalyzing(false);
      setCode("");
    }
  };

  const handleFileUpload = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;

    const reader = new FileReader();
    reader.onload = (e) => {
      const content = e.target?.result as string;
      setCode(content);

      const extension = file.name.split('.').pop()?.toLowerCase();
      const languageMap: Record<string, string> = {
        'js': 'javascript', 'jsx': 'javascript', 'ts': 'typescript', 'tsx': 'typescript',
        'py': 'python', 'java': 'java', 'go': 'go', 'rs': 'rust',
        'cpp': 'cpp', 'c': 'cpp', 'cs': 'csharp', 'php': 'php',
        'rb': 'ruby', 'swift': 'swift', 'kt': 'kotlin'
      };

      if (extension && languageMap[extension]) {
        setLanguage(languageMap[extension]);
      }
    };
    reader.readAsText(file);
  };

  const loadExampleCode = (lang: string) => {
    const example = exampleCodes[lang as keyof typeof exampleCodes];
    if (example) {
      setCode(example);
      setLanguage(lang);
      toast.success(translate("audit:loadedSample", { lang }));
    }
  };

  const getSeverityMeta = (severity: string) => {
    switch (severity) {
      case 'critical':
        return { text: 'text-rose-700 dark:text-rose-400', dot: 'bg-rose-500', label: translate("common:critical") };
      case 'high':
        return { text: 'text-orange-700 dark:text-orange-400', dot: 'bg-orange-500', label: translate("common:high") };
      case 'medium':
        return { text: 'text-amber-700 dark:text-amber-400', dot: 'bg-amber-500', label: translate("common:medium") };
      default:
        return { text: 'text-sky-700 dark:text-sky-400', dot: 'bg-sky-500', label: translate("common:low") };
    }
  };

  const getTypeIcon = (type: string) => {
    switch (type) {
      case 'security': return <Shield className="w-4 h-4" />;
      case 'bug': return <AlertTriangle className="w-4 h-4" />;
      case 'performance': return <Zap className="w-4 h-4" />;
      case 'style': return <Code className="w-4 h-4" />;
      case 'maintainability': return <FileText className="w-4 h-4" />;
      default: return <Info className="w-4 h-4" />;
    }
  };

  const clearAnalysis = () => {
    setCode("");
    setLanguage("");
    setResult(null);
    setAnalysisTime(0);
  };

  // Render issue as open hairline row
  const renderIssue = (issue: any, index: number) => {
    const severity = getSeverityMeta(issue.severity);
    return (
      <div key={index} className="py-5 first:pt-2 border-b border-border/60 last:border-b-0 space-y-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-2.5 min-w-0 flex-1">
            <span className={`mt-0.5 shrink-0 ${severity.text}`}>
              {getTypeIcon(issue.type)}
            </span>
            <div className="min-w-0 flex-1">
              <h4 className="font-semibold text-sm text-foreground break-words">{issue.title}</h4>
              <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-xs text-muted-foreground font-mono tabular-nums">
                <span>{translate("common:uiLine")} {issue.line}{issue.column ? ` · ${translate("common:uiCol")} ${issue.column}` : ""}</span>
                {issue.type && <span className="uppercase">{issue.type}</span>}
              </div>
            </div>
          </div>
          <span className={`inline-flex items-center gap-1.5 text-xs font-medium uppercase whitespace-nowrap shrink-0 ${severity.text}`}>
            <span aria-hidden="true" className={`h-1.5 w-1.5 shrink-0 rounded-full ${severity.dot}`} />
            {severity.label}
          </span>
        </div>

        <div className="pl-6 space-y-3">
          {issue.description && (
            <p className="text-xs leading-relaxed text-foreground/90 font-mono">
              {issue.description}
            </p>
          )}

          {issue.code_snippet && (
            <div className="bg-surface-sunken/80 px-3 py-2.5 rounded">
              <div className="flex items-center justify-between gap-2 mb-1.5 text-[11px] font-mono text-muted-foreground">
                <span className="uppercase tracking-wider text-emerald-700 dark:text-emerald-400">CODE_SNIPPET</span>
                <span className="tabular-nums">{translate("common:uiLine")} {issue.line}</span>
              </div>
              <pre className="text-xs text-emerald-700 dark:text-emerald-400 font-mono overflow-x-auto">
                <code>{issue.code_snippet}</code>
              </pre>
            </div>
          )}

          {issue.suggestion && (
            <div className="border-l-2 border-sky-500/70 pl-3.5 py-0.5 space-y-1">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-sky-700 dark:text-sky-300 uppercase">
                <Lightbulb className="w-3.5 h-3.5 shrink-0" />
                <span>{translate("common:remediation")}</span>
              </div>
              <p className="text-xs leading-relaxed text-muted-foreground font-mono">{issue.suggestion}</p>
            </div>
          )}

          {issue.ai_explanation && (() => {
            const parsedExplanation = parseAiExplain(issue.ai_explanation);

            if (typeof parsedExplanation !== "string") {
              return (
                <div className="border-l-2 border-violet-500/70 pl-3.5 py-0.5 space-y-2">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-violet-700 dark:text-violet-300 uppercase">
                    <Zap className="w-3.5 h-3.5 shrink-0" />
                    <span>{translate("audit:aiExplanation")}</span>
                  </div>
                  <div className="space-y-1.5 text-xs font-mono">
                    {parsedExplanation.what && (
                      <div>
                        <span className="font-semibold text-rose-700 dark:text-rose-400 uppercase">{translate("audit:issue")}</span>
                        <span className="text-foreground ml-1.5">{parsedExplanation.what}</span>
                      </div>
                    )}
                    {parsedExplanation.why && (
                      <div>
                        <span className="font-semibold text-amber-700 dark:text-amber-400 uppercase">{translate("audit:cause")}</span>
                        <span className="text-foreground ml-1.5">{parsedExplanation.why}</span>
                      </div>
                    )}
                    {parsedExplanation.how && (
                      <div>
                        <span className="font-semibold text-emerald-700 dark:text-emerald-400 uppercase">{translate("audit:solution")}</span>
                        <span className="text-foreground ml-1.5">{parsedExplanation.how}</span>
                      </div>
                    )}
                    {parsedExplanation.learn_more && (
                      <div>
                        <span className="font-semibold text-sky-700 dark:text-sky-400 uppercase">{translate("audit:link")}</span>
                        <a
                          href={parsedExplanation.learn_more}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-sky-700 dark:text-sky-400 hover:underline ml-1.5 break-all"
                        >
                          {parsedExplanation.learn_more}
                        </a>
                      </div>
                    )}
                  </div>
                </div>
              );
            } else {
              return (
                <div className="border-l-2 border-violet-500/70 pl-3.5 py-0.5 space-y-1">
                  <div className="flex items-center gap-1.5 text-xs font-semibold text-violet-700 dark:text-violet-300 uppercase">
                    <Zap className="w-3.5 h-3.5 shrink-0" />
                    <span>{translate("audit:aiExplanation")}</span>
                  </div>
                  <p className="text-xs leading-relaxed text-foreground/90 font-mono">{parsedExplanation}</p>
                </div>
              );
            }
          })()}
        </div>
      </div>
    );
  };

  return (
    <div className="space-y-8 p-6 lg:px-8 cyber-bg-elevated min-h-screen relative">
      {/* Grid background */}
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      {/* History Panel */}
      {showHistory && (
        <section className="relative z-10 border-b border-border/60 pb-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-border/60">
            <div className="flex items-center gap-2">
              <History className="w-4 h-4 text-primary shrink-0" />
              <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("audit:analysisHistory")}</h3>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {historyRecords.length > 0 && (
                <Button
                  variant="outline"
                  onClick={clearAllHistory}
                  size="sm"
                  className="cyber-btn bg-rose-500/10 text-rose-700 dark:text-rose-400 border-rose-500/30 hover:bg-rose-500/20 hover:text-rose-800 dark:hover:text-rose-300 h-8"
                >
                  {translate("audit:clearAll")}
                </Button>
              )}
              <Button
                variant="ghost"
                onClick={() => setShowHistory(false)}
                size="sm"
                className="h-8 w-8 p-0 text-muted-foreground hover:text-foreground"
              >
                <X className="w-4 h-4" />
              </Button>
            </div>
          </div>
          <div>
            {loadingHistory ? (
              <div className="text-center py-8">
                <div className="loading-spinner mx-auto mb-4"></div>
                <p className="text-muted-foreground font-mono text-sm">{translate("common:loading")}</p>
              </div>
            ) : historyRecords.length === 0 ? (
              <div className="py-10 text-center">
                <History className="w-10 h-10 text-muted-foreground/70 mx-auto mb-3" />
                <p className="text-sm font-medium text-foreground">{translate("audit:noHistoryYet")}</p>
                <p className="text-xs text-muted-foreground mt-1">{translate("audit:completedAnalysesAppearHere")}</p>
              </div>
            ) : (
              <ScrollArea className="max-h-[400px]">
                <div className="divide-y divide-border/50 pr-2">
                  {historyRecords.map((record) => {
                    const scoreTone =
                      record.quality_score >= 80
                        ? { text: 'text-emerald-700 dark:text-emerald-400', dot: 'bg-emerald-500' }
                        : record.quality_score >= 60
                          ? { text: 'text-amber-700 dark:text-amber-400', dot: 'bg-amber-500' }
                          : { text: 'text-rose-700 dark:text-rose-400', dot: 'bg-rose-500' };
                    return (
                      <div
                        key={record.id}
                        className={`py-3.5 px-2 -mx-1 rounded-md transition-colors cursor-pointer ${
                          selectedHistoryId === record.id
                            ? 'bg-primary/10'
                            : 'hover:bg-surface-hover/30'
                        }`}
                        onClick={() => viewHistoryRecord(record)}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                            <span className="text-xs font-mono font-medium uppercase text-foreground">{record.language}</span>
                            <span className="text-xs font-mono tabular-nums text-muted-foreground">{formatDate(record.created_at)}</span>
                          </div>
                          <div className="flex items-center gap-3 shrink-0">
                            <span className={`inline-flex items-center gap-1.5 text-xs font-mono font-medium tabular-nums ${scoreTone.text}`}>
                              <span aria-hidden="true" className={`h-1.5 w-1.5 shrink-0 rounded-full ${scoreTone.dot}`} />
                              {translate("audit:score")} {(record.quality_score ?? 0).toFixed(1)}
                            </span>
                            <Button
                              variant="ghost"
                              size="sm"
                              onClick={(e) => deleteHistoryRecord(e, record.id)}
                              className="h-6 w-6 p-0 text-muted-foreground hover:bg-rose-500/10 hover:text-rose-700 dark:hover:text-rose-400"
                            >
                              <X className="w-3.5 h-3.5" />
                            </Button>
                            <ChevronRight className="w-4 h-4 text-muted-foreground" />
                          </div>
                        </div>
                        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs font-mono tabular-nums text-muted-foreground">
                          <span className="flex items-center gap-1">
                            <AlertTriangle className="w-3 h-3" />
                            {record.issues_count} {translate("audit:issues")}
                          </span>
                          <span className="flex items-center gap-1">
                            <Clock className="w-3 h-3" />
                            {(record.analysis_time ?? 0).toFixed(2)}s
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </ScrollArea>
            )}
          </div>
        </section>
      )}

      {/* Code Input Area */}
      <section className="relative z-10 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-border/60">
          <div className="flex items-center gap-2.5 min-w-0">
            <Terminal className="w-5 h-5 text-primary shrink-0" />
            <h1 className="text-xl font-semibold tracking-tight text-foreground">{translate("audit:codeAnalysis")}</h1>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <Button
              variant={showHistory ? "default" : "outline"}
              onClick={toggleHistory}
              size="sm"
              className={`h-8 ${showHistory ? 'cyber-btn-primary' : 'cyber-btn-outline'}`}
            >
              <History className="w-3.5 h-3.5 mr-1.5" />
              {translate("audit:history")}
            </Button>
            {result && (
              <Button variant="outline" onClick={clearAnalysis} size="sm" className="cyber-btn-outline h-8">
                <X className="w-3.5 h-3.5 mr-1.5" />
                {translate("audit:analyzeAgain")}
              </Button>
            )}
          </div>
        </div>

        <div className="space-y-5">
          {/* Toolbar */}
          <div className="flex flex-wrap items-end gap-4">
            <div className="min-w-[200px] flex-1 space-y-1.5">
              <label className="block text-xs font-medium text-muted-foreground uppercase tracking-wider">{translate("common:programmingLanguage")}</label>
              <Select value={language} onValueChange={setLanguage}>
                <SelectTrigger className="cyber-input h-10 w-full">
                  <SelectValue placeholder={translate("audit:selectLanguage")} />
                </SelectTrigger>
                <SelectContent className="cyber-dialog border-border">
                  {supportedLanguages.map((lang) => (
                    <SelectItem key={lang} value={lang}>
                      {lang.charAt(0).toUpperCase() + lang.slice(1)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="min-w-[220px] flex-1 space-y-1.5">
              <label className="block text-xs font-medium text-muted-foreground uppercase tracking-wider">{translate("common:promptTemplate")}</label>
              <Select value={selectedPromptTemplateId} onValueChange={setSelectedPromptTemplateId}>
                <SelectTrigger className="cyber-input h-10 w-full">
                  <div className="flex items-center gap-2 min-w-0">
                    <MessageSquare className="w-4 h-4 shrink-0 text-violet-700 dark:text-violet-400" />
                    <SelectValue placeholder={translate("audit:selectPromptTemplate")} />
                  </div>
                </SelectTrigger>
                <SelectContent className="cyber-dialog border-border">
                  {promptTemplates.map((pt) => (
                    <SelectItem key={pt.id} value={pt.id}>
                      {pt.name} {pt.is_default && translate("audit:default")}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <Button
              variant="outline"
              onClick={() => fileInputRef.current?.click()}
              disabled={analyzing}
              className="cyber-btn-outline h-10 shrink-0"
            >
              <Upload className="w-4 h-4 mr-2" />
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

          {/* Quick Examples */}
          <div className="flex flex-wrap gap-x-4 gap-y-2 items-center pb-3 border-b border-border/50">
            <span className="text-[11px] font-mono font-medium uppercase tracking-wider text-muted-foreground">{translate("audit:samples")}</span>
            {['javascript', 'python', 'java'].map((lang) => (
              <button
                key={lang}
                type="button"
                onClick={() => loadExampleCode(lang)}
                disabled={analyzing}
                className="text-xs font-medium text-muted-foreground hover:text-primary underline underline-offset-4 decoration-border hover:decoration-primary transition-colors disabled:opacity-50"
              >
                {lang.charAt(0).toUpperCase() + lang.slice(1)}
              </button>
            ))}
          </div>

          {/* Code Editor */}
          <div>
            <div className="flex items-center justify-between gap-2 mb-1.5">
              <span className="text-[11px] font-mono uppercase tracking-wider text-muted-foreground">
                {translate("common:uiEditor")}
              </span>
              <span className="text-[11px] text-muted-foreground font-mono tabular-nums">
                {translate("audit:editorSize", { characters: code.length, lines: code.split('\n').length })}
              </span>
            </div>
            <Textarea
              placeholder={translate("audit:pasteCodeOrUploadAFile")}
              value={code}
              onChange={(e) => setCode(e.target.value)}
              className="min-h-[300px] font-mono text-sm bg-surface-sunken text-foreground border border-border p-4 focus:ring-0 focus:border-primary/50 placeholder:text-muted-foreground"
              disabled={analyzing}
            />
          </div>

          {/* Analyze Button */}
          <div className="flex justify-end">
            <Button
              onClick={handleAnalyze}
              disabled={!code.trim() || !language || analyzing}
              className="w-full sm:w-auto sm:min-w-[240px] cyber-btn-primary h-11 px-8 text-sm font-semibold uppercase tracking-wider"
            >
              {analyzing ? (
                <>
                  <div className="loading-spinner w-4 h-4 mr-2.5"></div>
                  {translate("common:analyzingProgress")}
                </>
              ) : (
                <>
                  <Zap className="w-4 h-4 mr-2" />
                  {translate("audit:startAnalysis")}
                </>
              )}
            </Button>
          </div>
        </div>
      </section>

      {/* Analysis Results */}
      {result && (
        <div className="space-y-8 relative z-10 border-t border-border/60 pt-6">
          {/* Results Overview */}
          <section className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-border/60">
              <div className="flex items-center gap-2 min-w-0">
                <CheckCircle className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("common:analysisResults")}</h3>
              </div>
              <div className="flex flex-wrap items-center gap-4 shrink-0">
                <span className="inline-flex items-center gap-1.5 text-xs font-mono tabular-nums text-muted-foreground">
                  <Clock className="w-3.5 h-3.5" />
                  {(analysisTime ?? 0).toFixed(2)}s
                </span>
                <span className="text-xs font-mono uppercase text-muted-foreground">{language}</span>
                <Button
                  size="sm"
                  onClick={() => setExportDialogOpen(true)}
                  className="cyber-btn-primary h-8"
                >
                  <Download className="w-3.5 h-3.5 mr-1.5" />
                  {translate("common:exportReport")}
                </Button>
              </div>
            </div>

            {/* Core Metrics */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-y-5 lg:gap-y-0 lg:divide-x lg:divide-border/50 border-b border-border/60 pb-5">
              <div className="min-w-0 lg:px-6 lg:first:pl-0 lg:last:pr-0">
                <div className="flex items-center gap-1.5">
                  <Target className="w-3.5 h-3.5 text-primary shrink-0" />
                  <p className="stat-label">{translate("common:qualityScore")}</p>
                </div>
                <div className="stat-value tabular-nums text-primary mt-1 mb-2">
                  {(result.quality_score ?? 0).toFixed(1)}
                </div>
                <Progress value={result.quality_score ?? 0} className="h-1.5 bg-muted [&>div]:bg-primary" />
              </div>

              <div className="min-w-0 lg:px-6 lg:first:pl-0 lg:last:pr-0">
                <div className="flex items-center gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5 text-rose-600 dark:text-rose-400 shrink-0" />
                  <p className="stat-label">{translate("audit:criticalIssueCount")}</p>
                </div>
                <div className="stat-value tabular-nums text-rose-600 dark:text-rose-400 mt-1">
                  {(result.summary?.critical_issues ?? 0) + (result.summary?.high_issues ?? 0)}
                </div>
                <p className="text-xs text-muted-foreground mt-1">{translate("audit:immediateAttentionRequired")}</p>
              </div>

              <div className="min-w-0 lg:px-6 lg:first:pl-0 lg:last:pr-0">
                <div className="flex items-center gap-1.5">
                  <Info className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
                  <p className="stat-label">{translate("audit:otherIssues")}</p>
                </div>
                <div className="stat-value tabular-nums text-amber-600 dark:text-amber-400 mt-1">
                  {(result.summary?.medium_issues ?? 0) + (result.summary?.low_issues ?? 0)}
                </div>
                <p className="text-xs text-muted-foreground mt-1">{translate("audit:improvementsSuggested")}</p>
              </div>

              <div className="min-w-0 lg:px-6 lg:first:pl-0 lg:last:pr-0">
                <div className="flex items-center gap-1.5">
                  <FileText className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  <p className="stat-label">{translate("audit:totalIssues")}</p>
                </div>
                <div className="stat-value tabular-nums text-emerald-600 dark:text-emerald-400 mt-1">
                  {result.issues.length}
                </div>
                <p className="text-xs text-muted-foreground mt-1">{translate("audit:allIdentified")}</p>
              </div>
            </div>

            {/* Detailed Metrics */}
            <div className="border-b border-border/60 pb-5">
              <h3 className="text-xs font-medium uppercase tracking-wider text-muted-foreground mb-4 flex items-center gap-2">
                <TrendingUp className="w-3.5 h-3.5" />
                {translate("audit:detailedMetrics")}
              </h3>
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-6 font-mono">
                {[
                  { label: translate("audit:complexity"), value: result.metrics?.complexity ?? 0 },
                  { label: translate("common:maintainability"), value: result.metrics?.maintainability ?? 0 },
                  { label: translate("audit:security"), value: result.metrics?.security ?? 0 },
                  { label: translate("common:performance"), value: result.metrics?.performance ?? 0 },
                ].map((metric) => (
                  <div key={metric.label} className="space-y-1.5">
                    <div className="flex items-baseline justify-between gap-2">
                      <span className="text-xs text-muted-foreground uppercase">{metric.label}</span>
                      <span className="text-base font-semibold tabular-nums text-foreground">{metric.value}</span>
                    </div>
                    <Progress value={metric.value} className="h-1.5 bg-muted [&>div]:bg-primary" />
                  </div>
                ))}
              </div>
            </div>
          </section>

          {/* Issues Detail */}
          <section className="space-y-4">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0" />
              <h3 className="text-sm font-semibold tracking-tight text-foreground">{translate("audit:issuesHeading")}{result.issues.length})</h3>
            </div>
            <div>
              {result.issues.length > 0 ? (
                <Tabs defaultValue="all" className="w-full">
                  <TabsList className="flex w-full items-center justify-start gap-6 overflow-x-auto border-0 border-b border-border/60 bg-transparent p-0 h-auto rounded-none mb-4">
                    <TabsTrigger value="all" className="flex-none -mb-px h-auto rounded-none border-0 border-b-2 border-transparent bg-transparent px-1 pb-2.5 pt-1 text-xs font-mono font-medium uppercase text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none whitespace-nowrap">
                      {translate("audit:allIssuesTab")}{result.issues.length})
                    </TabsTrigger>
                    <TabsTrigger value="critical" className="flex-none -mb-px h-auto rounded-none border-0 border-b-2 border-transparent bg-transparent px-1 pb-2.5 pt-1 text-xs font-mono font-medium uppercase text-muted-foreground hover:text-foreground data-[state=active]:border-rose-500 data-[state=active]:bg-transparent data-[state=active]:text-rose-700 dark:data-[state=active]:text-rose-400 data-[state=active]:shadow-none whitespace-nowrap">
                      {translate("audit:critical")}{result.issues.filter(i => i.severity === 'critical').length})
                    </TabsTrigger>
                    <TabsTrigger value="high" className="flex-none -mb-px h-auto rounded-none border-0 border-b-2 border-transparent bg-transparent px-1 pb-2.5 pt-1 text-xs font-mono font-medium uppercase text-muted-foreground hover:text-foreground data-[state=active]:border-orange-500 data-[state=active]:bg-transparent data-[state=active]:text-orange-700 dark:data-[state=active]:text-orange-400 data-[state=active]:shadow-none whitespace-nowrap">
                      {translate("audit:high")}{result.issues.filter(i => i.severity === 'high').length})
                    </TabsTrigger>
                    <TabsTrigger value="medium" className="flex-none -mb-px h-auto rounded-none border-0 border-b-2 border-transparent bg-transparent px-1 pb-2.5 pt-1 text-xs font-mono font-medium uppercase text-muted-foreground hover:text-foreground data-[state=active]:border-amber-500 data-[state=active]:bg-transparent data-[state=active]:text-amber-700 dark:data-[state=active]:text-amber-400 data-[state=active]:shadow-none whitespace-nowrap">
                      {translate("audit:medium")}{result.issues.filter(i => i.severity === 'medium').length})
                    </TabsTrigger>
                  </TabsList>

                  <TabsContent value="all" className="mt-0">
                    {result.issues.map((issue, index) => renderIssue(issue, index))}
                  </TabsContent>

                  {['critical', 'high', 'medium'].map(severity => (
                    <TabsContent key={severity} value={severity} className="mt-0">
                      {result.issues.filter(issue => issue.severity === severity).length > 0 ? (
                        result.issues.filter(issue => issue.severity === severity).map((issue, index) => renderIssue(issue, index))
                      ) : (
                        <div className="py-12 text-center">
                          <CheckCircle className="w-12 h-12 text-emerald-600 dark:text-emerald-400 mx-auto mb-3" />
                          <h3 className="text-base font-semibold text-foreground mb-1">
                            {translate(severity === "critical" ? "audit:noCriticalFindings" : severity === "high" ? "audit:noHighPriorityFindings" : "audit:noMediumPriorityFindings")}
                          </h3>
                          <p className="text-sm text-muted-foreground font-mono">{translate("audit:theCodePassedChecksAtThisLevel")}</p>
                        </div>
                      )}
                    </TabsContent>
                  ))}
                </Tabs>
              ) : (
                <div className="py-16 text-center">
                  <CheckCircle className="w-12 h-12 text-emerald-600 dark:text-emerald-400 mx-auto mb-3" />
                  <h3 className="text-lg font-semibold text-emerald-700 dark:text-emerald-300 mb-1">{translate("audit:excellentCodeQuality")}</h3>
                  <p className="text-emerald-600 dark:text-emerald-400/80 mb-3 font-mono text-sm">{translate("audit:noIssuesFound")}</p>
                  <p className="text-muted-foreground text-xs font-mono max-w-md mx-auto">
                    {translate("audit:theCodePassedAllQualityChecksIncludingSecurityPerformance")}
                  </p>
                </div>
              )}
            </div>
          </section>
        </div>
      )}

      {/* Analyzing State */}
      {analyzing && (
        <section className="relative z-10 border-t border-border/60">
          <div ref={loadingCardRef} className="py-16 px-6 text-center space-y-3">
            <div className="loading-spinner w-10 h-10 mx-auto mb-4"></div>
            <h3 className="text-xl font-semibold text-foreground">{translate("audit:aiIsAnalyzingYourCode")}</h3>
            <p className="text-muted-foreground font-mono text-sm">{translate("audit:thisUsuallyTakesAtLeast30Seconds")}</p>
            <p className="text-muted-foreground text-xs font-mono">{translate("audit:durationDependsOnTheNetworkCodeLengthAndModel")}</p>
            <p className="text-primary text-xs font-mono pt-2">
              {translate("audit:checkingSecurityPerformanceAndCodeStyle")} · {translate("audit:keepThisPageOpen")}
            </p>
          </div>
        </section>
      )}

      {/* Export Report Dialog */}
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
  );
}
