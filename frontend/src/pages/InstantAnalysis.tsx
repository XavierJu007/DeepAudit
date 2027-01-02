/**
 * Instant Analysis Page (v26 First-Principles Redesign)
 * Focal point: Code Input -> Immediate Findings & Fix.
 * Adds quiet domain segmented control (Security / Quality / Performance / All)
 * and renders deterministic AST/semantic hits cleanly alongside LLM findings.
 */

import { History, Terminal, X } from "lucide-react";
import { useTranslation } from "react-i18next";
import InstantExportDialog from "@/components/reports/InstantExportDialog";
import { Button } from "@/components/ui/button";
import { InstantCodeEditor } from "./instant-analysis/InstantCodeEditor";
import { InstantHistoryDrawer } from "./instant-analysis/InstantHistoryDrawer";
import { InstantResultsSection } from "./instant-analysis/InstantResultsSection";
import { useInstantAnalysis } from "./instant-analysis/useInstantAnalysis";

export default function InstantAnalysis() {
  const { t: translate } = useTranslation();
  const {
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
  } = useInstantAnalysis();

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
              onClick={toggleHistory}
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
          <InstantHistoryDrawer
            historyRecords={historyRecords}
            loadingHistory={loadingHistory}
            selectedHistoryId={selectedHistoryId}
            onViewRecord={viewHistoryRecord}
            onDeleteRecord={(e, recordId) => void deleteHistoryRecord(e, recordId)}
            onClearAll={() => void clearAllHistory()}
            onClose={() => setShowHistory(false)}
          />
        )}

        {/* Focal Step 1: Code Input */}
        <InstantCodeEditor
          auditDomain={auditDomain}
          onAuditDomainChange={setAuditDomain}
          language={language}
          onLanguageChange={setLanguage}
          supportedLanguages={supportedLanguages}
          promptTemplates={promptTemplates}
          selectedPromptTemplateId={selectedPromptTemplateId}
          onPromptTemplateChange={setSelectedPromptTemplateId}
          code={code}
          onCodeChange={setCode}
          analyzing={analyzing}
          onApplyExample={applyExampleCode}
          onFileUpload={handleFileUpload}
          onAnalyze={() => void handleAnalyze()}
        />

        {/* Analyzing State */}
        {analyzing && (
          <section className="border-t border-border/60 py-12 text-center space-y-2">
            <div className="loading-spinner w-8 h-8 mx-auto" />
            <p className="text-sm font-medium text-foreground">
              {translate("audit:aiIsAnalyzingYourCode")}
            </p>
            <p className="text-xs font-mono text-muted-foreground">
              {translate("audit:thisUsuallyTakesAtLeast30Seconds")}
            </p>
          </section>
        )}

        {/* Focal Step 2: Immediate Findings & Fix */}
        {result && !analyzing && (
          <InstantResultsSection
            result={result}
            language={language}
            auditDomain={auditDomain}
            analysisTime={analysisTime}
            unifiedFindings={unifiedFindings}
            deterministicCount={deterministicCount}
            filteredFindings={filteredFindings}
            severityFilter={severityFilter}
            onSeverityFilterChange={setSeverityFilter}
            onOpenExport={() => setExportDialogOpen(true)}
          />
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
