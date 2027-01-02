import {
  AlertTriangle,
  Check,
  Loader2,
  Play,
  Sparkles,
} from 'lucide-react';
import { useTranslation } from "react-i18next";
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Label } from '@/components/ui/label';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import type { PromptTemplate, PromptTestResponse } from '@/shared/api/prompts';
import { getQualityScore, getTestIssues, type PromptTestForm } from './promptTypes';
import { TEMPLATE_TEST_CODES, TEST_CODE_SAMPLES } from './testCodeSamples';

interface PromptTestDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  selectedTemplate: PromptTemplate | null;
  testForm: PromptTestForm;
  onTestFormChange: (next: PromptTestForm) => void;
  testing: boolean;
  testResult: PromptTestResponse | null;
  onRunTest: () => void;
}

export function PromptTestDialog({
  open,
  onOpenChange,
  selectedTemplate,
  testForm,
  onTestFormChange,
  testing,
  testResult,
  onRunTest,
}: PromptTestDialogProps) {
  const { t: translate } = useTranslation();
  const qualityScore = getQualityScore(testResult?.result);
  const issues = getTestIssues(testResult?.result);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="!w-[min(95vw,1200px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
        <DialogHeader className="px-6 py-4 border-b border-border flex-shrink-0 bg-muted">
          <DialogTitle className="flex items-center gap-3 font-mono text-foreground">
            <div className="p-2 bg-violet-500/20 rounded border border-violet-500/30">
              <Sparkles className="w-5 h-5 text-violet-700 dark:text-violet-400" />
            </div>
            <div>
              <span className="text-base font-bold uppercase tracking-wider">
                {translate("rulesPrompts:testPrompt")} {selectedTemplate?.name}
              </span>
              <p className="text-xs text-muted-foreground font-normal mt-0.5">{translate("rulesPrompts:testThePromptAgainstSampleCode")}</p>
            </div>
          </DialogTitle>
        </DialogHeader>
        <div className="flex-1 min-h-0 overflow-y-auto p-6 grid grid-cols-2 gap-6">
          {/* Left: Input */}
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-2">
                <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("common:programmingLanguage")}</Label>
                <Select value={testForm.language} onValueChange={v => {
                  const templateCodes = selectedTemplate ? TEMPLATE_TEST_CODES[selectedTemplate.name] : null;
                  const code = templateCodes?.[v] || TEST_CODE_SAMPLES[v] || TEST_CODE_SAMPLES.python;
                  onTestFormChange({ ...testForm, language: v, code });
                }}>
                  <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                  <SelectContent className="cyber-dialog border-border">
                    <SelectItem value="python">Python</SelectItem>
                    <SelectItem value="javascript">JavaScript</SelectItem>
                    <SelectItem value="java">Java</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:promptLanguage")}</Label>
                <Select value={testForm.promptLang} onValueChange={(v: 'zh' | 'en') => onTestFormChange({ ...testForm, promptLang: v })}>
                  <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                  <SelectContent className="cyber-dialog border-border">
                    <SelectItem value="zh">{translate("rulesPrompts:chinesePrompt")}</SelectItem>
                    <SelectItem value="en">{translate("rulesPrompts:englishPrompt")}</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:testCode")}</Label>
              <Textarea value={testForm.code} onChange={e => onTestFormChange({ ...testForm, code: e.target.value })} rows={10} className="cyber-input font-mono text-sm text-foreground" />
            </div>
            <Button onClick={onRunTest} disabled={testing} className="w-full cyber-btn-primary h-12">
              {testing ? (<><Loader2 className="w-4 h-4 mr-2 animate-spin" />{translate("common:analyzingProgress")}</>) : (<><Play className="w-4 h-4 mr-2" />{translate("rulesPrompts:runTest")}</>)}
            </Button>
          </div>
          {/* Right: Results */}
          <div className="space-y-4">
            <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("common:analysisResults")}</Label>
            <div className="border border-border h-[400px] overflow-auto cyber-bg-elevated rounded">
              {testResult ? (
                testResult.success ? (
                  <div className="flex flex-col h-full">
                    {/* Success Header */}
                    <div className="flex items-center justify-between p-3 bg-emerald-500/10 border-b border-emerald-500/30">
                      <div className="flex items-center gap-2 text-emerald-700 dark:text-emerald-400 font-bold">
                        <Check className="w-5 h-5" />
                        <span className="uppercase text-sm">{translate("rulesPrompts:analysisComplete")}</span>
                      </div>
                      <span className="text-xs font-mono tabular-nums text-muted-foreground">
                        {testResult.execution_time}s
                      </span>
                    </div>

                    {/* Quality Score */}
                    {qualityScore !== undefined && (
                      <div className="p-3 bg-muted border-b border-border flex items-center justify-between">
                        <span className="text-xs font-bold uppercase text-muted-foreground">{translate("common:qualityScore")}</span>
                        <div className="flex items-center gap-2">
                          <div className={`text-2xl font-bold ${qualityScore >= 80 ? 'text-emerald-700 dark:text-emerald-400' :
                            qualityScore >= 60 ? 'text-amber-700 dark:text-amber-400' : 'text-rose-700 dark:text-rose-400'
                            }`}>
                            {qualityScore}
                          </div>
                          <span className="text-xs text-muted-foreground">/ 100</span>
                        </div>
                      </div>
                    )}

                    {/* Issues List */}
                    <ScrollArea className="flex-1 p-3">
                      {issues.length > 0 ? (
                        <div className="divide-y divide-border/50">
                          <div className="flex items-center justify-between pb-2">
                            <span className="text-xs font-bold uppercase text-muted-foreground">{translate("common:issuesFound")}</span>
                            <span className="text-xs font-mono font-medium text-rose-700 dark:text-rose-400">
                              {issues.length} {translate("common:items")}
                            </span>
                          </div>
                          {issues.map((issue, idx) => {
                            const sevTone =
                              issue.severity === 'critical'
                                ? { text: 'text-rose-700 dark:text-rose-400', dot: 'bg-rose-500' }
                                : issue.severity === 'high'
                                  ? { text: 'text-orange-700 dark:text-orange-400', dot: 'bg-orange-500' }
                                  : issue.severity === 'medium'
                                    ? { text: 'text-amber-700 dark:text-amber-400', dot: 'bg-amber-500' }
                                    : { text: 'text-sky-700 dark:text-sky-400', dot: 'bg-sky-500' };
                            return (
                              <div key={idx} className="py-3 space-y-1.5">
                                <div className="flex items-center justify-between gap-2">
                                  <span className={`inline-flex items-center gap-1.5 font-medium text-xs uppercase ${sevTone.text}`}>
                                    <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${sevTone.dot}`} />
                                    {issue.severity}
                                  </span>
                                  {issue.line && <span className="text-xs font-mono tabular-nums text-muted-foreground">{translate("common:lines")} {issue.line}</span>}
                                </div>
                                <h4 className="font-semibold text-sm text-foreground">{issue.title}</h4>
                                {issue.description && (
                                  <p className="text-xs text-muted-foreground leading-relaxed">{issue.description}</p>
                                )}
                                {issue.suggestion && (
                                  <div className="mt-1.5 pl-2.5 border-l-2 border-sky-500/70">
                                    <p className="text-xs text-sky-700 dark:text-sky-300">
                                      <span className="font-semibold">{translate("rulesPrompts:suggestion")} </span>
                                      {issue.suggestion}
                                    </p>
                                  </div>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      ) : (
                        <div className="text-center py-8">
                          <div className="w-12 h-12 bg-emerald-500/20 border border-emerald-500/30 flex items-center justify-center mx-auto mb-3 rounded">
                            <Check className="w-6 h-6 text-emerald-700 dark:text-emerald-400" />
                          </div>
                          <p className="font-bold text-emerald-700 dark:text-emerald-400 uppercase text-sm">{translate("common:noIssuesFound")}</p>
                          <p className="text-xs text-muted-foreground mt-1">{translate("rulesPrompts:codeQualityLooksGood")}</p>
                        </div>
                      )}
                    </ScrollArea>
                  </div>
                ) : (
                  <div className="flex flex-col h-full">
                    {/* Error Header */}
                    <div className="flex items-center justify-between p-3 bg-rose-500/10 border-b border-rose-500/30">
                      <div className="flex items-center gap-2 text-rose-700 dark:text-rose-400 font-bold">
                        <AlertTriangle className="w-5 h-5" />
                        <span className="uppercase text-sm">{translate("rulesPrompts:testFailed")}</span>
                      </div>
                      {testResult.execution_time && (
                        <span className="text-xs font-mono tabular-nums text-muted-foreground">
                          {testResult.execution_time}s
                        </span>
                      )}
                    </div>
                    {/* Error Details */}
                    <div className="flex-1 p-4">
                      <div className="bg-rose-500/10 border border-rose-500/30 p-4 h-full overflow-auto rounded">
                        <pre className="text-sm text-rose-700 dark:text-rose-400 font-mono whitespace-pre-wrap break-words">
                          {testResult.error || translate("common:unknownError")}
                        </pre>
                      </div>
                    </div>
                  </div>
                )
              ) : (
                <div className="flex flex-col items-center justify-center h-full text-muted-foreground">
                  <div className="w-16 h-16 bg-muted border border-border flex items-center justify-center mb-4 rounded">
                    <Play className="w-8 h-8 opacity-50" />
                  </div>
                  <p className="font-mono uppercase text-sm">{translate("rulesPrompts:selectRunTest")}</p>
                  <p className="font-mono text-xs mt-1">{translate("rulesPrompts:viewAnalysisResults")}</p>
                </div>
              )}
            </div>
          </div>
        </div>
        <DialogFooter className="flex-shrink-0 flex justify-end gap-3 px-6 py-4 bg-muted border-t border-border">
          <Button variant="outline" onClick={() => onOpenChange(false)} className="cyber-btn-outline">{translate("common:close")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
