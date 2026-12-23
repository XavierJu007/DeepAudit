/**
 * Prompt Template Manager Page
 * Cyberpunk Terminal Aesthetic
 */

import { useTranslation } from "react-i18next";
import i18n from "@/i18n";
import { useAuth } from "@/shared/context/AuthContext";
import { useState, useEffect } from 'react';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/switch';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { ScrollArea } from '@/components/ui/scroll-area';
import { toast } from 'sonner';
import {
  Plus,
  Trash2,
  Edit,
  Copy,
  Play,
  FileText,
  Sparkles,
  Check,
  Loader2,
  Terminal,
  MessageSquare,
  Shield,

  Code,
  AlertTriangle,
  Activity,
} from 'lucide-react';
import {
  getPromptTemplates,
  createPromptTemplate,
  updatePromptTemplate,
  setDefaultPromptTemplate,
  deletePromptTemplate,
  testPromptTemplate,
  type PromptTemplate,
  type PromptTemplateCreate,
} from '@/shared/api/prompts';
import { TEST_CODE_SAMPLES, TEMPLATE_TEST_CODES } from './prompt-manager/testCodeSamples';

const TEMPLATE_TYPES = [
  { value: 'system', get label() { return i18n.t("rulesPrompts:systemPrompt"); } },
  { value: 'user', get label() { return i18n.t("rulesPrompts:userPrompt"); } },
  { value: 'analysis', get label() { return i18n.t("rulesPrompts:analysisPrompt"); } },
];

const getTemplateIcon = (type: string) => {
  switch (type) {
    case 'system': return Shield;
    case 'user': return MessageSquare;
    case 'analysis': return Code;
    default: return FileText;
  }
};

export default function PromptManager() {
  const { t: translate } = useTranslation();
  const { isAdmin } = useAuth();
  const [updating, setUpdating] = useState(false);
  const [templates, setTemplates] = useState<PromptTemplate[]>([]);
  const [loading, setLoading] = useState(true);
  const [showCreateDialog, setShowCreateDialog] = useState(false);
  const [showEditDialog, setShowEditDialog] = useState(false);
  const [showTestDialog, setShowTestDialog] = useState(false);
  const [selectedTemplate, setSelectedTemplate] = useState<PromptTemplate | null>(null);
  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<any>(null);
  const [form, setForm] = useState<PromptTemplateCreate>({
    name: '', description: '', template_type: 'system', content_zh: '', content_en: '', is_active: true,
  });
  const [testForm, setTestForm] = useState({ language: 'python', code: TEST_CODE_SAMPLES.python, promptLang: 'zh' as 'zh' | 'en' });
  const [showViewDialog, setShowViewDialog] = useState(false);
  const [viewTemplate, setViewTemplate] = useState<PromptTemplate | null>(null);

  useEffect(() => { loadTemplates(); }, []);

  const loadTemplates = async () => {
    try {
      setLoading(true);
      const response = await getPromptTemplates();
      setTemplates(response.items);
    } catch (error) {
      toast.error(translate("rulesPrompts:couldNotLoadPromptTemplates"));
    } finally {
      setLoading(false);
    }
  };

  const handleCreate = async () => {
    try {
      await createPromptTemplate(form);
      toast.success(translate("rulesPrompts:created"));
      setShowCreateDialog(false);
      resetForm();
      loadTemplates();
    } catch (error) { toast.error(translate("rulesPrompts:couldNotCreate")); }
  };

  const handleUpdate = async () => {
    if (!selectedTemplate) return;
    try {
      await updatePromptTemplate(selectedTemplate.id, form);
      toast.success(translate("rulesPrompts:updated"));
      setShowEditDialog(false);
      loadTemplates();
    } catch (error) { toast.error(translate("common:updateFailed")); }
  };

  const changeSystemSetting = async (template: PromptTemplate, action: "default" | "toggle") => {
    if (!isAdmin || updating) return;
    setUpdating(true);
    try {
      if (action === "default") await setDefaultPromptTemplate(template.id);
      else await updatePromptTemplate(template.id, { is_active: !template.is_active });
      toast.success(translate("rulesPrompts:updated"));
      await loadTemplates();
    } catch {
      toast.error(translate("common:updateFailed"));
    } finally {
      setUpdating(false);
    }
  };

  const handleDelete = async (id: string) => {
    if (!confirm(translate("rulesPrompts:deleteThisTemplate"))) return;
    try {
      await deletePromptTemplate(id);
      toast.success(translate("common:deleted"));
      loadTemplates();
    } catch (error: any) { toast.error(error.message || translate("common:couldNotDelete")); }
  };

  const handleTest = async () => {
    if (!selectedTemplate) return;
    const content = testForm.promptLang === 'zh'
      ? (selectedTemplate.content_zh || selectedTemplate.content_en || '')
      : (selectedTemplate.content_en || selectedTemplate.content_zh || '');
    if (!content) { toast.error(translate("rulesPrompts:enterAPrompt")); return; }
    setTesting(true);
    setTestResult(null);
    try {
      const result = await testPromptTemplate({ content, language: testForm.language, code: testForm.code, output_language: testForm.promptLang });
      setTestResult(result);
      if (result.success) toast.success(translate("rulesPrompts:testCompletedInS", { execution_time: result.execution_time }));
      else toast.error(result.error || translate("rulesPrompts:testFailed"));
    } catch (error: any) { toast.error(error.message || translate("rulesPrompts:testFailed")); }
    finally { setTesting(false); }
  };

  const resetForm = () => {
    setForm({ name: '', description: '', template_type: 'system', content_zh: '', content_en: '', is_active: true });
  };

  const openEditDialog = (template: PromptTemplate) => {
    setSelectedTemplate(template);
    setForm({ name: template.name, description: template.description || '', template_type: template.template_type, content_zh: template.content_zh || '', content_en: template.content_en || '', is_active: template.is_active });
    setShowEditDialog(true);
  };

  const openTestDialog = (template: PromptTemplate) => {
    setSelectedTemplate(template);
    setTestResult(null);

    const templateCodes = TEMPLATE_TEST_CODES[template.name];
    const defaultLang = 'python';
    if (templateCodes && templateCodes[defaultLang]) {
      setTestForm(prev => ({
        ...prev,
        language: defaultLang,
        code: templateCodes[defaultLang]
      }));
    } else {
      setTestForm(prev => ({
        ...prev,
        language: defaultLang,
        code: TEST_CODE_SAMPLES[defaultLang]
      }));
    }

    setShowTestDialog(true);
  };

  const openViewDialog = (template: PromptTemplate) => {
    setViewTemplate(template);
    setShowViewDialog(true);
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    toast.success(translate("common:copiedToClipboard"));
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-screen cyber-bg-elevated">
        <div className="text-center space-y-4">
          <div className="loading-spinner mx-auto" />
          <p className="text-muted-foreground font-mono text-sm uppercase tracking-wider">{translate("common:loading")}</p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6 lg:px-8 cyber-bg-elevated min-h-screen relative">
      {/* Grid background */}
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      {/* Header & Actions */}
      <div className="relative z-10 flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-border/60">
        <div className="flex items-center gap-2.5 min-w-0">
          <Terminal className="w-5 h-5 text-primary shrink-0" />
          <h1 className="text-xl font-semibold tracking-tight text-foreground">{translate("rulesPrompts:promptTemplates")}</h1>
        </div>
        <Button onClick={() => { resetForm(); setShowCreateDialog(true); }} className="cyber-btn-primary h-9 shrink-0">
          <Plus className="w-4 h-4 mr-2" />
          {translate("rulesPrompts:newTemplate")}
        </Button>
      </div>

      {/* Stats Summary */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-y-4 md:gap-y-0 md:divide-x md:divide-border/50 border-b border-border/60 pb-5 relative z-10">
        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <FileText className="w-3.5 h-3.5 text-primary shrink-0" />
            <p className="stat-label">{translate("rulesPrompts:totalTemplates")}</p>
          </div>
          <p className="stat-value tabular-nums text-primary mt-1">{templates.length}</p>
        </div>

        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <Shield className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400 shrink-0" />
            <p className="stat-label">{translate("rulesPrompts:systemTemplates")}</p>
          </div>
          <p className="stat-value tabular-nums text-sky-700 dark:text-sky-400 mt-1">{templates.filter(t => t.is_system).length}</p>
        </div>

        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <Sparkles className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
            <p className="stat-label">{translate("rulesPrompts:customTemplates")}</p>
          </div>
          <p className="stat-value tabular-nums text-emerald-700 dark:text-emerald-400 mt-1">{templates.filter(t => !t.is_system).length}</p>
        </div>

        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
            <p className="stat-label">{translate("rulesPrompts:enabled")}</p>
          </div>
          <p className="stat-value tabular-nums text-amber-700 dark:text-amber-400 mt-1">{templates.filter(t => t.is_active).length}</p>
        </div>
      </div>

      {/* Templates List */}
      <div className="divide-y divide-border/60 relative z-10">
        {templates.length === 0 ? (
          <div className="py-16 text-center">
            <FileText className="w-12 h-12 text-muted-foreground/70 mx-auto mb-4" />
            <p className="text-lg font-semibold text-foreground">{translate("rulesPrompts:noPromptTemplatesYet")}</p>
            <p className="text-sm text-muted-foreground mt-1">{translate("rulesPrompts:selectNewTemplateToCreateACustomPrompt")}</p>
            <Button className="cyber-btn-primary h-10 px-6 mt-6" onClick={() => { resetForm(); setShowCreateDialog(true); }}>
              <Plus className="w-4 h-4 mr-2" />
              {translate("rulesPrompts:createTemplate")}
            </Button>
          </div>
        ) : (
          templates.map(template => {
            const TemplateIcon = getTemplateIcon(template.template_type);
            return (
              <div key={template.id} className={`py-5 -mx-2 px-2 rounded-md transition-colors hover:bg-surface-hover/25 ${!template.is_active ? 'opacity-60' : ''}`}>
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="flex items-start gap-3 min-w-0 flex-1">
                    <TemplateIcon className="w-4 h-4 mt-1 shrink-0 text-muted-foreground" />
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                        <h3 className="font-semibold text-base text-foreground break-words">{template.name}</h3>
                        {template.is_system && (
                          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-700 dark:text-sky-400 whitespace-nowrap">
                            <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-sky-500" />
                            {translate("common:system")}
                          </span>
                        )}
                        {template.is_default && (
                          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
                            <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                            {translate("rulesPrompts:default")}
                          </span>
                        )}
                        <span className="text-xs font-mono text-muted-foreground whitespace-nowrap">
                          {TEMPLATE_TYPES.find(t => t.value === template.template_type)?.label}
                        </span>
                      </div>
                      {template.description && (
                        <p className="text-sm text-muted-foreground mt-0.5 line-clamp-2">{template.description}</p>
                      )}
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-1 shrink-0">
                    {isAdmin && template.is_system && (
                      <Switch className="mr-2" checked={template.is_active} disabled={updating}
                        aria-label={translate("rulesPrompts:toggleTemplate", { name: template.name })}
                        onCheckedChange={() => changeSystemSetting(template, "toggle")} />
                    )}
                    <Button variant="ghost" size="sm" onClick={() => openViewDialog(template)} className="h-8 px-2 text-muted-foreground hover:text-foreground">
                      <FileText className="w-3.5 h-3.5 mr-1" />
                      {translate("rulesPrompts:view")}
                    </Button>
                    <Button variant="ghost" size="sm" onClick={() => openTestDialog(template)} className="h-8 px-2 text-muted-foreground hover:text-foreground">
                      <Play className="w-3.5 h-3.5 mr-1" />
                      {translate("common:test")}
                    </Button>
                    <Button variant="ghost" size="sm" onClick={() => copyToClipboard(template.content_zh || template.content_en || '')} className="h-8 px-2 text-muted-foreground hover:text-foreground">
                      <Copy className="w-3.5 h-3.5 mr-1" />
                      {translate("common:copy")}
                    </Button>
                    {isAdmin && !template.is_default && (
                      <Button variant="ghost" size="sm" disabled={updating || !template.is_active}
                        className="h-8 px-2 text-muted-foreground hover:text-foreground" onClick={() => changeSystemSetting(template, "default")}>
                        {translate("rulesPrompts:setDefault")}
                      </Button>
                    )}
                    {!template.is_system && (
                      <>
                        <Button variant="ghost" size="icon" onClick={() => openEditDialog(template)} className="h-8 w-8 text-muted-foreground hover:text-foreground">
                          <Edit className="w-4 h-4" />
                        </Button>
                        <Button variant="ghost" size="icon" onClick={() => handleDelete(template.id)} className="h-8 w-8 text-muted-foreground hover:bg-rose-500/20 hover:text-rose-600 dark:hover:text-rose-400">
                          <Trash2 className="w-4 h-4" />
                        </Button>
                      </>
                    )}
                  </div>
                </div>

                {/* Template Content Preview */}
                <div
                  className="mt-3 ml-7 pl-3.5 border-l-2 border-border hover:border-primary/60 cursor-pointer transition-colors"
                  onClick={() => openViewDialog(template)}
                  title={translate("rulesPrompts:clickToViewFullContent")}
                >
                  <p className="font-mono text-xs leading-relaxed text-muted-foreground hover:text-foreground line-clamp-2 break-words transition-colors">
                    {template.content_zh || template.content_en || translate("rulesPrompts:noContent")}
                  </p>
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Create/Edit Dialog */}
      <Dialog open={showCreateDialog || showEditDialog} onOpenChange={(open) => { if (!open) { setShowCreateDialog(false); setShowEditDialog(false); } }}>
        <DialogContent className="!w-[min(90vw,700px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
          <DialogHeader className="px-6 py-4 border-b border-border flex-shrink-0 bg-muted">
            <DialogTitle className="flex items-center gap-3 font-mono text-foreground">
              <div className="p-2 bg-primary/20 rounded border border-primary/30">
                <Terminal className="w-5 h-5 text-primary" />
              </div>
              <div>
                <span className="text-base font-bold uppercase tracking-wider">
                  {showEditDialog ? translate("rulesPrompts:editTemplate") : translate("rulesPrompts:newTemplate")}
                </span>
              </div>
            </DialogTitle>
          </DialogHeader>
          <div className="flex-1 min-h-0 overflow-y-auto p-6 space-y-4">
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:templateName")}</Label>
                <Input value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} placeholder={translate("rulesPrompts:eGSecurityReview")} className="cyber-input" />
              </div>
              <div className="space-y-2">
                <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:templateType")}</Label>
                <Select value={form.template_type} onValueChange={v => setForm({ ...form, template_type: v })}>
                  <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                  <SelectContent className="cyber-dialog border-border">
                    {TEMPLATE_TYPES.map(t => <SelectItem key={t.value} value={t.value}>{t.label}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("common:description")}</Label>
              <Input value={form.description} onChange={e => setForm({ ...form, description: e.target.value })} placeholder={translate("rulesPrompts:describeThePurposeOfThisTemplate")} className="cyber-input" />
            </div>
            <Tabs defaultValue="zh" className="w-full">
              <TabsList className="flex w-full items-center justify-start gap-6 border-0 border-b border-border/60 bg-transparent p-0 h-auto rounded-none">
                <TabsTrigger value="zh" className="flex-none -mb-px h-auto rounded-none border-0 border-b-2 border-transparent bg-transparent px-1 pb-2 pt-1 text-xs font-medium uppercase text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none">
                  {translate("rulesPrompts:chinesePrompt")}
                </TabsTrigger>
                <TabsTrigger value="en" className="flex-none -mb-px h-auto rounded-none border-0 border-b-2 border-transparent bg-transparent px-1 pb-2 pt-1 text-xs font-medium uppercase text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none">
                  {translate("rulesPrompts:englishPrompt")}
                </TabsTrigger>
              </TabsList>
              <TabsContent value="zh" className="mt-4">
                <Textarea value={form.content_zh} onChange={e => setForm({ ...form, content_zh: e.target.value })} placeholder={translate("rulesPrompts:enterAPromptInChinese")} rows={12} className="cyber-input font-mono text-sm text-foreground" />
              </TabsContent>
              <TabsContent value="en" className="mt-4">
                <Textarea value={form.content_en} onChange={e => setForm({ ...form, content_en: e.target.value })} placeholder={translate("common:uiEnterEnglishPromptContent")} rows={12} className="cyber-input font-mono text-sm text-foreground" />
              </TabsContent>
            </Tabs>
            <div className="flex items-center gap-2">
              <Switch checked={form.is_active} onCheckedChange={v => setForm({ ...form, is_active: v })} />
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:enableThisTemplate")}</Label>
            </div>
          </div>
          <DialogFooter className="flex-shrink-0 flex justify-end gap-3 px-6 py-4 bg-muted border-t border-border">
            <Button variant="outline" onClick={() => { setShowCreateDialog(false); setShowEditDialog(false); }} className="cyber-btn-outline">{translate("common:cancel")}</Button>
            <Button onClick={showEditDialog ? handleUpdate : handleCreate} className="cyber-btn-primary">{showEditDialog ? translate("common:save") : translate("rulesPrompts:create")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Test Dialog */}
      <Dialog open={showTestDialog} onOpenChange={setShowTestDialog}>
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
                    setTestForm({ ...testForm, language: v, code });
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
                  <Select value={testForm.promptLang} onValueChange={(v: 'zh' | 'en') => setTestForm({ ...testForm, promptLang: v })}>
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
                <Textarea value={testForm.code} onChange={e => setTestForm({ ...testForm, code: e.target.value })} rows={10} className="cyber-input font-mono text-sm text-foreground" />
              </div>
              <Button onClick={handleTest} disabled={testing} className="w-full cyber-btn-primary h-12">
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
                      {testResult.result?.quality_score !== undefined && (
                        <div className="p-3 bg-muted border-b border-border flex items-center justify-between">
                          <span className="text-xs font-bold uppercase text-muted-foreground">{translate("common:qualityScore")}</span>
                          <div className="flex items-center gap-2">
                            <div className={`text-2xl font-bold ${testResult.result.quality_score >= 80 ? 'text-emerald-700 dark:text-emerald-400' :
                              testResult.result.quality_score >= 60 ? 'text-amber-700 dark:text-amber-400' : 'text-rose-700 dark:text-rose-400'
                              }`}>
                              {testResult.result.quality_score}
                            </div>
                            <span className="text-xs text-muted-foreground">/ 100</span>
                          </div>
                        </div>
                      )}

                      {/* Issues List */}
                      <ScrollArea className="flex-1 p-3">
                        {testResult.result?.issues?.length > 0 ? (
                          <div className="divide-y divide-border/50">
                            <div className="flex items-center justify-between pb-2">
                              <span className="text-xs font-bold uppercase text-muted-foreground">{translate("common:issuesFound")}</span>
                              <span className="text-xs font-mono font-medium text-rose-700 dark:text-rose-400">
                                {testResult.result.issues.length} {translate("common:items")}
                              </span>
                            </div>
                            {testResult.result.issues.map((issue: any, idx: number) => {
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
            <Button variant="outline" onClick={() => setShowTestDialog(false)} className="cyber-btn-outline">{translate("common:close")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* View Dialog */}
      <Dialog open={showViewDialog} onOpenChange={setShowViewDialog}>
        <DialogContent className="!w-[min(90vw,800px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
          <DialogHeader className="px-6 py-4 border-b border-border flex-shrink-0 bg-muted">
            <DialogTitle className="flex items-center gap-3 font-mono text-foreground">
              <div className="p-2 bg-primary/20 rounded border border-primary/30">
                <FileText className="w-5 h-5 text-primary" />
              </div>
              <div>
                <span className="text-base font-bold uppercase tracking-wider">
                  {viewTemplate?.name}
                </span>
                <p className="text-xs text-muted-foreground font-normal mt-0.5">{viewTemplate?.description || 'View Template'}</p>
              </div>
            </DialogTitle>
          </DialogHeader>
          <div className="flex-1 min-h-0 overflow-y-auto p-6 space-y-4">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 mb-2">
              {viewTemplate?.is_system && (
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-700 dark:text-sky-400">
                  <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-sky-500" />
                  {translate("rulesPrompts:systemTemplates")}
                </span>
              )}
              {viewTemplate?.is_default && (
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                  <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                  {translate("rulesPrompts:default")}
                </span>
              )}
              <span className="text-xs font-mono text-muted-foreground">
                {TEMPLATE_TYPES.find(t => t.value === viewTemplate?.template_type)?.label}
              </span>
              {viewTemplate?.is_active ? (
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                  <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                  {translate("rulesPrompts:enabled")}
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                  <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-muted-foreground/60" />
                  {translate("rulesPrompts:disabled")}
                </span>
              )}
            </div>

            <Tabs defaultValue="zh" className="w-full">
              <TabsList className="flex w-full items-center justify-start gap-6 border-0 border-b border-border/60 bg-transparent p-0 h-auto rounded-none">
                <TabsTrigger value="zh" className="flex-none -mb-px h-auto rounded-none border-0 border-b-2 border-transparent bg-transparent px-1 pb-2 pt-1 text-xs font-medium uppercase text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none">
                  {translate("rulesPrompts:chinesePrompt")}
                </TabsTrigger>
                <TabsTrigger value="en" className="flex-none -mb-px h-auto rounded-none border-0 border-b-2 border-transparent bg-transparent px-1 pb-2 pt-1 text-xs font-medium uppercase text-muted-foreground hover:text-foreground data-[state=active]:border-primary data-[state=active]:bg-transparent data-[state=active]:text-foreground data-[state=active]:shadow-none">
                  {translate("rulesPrompts:englishPrompt")}
                </TabsTrigger>
              </TabsList>
              <TabsContent value="zh" className="mt-4">
                <div className="bg-surface-sunken text-foreground p-4 border border-border font-mono text-sm whitespace-pre-wrap max-h-[500px] overflow-y-auto rounded">
                  {viewTemplate?.content_zh || translate("rulesPrompts:noChineseContent")}
                </div>
              </TabsContent>
              <TabsContent value="en" className="mt-4">
                <div className="bg-surface-sunken text-foreground p-4 border border-border font-mono text-sm whitespace-pre-wrap max-h-[500px] overflow-y-auto rounded">
                  {viewTemplate?.content_en || '(No English content)'}
                </div>
              </TabsContent>
            </Tabs>
          </div>
          <DialogFooter className="flex-shrink-0 flex justify-end gap-3 px-6 py-4 bg-muted border-t border-border">
            <Button variant="outline" onClick={() => copyToClipboard(viewTemplate?.content_zh || viewTemplate?.content_en || '')} className="cyber-btn-outline">
              <Copy className="w-4 h-4 mr-2" />
              {translate("rulesPrompts:copyContent")}
            </Button>
            <Button variant="outline" onClick={() => { setShowViewDialog(false); if (viewTemplate) openTestDialog(viewTemplate); }} className="cyber-btn-outline">
              <Play className="w-4 h-4 mr-2" />
              {translate("common:test")}
            </Button>
            {!viewTemplate?.is_system && (
              <Button variant="outline" onClick={() => { setShowViewDialog(false); if (viewTemplate) openEditDialog(viewTemplate); }} className="cyber-btn-outline">
                <Edit className="w-4 h-4 mr-2" />
                {translate("common:edit")}
              </Button>
            )}
            <Button onClick={() => setShowViewDialog(false)} className="cyber-btn-primary">{translate("common:close")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
