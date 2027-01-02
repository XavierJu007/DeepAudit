/**
 * Prompt Template Manager Page
 * Cyberpunk Terminal Aesthetic
 */

import {
  Activity,
  FileText,
  Plus,
  Shield,
  Sparkles,
  Terminal,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { useTranslation } from "react-i18next";
import { toast } from 'sonner';
import { Button } from '@/components/ui/button';
import {
  createPromptTemplate,
  deletePromptTemplate,
  getPromptTemplates,
  type PromptTemplate,
  type PromptTemplateCreate,
  type PromptTestResponse,
  setDefaultPromptTemplate,
  testPromptTemplate,
  updatePromptTemplate,
} from '@/shared/api/prompts';
import { useAuth } from "@/shared/context/AuthContext";
import { PromptTemplateFormDialog } from './prompt-manager/PromptTemplateFormDialog';
import { PromptTemplateList } from './prompt-manager/PromptTemplateList';
import { PromptTestDialog } from './prompt-manager/PromptTestDialog';
import { PromptViewDialog } from './prompt-manager/PromptViewDialog';
import { getErrorMessage, type PromptTestForm } from './prompt-manager/promptTypes';
import { TEMPLATE_TEST_CODES, TEST_CODE_SAMPLES } from './prompt-manager/testCodeSamples';

const EMPTY_FORM: PromptTemplateCreate = {
  name: '',
  description: '',
  template_type: 'system',
  content_zh: '',
  content_en: '',
  is_active: true,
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
  const [testResult, setTestResult] = useState<PromptTestResponse | null>(null);
  const [form, setForm] = useState<PromptTemplateCreate>(EMPTY_FORM);
  const [testForm, setTestForm] = useState<PromptTestForm>({
    language: 'python',
    code: TEST_CODE_SAMPLES.python,
    promptLang: 'zh',
  });
  const [showViewDialog, setShowViewDialog] = useState(false);
  const [viewTemplate, setViewTemplate] = useState<PromptTemplate | null>(null);

  useEffect(() => { loadTemplates(); }, []);

  const loadTemplates = async () => {
    try {
      setLoading(true);
      const response = await getPromptTemplates();
      setTemplates(response.items);
    } catch {
      toast.error(translate("rulesPrompts:couldNotLoadPromptTemplates"));
    } finally {
      setLoading(false);
    }
  };

  const resetForm = () => {
    setForm(EMPTY_FORM);
  };

  const handleCreate = async () => {
    try {
      await createPromptTemplate(form);
      toast.success(translate("rulesPrompts:created"));
      setShowCreateDialog(false);
      resetForm();
      loadTemplates();
    } catch { toast.error(translate("rulesPrompts:couldNotCreate")); }
  };

  const handleUpdate = async () => {
    if (!selectedTemplate) return;
    try {
      await updatePromptTemplate(selectedTemplate.id, form);
      toast.success(translate("rulesPrompts:updated"));
      setShowEditDialog(false);
      loadTemplates();
    } catch { toast.error(translate("common:updateFailed")); }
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
    } catch (error: unknown) {
      toast.error(getErrorMessage(error, translate("common:couldNotDelete")));
    }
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
    } catch (error: unknown) {
      toast.error(getErrorMessage(error, translate("rulesPrompts:testFailed")));
    } finally {
      setTesting(false);
    }
  };

  const openCreateDialog = () => {
    resetForm();
    setShowCreateDialog(true);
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
      setTestForm(prev => ({ ...prev, language: defaultLang, code: templateCodes[defaultLang] }));
    } else {
      setTestForm(prev => ({ ...prev, language: defaultLang, code: TEST_CODE_SAMPLES[defaultLang] }));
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
        <Button onClick={openCreateDialog} className="cyber-btn-primary h-9 shrink-0">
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
      <PromptTemplateList
        templates={templates}
        isAdmin={isAdmin}
        updating={updating}
        onCreateClick={openCreateDialog}
        onToggleActive={(template) => changeSystemSetting(template, "toggle")}
        onSetDefault={(template) => changeSystemSetting(template, "default")}
        onView={openViewDialog}
        onTest={openTestDialog}
        onCopy={copyToClipboard}
        onEdit={openEditDialog}
        onDelete={handleDelete}
      />

      {/* Create/Edit Dialog */}
      <PromptTemplateFormDialog
        open={showCreateDialog || showEditDialog}
        isEdit={showEditDialog}
        form={form}
        onFormChange={setForm}
        onClose={() => { setShowCreateDialog(false); setShowEditDialog(false); }}
        onSubmit={showEditDialog ? handleUpdate : handleCreate}
      />

      {/* Test Dialog */}
      <PromptTestDialog
        open={showTestDialog}
        onOpenChange={setShowTestDialog}
        selectedTemplate={selectedTemplate}
        testForm={testForm}
        onTestFormChange={setTestForm}
        testing={testing}
        testResult={testResult}
        onRunTest={handleTest}
      />

      {/* View Dialog */}
      <PromptViewDialog
        open={showViewDialog}
        onOpenChange={setShowViewDialog}
        template={viewTemplate}
        onCopy={copyToClipboard}
        onTest={openTestDialog}
        onEdit={openEditDialog}
      />
    </div>
  );
}
