/**
 * Audit Rules Management Page
 * Cyberpunk Terminal Aesthetic
 */

import { Plus, Terminal, Upload } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useTranslation } from "react-i18next";
import { toast } from 'sonner';
import OfflineVulnDbPanel from '@/components/rules/OfflineVulnDbPanel';
import { Button } from '@/components/ui/button';
import {
  type AuditRule,
  type AuditRuleCreate,
  type AuditRuleSet,
  type AuditRuleSetCreate,
  addRuleToSet,
  createRuleSet,
  deleteRule,
  deleteRuleSet,
  exportRuleSet,
  getRuleSets,
  importRuleSet,
  toggleRule,
  updateRule,
  updateRuleSet,
} from '@/shared/api/rules';
import { useAuth } from '@/shared/context/AuthContext';
import { cn } from '@/shared/utils/utils';
import { EMPTY_RULE_FORM, EMPTY_RULE_SET_FORM } from './audit-rules/auditRulesConfig';
import { ImportRuleSetDialog } from './audit-rules/ImportRuleSetDialog';
import { RuleEditorDialog } from './audit-rules/RuleEditorDialog';
import { RuleSetFormDialog } from './audit-rules/RuleSetFormDialog';
import { RuleSetList } from './audit-rules/RuleSetList';
import { RuleSetsStats } from './audit-rules/RuleSetsStats';

function isSafeHref(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}

export default function AuditRules() {
  const { t: translate } = useTranslation();
  const { isAdmin } = useAuth();
  const [activeTab, setActiveTab] = useState<'rules' | 'vulnDb'>('rules');
  const [ruleSets, setRuleSets] = useState<AuditRuleSet[]>([]);
  const [loading, setLoading] = useState(true);
  const [expandedSets, setExpandedSets] = useState<Set<string>>(new Set());
  const [showCreateDialog, setShowCreateDialog] = useState(false);
  const [showEditDialog, setShowEditDialog] = useState(false);
  const [showRuleDialog, setShowRuleDialog] = useState(false);
  const [showImportDialog, setShowImportDialog] = useState(false);
  const [selectedRuleSet, setSelectedRuleSet] = useState<AuditRuleSet | null>(null);
  const [selectedRule, setSelectedRule] = useState<AuditRule | null>(null);

  const [ruleSetForm, setRuleSetForm] = useState<AuditRuleSetCreate>({ ...EMPTY_RULE_SET_FORM });
  const [ruleForm, setRuleForm] = useState<AuditRuleCreate>({ ...EMPTY_RULE_FORM });
  const [importJson, setImportJson] = useState('');

  useEffect(() => { loadRuleSets(); }, []);

  const loadRuleSets = async () => {
    try {
      setLoading(true);
      const response = await getRuleSets();
      setRuleSets(response.items);
    } catch {
      toast.error(translate("rulesPrompts:couldNotLoadRuleSets"));
    } finally {
      setLoading(false);
    }
  };

  const toggleExpand = (id: string) => {
    const newExpanded = new Set(expandedSets);
    if (newExpanded.has(id)) newExpanded.delete(id);
    else newExpanded.add(id);
    setExpandedSets(newExpanded);
  };

  const handleCreateRuleSet = async () => {
    try {
      await createRuleSet(ruleSetForm);
      toast.success(translate("rulesPrompts:ruleSetCreated"));
      setShowCreateDialog(false);
      setRuleSetForm({ ...EMPTY_RULE_SET_FORM });
      loadRuleSets();
    } catch { toast.error(translate("rulesPrompts:couldNotCreate")); }
  };

  const handleUpdateRuleSet = async () => {
    if (!selectedRuleSet) return;
    try {
      await updateRuleSet(selectedRuleSet.id, ruleSetForm);
      toast.success(translate("rulesPrompts:updated"));
      setShowEditDialog(false);
      loadRuleSets();
    } catch { toast.error(translate("common:updateFailed")); }
  };

  const handleDeleteRuleSet = async (id: string) => {
    if (!confirm(translate("rulesPrompts:deleteThisRuleSet"))) return;
    try {
      await deleteRuleSet(id);
      toast.success(translate("common:deleted"));
      loadRuleSets();
    } catch (error: unknown) { toast.error((error instanceof Error && error.message) || translate("common:couldNotDelete")); }
  };

  const handleExport = async (ruleSet: AuditRuleSet) => {
    try {
      const blob = await exportRuleSet(ruleSet.id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url; a.download = `${ruleSet.name}.json`; a.click();
      URL.revokeObjectURL(url);
      toast.success(translate("common:exportComplete"));
    } catch { toast.error(translate("rulesPrompts:exportFailed")); }
  };

  const handleImport = async () => {
    try {
      const data = JSON.parse(importJson);
      await importRuleSet(data);
      toast.success(translate("rulesPrompts:imported"));
      setShowImportDialog(false);
      setImportJson('');
      loadRuleSets();
    } catch (error: unknown) { toast.error((error instanceof Error && error.message) || translate("rulesPrompts:importFailed")); }
  };

  const handleAddRule = async () => {
    if (!selectedRuleSet) return;
    try {
      await addRuleToSet(selectedRuleSet.id, ruleForm);
      toast.success(translate("rulesPrompts:added"));
      setShowRuleDialog(false);
      setRuleForm({ ...EMPTY_RULE_FORM });
      loadRuleSets();
    } catch { toast.error(translate("rulesPrompts:couldNotAdd")); }
  };

  const handleUpdateRule = async () => {
    if (!selectedRuleSet || !selectedRule) return;
    try {
      await updateRule(selectedRuleSet.id, selectedRule.id, ruleForm);
      toast.success(translate("rulesPrompts:updated"));
      setShowRuleDialog(false);
      loadRuleSets();
    } catch { toast.error(translate("common:updateFailed")); }
  };

  const handleDeleteRule = async (ruleSetId: string, ruleId: string) => {
    if (!confirm(translate("rulesPrompts:deleteThisRule"))) return;
    try {
      await deleteRule(ruleSetId, ruleId);
      toast.success(translate("common:deleted"));
      loadRuleSets();
    } catch { toast.error(translate("common:couldNotDelete")); }
  };

  const handleToggleRule = async (ruleSetId: string, ruleId: string) => {
    try {
      const result = await toggleRule(ruleSetId, ruleId);
      toast.success(result.message);
      loadRuleSets();
    } catch { toast.error(translate("rulesPrompts:operationFailed")); }
  };

  const openEditRuleSetDialog = (ruleSet: AuditRuleSet) => {
    setSelectedRuleSet(ruleSet);
    setRuleSetForm({ name: ruleSet.name, description: ruleSet.description || '', language: ruleSet.language, rule_type: ruleSet.rule_type });
    setShowEditDialog(true);
  };

  const openAddRuleDialog = (ruleSet: AuditRuleSet) => {
    setSelectedRuleSet(ruleSet);
    setSelectedRule(null);
    setRuleForm({ ...EMPTY_RULE_FORM });
    setShowRuleDialog(true);
  };

  const openEditRuleDialog = (ruleSet: AuditRuleSet, rule: AuditRule) => {
    setSelectedRuleSet(ruleSet);
    setSelectedRule(rule);
    setRuleForm({ rule_code: rule.rule_code, name: rule.name, description: rule.description || '', category: rule.category, severity: rule.severity, custom_prompt: rule.custom_prompt || '', fix_suggestion: rule.fix_suggestion || '', reference_url: rule.reference_url || '', enabled: rule.enabled });
    setShowRuleDialog(true);
  };

  return (
    <div className="space-y-6 p-6 lg:px-8 cyber-bg-elevated min-h-screen relative">
      {/* Grid background */}
      <div className="absolute inset-0 cyber-grid-subtle pointer-events-none" />

      {/* Header & Actions */}
      <div className="relative z-10 flex flex-wrap items-center justify-between gap-3 pb-4 border-b border-border/60">
        <div className="flex items-center gap-2.5 min-w-0">
          <Terminal className="w-5 h-5 text-primary shrink-0" />
          <h1 className="text-xl font-semibold tracking-tight text-foreground">{translate("rulesPrompts:auditRuleManagement")}</h1>
        </div>
        {activeTab === 'rules' && (
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <Button variant="outline" onClick={() => setShowImportDialog(true)} className="cyber-btn-outline h-9">
              <Upload className="w-4 h-4 mr-2" />
              {translate("rulesPrompts:importRuleSet")}
            </Button>
            <Button onClick={() => setShowCreateDialog(true)} className="cyber-btn-primary h-9">
              <Plus className="w-4 h-4 mr-2" />
              {translate("rulesPrompts:newRuleSet")}
            </Button>
          </div>
        )}
      </div>

      {/* Top underline tabs */}
      <div role="tablist" aria-label={translate("rulesPrompts:auditRuleManagement")} className="relative z-10 flex flex-wrap gap-6 border-b border-border/60">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'rules'}
          onClick={() => setActiveTab('rules')}
          className={cn(
            '-mb-px border-b-2 pb-2.5 text-sm font-medium transition-colors',
            activeTab === 'rules'
              ? 'border-primary text-foreground'
              : 'border-transparent text-muted-foreground hover:text-foreground'
          )}
        >
          {translate("rulesPrompts:ruleSetsTab")}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'vulnDb'}
          onClick={() => setActiveTab('vulnDb')}
          className={cn(
            '-mb-px border-b-2 pb-2.5 text-sm font-medium transition-colors',
            activeTab === 'vulnDb'
              ? 'border-primary text-foreground'
              : 'border-transparent text-muted-foreground hover:text-foreground'
          )}
        >
          {translate("rulesPrompts:offlineVulnDbTab")}
        </button>
      </div>

      {activeTab === 'vulnDb' ? (
        <OfflineVulnDbPanel />
      ) : loading ? (
        <div className="relative z-10 flex items-center justify-center py-24">
          <div className="text-center space-y-4">
            <div className="loading-spinner mx-auto" />
            <p className="text-muted-foreground font-mono text-sm uppercase tracking-wider">{translate("common:loading")}</p>
          </div>
        </div>
      ) : (
        <>
          <RuleSetsStats ruleSets={ruleSets} />
          <RuleSetList
            ruleSets={ruleSets}
            expandedSets={expandedSets}
            isAdmin={isAdmin}
            isSafeHref={isSafeHref}
            onCreateClick={() => setShowCreateDialog(true)}
            onToggleExpand={toggleExpand}
            onExport={handleExport}
            onEditRuleSet={openEditRuleSetDialog}
            onDeleteRuleSet={handleDeleteRuleSet}
            onAddRule={openAddRuleDialog}
            onToggleRule={handleToggleRule}
            onEditRule={openEditRuleDialog}
            onDeleteRule={handleDeleteRule}
          />
        </>
      )}

      {/* Create Rule Set Dialog */}
      <RuleSetFormDialog
        open={showCreateDialog}
        onOpenChange={setShowCreateDialog}
        mode="create"
        form={ruleSetForm}
        onFormChange={setRuleSetForm}
        onSubmit={handleCreateRuleSet}
      />

      {/* Edit Rule Set Dialog */}
      <RuleSetFormDialog
        open={showEditDialog}
        onOpenChange={setShowEditDialog}
        mode="edit"
        form={ruleSetForm}
        onFormChange={setRuleSetForm}
        onSubmit={handleUpdateRuleSet}
      />

      {/* Rule Edit Dialog */}
      <RuleEditorDialog
        open={showRuleDialog}
        onOpenChange={setShowRuleDialog}
        isEdit={Boolean(selectedRule)}
        form={ruleForm}
        onFormChange={setRuleForm}
        onSubmit={selectedRule ? handleUpdateRule : handleAddRule}
      />

      {/* Import Dialog */}
      <ImportRuleSetDialog
        open={showImportDialog}
        onOpenChange={setShowImportDialog}
        importJson={importJson}
        onImportJsonChange={setImportJson}
        onImport={handleImport}
      />
    </div>
  );
}
