/**
 * Audit Rules Management Page
 * Cyberpunk Terminal Aesthetic
 */

import {
  Activity,
  Bug,
  CheckCircle,
  ChevronDown,
  ChevronRight,
  Code,
  Download,
  Edit,
  ExternalLink,
  Plus,
  Settings,
  Shield,
  Terminal,
  Trash2,
  Upload,
  Zap,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { useTranslation } from "react-i18next";
import { toast } from 'sonner';
import OfflineVulnDbPanel from '@/components/rules/OfflineVulnDbPanel';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Textarea } from '@/components/ui/textarea';
import i18n from "@/i18n";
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

const CATEGORIES = [
  { value: 'security', get label() { return i18n.t("rulesPrompts:security"); }, icon: Shield, color: 'text-rose-600 dark:text-rose-400' },
  { value: 'bug', label: 'Bug', icon: Bug, color: 'text-orange-600 dark:text-orange-400' },
  { value: 'performance', get label() { return i18n.t("common:performance"); }, icon: Zap, color: 'text-amber-600 dark:text-amber-400' },
  { value: 'style', get label() { return i18n.t("common:codeStyle"); }, icon: Code, color: 'text-sky-600 dark:text-sky-400' },
  { value: 'maintainability', get label() { return i18n.t("common:maintainability"); }, icon: Settings, color: 'text-violet-600 dark:text-violet-400' },
];

const SEVERITIES = [
  { value: 'critical', get label() { return i18n.t("common:critical"); }, text: 'text-rose-700 dark:text-rose-400', dot: 'bg-rose-500' },
  { value: 'high', get label() { return i18n.t("common:high"); }, text: 'text-orange-700 dark:text-orange-400', dot: 'bg-orange-500' },
  { value: 'medium', get label() { return i18n.t("rulesPrompts:medium"); }, text: 'text-amber-700 dark:text-amber-400', dot: 'bg-amber-500' },
  { value: 'low', get label() { return i18n.t("common:low"); }, text: 'text-sky-700 dark:text-sky-400', dot: 'bg-sky-500' },
];

const LANGUAGES = [
  { value: 'all', get label() { return i18n.t("rulesPrompts:allLanguages"); } },
  { value: 'python', label: 'Python' },
  { value: 'javascript', label: 'JavaScript' },
  { value: 'typescript', label: 'TypeScript' },
  { value: 'java', label: 'Java' },
  { value: 'go', label: 'Go' },
];

const RULE_TYPES = [
  { value: 'security', get label() { return i18n.t("rulesPrompts:securityRules"); } },
  { value: 'quality', get label() { return i18n.t("rulesPrompts:qualityRules"); } },
  { value: 'performance', get label() { return i18n.t("rulesPrompts:performanceRules"); } },
  { value: 'custom', get label() { return i18n.t("rulesPrompts:customRules"); } },
];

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

  const [ruleSetForm, setRuleSetForm] = useState<AuditRuleSetCreate>({
    name: '', description: '', language: 'all', rule_type: 'custom',
  });
  const [ruleForm, setRuleForm] = useState<AuditRuleCreate>({
    rule_code: '', name: '', description: '', category: 'security',
    severity: 'medium', custom_prompt: '', fix_suggestion: '', reference_url: '', enabled: true,
  });
  const [importJson, setImportJson] = useState('');

  useEffect(() => { loadRuleSets(); }, []);

  const loadRuleSets = async () => {
    try {
      setLoading(true);
      const response = await getRuleSets();
      setRuleSets(response.items);
    } catch (error) {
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
      setRuleSetForm({ name: '', description: '', language: 'all', rule_type: 'custom' });
      loadRuleSets();
    } catch (error) { toast.error(translate("rulesPrompts:couldNotCreate")); }
  };

  const handleUpdateRuleSet = async () => {
    if (!selectedRuleSet) return;
    try {
      await updateRuleSet(selectedRuleSet.id, ruleSetForm);
      toast.success(translate("rulesPrompts:updated"));
      setShowEditDialog(false);
      loadRuleSets();
    } catch (error) { toast.error(translate("common:updateFailed")); }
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
    } catch (error) { toast.error(translate("rulesPrompts:exportFailed")); }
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
      setRuleForm({ rule_code: '', name: '', description: '', category: 'security', severity: 'medium', custom_prompt: '', fix_suggestion: '', reference_url: '', enabled: true });
      loadRuleSets();
    } catch (error) { toast.error(translate("rulesPrompts:couldNotAdd")); }
  };

  const handleUpdateRule = async () => {
    if (!selectedRuleSet || !selectedRule) return;
    try {
      await updateRule(selectedRuleSet.id, selectedRule.id, ruleForm);
      toast.success(translate("rulesPrompts:updated"));
      setShowRuleDialog(false);
      loadRuleSets();
    } catch (error) { toast.error(translate("common:updateFailed")); }
  };

  const handleDeleteRule = async (ruleSetId: string, ruleId: string) => {
    if (!confirm(translate("rulesPrompts:deleteThisRule"))) return;
    try {
      await deleteRule(ruleSetId, ruleId);
      toast.success(translate("common:deleted"));
      loadRuleSets();
    } catch (error) { toast.error(translate("common:couldNotDelete")); }
  };

  const handleToggleRule = async (ruleSetId: string, ruleId: string) => {
    try {
      const result = await toggleRule(ruleSetId, ruleId);
      toast.success(result.message);
      loadRuleSets();
    } catch (error) { toast.error(translate("rulesPrompts:operationFailed")); }
  };

  const openEditRuleSetDialog = (ruleSet: AuditRuleSet) => {
    setSelectedRuleSet(ruleSet);
    setRuleSetForm({ name: ruleSet.name, description: ruleSet.description || '', language: ruleSet.language, rule_type: ruleSet.rule_type });
    setShowEditDialog(true);
  };

  const openAddRuleDialog = (ruleSet: AuditRuleSet) => {
    setSelectedRuleSet(ruleSet);
    setSelectedRule(null);
    setRuleForm({ rule_code: '', name: '', description: '', category: 'security', severity: 'medium', custom_prompt: '', fix_suggestion: '', reference_url: '', enabled: true });
    setShowRuleDialog(true);
  };

  const openEditRuleDialog = (ruleSet: AuditRuleSet, rule: AuditRule) => {
    setSelectedRuleSet(ruleSet);
    setSelectedRule(rule);
    setRuleForm({ rule_code: rule.rule_code, name: rule.name, description: rule.description || '', category: rule.category, severity: rule.severity, custom_prompt: rule.custom_prompt || '', fix_suggestion: rule.fix_suggestion || '', reference_url: rule.reference_url || '', enabled: rule.enabled });
    setShowRuleDialog(true);
  };

  const getCategoryInfo = (category: string) => CATEGORIES.find(c => c.value === category) || CATEGORIES[0];
  const getSeverityInfo = (severity: string) => SEVERITIES.find(s => s.value === severity) || SEVERITIES[2];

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
      {/* Stats Summary */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-y-4 md:gap-y-0 md:divide-x md:divide-border/50 border-b border-border/60 pb-5 relative z-10">
        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <Shield className="w-3.5 h-3.5 text-primary shrink-0" />
            <p className="stat-label">{translate("rulesPrompts:totalRuleSets")}</p>
          </div>
          <p className="stat-value tabular-nums text-primary mt-1">{ruleSets.length}</p>
        </div>

        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <Settings className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400 shrink-0" />
            <p className="stat-label">{translate("rulesPrompts:systemRuleSets")}</p>
          </div>
          <p className="stat-value tabular-nums text-sky-700 dark:text-sky-400 mt-1">{ruleSets.filter(r => r.is_system).length}</p>
        </div>

        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <CheckCircle className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
            <p className="stat-label">{translate("rulesPrompts:totalRules")}</p>
          </div>
          <p className="stat-value tabular-nums text-emerald-700 dark:text-emerald-400 mt-1">{ruleSets.reduce((acc, r) => acc + r.rules_count, 0)}</p>
        </div>

        <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
          <div className="flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
            <p className="stat-label">{translate("rulesPrompts:enabledRules")}</p>
          </div>
          <p className="stat-value tabular-nums text-amber-700 dark:text-amber-400 mt-1">{ruleSets.reduce((acc, r) => acc + r.enabled_rules_count, 0)}</p>
        </div>
      </div>

      {/* Rule Sets List */}
      <div className="divide-y divide-border/60 relative z-10">
        {ruleSets.length === 0 ? (
          <div className="py-16 text-center">
            <Shield className="w-12 h-12 text-muted-foreground/70 mx-auto mb-4" />
            <p className="text-lg font-semibold text-foreground">{translate("rulesPrompts:noRuleSetsYet")}</p>
            <p className="text-sm text-muted-foreground mt-1">{translate("rulesPrompts:selectNewRuleSetToDefineCustomAuditRules")}</p>
            <Button className="cyber-btn-primary h-10 px-6 mt-6" onClick={() => setShowCreateDialog(true)}>
              <Plus className="w-4 h-4 mr-2" />
              {translate("rulesPrompts:createRuleSet")}
            </Button>
          </div>
        ) : (
          ruleSets.map(ruleSet => (
            <section key={ruleSet.id} className={!ruleSet.is_active ? 'opacity-60' : ''}>
              {/* Rule Set Header */}
              <div className="py-5 flex flex-wrap items-center justify-between gap-4">
                <div className="flex items-start gap-3 min-w-0 flex-1 cursor-pointer" onClick={() => toggleExpand(ruleSet.id)}>
                  <span className="mt-1 shrink-0 text-muted-foreground">
                    {expandedSets.has(ruleSet.id) ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                  </span>
                  <div className="min-w-0">
                    <h3 className="font-semibold text-base text-foreground flex flex-wrap items-center gap-x-2.5 gap-y-1">
                      <span className="break-words">{ruleSet.name}</span>
                      {ruleSet.is_system && (
                        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-700 dark:text-sky-400 whitespace-nowrap">
                          <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-sky-500" />
                          {translate("common:system")}
                        </span>
                      )}
                      {ruleSet.is_default && (
                        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400 whitespace-nowrap">
                          <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                          {translate("rulesPrompts:default")}
                        </span>
                      )}
                    </h3>
                    {ruleSet.description && (
                      <p className="text-sm text-muted-foreground mt-0.5">{ruleSet.description}</p>
                    )}
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-x-4 gap-y-2 shrink-0">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs font-mono text-muted-foreground tabular-nums">
                    <span>{LANGUAGES.find(l => l.value === ruleSet.language)?.label}</span>
                    <span aria-hidden="true" className="text-border">·</span>
                    <span>{RULE_TYPES.find(t => t.value === ruleSet.rule_type)?.label}</span>
                    <span aria-hidden="true" className="text-border">·</span>
                    <span className="text-foreground/80">
                      {ruleSet.enabled_rules_count}/{ruleSet.rules_count} {translate("rulesPrompts:enable")}
                    </span>
                  </div>
                  <div className="flex items-center gap-1">
                    <Button variant="ghost" size="icon" onClick={() => handleExport(ruleSet)} className="h-8 w-8 text-muted-foreground hover:text-foreground">
                      <Download className="w-4 h-4" />
                    </Button>
                    {!ruleSet.is_system && (
                      <>
                        <Button variant="ghost" size="icon" onClick={() => openEditRuleSetDialog(ruleSet)} className="h-8 w-8 text-muted-foreground hover:text-foreground">
                          <Edit className="w-4 h-4" />
                        </Button>
                        <Button variant="ghost" size="icon" onClick={() => handleDeleteRuleSet(ruleSet.id)} className="h-8 w-8 text-muted-foreground hover:bg-rose-500/20 hover:text-rose-600 dark:hover:text-rose-400">
                          <Trash2 className="w-4 h-4" />
                        </Button>
                      </>
                    )}
                  </div>
                </div>
              </div>

              {/* Rules List */}
              {expandedSets.has(ruleSet.id) && (
                <div className="pl-7 pb-5 space-y-3 border-t border-border/40 pt-4">
                  {!ruleSet.is_system && (
                    <Button variant="outline" size="sm" onClick={() => openAddRuleDialog(ruleSet)} className="cyber-btn-outline h-8">
                      <Plus className="w-3.5 h-3.5 mr-1.5" />
                      {translate("rulesPrompts:addRule")}
                    </Button>
                  )}
                  <div className="max-h-[420px] overflow-y-auto divide-y divide-border/50 pr-1">
                    {ruleSet.rules.map(rule => {
                      const categoryInfo = getCategoryInfo(rule.category);
                      const severityInfo = getSeverityInfo(rule.severity);
                      const CategoryIcon = categoryInfo.icon;
                      return (
                        <div key={rule.id} className={`py-3.5 first:pt-1 flex flex-wrap items-start justify-between gap-3 transition-colors hover:bg-surface-hover/25 -mx-2 px-2 rounded-md ${!rule.enabled ? 'opacity-50' : ''}`}>
                          <div className="flex items-start gap-2.5 min-w-0 flex-1">
                            <CategoryIcon className={`w-4 h-4 mt-0.5 shrink-0 ${categoryInfo.color}`} />
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 mb-0.5">
                                <span className="font-mono text-xs text-primary">{rule.rule_code}</span>
                                <span className="font-medium text-sm text-foreground">{rule.name}</span>
                                <span className={`inline-flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${severityInfo.text}`}>
                                  <span aria-hidden="true" className={`h-1.5 w-1.5 shrink-0 rounded-full ${severityInfo.dot}`} />
                                  {severityInfo.label}
                                </span>
                              </div>
                              {rule.description && <p className="text-xs text-muted-foreground leading-relaxed">{rule.description}</p>}
                              {rule.reference_url && (
                                isSafeHref(rule.reference_url) ? (
                                  <a href={rule.reference_url} target="_blank" rel="noopener noreferrer" className="text-xs text-primary hover:underline inline-flex items-center gap-1 mt-1">
                                    {translate("rulesPrompts:references")} <ExternalLink className="w-3 h-3" />
                                  </a>
                                ) : (
                                  <span className="text-xs text-muted-foreground inline-block mt-1 break-all">
                                    {rule.reference_url}
                                  </span>
                                )
                              )}
                            </div>
                          </div>
                          <div className="flex items-center gap-2 shrink-0">
                            <Switch aria-label={rule.name} disabled={ruleSet.is_system && !isAdmin} checked={rule.enabled} onCheckedChange={() => handleToggleRule(ruleSet.id, rule.id)} />
                            {!ruleSet.is_system && (
                              <>
                                <Button variant="ghost" size="icon" onClick={() => openEditRuleDialog(ruleSet, rule)} className="h-8 w-8 text-muted-foreground hover:text-foreground"><Edit className="w-4 h-4" /></Button>
                                <Button variant="ghost" size="icon" onClick={() => handleDeleteRule(ruleSet.id, rule.id)} className="h-8 w-8 text-muted-foreground hover:bg-rose-500/20 hover:text-rose-600 dark:hover:text-rose-400"><Trash2 className="w-4 h-4" /></Button>
                              </>
                            )}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </section>
          ))
        )}
      </div>
        </>
      )}

      {/* Create Rule Set Dialog */}
      <Dialog open={showCreateDialog} onOpenChange={setShowCreateDialog}>
        <DialogContent className="!w-[min(90vw,500px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
          <DialogHeader className="px-6 py-4 border-b border-border flex-shrink-0 bg-muted">
            <DialogTitle className="flex items-center gap-3 font-mono text-foreground">
              <div className="p-2 bg-primary/20 rounded border border-primary/30">
                <Terminal className="w-5 h-5 text-primary" />
              </div>
              <span className="text-base font-bold uppercase tracking-wider">{translate("rulesPrompts:newRuleSet")}</span>
            </DialogTitle>
          </DialogHeader>
          <div className="flex-1 min-h-0 overflow-y-auto p-6 space-y-4">
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:name")}</Label>
              <Input value={ruleSetForm.name} onChange={e => setRuleSetForm({ ...ruleSetForm, name: e.target.value })} placeholder={translate("rulesPrompts:ruleSetName")} className="cyber-input" />
            </div>
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("common:description")}</Label>
              <Textarea value={ruleSetForm.description} onChange={e => setRuleSetForm({ ...ruleSetForm, description: e.target.value })} placeholder={translate("rulesPrompts:ruleSetDescription")} className="cyber-input" />
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:languages")}</Label>
                <Select value={ruleSetForm.language} onValueChange={v => setRuleSetForm({ ...ruleSetForm, language: v })}>
                  <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                  <SelectContent className="cyber-dialog border-border">
                    {LANGUAGES.map(l => <SelectItem key={l.value} value={l.value}>{l.label}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:ruleType")}</Label>
                <Select value={ruleSetForm.rule_type} onValueChange={v => setRuleSetForm({ ...ruleSetForm, rule_type: v })}>
                  <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                  <SelectContent className="cyber-dialog border-border">
                    {RULE_TYPES.map(t => <SelectItem key={t.value} value={t.value}>{t.label}</SelectItem>)}
                  </SelectContent>
                </Select>
              </div>
            </div>
          </div>
          <DialogFooter className="flex-shrink-0 flex justify-end gap-3 px-6 py-4 bg-muted border-t border-border">
            <Button variant="outline" onClick={() => setShowCreateDialog(false)} className="cyber-btn-outline">{translate("common:cancel")}</Button>
            <Button onClick={handleCreateRuleSet} className="cyber-btn-primary">{translate("rulesPrompts:create")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Edit Rule Set Dialog */}
      <Dialog open={showEditDialog} onOpenChange={setShowEditDialog}>
        <DialogContent className="!w-[min(90vw,500px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
          <DialogHeader className="px-6 py-4 border-b border-border flex-shrink-0 bg-muted">
            <DialogTitle className="flex items-center gap-3 font-mono text-foreground">
              <div className="p-2 bg-primary/20 rounded border border-primary/30">
                <Edit className="w-5 h-5 text-primary" />
              </div>
              <span className="text-base font-bold uppercase tracking-wider">{translate("rulesPrompts:editRuleSet")}</span>
            </DialogTitle>
          </DialogHeader>
          <div className="flex-1 min-h-0 overflow-y-auto p-6 space-y-4">
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:nameLabel")}</Label>
              <Input value={ruleSetForm.name} onChange={e => setRuleSetForm({ ...ruleSetForm, name: e.target.value })} className="cyber-input" />
            </div>
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("common:description")}</Label>
              <Textarea value={ruleSetForm.description} onChange={e => setRuleSetForm({ ...ruleSetForm, description: e.target.value })} className="cyber-input" />
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:languages")}</Label>
                <Select value={ruleSetForm.language} onValueChange={v => setRuleSetForm({ ...ruleSetForm, language: v })}>
                  <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                  <SelectContent className="cyber-dialog border-border">{LANGUAGES.map(l => <SelectItem key={l.value} value={l.value}>{l.label}</SelectItem>)}</SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:ruleType")}</Label>
                <Select value={ruleSetForm.rule_type} onValueChange={v => setRuleSetForm({ ...ruleSetForm, rule_type: v })}>
                  <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                  <SelectContent className="cyber-dialog border-border">{RULE_TYPES.map(t => <SelectItem key={t.value} value={t.value}>{t.label}</SelectItem>)}</SelectContent>
                </Select>
              </div>
            </div>
          </div>
          <DialogFooter className="flex-shrink-0 flex justify-end gap-3 px-6 py-4 bg-muted border-t border-border">
            <Button variant="outline" onClick={() => setShowEditDialog(false)} className="cyber-btn-outline">{translate("common:cancel")}</Button>
            <Button onClick={handleUpdateRuleSet} className="cyber-btn-primary">{translate("common:save")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Rule Edit Dialog */}
      <Dialog open={showRuleDialog} onOpenChange={setShowRuleDialog}>
        <DialogContent className="!w-[min(90vw,700px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
          <DialogHeader className="px-6 py-4 border-b border-border flex-shrink-0 bg-muted">
            <DialogTitle className="flex items-center gap-3 font-mono text-foreground">
              <div className="p-2 bg-primary/20 rounded border border-primary/30">
                <Code className="w-5 h-5 text-primary" />
              </div>
              <span className="text-base font-bold uppercase tracking-wider">{selectedRule ? translate("rulesPrompts:editRule") : translate("rulesPrompts:addRule")}</span>
            </DialogTitle>
          </DialogHeader>
          <div className="flex-1 min-h-0 overflow-y-auto p-6 space-y-4">
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:ruleId")}</Label>
                <Input value={ruleForm.rule_code} onChange={e => setRuleForm({ ...ruleForm, rule_code: e.target.value })} placeholder={translate("rulesPrompts:eGSec001")} className="cyber-input" />
              </div>
              <div className="space-y-2">
                <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:ruleName")}</Label>
                <Input value={ruleForm.name} onChange={e => setRuleForm({ ...ruleForm, name: e.target.value })} placeholder={translate("rulesPrompts:ruleNameLabel")} className="cyber-input" />
              </div>
            </div>
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("common:description")}</Label>
              <Textarea value={ruleForm.description} onChange={e => setRuleForm({ ...ruleForm, description: e.target.value })} placeholder={translate("rulesPrompts:ruleDescription")} className="cyber-input" />
            </div>
            <div className="grid grid-cols-2 gap-4">
              <div className="space-y-2">
                <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:category")}</Label>
                <Select value={ruleForm.category} onValueChange={v => setRuleForm({ ...ruleForm, category: v })}>
                  <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                  <SelectContent className="cyber-dialog border-border">{CATEGORIES.map(c => <SelectItem key={c.value} value={c.value}>{c.label}</SelectItem>)}</SelectContent>
                </Select>
              </div>
              <div className="space-y-2">
                <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:severity")}</Label>
                <Select value={ruleForm.severity} onValueChange={v => setRuleForm({ ...ruleForm, severity: v })}>
                  <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                  <SelectContent className="cyber-dialog border-border">{SEVERITIES.map(s => <SelectItem key={s.value} value={s.value}>{s.label}</SelectItem>)}</SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:customDetectionPrompt")}</Label>
              <Textarea value={ruleForm.custom_prompt} onChange={e => setRuleForm({ ...ruleForm, custom_prompt: e.target.value })} placeholder={translate("rulesPrompts:aCustomPromptToGuideLlmDetection")} rows={3} className="cyber-input" />
            </div>
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("common:remediation")}</Label>
              <Textarea value={ruleForm.fix_suggestion} onChange={e => setRuleForm({ ...ruleForm, fix_suggestion: e.target.value })} placeholder={translate("rulesPrompts:remediationTemplate")} rows={2} className="cyber-input" />
            </div>
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:references")}</Label>
              <Input value={ruleForm.reference_url} onChange={e => setRuleForm({ ...ruleForm, reference_url: e.target.value })} placeholder={translate("rulesPrompts:eGHttpsOwaspOrg")} className="cyber-input" />
            </div>
          </div>
          <DialogFooter className="flex-shrink-0 flex justify-end gap-3 px-6 py-4 bg-muted border-t border-border">
            <Button variant="outline" onClick={() => setShowRuleDialog(false)} className="cyber-btn-outline">{translate("common:cancel")}</Button>
            <Button onClick={selectedRule ? handleUpdateRule : handleAddRule} className="cyber-btn-primary">{selectedRule ? translate("common:save") : translate("common:add")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Import Dialog */}
      <Dialog open={showImportDialog} onOpenChange={setShowImportDialog}>
        <DialogContent className="!w-[min(90vw,700px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
          <DialogHeader className="px-6 py-4 border-b border-border flex-shrink-0 bg-muted">
            <DialogTitle className="flex items-center gap-3 font-mono text-foreground">
              <div className="p-2 bg-primary/20 rounded border border-primary/30">
                <Upload className="w-5 h-5 text-primary" />
              </div>
              <div>
                <span className="text-base font-bold uppercase tracking-wider">{translate("rulesPrompts:importRuleSet")}</span>
                <p className="text-xs text-muted-foreground font-normal mt-0.5">{translate("rulesPrompts:pasteExportedJson")}</p>
              </div>
            </DialogTitle>
          </DialogHeader>
          <div className="flex-1 min-h-0 overflow-y-auto p-6">
            <Textarea value={importJson} onChange={e => setImportJson(e.target.value)} placeholder='{"name": "...", "rules": [...]}' rows={15} className="cyber-input font-mono text-sm text-emerald-400" />
          </div>
          <DialogFooter className="flex-shrink-0 flex justify-end gap-3 px-6 py-4 bg-muted border-t border-border">
            <Button variant="outline" onClick={() => setShowImportDialog(false)} className="cyber-btn-outline">{translate("common:cancel")}</Button>
            <Button onClick={handleImport} className="cyber-btn-primary">{translate("rulesPrompts:import")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
