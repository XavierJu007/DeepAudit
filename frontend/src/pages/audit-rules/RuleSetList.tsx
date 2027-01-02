import {
  ChevronDown,
  ChevronRight,
  Download,
  Edit,
  ExternalLink,
  Plus,
  Shield,
  Trash2,
} from 'lucide-react';
import { useTranslation } from "react-i18next";
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/switch';
import type { AuditRule, AuditRuleSet } from '@/shared/api/rules';
import { getCategoryInfo, getSeverityInfo, LANGUAGES, RULE_TYPES } from './auditRulesConfig';

interface RuleSetListProps {
  ruleSets: AuditRuleSet[];
  expandedSets: Set<string>;
  isAdmin: boolean;
  isSafeHref: (raw: string) => boolean;
  onCreateClick: () => void;
  onToggleExpand: (id: string) => void;
  onExport: (ruleSet: AuditRuleSet) => void;
  onEditRuleSet: (ruleSet: AuditRuleSet) => void;
  onDeleteRuleSet: (id: string) => void;
  onAddRule: (ruleSet: AuditRuleSet) => void;
  onToggleRule: (ruleSetId: string, ruleId: string) => void;
  onEditRule: (ruleSet: AuditRuleSet, rule: AuditRule) => void;
  onDeleteRule: (ruleSetId: string, ruleId: string) => void;
}

export function RuleSetList({
  ruleSets,
  expandedSets,
  isAdmin,
  isSafeHref,
  onCreateClick,
  onToggleExpand,
  onExport,
  onEditRuleSet,
  onDeleteRuleSet,
  onAddRule,
  onToggleRule,
  onEditRule,
  onDeleteRule,
}: RuleSetListProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="divide-y divide-border/60 relative z-10">
      {ruleSets.length === 0 ? (
        <div className="py-16 text-center">
          <Shield className="w-12 h-12 text-muted-foreground/70 mx-auto mb-4" />
          <p className="text-lg font-semibold text-foreground">{translate("rulesPrompts:noRuleSetsYet")}</p>
          <p className="text-sm text-muted-foreground mt-1">{translate("rulesPrompts:selectNewRuleSetToDefineCustomAuditRules")}</p>
          <Button className="cyber-btn-primary h-10 px-6 mt-6" onClick={onCreateClick}>
            <Plus className="w-4 h-4 mr-2" />
            {translate("rulesPrompts:createRuleSet")}
          </Button>
        </div>
      ) : (
        ruleSets.map(ruleSet => (
          <section key={ruleSet.id} className={!ruleSet.is_active ? 'opacity-60' : ''}>
            {/* Rule Set Header */}
            <div className="py-5 flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-start gap-3 min-w-0 flex-1 cursor-pointer" onClick={() => onToggleExpand(ruleSet.id)}>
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
                  <Button variant="ghost" size="icon" onClick={() => onExport(ruleSet)} className="h-8 w-8 text-muted-foreground hover:text-foreground">
                    <Download className="w-4 h-4" />
                  </Button>
                  {!ruleSet.is_system && (
                    <>
                      <Button variant="ghost" size="icon" onClick={() => onEditRuleSet(ruleSet)} className="h-8 w-8 text-muted-foreground hover:text-foreground">
                        <Edit className="w-4 h-4" />
                      </Button>
                      <Button variant="ghost" size="icon" onClick={() => onDeleteRuleSet(ruleSet.id)} className="h-8 w-8 text-muted-foreground hover:bg-rose-500/20 hover:text-rose-600 dark:hover:text-rose-400">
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
                  <Button variant="outline" size="sm" onClick={() => onAddRule(ruleSet)} className="cyber-btn-outline h-8">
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
                          <Switch aria-label={rule.name} disabled={ruleSet.is_system && !isAdmin} checked={rule.enabled} onCheckedChange={() => onToggleRule(ruleSet.id, rule.id)} />
                          {!ruleSet.is_system && (
                            <>
                              <Button variant="ghost" size="icon" onClick={() => onEditRule(ruleSet, rule)} className="h-8 w-8 text-muted-foreground hover:text-foreground"><Edit className="w-4 h-4" /></Button>
                              <Button variant="ghost" size="icon" onClick={() => onDeleteRule(ruleSet.id, rule.id)} className="h-8 w-8 text-muted-foreground hover:bg-rose-500/20 hover:text-rose-600 dark:hover:text-rose-400"><Trash2 className="w-4 h-4" /></Button>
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
  );
}
