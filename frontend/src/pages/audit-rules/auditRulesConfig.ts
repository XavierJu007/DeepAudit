import { Bug, Code, Settings, Shield, Zap } from 'lucide-react';
import i18n from '@/i18n';
import type { AuditRuleCreate, AuditRuleSetCreate } from '@/shared/api/rules';

export const CATEGORIES = [
  { value: 'security', get label() { return i18n.t("rulesPrompts:security"); }, icon: Shield, color: 'text-rose-600 dark:text-rose-400' },
  { value: 'bug', label: 'Bug', icon: Bug, color: 'text-orange-600 dark:text-orange-400' },
  { value: 'performance', get label() { return i18n.t("common:performance"); }, icon: Zap, color: 'text-amber-600 dark:text-amber-400' },
  { value: 'style', get label() { return i18n.t("common:codeStyle"); }, icon: Code, color: 'text-sky-600 dark:text-sky-400' },
  { value: 'maintainability', get label() { return i18n.t("common:maintainability"); }, icon: Settings, color: 'text-violet-600 dark:text-violet-400' },
];

export const SEVERITIES = [
  { value: 'critical', get label() { return i18n.t("common:critical"); }, text: 'text-rose-700 dark:text-rose-400', dot: 'bg-rose-500' },
  { value: 'high', get label() { return i18n.t("common:high"); }, text: 'text-orange-700 dark:text-orange-400', dot: 'bg-orange-500' },
  { value: 'medium', get label() { return i18n.t("rulesPrompts:medium"); }, text: 'text-amber-700 dark:text-amber-400', dot: 'bg-amber-500' },
  { value: 'low', get label() { return i18n.t("common:low"); }, text: 'text-sky-700 dark:text-sky-400', dot: 'bg-sky-500' },
];

export const LANGUAGES = [
  { value: 'all', get label() { return i18n.t("rulesPrompts:allLanguages"); } },
  { value: 'python', label: 'Python' },
  { value: 'javascript', label: 'JavaScript' },
  { value: 'typescript', label: 'TypeScript' },
  { value: 'java', label: 'Java' },
  { value: 'go', label: 'Go' },
];

export const RULE_TYPES = [
  { value: 'security', get label() { return i18n.t("rulesPrompts:securityRules"); } },
  { value: 'quality', get label() { return i18n.t("rulesPrompts:qualityRules"); } },
  { value: 'performance', get label() { return i18n.t("rulesPrompts:performanceRules"); } },
  { value: 'custom', get label() { return i18n.t("rulesPrompts:customRules"); } },
];

export const EMPTY_RULE_SET_FORM: AuditRuleSetCreate = {
  name: '',
  description: '',
  language: 'all',
  rule_type: 'custom',
};

export const EMPTY_RULE_FORM: AuditRuleCreate = {
  rule_code: '',
  name: '',
  description: '',
  category: 'security',
  severity: 'medium',
  custom_prompt: '',
  fix_suggestion: '',
  reference_url: '',
  enabled: true,
};

export function getCategoryInfo(category: string) {
  return CATEGORIES.find((c) => c.value === category) || CATEGORIES[0];
}

export function getSeverityInfo(severity: string) {
  return SEVERITIES.find((s) => s.value === severity) || SEVERITIES[2];
}
