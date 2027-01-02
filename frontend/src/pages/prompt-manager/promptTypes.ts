import { Code, FileText, MessageSquare, Shield } from 'lucide-react';
import i18n from '@/i18n';

export const TEMPLATE_TYPES = [
  { value: 'system', get label() { return i18n.t("rulesPrompts:systemPrompt"); } },
  { value: 'user', get label() { return i18n.t("rulesPrompts:userPrompt"); } },
  { value: 'analysis', get label() { return i18n.t("rulesPrompts:analysisPrompt"); } },
];

export const getTemplateIcon = (type: string) => {
  switch (type) {
    case 'system': return Shield;
    case 'user': return MessageSquare;
    case 'analysis': return Code;
    default: return FileText;
  }
};

export interface PromptTestForm {
  language: string;
  code: string;
  promptLang: 'zh' | 'en';
}

export interface PromptTestIssue {
  severity?: string;
  line?: number | string;
  title?: string;
  description?: string;
  suggestion?: string;
}

export function getQualityScore(result?: Record<string, unknown>): number | undefined {
  const score = result?.quality_score;
  return typeof score === 'number' ? score : undefined;
}

export function getTestIssues(result?: Record<string, unknown>): PromptTestIssue[] {
  const rawIssues = result?.issues;
  if (!Array.isArray(rawIssues)) return [];
  return rawIssues
    .filter((item): item is Record<string, unknown> => typeof item === 'object' && item !== null)
    .map((item) => ({
      severity: typeof item.severity === 'string' ? item.severity : undefined,
      line: typeof item.line === 'number' || typeof item.line === 'string' ? item.line : undefined,
      title: typeof item.title === 'string' ? item.title : undefined,
      description: typeof item.description === 'string' ? item.description : undefined,
      suggestion: typeof item.suggestion === 'string' ? item.suggestion : undefined,
    }));
}

export function getErrorMessage(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback;
}
