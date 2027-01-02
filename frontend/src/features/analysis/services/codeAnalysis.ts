import i18n from "@/i18n";
import { apiClient } from "@/shared/api/serverClient";
import { SUPPORTED_LANGUAGES } from '@/shared/constants';
import type { CodeAnalysisResult } from "@/shared/types";

export class CodeAnalysisEngine {
  static getSupportedLanguages(): string[] {
    return [...SUPPORTED_LANGUAGES];
  }

  static async analyzeCode(code: string, language: string, promptTemplateId?: string): Promise<CodeAnalysisResult> {
    try {
      const response = await apiClient.post('/scan/instant', { 
        code, 
        language,
        prompt_template_id: promptTemplateId || undefined,
      });
      return response.data;
    } catch (error: unknown) {
      console.error('Analysis failed:', error);
      const detail =
        typeof error === 'object' && error !== null && 'response' in error
          ? (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail
          : undefined;
      throw new Error((typeof detail === 'string' && detail) || i18n.t("common:uiAnalysisFailed"));
    }
  }
}
