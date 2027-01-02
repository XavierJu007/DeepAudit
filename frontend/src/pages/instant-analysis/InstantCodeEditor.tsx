import { Upload, Zap } from "lucide-react";
import type React from "react";
import { useRef } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import type { InstantAuditDomain } from "@/shared/api/database";
import type { PromptTemplate } from "@/shared/api/prompts";
import { cn } from "@/shared/utils/utils";
import {
  DOMAIN_OPTIONS,
  domainSegmentLabel,
  EXAMPLE_LANGUAGES,
  type ExampleLanguage,
} from "./instantAnalysisUtils";

export interface InstantCodeEditorProps {
  auditDomain: InstantAuditDomain;
  onAuditDomainChange: (domain: InstantAuditDomain) => void;
  language: string;
  onLanguageChange: (language: string) => void;
  supportedLanguages: string[];
  promptTemplates: PromptTemplate[];
  selectedPromptTemplateId: string;
  onPromptTemplateChange: (templateId: string) => void;
  code: string;
  onCodeChange: (code: string) => void;
  analyzing: boolean;
  onApplyExample: (lang: ExampleLanguage) => void;
  onFileUpload: (event: React.ChangeEvent<HTMLInputElement>) => void;
  onAnalyze: () => void;
}

export function InstantCodeEditor({
  auditDomain,
  onAuditDomainChange,
  language,
  onLanguageChange,
  supportedLanguages,
  promptTemplates,
  selectedPromptTemplateId,
  onPromptTemplateChange,
  code,
  onCodeChange,
  analyzing,
  onApplyExample,
  onFileUpload,
  onAnalyze,
}: InstantCodeEditorProps) {
  const { t: translate } = useTranslation();
  const fileInputRef = useRef<HTMLInputElement>(null);

  return (
    <section className="space-y-4">
      {/* Quiet Domain Segmented Control + Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div
          role="group"
          aria-label={translate("audit:instantDomainLabel")}
          className="inline-flex items-center border-b border-border/60"
        >
          {DOMAIN_OPTIONS.map((dom) => {
            const active = auditDomain === dom;
            return (
              <button
                key={dom}
                type="button"
                aria-pressed={active}
                onClick={() => onAuditDomainChange(dom)}
                className={cn(
                  "-mb-px px-3 py-1.5 text-xs font-medium border-b-2 transition-colors whitespace-nowrap",
                  active
                    ? "border-primary text-foreground"
                    : "border-transparent text-muted-foreground hover:text-foreground",
                )}
              >
                {domainSegmentLabel(dom, translate)}
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-2.5 text-xs">
          <span className="font-mono uppercase tracking-wider text-muted-foreground">
            {translate("audit:samples")}
          </span>
          {EXAMPLE_LANGUAGES.map((lang) => (
            <button
              key={lang}
              type="button"
              disabled={analyzing}
              onClick={() => onApplyExample(lang)}
              className="text-muted-foreground hover:text-primary underline-offset-4 hover:underline transition-colors disabled:opacity-50"
            >
              {lang.charAt(0).toUpperCase() + lang.slice(1)}
            </button>
          ))}
        </div>
      </div>

      {/* Language / Template / Upload inline row */}
      <div className="flex flex-wrap items-end gap-3">
        <div className="min-w-[160px] flex-1 max-w-[220px] space-y-1">
          <label className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
            {translate("common:programmingLanguage")}
          </label>
          <Select value={language} onValueChange={onLanguageChange}>
            <SelectTrigger className="h-9 text-xs">
              <SelectValue placeholder={translate("audit:selectLanguage")} />
            </SelectTrigger>
            <SelectContent>
              {supportedLanguages.map((lang) => (
                <SelectItem key={lang} value={lang}>
                  {lang.charAt(0).toUpperCase() + lang.slice(1)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        <div className="min-w-[200px] flex-1 max-w-[300px] space-y-1">
          <label className="text-[11px] font-medium text-muted-foreground uppercase tracking-wider">
            {translate("common:promptTemplate")}
          </label>
          <Select value={selectedPromptTemplateId} onValueChange={onPromptTemplateChange}>
            <SelectTrigger className="h-9 text-xs">
              <SelectValue placeholder={translate("audit:selectPromptTemplate")} />
            </SelectTrigger>
            <SelectContent>
              {promptTemplates.map((pt) => (
                <SelectItem key={pt.id} value={pt.id}>
                  {pt.name} {pt.is_default && translate("audit:default")}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        <Button
          type="button"
          variant="outline"
          size="sm"
          onClick={() => fileInputRef.current?.click()}
          disabled={analyzing}
          className="h-9 text-xs"
        >
          <Upload className="w-3.5 h-3.5 mr-1.5" />
          {translate("audit:uploadFile")}
        </Button>
        <input
          ref={fileInputRef}
          type="file"
          accept=".js,.jsx,.ts,.tsx,.py,.java,.go,.rs,.cpp,.c,.cc,.h,.hh,.cs,.php,.rb,.swift,.kt"
          onChange={onFileUpload}
          className="hidden"
        />
      </div>

      {/* Code Editor */}
      <div className="space-y-1.5">
        <Textarea
          placeholder={translate("audit:pasteCodeOrUploadAFile")}
          value={code}
          onChange={(e) => onCodeChange(e.target.value)}
          disabled={analyzing}
          className="min-h-[260px] font-mono text-sm bg-surface-sunken text-foreground border-border/70 p-4 focus-visible:ring-1 focus-visible:ring-primary/50"
        />
        <div className="flex items-center justify-between gap-3">
          <span className="text-[11px] font-mono tabular-nums text-muted-foreground">
            {translate("audit:editorSize", {
              characters: code.length,
              lines: code ? code.split("\n").length : 0,
            })}
          </span>
          <Button
            type="button"
            onClick={onAnalyze}
            disabled={!code.trim() || !language || analyzing}
            className="h-9 px-6 bg-primary text-primary-foreground hover:bg-primary/90 text-xs font-medium"
          >
            <Zap className="w-3.5 h-3.5 mr-1.5" />
            {analyzing ? translate("common:analyzingProgress") : translate("audit:startAnalysis")}
          </Button>
        </div>
      </div>
    </section>
  );
}
