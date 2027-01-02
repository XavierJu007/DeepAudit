import {
  Copy,
  Edit,
  FileText,
  Play,
  Plus,
  Trash2,
} from 'lucide-react';
import { useTranslation } from "react-i18next";
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/switch';
import type { PromptTemplate } from '@/shared/api/prompts';
import { getTemplateIcon, TEMPLATE_TYPES } from './promptTypes';

interface PromptTemplateListProps {
  templates: PromptTemplate[];
  isAdmin: boolean;
  updating: boolean;
  onCreateClick: () => void;
  onToggleActive: (template: PromptTemplate) => void;
  onSetDefault: (template: PromptTemplate) => void;
  onView: (template: PromptTemplate) => void;
  onTest: (template: PromptTemplate) => void;
  onCopy: (text: string) => void;
  onEdit: (template: PromptTemplate) => void;
  onDelete: (id: string) => void;
}

export function PromptTemplateList({
  templates,
  isAdmin,
  updating,
  onCreateClick,
  onToggleActive,
  onSetDefault,
  onView,
  onTest,
  onCopy,
  onEdit,
  onDelete,
}: PromptTemplateListProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="divide-y divide-border/60 relative z-10">
      {templates.length === 0 ? (
        <div className="py-16 text-center">
          <FileText className="w-12 h-12 text-muted-foreground/70 mx-auto mb-4" />
          <p className="text-lg font-semibold text-foreground">{translate("rulesPrompts:noPromptTemplatesYet")}</p>
          <p className="text-sm text-muted-foreground mt-1">{translate("rulesPrompts:selectNewTemplateToCreateACustomPrompt")}</p>
          <Button className="cyber-btn-primary h-10 px-6 mt-6" onClick={onCreateClick}>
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
                      onCheckedChange={() => onToggleActive(template)} />
                  )}
                  <Button variant="ghost" size="sm" onClick={() => onView(template)} className="h-8 px-2 text-muted-foreground hover:text-foreground">
                    <FileText className="w-3.5 h-3.5 mr-1" />
                    {translate("rulesPrompts:view")}
                  </Button>
                  <Button variant="ghost" size="sm" onClick={() => onTest(template)} className="h-8 px-2 text-muted-foreground hover:text-foreground">
                    <Play className="w-3.5 h-3.5 mr-1" />
                    {translate("common:test")}
                  </Button>
                  <Button variant="ghost" size="sm" onClick={() => onCopy(template.content_zh || template.content_en || '')} className="h-8 px-2 text-muted-foreground hover:text-foreground">
                    <Copy className="w-3.5 h-3.5 mr-1" />
                    {translate("common:copy")}
                  </Button>
                  {isAdmin && !template.is_default && (
                    <Button variant="ghost" size="sm" disabled={updating || !template.is_active}
                      className="h-8 px-2 text-muted-foreground hover:text-foreground" onClick={() => onSetDefault(template)}>
                      {translate("rulesPrompts:setDefault")}
                    </Button>
                  )}
                  {!template.is_system && (
                    <>
                      <Button variant="ghost" size="icon" onClick={() => onEdit(template)} className="h-8 w-8 text-muted-foreground hover:text-foreground">
                        <Edit className="w-4 h-4" />
                      </Button>
                      <Button variant="ghost" size="icon" onClick={() => onDelete(template.id)} className="h-8 w-8 text-muted-foreground hover:bg-rose-500/20 hover:text-rose-600 dark:hover:text-rose-400">
                        <Trash2 className="w-4 h-4" />
                      </Button>
                    </>
                  )}
                </div>
              </div>

              {/* Template Content Preview */}
              <div
                className="mt-3 ml-7 pl-3.5 border-l-2 border-border hover:border-primary/60 cursor-pointer transition-colors"
                onClick={() => onView(template)}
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
  );
}
