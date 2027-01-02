import {
  Copy,
  Edit,
  FileText,
  Play,
} from 'lucide-react';
import { useTranslation } from "react-i18next";
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import type { PromptTemplate } from '@/shared/api/prompts';
import { TEMPLATE_TYPES } from './promptTypes';

interface PromptViewDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  template: PromptTemplate | null;
  onCopy: (text: string) => void;
  onTest: (template: PromptTemplate) => void;
  onEdit: (template: PromptTemplate) => void;
}

export function PromptViewDialog({
  open,
  onOpenChange,
  template,
  onCopy,
  onTest,
  onEdit,
}: PromptViewDialogProps) {
  const { t: translate } = useTranslation();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="!w-[min(90vw,800px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
        <DialogHeader className="px-6 py-4 border-b border-border flex-shrink-0 bg-muted">
          <DialogTitle className="flex items-center gap-3 font-mono text-foreground">
            <div className="p-2 bg-primary/20 rounded border border-primary/30">
              <FileText className="w-5 h-5 text-primary" />
            </div>
            <div>
              <span className="text-base font-bold uppercase tracking-wider">
                {template?.name}
              </span>
              <p className="text-xs text-muted-foreground font-normal mt-0.5">{template?.description || 'View Template'}</p>
            </div>
          </DialogTitle>
        </DialogHeader>
        <div className="flex-1 min-h-0 overflow-y-auto p-6 space-y-4">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 mb-2">
            {template?.is_system && (
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-sky-700 dark:text-sky-400">
                <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-sky-500" />
                {translate("rulesPrompts:systemTemplates")}
              </span>
            )}
            {template?.is_default && (
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
                {translate("rulesPrompts:default")}
              </span>
            )}
            <span className="text-xs font-mono text-muted-foreground">
              {TEMPLATE_TYPES.find(t => t.value === template?.template_type)?.label}
            </span>
            {template?.is_active ? (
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
                {template?.content_zh || translate("rulesPrompts:noChineseContent")}
              </div>
            </TabsContent>
            <TabsContent value="en" className="mt-4">
              <div className="bg-surface-sunken text-foreground p-4 border border-border font-mono text-sm whitespace-pre-wrap max-h-[500px] overflow-y-auto rounded">
                {template?.content_en || '(No English content)'}
              </div>
            </TabsContent>
          </Tabs>
        </div>
        <DialogFooter className="flex-shrink-0 flex justify-end gap-3 px-6 py-4 bg-muted border-t border-border">
          <Button variant="outline" onClick={() => onCopy(template?.content_zh || template?.content_en || '')} className="cyber-btn-outline">
            <Copy className="w-4 h-4 mr-2" />
            {translate("rulesPrompts:copyContent")}
          </Button>
          <Button variant="outline" onClick={() => { onOpenChange(false); if (template) onTest(template); }} className="cyber-btn-outline">
            <Play className="w-4 h-4 mr-2" />
            {translate("common:test")}
          </Button>
          {!template?.is_system && (
            <Button variant="outline" onClick={() => { onOpenChange(false); if (template) onEdit(template); }} className="cyber-btn-outline">
              <Edit className="w-4 h-4 mr-2" />
              {translate("common:edit")}
            </Button>
          )}
          <Button onClick={() => onOpenChange(false)} className="cyber-btn-primary">{translate("common:close")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
