import { Terminal } from 'lucide-react';
import { useTranslation } from "react-i18next";
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Textarea } from '@/components/ui/textarea';
import type { PromptTemplateCreate } from '@/shared/api/prompts';
import { TEMPLATE_TYPES } from './promptTypes';

interface PromptTemplateFormDialogProps {
  open: boolean;
  isEdit: boolean;
  form: PromptTemplateCreate;
  onFormChange: (next: PromptTemplateCreate) => void;
  onClose: () => void;
  onSubmit: () => void;
}

export function PromptTemplateFormDialog({
  open,
  isEdit,
  form,
  onFormChange,
  onClose,
  onSubmit,
}: PromptTemplateFormDialogProps) {
  const { t: translate } = useTranslation();

  return (
    <Dialog open={open} onOpenChange={(nextOpen) => { if (!nextOpen) onClose(); }}>
      <DialogContent className="!w-[min(90vw,700px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
        <DialogHeader className="px-6 py-4 border-b border-border flex-shrink-0 bg-muted">
          <DialogTitle className="flex items-center gap-3 font-mono text-foreground">
            <div className="p-2 bg-primary/20 rounded border border-primary/30">
              <Terminal className="w-5 h-5 text-primary" />
            </div>
            <div>
              <span className="text-base font-bold uppercase tracking-wider">
                {isEdit ? translate("rulesPrompts:editTemplate") : translate("rulesPrompts:newTemplate")}
              </span>
            </div>
          </DialogTitle>
        </DialogHeader>
        <div className="flex-1 min-h-0 overflow-y-auto p-6 space-y-4">
          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:templateName")}</Label>
              <Input value={form.name} onChange={e => onFormChange({ ...form, name: e.target.value })} placeholder={translate("rulesPrompts:eGSecurityReview")} className="cyber-input" />
            </div>
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:templateType")}</Label>
              <Select value={form.template_type} onValueChange={v => onFormChange({ ...form, template_type: v })}>
                <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                <SelectContent className="cyber-dialog border-border">
                  {TEMPLATE_TYPES.map(t => <SelectItem key={t.value} value={t.value}>{t.label}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
          </div>
          <div className="space-y-2">
            <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("common:description")}</Label>
            <Input value={form.description} onChange={e => onFormChange({ ...form, description: e.target.value })} placeholder={translate("rulesPrompts:describeThePurposeOfThisTemplate")} className="cyber-input" />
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
              <Textarea value={form.content_zh} onChange={e => onFormChange({ ...form, content_zh: e.target.value })} placeholder={translate("rulesPrompts:enterAPromptInChinese")} rows={12} className="cyber-input font-mono text-sm text-foreground" />
            </TabsContent>
            <TabsContent value="en" className="mt-4">
              <Textarea value={form.content_en} onChange={e => onFormChange({ ...form, content_en: e.target.value })} placeholder={translate("common:uiEnterEnglishPromptContent")} rows={12} className="cyber-input font-mono text-sm text-foreground" />
            </TabsContent>
          </Tabs>
          <div className="flex items-center gap-2">
            <Switch checked={form.is_active} onCheckedChange={v => onFormChange({ ...form, is_active: v })} />
            <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:enableThisTemplate")}</Label>
          </div>
        </div>
        <DialogFooter className="flex-shrink-0 flex justify-end gap-3 px-6 py-4 bg-muted border-t border-border">
          <Button variant="outline" onClick={onClose} className="cyber-btn-outline">{translate("common:cancel")}</Button>
          <Button onClick={onSubmit} className="cyber-btn-primary">{isEdit ? translate("common:save") : translate("rulesPrompts:create")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
