import { Code } from 'lucide-react';
import { useTranslation } from "react-i18next";
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import type { AuditRuleCreate } from '@/shared/api/rules';
import { CATEGORIES, SEVERITIES } from './auditRulesConfig';

interface RuleEditorDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  isEdit: boolean;
  form: AuditRuleCreate;
  onFormChange: (next: AuditRuleCreate) => void;
  onSubmit: () => void;
}

export function RuleEditorDialog({
  open,
  onOpenChange,
  isEdit,
  form,
  onFormChange,
  onSubmit,
}: RuleEditorDialogProps) {
  const { t: translate } = useTranslation();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="!w-[min(90vw,700px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
        <DialogHeader className="px-6 py-4 border-b border-border flex-shrink-0 bg-muted">
          <DialogTitle className="flex items-center gap-3 font-mono text-foreground">
            <div className="p-2 bg-primary/20 rounded border border-primary/30">
              <Code className="w-5 h-5 text-primary" />
            </div>
            <span className="text-base font-bold uppercase tracking-wider">{isEdit ? translate("rulesPrompts:editRule") : translate("rulesPrompts:addRule")}</span>
          </DialogTitle>
        </DialogHeader>
        <div className="flex-1 min-h-0 overflow-y-auto p-6 space-y-4">
          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:ruleId")}</Label>
              <Input value={form.rule_code} onChange={e => onFormChange({ ...form, rule_code: e.target.value })} placeholder={translate("rulesPrompts:eGSec001")} className="cyber-input" />
            </div>
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:ruleName")}</Label>
              <Input value={form.name} onChange={e => onFormChange({ ...form, name: e.target.value })} placeholder={translate("rulesPrompts:ruleNameLabel")} className="cyber-input" />
            </div>
          </div>
          <div className="space-y-2">
            <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("common:description")}</Label>
            <Textarea value={form.description} onChange={e => onFormChange({ ...form, description: e.target.value })} placeholder={translate("rulesPrompts:ruleDescription")} className="cyber-input" />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:category")}</Label>
              <Select value={form.category} onValueChange={v => onFormChange({ ...form, category: v })}>
                <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                <SelectContent className="cyber-dialog border-border">{CATEGORIES.map(c => <SelectItem key={c.value} value={c.value}>{c.label}</SelectItem>)}</SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:severity")}</Label>
              <Select value={form.severity} onValueChange={v => onFormChange({ ...form, severity: v })}>
                <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                <SelectContent className="cyber-dialog border-border">{SEVERITIES.map(s => <SelectItem key={s.value} value={s.value}>{s.label}</SelectItem>)}</SelectContent>
              </Select>
            </div>
          </div>
          <div className="space-y-2">
            <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:customDetectionPrompt")}</Label>
            <Textarea value={form.custom_prompt} onChange={e => onFormChange({ ...form, custom_prompt: e.target.value })} placeholder={translate("rulesPrompts:aCustomPromptToGuideLlmDetection")} rows={3} className="cyber-input" />
          </div>
          <div className="space-y-2">
            <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("common:remediation")}</Label>
            <Textarea value={form.fix_suggestion} onChange={e => onFormChange({ ...form, fix_suggestion: e.target.value })} placeholder={translate("rulesPrompts:remediationTemplate")} rows={2} className="cyber-input" />
          </div>
          <div className="space-y-2">
            <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:references")}</Label>
            <Input value={form.reference_url} onChange={e => onFormChange({ ...form, reference_url: e.target.value })} placeholder={translate("rulesPrompts:eGHttpsOwaspOrg")} className="cyber-input" />
          </div>
        </div>
        <DialogFooter className="flex-shrink-0 flex justify-end gap-3 px-6 py-4 bg-muted border-t border-border">
          <Button variant="outline" onClick={() => onOpenChange(false)} className="cyber-btn-outline">{translate("common:cancel")}</Button>
          <Button onClick={onSubmit} className="cyber-btn-primary">{isEdit ? translate("common:save") : translate("common:add")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
