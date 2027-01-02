import { Edit, Terminal } from 'lucide-react';
import { useTranslation } from "react-i18next";
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import type { AuditRuleSetCreate } from '@/shared/api/rules';
import { LANGUAGES, RULE_TYPES } from './auditRulesConfig';

interface RuleSetFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  mode: 'create' | 'edit';
  form: AuditRuleSetCreate;
  onFormChange: (next: AuditRuleSetCreate) => void;
  onSubmit: () => void;
}

export function RuleSetFormDialog({
  open,
  onOpenChange,
  mode,
  form,
  onFormChange,
  onSubmit,
}: RuleSetFormDialogProps) {
  const { t: translate } = useTranslation();
  const isEdit = mode === 'edit';

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="!w-[min(90vw,500px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
        <DialogHeader className="px-6 py-4 border-b border-border flex-shrink-0 bg-muted">
          <DialogTitle className="flex items-center gap-3 font-mono text-foreground">
            <div className="p-2 bg-primary/20 rounded border border-primary/30">
              {isEdit ? <Edit className="w-5 h-5 text-primary" /> : <Terminal className="w-5 h-5 text-primary" />}
            </div>
            <span className="text-base font-bold uppercase tracking-wider">
              {isEdit ? translate("rulesPrompts:editRuleSet") : translate("rulesPrompts:newRuleSet")}
            </span>
          </DialogTitle>
        </DialogHeader>
        <div className="flex-1 min-h-0 overflow-y-auto p-6 space-y-4">
          <div className="space-y-2">
            <Label className="text-xs font-bold text-muted-foreground uppercase">
              {isEdit ? translate("rulesPrompts:nameLabel") : translate("rulesPrompts:name")}
            </Label>
            <Input
              value={form.name}
              onChange={e => onFormChange({ ...form, name: e.target.value })}
              placeholder={isEdit ? undefined : translate("rulesPrompts:ruleSetName")}
              className="cyber-input"
            />
          </div>
          <div className="space-y-2">
            <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("common:description")}</Label>
            <Textarea
              value={form.description}
              onChange={e => onFormChange({ ...form, description: e.target.value })}
              placeholder={isEdit ? undefined : translate("rulesPrompts:ruleSetDescription")}
              className="cyber-input"
            />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:languages")}</Label>
              <Select value={form.language} onValueChange={v => onFormChange({ ...form, language: v })}>
                <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                <SelectContent className="cyber-dialog border-border">
                  {LANGUAGES.map(l => <SelectItem key={l.value} value={l.value}>{l.label}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
            <div className="space-y-2">
              <Label className="text-xs font-bold text-muted-foreground uppercase">{translate("rulesPrompts:ruleType")}</Label>
              <Select value={form.rule_type} onValueChange={v => onFormChange({ ...form, rule_type: v })}>
                <SelectTrigger className="cyber-input"><SelectValue /></SelectTrigger>
                <SelectContent className="cyber-dialog border-border">
                  {RULE_TYPES.map(t => <SelectItem key={t.value} value={t.value}>{t.label}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
          </div>
        </div>
        <DialogFooter className="flex-shrink-0 flex justify-end gap-3 px-6 py-4 bg-muted border-t border-border">
          <Button variant="outline" onClick={() => onOpenChange(false)} className="cyber-btn-outline">{translate("common:cancel")}</Button>
          <Button onClick={onSubmit} className="cyber-btn-primary">
            {isEdit ? translate("common:save") : translate("rulesPrompts:create")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
