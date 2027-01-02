import { Upload } from 'lucide-react';
import { useTranslation } from "react-i18next";
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Textarea } from '@/components/ui/textarea';

interface ImportRuleSetDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  importJson: string;
  onImportJsonChange: (value: string) => void;
  onImport: () => void;
}

export function ImportRuleSetDialog({
  open,
  onOpenChange,
  importJson,
  onImportJsonChange,
  onImport,
}: ImportRuleSetDialogProps) {
  const { t: translate } = useTranslation();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="!w-[min(90vw,700px)] !max-w-none max-h-[85vh] flex flex-col p-0 gap-0 cyber-dialog border border-border rounded-lg">
        <DialogHeader className="px-6 py-4 border-b border-border flex-shrink-0 bg-muted">
          <DialogTitle className="flex items-center gap-3 font-mono text-foreground">
            <div className="p-2 bg-primary/20 rounded border border-primary/30">
              <Upload className="w-5 h-5 text-primary" />
            </div>
            <div>
              <span className="text-base font-bold uppercase tracking-wider">{translate("rulesPrompts:importRuleSet")}</span>
              <p className="text-xs text-muted-foreground font-normal mt-0.5">{translate("rulesPrompts:pasteExportedJson")}</p>
            </div>
          </DialogTitle>
        </DialogHeader>
        <div className="flex-1 min-h-0 overflow-y-auto p-6">
          <Textarea value={importJson} onChange={e => onImportJsonChange(e.target.value)} placeholder='{"name": "...", "rules": [...]}' rows={15} className="cyber-input font-mono text-sm text-emerald-400" />
        </div>
        <DialogFooter className="flex-shrink-0 flex justify-end gap-3 px-6 py-4 bg-muted border-t border-border">
          <Button variant="outline" onClick={() => onOpenChange(false)} className="cyber-btn-outline">{translate("common:cancel")}</Button>
          <Button onClick={onImport} className="cyber-btn-primary">{translate("rulesPrompts:import")}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
