import { useTranslation } from "react-i18next";
import { Plus, Shield, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";

interface EndpointAllowlistDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  isAdmin: boolean;
  envAllowlist: string[];
  uiAllowlist: string[];
  allowlistInput: string;
  allowlistInputError: string | null;
  savingAllowlist: boolean;
  onInputChange: (value: string) => void;
  onAddEntry: () => void;
  onRemoveEntry: (target: string) => void;
}

export function EndpointAllowlistDialog({
  open,
  onOpenChange,
  isAdmin,
  envAllowlist,
  uiAllowlist,
  allowlistInput,
  allowlistInputError,
  savingAllowlist,
  onInputChange,
  onAddEntry,
  onRemoveEntry,
}: EndpointAllowlistDialogProps) {
  const { t: translate } = useTranslation();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="cyber-dialog w-[min(94vw,34rem)] max-w-none">
        <DialogHeader>
          <DialogTitle className="font-mono text-base font-bold flex items-center gap-2 text-foreground">
            <Shield className="h-4 w-4 text-primary" />
            {translate("system:endpointAllowlistTitle")}
          </DialogTitle>
          <DialogDescription className="text-xs leading-relaxed text-muted-foreground">
            {translate("system:endpointAllowlistDescription")}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4 py-1">
          {envAllowlist.length > 0 && (
            <div className="space-y-1.5">
              <p className="text-[11px] font-mono font-semibold uppercase text-muted-foreground">
                {translate("system:endpointAllowlistEnvSection")}
              </p>
              <ul className="divide-y divide-border/50 border-t border-b border-border/50">
                {envAllowlist.map(entry => (
                  <li key={entry} className="py-1.5 font-mono text-xs text-muted-foreground break-all">
                    {entry}
                  </li>
                ))}
              </ul>
            </div>
          )}

          <div className="space-y-1.5">
            <p className="text-[11px] font-mono font-semibold uppercase text-muted-foreground">
              {translate("system:endpointAllowlistUiSection")}
            </p>
            {uiAllowlist.length > 0 ? (
              <ul className="divide-y divide-border/50 border-t border-b border-border/50 max-h-48 overflow-y-auto">
                {uiAllowlist.map(entry => (
                  <li key={entry} className="flex items-center justify-between gap-2 py-1.5">
                    <span className="font-mono text-xs text-foreground break-all">{entry}</span>
                    {isAdmin && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon"
                        aria-label={translate("system:endpointAllowlistRemove", { url: entry })}
                        disabled={savingAllowlist}
                        onClick={() => onRemoveEntry(entry)}
                        className="h-7 w-7 shrink-0 text-muted-foreground hover:text-destructive"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="border-t border-b border-border/50 py-3 text-xs text-muted-foreground">
                {translate("system:endpointAllowlistEmpty")}
              </p>
            )}
          </div>

          {isAdmin ? (
            <div className="space-y-1.5">
              <div className="flex gap-2">
                <Input
                  value={allowlistInput}
                  onChange={e => onInputChange(e.target.value)}
                  onKeyDown={e => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      onAddEntry();
                    }
                  }}
                  aria-label={translate("system:endpointAllowlistTitle")}
                  placeholder={translate("system:endpointAllowlistPlaceholder")}
                  className="h-9 cyber-input font-mono text-xs flex-1 min-w-0"
                  disabled={savingAllowlist}
                />
                <Button
                  type="button"
                  size="sm"
                  onClick={onAddEntry}
                  disabled={savingAllowlist || !allowlistInput.trim()}
                  className="h-9 shrink-0 cyber-btn-primary font-mono text-xs"
                >
                  <Plus className="h-3.5 w-3.5 mr-1" />
                  {translate("system:endpointAllowlistAdd")}
                </Button>
              </div>
              {allowlistInputError && (
                <p role="alert" className="text-xs text-destructive">
                  {allowlistInputError}
                </p>
              )}
            </div>
          ) : (
            <p className="text-xs text-muted-foreground">{translate("system:endpointAllowlistAdminOnly")}</p>
          )}
        </div>

        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => onOpenChange(false)}
            className="cyber-btn-outline"
          >
            {translate("common:close")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
