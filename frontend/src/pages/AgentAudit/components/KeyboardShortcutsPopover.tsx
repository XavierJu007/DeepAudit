import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Keyboard } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn } from "@/shared/utils/utils";

export interface KeyboardShortcutsPopoverProps {
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  defaultOpen?: boolean;
  align?: "start" | "center" | "end";
  className?: string;
  triggerClassName?: string;
}

interface ShortcutItem {
  keyLabel: string;
  i18nKey: string;
  defaultLabel: string;
}

const SHORTCUT_ITEMS: readonly ShortcutItem[] = [
  { keyLabel: "j", i18nKey: "agent:shortcutsNextFinding", defaultLabel: "下一个漏洞" },
  { keyLabel: "k", i18nKey: "agent:shortcutsPrevFinding", defaultLabel: "上一个漏洞" },
  { keyLabel: "n", i18nKey: "agent:shortcutsNextHop", defaultLabel: "下一个污点节点" },
  { keyLabel: "p", i18nKey: "agent:shortcutsPrevHop", defaultLabel: "上一个污点节点" },
  { keyLabel: "/", i18nKey: "agent:shortcutsFocusSearch", defaultLabel: "聚焦搜索框" },
  { keyLabel: "?", i18nKey: "agent:shortcutsToggleHelp", defaultLabel: "显示/隐藏快捷键" },
  { keyLabel: "Esc", i18nKey: "agent:shortcutsClose", defaultLabel: "关闭抽屉或弹窗" },
];

export function KeyboardShortcutsPopover({
  open: controlledOpen,
  onOpenChange,
  defaultOpen = false,
  align = "end",
  className,
  triggerClassName,
}: KeyboardShortcutsPopoverProps) {
  const { t: translate } = useTranslation();
  const [uncontrolledOpen, setUncontrolledOpen] = useState(defaultOpen);

  const isControlled = controlledOpen !== undefined;
  const open = isControlled ? controlledOpen : uncontrolledOpen;

  function handleOpenChange(next: boolean) {
    if (!isControlled) {
      setUncontrolledOpen(next);
    }
    onOpenChange?.(next);
  }

  return (
    <Popover open={open} onOpenChange={handleOpenChange}>
      <PopoverTrigger asChild>
        <Button
          type="button"
          size="sm"
          variant="outline"
          aria-label={translate("agent:shortcutsTitle", { defaultValue: "工作台快捷键" })}
          className={cn(
            "h-7 gap-1.5 border-border/70 bg-transparent px-2 text-xs font-medium text-muted-foreground shadow-none hover:bg-surface-hover hover:text-foreground",
            triggerClassName,
          )}
        >
          <Keyboard className="size-3.5 shrink-0" />
          <span className="hidden sm:inline">
            {translate("agent:shortcutsButtonLabel", { defaultValue: "快捷键" })}
          </span>
        </Button>
      </PopoverTrigger>
      <PopoverContent
        align={align}
        role="region"
        aria-label={translate("agent:shortcutsTitle", { defaultValue: "工作台快捷键" })}
        className={cn("w-64 p-3 text-xs", className)}
      >
        <div className="mb-2 flex items-center gap-1.5 border-b border-border/60 pb-1.5 font-medium text-foreground">
          <Keyboard className="size-3.5 text-primary" />
          <span>{translate("agent:shortcutsTitle", { defaultValue: "工作台快捷键" })}</span>
        </div>
        <dl className="space-y-1.5">
          {SHORTCUT_ITEMS.map((item) => (
            <div key={item.keyLabel} className="flex items-center justify-between gap-3">
              <dt className="text-muted-foreground">
                {translate(item.i18nKey, { defaultValue: item.defaultLabel })}
              </dt>
              <dd className="shrink-0">
                <kbd className="inline-flex min-w-6 items-center justify-center rounded-sm border border-border bg-surface-sunken px-1.5 py-0.5 font-mono text-[11px] font-medium text-foreground">
                  {item.keyLabel}
                </kbd>
              </dd>
            </div>
          ))}
        </dl>
      </PopoverContent>
    </Popover>
  );
}
