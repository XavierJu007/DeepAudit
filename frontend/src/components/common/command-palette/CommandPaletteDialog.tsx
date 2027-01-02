import type { TFunction } from "i18next";
import { CornerDownLeft, Search } from "lucide-react";
import {
  type KeyboardEvent as ReactKeyboardEvent,
  useEffect,
  useRef,
} from "react";
import { createPortal } from "react-dom";
import { cn } from "@/shared/utils/utils";
import type { CommandGroup, CommandItem } from "./types";

export interface CommandPaletteDialogProps {
  titleId: string;
  listboxId: string;
  query: string;
  groupedItems: CommandGroup[];
  safeActiveIndex: number;
  activeItemId?: string;
  translate: TFunction;
  onQueryChange: (value: string) => void;
  onInputKeyDown: (event: ReactKeyboardEvent<HTMLInputElement>) => void;
  onHoverIndex: (flatIndex: number) => void;
  onSelectItem: (item: CommandItem) => void;
  onClose: (restoreFocus: boolean) => void;
}

export function CommandPaletteDialog({
  titleId,
  listboxId,
  query,
  groupedItems,
  safeActiveIndex,
  activeItemId,
  translate,
  onQueryChange,
  onInputKeyDown,
  onHoverIndex,
  onSelectItem,
  onClose,
}: CommandPaletteDialogProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const optionRefs = useRef<Record<string, HTMLDivElement | null>>({});

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  useEffect(() => {
    if (!activeItemId) return;
    optionRefs.current[activeItemId]?.scrollIntoView?.({ block: "nearest" });
  }, [activeItemId]);

  return createPortal(
    <div
      className="fixed inset-0 z-50 flex items-start justify-center bg-black/50 px-4 pt-[12vh] backdrop-blur-[2px]"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          onClose(true);
        }
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="w-full max-w-lg overflow-hidden rounded-lg border border-border/80 bg-popover text-popover-foreground shadow-xl"
      >
        <h2 id={titleId} className="sr-only">
          {translate("common:uiCommandPalette")}
        </h2>

        {/* Search Input */}
        <div className="flex items-center gap-2.5 border-b border-border/70 px-3.5 py-2.5">
          <Search
            className="h-4 w-4 shrink-0 text-muted-foreground"
            aria-hidden="true"
          />
          <input
            ref={inputRef}
            type="text"
            role="combobox"
            aria-expanded="true"
            aria-controls={listboxId}
            aria-activedescendant={
              activeItemId ? `${listboxId}-${activeItemId}` : undefined
            }
            aria-autocomplete="list"
            value={query}
            onChange={(event) => onQueryChange(event.target.value)}
            onKeyDown={onInputKeyDown}
            placeholder={translate("common:uiSearchForACommandToRun")}
            autoComplete="off"
            spellCheck={false}
            className="w-full bg-transparent text-sm text-foreground placeholder:text-muted-foreground focus:outline-none"
          />
        </div>

        {/* Results List */}
        <div
          id={listboxId}
          role="listbox"
          aria-label={translate("common:uiCommandPalette")}
          className="max-h-80 overflow-y-auto custom-scrollbar p-1.5"
        >
          {groupedItems.length === 0 ? (
            <div className="px-3 py-8 text-center text-sm text-muted-foreground">
              {translate("common:cmdNoResults")}
            </div>
          ) : (
            groupedItems.map((group, groupIdx) => (
              <div
                key={group.id}
                role="group"
                aria-labelledby={`${listboxId}-group-${group.id}`}
                className={cn(
                  groupIdx > 0 && "mt-1.5 pt-1.5 border-t border-border/50"
                )}
              >
                <div
                  id={`${listboxId}-group-${group.id}`}
                  className="px-2.5 py-1 text-[11px] font-medium text-muted-foreground"
                >
                  {group.label}
                </div>
                {group.items.map(({ item, flatIndex }) => {
                  const isSelected = flatIndex === safeActiveIndex;
                  const optionId = `${listboxId}-${item.id}`;
                  return (
                    <div
                      key={item.id}
                      id={optionId}
                      ref={(node) => {
                        optionRefs.current[item.id] = node;
                      }}
                      role="option"
                      aria-selected={isSelected}
                      data-sfx="none"
                      onMouseEnter={() => onHoverIndex(flatIndex)}
                      onClick={() => onSelectItem(item)}
                      className={cn(
                        "flex cursor-pointer items-center justify-between gap-3 rounded-md px-2.5 py-2 text-sm transition-colors",
                        isSelected
                          ? "bg-surface-hover text-foreground"
                          : "text-muted-foreground hover:bg-surface-hover hover:text-foreground"
                      )}
                    >
                      <span className="flex min-w-0 items-center gap-2.5">
                        <span
                          className={cn(
                            "flex shrink-0 items-center justify-center",
                            isSelected ? "text-foreground" : "text-muted-foreground"
                          )}
                        >
                          {item.icon}
                        </span>
                        <span className="truncate font-sans text-foreground">
                          {item.label}
                        </span>
                      </span>

                      <span className="flex shrink-0 items-center gap-2">
                        {item.active && (
                          <span
                            className="inline-flex h-1.5 w-1.5 rounded-full bg-primary"
                            aria-label={translate("common:cmdActive")}
                          />
                        )}
                        {item.hint && (
                          <span className="font-mono text-[11px] text-muted-foreground/80">
                            {item.hint}
                          </span>
                        )}
                        {isSelected && (
                          <CornerDownLeft
                            className="h-3.5 w-3.5 text-muted-foreground/75"
                            aria-hidden="true"
                          />
                        )}
                      </span>
                    </div>
                  );
                })}
              </div>
            ))
          )}
        </div>

        {/* Footer Keycap Hints */}
        <div className="flex items-center justify-between border-t border-border/70 px-3.5 py-2 text-[11px] text-muted-foreground">
          <div className="flex items-center gap-3">
            <span className="inline-flex items-center gap-1">
              <kbd className="rounded border border-border/60 bg-surface-sunken px-1 py-0.5 font-mono text-[10px] leading-none">
                ↑↓
              </kbd>
              <span>{translate("common:cmdHintNavigate")}</span>
            </span>
            <span className="inline-flex items-center gap-1">
              <kbd className="rounded border border-border/60 bg-surface-sunken px-1 py-0.5 font-mono text-[10px] leading-none">
                ↵
              </kbd>
              <span>{translate("common:cmdHintExecute")}</span>
            </span>
            <span className="inline-flex items-center gap-1">
              <kbd className="rounded border border-border/60 bg-surface-sunken px-1 py-0.5 font-mono text-[10px] leading-none">
                Esc
              </kbd>
              <span>{translate("common:cmdHintClose")}</span>
            </span>
          </div>
          <span className="font-mono text-[10px] text-muted-foreground/70">
            {translate("common:uiCommandPalette")}
          </span>
        </div>
      </div>
    </div>,
    document.body
  );
}
