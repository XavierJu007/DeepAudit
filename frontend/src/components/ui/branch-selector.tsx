/**
 * Branch Selector with Search
 * 支持搜索功能的分支选择器，解决分支过多时无法选择的问题
 */

import { useTranslation } from "react-i18next";
import i18n from "@/i18n";
import * as React from "react";
import { Check, ChevronsUpDown, GitBranch, Search } from "lucide-react";
import { cn } from "@/shared/utils/utils";
import { Button } from "@/components/ui/button";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";

interface BranchSelectorProps {
  value: string;
  onChange: (value: string) => void;
  branches: string[];
  placeholder?: string;
  disabled?: boolean;
  className?: string;
}

export function BranchSelector({
  value,
  onChange,
  branches,
  placeholder = i18n.t("common:selectBranch"),
  disabled = false,
  className,
}: BranchSelectorProps) {
  const { t: translate } = useTranslation();
  const listboxId = React.useId();
  const [open, setOpen] = React.useState(false);
  const [searchQuery, setSearchQuery] = React.useState("");
  const [activeIndex, setActiveIndex] = React.useState(-1);
  const listRef = React.useRef<HTMLDivElement>(null);

  // 过滤分支列表
  const filteredBranches = React.useMemo(() => {
    if (!searchQuery) return branches;
    const query = searchQuery.toLowerCase();
    return branches.filter((branch) =>
      branch.toLowerCase().includes(query)
    );
  }, [branches, searchQuery]);

  React.useEffect(() => {
    if (!open) {
      setActiveIndex(-1);
      return;
    }
    if (filteredBranches.length === 0) {
      setActiveIndex(-1);
      return;
    }
    const selectedIndex = filteredBranches.indexOf(value);
    setActiveIndex(selectedIndex >= 0 ? selectedIndex : 0);
  }, [open, filteredBranches, value]);

  const selectBranch = React.useCallback(
    (branch: string) => {
      onChange(branch);
      setOpen(false);
      setSearchQuery("");
    },
    [onChange]
  );

  // 处理滚轮事件：列表内放行原生滚动并阻止冒泡（避免 Dialog scroll-lock 拦截与双重滚动）
  const handleWheel = React.useCallback((e: React.WheelEvent<HTMLDivElement>) => {
    const container = listRef.current;
    if (!container) return;
    e.stopPropagation();
    if (!container.contains(e.target as Node)) {
      container.scrollTop += e.deltaY;
    }
  }, []);

  const handleInputKeyDown = React.useCallback(
    (e: React.KeyboardEvent<HTMLInputElement>) => {
      if (filteredBranches.length === 0) return;
      if (e.key === "ArrowDown") {
        e.preventDefault();
        setActiveIndex((prev) => {
          const next = prev < filteredBranches.length - 1 ? prev + 1 : 0;
          const option = document.getElementById(`${listboxId}-option-${next}`);
          option?.scrollIntoView?.({ block: "nearest" });
          return next;
        });
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActiveIndex((prev) => {
          const next = prev > 0 ? prev - 1 : filteredBranches.length - 1;
          const option = document.getElementById(`${listboxId}-option-${next}`);
          option?.scrollIntoView?.({ block: "nearest" });
          return next;
        });
      } else if (e.key === "Enter" && activeIndex >= 0 && filteredBranches[activeIndex]) {
        e.preventDefault();
        selectBranch(filteredBranches[activeIndex]);
      }
    },
    [activeIndex, filteredBranches, listboxId, selectBranch]
  );

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          variant="outline"
          role="combobox"
          aria-expanded={open}
          aria-controls={listboxId}
          disabled={disabled}
          className={cn(
            "h-9 justify-between cyber-input font-mono text-sm",
            !value && "text-muted-foreground",
            className
          )}
        >
          <span className="truncate">
            {value || placeholder}
          </span>
          <ChevronsUpDown className="ml-2 h-4 w-4 shrink-0 opacity-50" />
        </Button>
      </PopoverTrigger>
      <PopoverContent
        className="w-[--radix-popover-trigger-width] p-0 cyber-dialog border-border"
        align="start"
        onWheel={handleWheel}
      >
        {/* 搜索框 */}
        <div className="flex items-center border-b px-3">
          <Search className="mr-2 h-4 w-4 shrink-0 opacity-50" />
          <input
            aria-label={translate("projects:searchBranches")}
            aria-controls={listboxId}
            aria-activedescendant={
              activeIndex >= 0 && filteredBranches[activeIndex]
                ? `${listboxId}-option-${activeIndex}`
                : undefined
            }
            placeholder={translate("projects:searchBranches")}
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={handleInputKeyDown}
            className="flex h-10 w-full rounded-md bg-transparent py-3 text-sm outline-none ring-0 border-none focus:outline-none focus:ring-0 placeholder:text-muted-foreground disabled:cursor-not-allowed disabled:opacity-50 font-mono"
          />
        </div>

        {/* 分支列表 */}
        <div
          ref={listRef}
          id={listboxId}
          role="listbox"
          className="max-h-[300px] overflow-y-auto overscroll-contain"
        >
          {filteredBranches.length === 0 ? (
            <div className="py-6 text-center text-sm font-mono text-muted-foreground">
              {translate("projects:noMatchingBranches")}
            </div>
          ) : (
            <div className="p-1">
              {filteredBranches.map((branch, index) => (
                <button
                  key={branch}
                  id={`${listboxId}-option-${index}`}
                  type="button"
                  role="option"
                  aria-selected={value === branch}
                  onMouseEnter={() => setActiveIndex(index)}
                  onClick={() => selectBranch(branch)}
                  className={cn(
                    "flex w-full text-left items-center gap-2 px-2 py-1.5 text-sm font-mono rounded-sm cursor-pointer",
                    "hover:bg-accent hover:text-accent-foreground",
                    (value === branch || index === activeIndex) && "bg-accent text-accent-foreground"
                  )}
                >
                  <Check
                    className={cn(
                      "h-4 w-4 shrink-0",
                      value === branch ? "opacity-100" : "opacity-0"
                    )}
                  />
                  <GitBranch className="h-4 w-4 shrink-0 text-muted-foreground" />
                  <span className="truncate">{branch}</span>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* 底部统计 */}
        {branches.length > 0 && (
          <div className="border-t px-3 py-2 text-xs text-muted-foreground font-mono">
            {translate("common:total")} {branches.length} {translate("projects:branches")}
            {searchQuery && filteredBranches.length !== branches.length && (
              <span>{translate("projects:matching")} {filteredBranches.length} {translate("common:items")}</span>
            )}
          </div>
        )}
      </PopoverContent>
    </Popover>
  );
}

export default BranchSelector;
