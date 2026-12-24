import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { cn } from "@/shared/utils/utils";

const EMPTY_SENTINEL = "__shadowlens_all__";

export interface ThemedSelectOption {
  value: string;
  label: string;
  disabled?: boolean;
}

export interface ThemedSelectProps {
  options: ThemedSelectOption[];
  value: string;
  onValueChange: (value: string) => void;
  placeholder?: string;
  disabled?: boolean;
  ariaLabel?: string;
  id?: string;
  className?: string;
  triggerClassName?: string;
  contentClassName?: string;
}

function toRadixValue(value: string): string {
  return value === "" ? EMPTY_SENTINEL : value;
}

function fromRadixValue(value: string): string {
  return value === EMPTY_SENTINEL ? "" : value;
}

export function ThemedSelect({
  options,
  value,
  onValueChange,
  placeholder,
  disabled = false,
  ariaLabel,
  id,
  className,
  triggerClassName,
  contentClassName,
}: ThemedSelectProps) {
  const hasEmptyOption = options.some((option) => option.value === "");
  const radixValue = value === "" && !hasEmptyOption ? "" : toRadixValue(value);

  return (
    <Select
      value={radixValue}
      onValueChange={(nextValue) => onValueChange(fromRadixValue(nextValue))}
      disabled={disabled}
    >
      <SelectTrigger
        id={id}
        aria-label={ariaLabel}
        className={cn(
          "h-9 rounded-sm border border-border/80 bg-background/80 px-2.5 py-1.5 text-sm font-mono focus:ring-1 focus:ring-primary/50 focus:border-primary",
          triggerClassName,
          className
        )}
      >
        <SelectValue placeholder={placeholder} />
      </SelectTrigger>
      <SelectContent
        className={cn(
          "cyber-dialog border-border bg-popover text-popover-foreground max-h-72",
          contentClassName
        )}
      >
        {options.map((option) => (
          <SelectItem
            key={option.value === "" ? EMPTY_SENTINEL : option.value}
            value={toRadixValue(option.value)}
            disabled={option.disabled}
            className="font-mono text-sm py-1.5 pl-3 pr-8"
          >
            {option.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
