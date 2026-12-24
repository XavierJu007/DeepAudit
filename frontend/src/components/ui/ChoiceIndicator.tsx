import * as React from "react";
import { Check } from "lucide-react";
import { cn } from "@/shared/utils/utils";

export interface ChoiceIndicatorProps
  extends Omit<React.InputHTMLAttributes<HTMLInputElement>, "type"> {
  type: "radio" | "checkbox";
  ariaLabel?: string;
}

export const ChoiceIndicator = React.forwardRef<
  HTMLInputElement,
  ChoiceIndicatorProps
>(({ type, ariaLabel, className, ...props }, ref) => {
  return (
    <span
      className={cn(
        "relative inline-flex shrink-0 items-center justify-center align-middle",
        className
      )}
    >
      <input
        ref={ref}
        type={type}
        aria-label={ariaLabel ?? props["aria-label"]}
        className="peer sr-only"
        {...props}
      />
      {type === "radio" ? (
        <span
          aria-hidden="true"
          className="flex h-4 w-4 items-center justify-center rounded-full border border-border/90 bg-background/80 transition-colors peer-checked:border-primary peer-checked:[&>span]:scale-100 peer-focus-visible:ring-2 peer-focus-visible:ring-primary/60 peer-focus-visible:ring-offset-2 peer-focus-visible:ring-offset-background peer-disabled:opacity-50"
        >
          <span className="h-2 w-2 scale-0 rounded-full bg-primary transition-transform" />
        </span>
      ) : (
        <span
          aria-hidden="true"
          className="flex h-4 w-4 items-center justify-center rounded-[3px] border border-border/90 bg-background/80 transition-colors peer-checked:border-primary peer-checked:bg-primary peer-checked:text-primary-foreground peer-checked:[&>svg]:opacity-100 peer-focus-visible:ring-2 peer-focus-visible:ring-primary/60 peer-focus-visible:ring-offset-2 peer-focus-visible:ring-offset-background peer-disabled:opacity-50"
        >
          <Check className="h-3 w-3 opacity-0 transition-opacity" strokeWidth={2.5} />
        </span>
      )}
    </span>
  );
});
ChoiceIndicator.displayName = "ChoiceIndicator";
