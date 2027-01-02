import { useEffect, useState } from "react";
import { cn } from "@/shared/utils/utils";
import {
  formatClock,
  type NixieTubeSize,
  TUBE_GAP_CLASS,
} from "./nixie-tube/constants";
import { NixieDigit } from "./nixie-tube/NixieDigit";
import { NixieSeparator } from "./nixie-tube/NixieSeparator";

export type { NixieTubeSize };

export interface NixieTubeNumberProps {
  value: string;
  size?: NixieTubeSize;
  ariaLabel?: string;
  className?: string;
}

export interface NixieTubeClockProps {
  size?: NixieTubeSize;
  showSeconds?: boolean;
  fixedDate?: Date;
  className?: string;
}

function renderNixieChars(text: string, size: NixieTubeSize) {
  const chars = Array.from(text);
  return chars.map((ch, index) => {
    if (ch === ":" || ch === ".") {
      return <NixieSeparator key={`sep-${index}`} char={ch} size={size} />;
    }
    return <NixieDigit key={`dig-${index}`} char={ch} size={size} />;
  });
}

export function NixieTubeNumber({
  value,
  size = "md",
  ariaLabel,
  className,
}: NixieTubeNumberProps) {
  const label = ariaLabel ?? value;

  return (
    <span
      data-nixie-number={value}
      data-nixie-size={size}
      className={cn(
        "inline-flex items-center align-middle leading-none select-none",
        TUBE_GAP_CLASS[size],
        className,
      )}
    >
      <span className="sr-only">{label}</span>
      {renderNixieChars(value, size)}
    </span>
  );
}

export function NixieTubeClock({
  size = "md",
  showSeconds = true,
  fixedDate,
  className,
}: NixieTubeClockProps) {
  const [liveDate, setLiveDate] = useState<Date>(() => new Date());

  useEffect(() => {
    if (fixedDate !== undefined) {
      return;
    }

    let timerId: number | null = null;
    let disposed = false;

    const clearTimer = (): void => {
      if (timerId !== null) {
        window.clearTimeout(timerId);
        timerId = null;
      }
    };

    const scheduleNext = (): void => {
      clearTimer();
      if (disposed || (typeof document !== "undefined" && document.hidden)) {
        return;
      }
      const now = new Date();
      const delay = showSeconds
        ? 1000 - now.getMilliseconds()
        : (60 - now.getSeconds()) * 1000 - now.getMilliseconds();
      timerId = window.setTimeout(() => {
        if (disposed || (typeof document !== "undefined" && document.hidden)) {
          return;
        }
        setLiveDate(new Date());
        scheduleNext();
      }, delay);
    };

    const handleVisibilityChange = (): void => {
      if (document.hidden) {
        clearTimer();
        return;
      }
      setLiveDate(new Date());
      scheduleNext();
    };

    scheduleNext();
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", handleVisibilityChange);
    }

    return () => {
      disposed = true;
      clearTimer();
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", handleVisibilityChange);
      }
    };
  }, [fixedDate, showSeconds]);

  const timeText = formatClock(fixedDate ?? liveDate, showSeconds);

  return (
    <span
      data-nixie-clock={timeText}
      data-nixie-size={size}
      className={cn(
        "inline-flex items-center align-middle leading-none select-none",
        TUBE_GAP_CLASS[size],
        className,
      )}
    >
      <span className="sr-only">{timeText}</span>
      {renderNixieChars(timeText, size)}
    </span>
  );
}
