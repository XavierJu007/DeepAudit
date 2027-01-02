import { ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";

import type { NornelleSelfCheckResult } from "@/shared/api/nornelleIntegration";
import { formatTimestamp, getCheckTone } from "./helpers";

interface SelfCheckSectionProps {
  selfCheck: NornelleSelfCheckResult;
}

export function SelfCheckSection({ selfCheck }: SelfCheckSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <section className="pt-6 space-y-4" data-testid="nornelle-self-check-section">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="w-4 h-4 text-sky-700 dark:text-sky-400 shrink-0" />
          <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
            {translate("system:nornelleSelfCheckTitle")}
          </h4>
          <span className="inline-flex items-center gap-1.5 font-mono text-xs font-medium uppercase">
            <span
              aria-hidden="true"
              className={`h-2 w-2 rounded-full ${selfCheck.ok ? "bg-emerald-500" : "bg-rose-500"}`}
            />
            <span
              className={
                selfCheck.ok
                  ? "text-emerald-700 dark:text-emerald-400"
                  : "text-rose-700 dark:text-rose-400"
              }
            >
              {selfCheck.ok
                ? translate("system:nornelleCheckPass")
                : translate("system:nornelleCheckFail")}
            </span>
          </span>
        </div>
        <span className="font-mono text-xs text-muted-foreground">
          {translate("system:nornelleCheckedAt", {
            time: formatTimestamp(selfCheck.checked_at),
          })}
        </span>
      </div>

      <ul className="divide-y divide-border/50">
        {selfCheck.checks.map((check) => {
          const tone = getCheckTone(check.status);
          return (
            <li
              key={check.name}
              className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 py-2.5"
            >
              <div className="flex items-center gap-3 min-w-0">
                <span className="inline-flex items-center gap-1.5 font-mono text-xs uppercase shrink-0">
                  <span aria-hidden="true" className={`h-2 w-2 rounded-full ${tone.dot}`} />
                  <span className={tone.text}>{translate(tone.labelKey)}</span>
                </span>
                <span className="font-mono text-xs font-medium text-foreground">
                  {check.name}
                </span>
              </div>
              <span className="text-xs text-muted-foreground break-words">{check.detail}</span>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
