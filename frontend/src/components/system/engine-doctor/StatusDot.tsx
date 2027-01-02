import { useTranslation } from "react-i18next";
import { STATUS_STYLES, type AnyStatus } from "./helpers";

/** Colored status dot with localized status label for runtime health indicators. */
export function StatusDot({ status }: { status: AnyStatus }) {
  const { t: translate } = useTranslation();
  const style = STATUS_STYLES[status];
  return (
    <span className="inline-flex items-center gap-1.5 font-mono text-xs font-medium uppercase tracking-wider">
      <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${style.dot}`} />
      <span className={style.text}>{translate(style.labelKey)}</span>
    </span>
  );
}
