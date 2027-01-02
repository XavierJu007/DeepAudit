import { AlertCircle, CheckCircle2 } from "lucide-react";
import type { DatabaseBannerMessage } from "./helpers";

interface StatusBannerProps {
  banner: DatabaseBannerMessage;
}

export function StatusBanner({ banner }: StatusBannerProps) {
  const isSuccess = banner.type === "success";
  return (
    <div
      className={`flex items-start gap-3 border-l-2 px-4 py-3 ${
        isSuccess
          ? "border-emerald-500/60 bg-emerald-500/5"
          : "border-rose-500/60 bg-rose-500/5"
      }`}
    >
      {isSuccess ? (
        <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700 dark:text-emerald-400" />
      ) : (
        <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-700 dark:text-rose-400" />
      )}
      <p
        className={`font-mono text-sm ${
          isSuccess
            ? "text-emerald-700 dark:text-emerald-300/90"
            : "text-rose-700 dark:text-rose-300/90"
        }`}
      >
        {banner.text}
      </p>
    </div>
  );
}
