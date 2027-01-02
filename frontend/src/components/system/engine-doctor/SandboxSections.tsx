import { useTranslation } from "react-i18next";
import { Box, Check, Copy, Globe } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { SandboxProfileHealth, SandboxWebRuntimesHealth } from "@/shared/api/systemHealth";
import { StatusDot } from "./StatusDot";
import { formatMb, type AnyStatus } from "./helpers";

interface SandboxProfilesSectionProps {
  profiles: SandboxProfileHealth[];
  copiedProfile: string | null;
  onCopyBuildCommand: (profile: string, command: string) => void;
}

/** Displays sandbox container image profiles with status, size, and build-command copy action. */
export function SandboxProfilesSection({
  profiles,
  copiedProfile,
  onCopyBuildCommand,
}: SandboxProfilesSectionProps) {
  const { t: translate } = useTranslation();

  return (
    <section className="py-6 space-y-4">
      <div className="flex items-center gap-2.5">
        <Box className="w-4 h-4 text-violet-700 dark:text-violet-400 shrink-0" />
        <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
          {translate("system:engineDoctorProfilesTitle")}
        </h4>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-border/60 text-xs font-medium uppercase tracking-wider text-muted-foreground">
              <th className="py-2 pr-4">{translate("system:engineDoctorColProfile")}</th>
              <th className="py-2 pr-4">{translate("system:engineDoctorColImage")}</th>
              <th className="py-2 pr-4">{translate("system:engineDoctorColStatus")}</th>
              <th className="py-2 pr-4 text-right">{translate("system:engineDoctorColSize")}</th>
              <th className="py-2 text-right">{translate("system:engineDoctorColAction")}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border/50">
            {profiles.map((entry) => {
              const isCopied = copiedProfile === entry.profile;
              return (
                <tr key={entry.profile} className="align-top">
                  <td className="py-3 pr-4 font-mono text-sm font-medium text-foreground whitespace-nowrap">
                    {entry.profile}
                  </td>
                  <td className="py-3 pr-4 min-w-[220px]">
                    <p className="font-mono text-xs text-foreground break-all">{entry.image}</p>
                    {entry.features && (
                      <p className="text-xs text-muted-foreground mt-0.5">{entry.features}</p>
                    )}
                  </td>
                  <td className="py-3 pr-4 whitespace-nowrap">
                    <StatusDot status={entry.status} />
                  </td>
                  <td className="py-3 pr-4 font-mono text-xs text-muted-foreground tabular-nums text-right whitespace-nowrap">
                    {formatMb(entry.size_bytes)}
                  </td>
                  <td className="py-3 text-right whitespace-nowrap">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      title={entry.build_command}
                      onClick={() => onCopyBuildCommand(entry.profile, entry.build_command)}
                      className="cyber-btn-ghost h-7 px-2.5 text-xs"
                    >
                      {isCopied ? (
                        <Check className="h-3 w-3 mr-1.5 text-emerald-600 dark:text-emerald-400" />
                      ) : (
                        <Copy className="h-3 w-3 mr-1.5" />
                      )}
                      {translate("system:engineDoctorCopyBuildCmd")}
                    </Button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/** Displays installed web runtimes inside the sandbox image when reported by the backend. */
export function SandboxWebRuntimesSection({
  webRuntimes,
}: {
  webRuntimes: SandboxWebRuntimesHealth;
}) {
  const { t: translate } = useTranslation();

  const webRuntimeStatus: AnyStatus =
    webRuntimes.status === "ready"
      ? "READY"
      : webRuntimes.status === "degraded"
        ? "DEGRADED"
        : "UNAVAILABLE";
  const webRuntimeEntries = Object.entries(webRuntimes.runtimes ?? {});

  return (
    <section data-sandbox-web-runtimes="" className="py-6 space-y-4">
      <div className="flex flex-wrap items-center gap-2.5">
        <Globe className="w-4 h-4 text-sky-700 dark:text-sky-400 shrink-0" />
        <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
          {translate("system:engineDoctorWebRuntimesTitle")}
        </h4>
        <span className="font-mono text-xs text-muted-foreground break-all">
          {webRuntimes.image}
        </span>
        <div className="ml-auto">
          <StatusDot status={webRuntimeStatus} />
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs font-mono text-muted-foreground">
        <span>
          {translate("system:engineDoctorWebRuntimesImage")}:{" "}
          <span
            className={
              webRuntimes.image_present
                ? "text-emerald-700 dark:text-emerald-400"
                : "text-muted-foreground"
            }
          >
            {webRuntimes.image_present
              ? translate("system:engineDoctorWebRuntimesPresent")
              : translate("system:engineDoctorWebRuntimesAbsent")}
          </span>
        </span>
        {webRuntimes.missing.length > 0 && (
          <span className="text-amber-700 dark:text-amber-400">
            {translate("system:engineDoctorWebRuntimesMissingList", {
              items: webRuntimes.missing.join(", "),
            })}
          </span>
        )}
      </div>

      {webRuntimeEntries.length > 0 && (
        <ul className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
          {webRuntimeEntries.map(([name, available]) => (
            <li
              key={name}
              data-web-runtime={name}
              className="flex items-center justify-between gap-2 border border-border/60 px-2.5 py-2 font-mono text-xs"
            >
              <span className="text-foreground">{name}</span>
              <span
                className={`inline-flex items-center gap-1 ${
                  available ? "text-emerald-700 dark:text-emerald-400" : "text-muted-foreground"
                }`}
              >
                <span
                  aria-hidden="true"
                  className={`h-1.5 w-1.5 rounded-full ${
                    available ? "bg-emerald-500" : "bg-muted-foreground/50"
                  }`}
                />
                {available
                  ? translate("system:engineDoctorWebRuntimesAvailable")
                  : translate("system:engineDoctorWebRuntimesMissingLabel")}
              </span>
            </li>
          ))}
        </ul>
      )}

      {webRuntimes.error && (
        <div className="border-l-2 border-amber-500/60 bg-amber-500/5 px-4 py-2">
          <p className="font-mono text-xs text-amber-800 dark:text-amber-300/90 break-words">
            {webRuntimes.error}
          </p>
        </div>
      )}
    </section>
  );
}
