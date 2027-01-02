import { Fragment } from "react";
import { useTranslation } from "react-i18next";
import { Container, Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import type { DockerRuntimeHealth } from "@/shared/api/systemHealth";
import { StatusDot } from "./StatusDot";
import { formatGb, METRIC_CELL_CLASS, METRIC_GRID_CLASS, pickCount } from "./helpers";

interface DockerRuntimeSectionProps {
  docker: DockerRuntimeHealth;
  reportManagedContainers?: number;
  reportManagedVolumes?: number;
  reportManagedNetworks?: number;
  isAdmin: boolean;
  cleaningSandboxes: boolean;
  onCleanupSandboxes: () => void;
}

/** Displays Docker daemon health, platform metrics, and managed sandbox cleanup controls. */
export function DockerRuntimeSection({
  docker,
  reportManagedContainers,
  reportManagedVolumes,
  reportManagedNetworks,
  isAdmin,
  cleaningSandboxes,
  onCleanupSandboxes,
}: DockerRuntimeSectionProps) {
  const { t: translate } = useTranslation();

  const managedContainers = pickCount(reportManagedContainers, docker.managed_containers);
  const managedVolumes = pickCount(reportManagedVolumes, docker.managed_volumes);
  const managedNetworks = pickCount(reportManagedNetworks, docker.managed_networks);
  const hasManagedCounts =
    typeof managedContainers === "number" ||
    typeof managedVolumes === "number" ||
    typeof managedNetworks === "number";
  const platform = [docker.os_type, docker.architecture].filter(Boolean).join(" / ") || "—";

  const managedMetrics: Array<{
    key: string;
    labelKey: string;
    value: number | undefined;
    attrs: Record<string, string>;
  }> = [
    {
      key: "containers",
      labelKey: "system:engineDoctorSandboxManagedContainers",
      value: managedContainers,
      attrs: { "data-managed-containers": "" },
    },
    {
      key: "volumes",
      labelKey: "system:engineDoctorSandboxManagedVolumes",
      value: managedVolumes,
      attrs: { "data-managed-volumes": "" },
    },
    {
      key: "networks",
      labelKey: "system:engineDoctorSandboxManagedNetworks",
      value: managedNetworks,
      attrs: { "data-managed-networks": "" },
    },
  ];

  return (
    <section className="py-6 space-y-4">
      <div className="flex flex-wrap items-center gap-2.5">
        <Container className="w-4 h-4 text-sky-700 dark:text-sky-400 shrink-0" />
        <h4 className="text-sm font-semibold uppercase tracking-wider text-foreground">
          {translate("system:engineDoctorDockerTitle")}
        </h4>
        <div className="ml-auto">
          <StatusDot status={docker.status} />
        </div>
      </div>

      <div className={METRIC_GRID_CLASS}>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorDockerVersion")}</p>
          <p className="font-mono text-sm font-medium text-foreground mt-1">
            {docker.server_version ?? "—"}
          </p>
        </div>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorDockerPlatform")}</p>
          <p className="font-mono text-sm font-medium text-foreground mt-1">{platform}</p>
        </div>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorDockerMemory")}</p>
          <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
            {formatGb(docker.mem_total_bytes)}
          </p>
        </div>
        <div className={METRIC_CELL_CLASS}>
          <p className="text-xs text-muted-foreground">{translate("system:engineDoctorDockerCpus")}</p>
          <p className="font-mono text-sm font-medium text-foreground tabular-nums mt-1">
            {docker.cpus ?? "—"}
          </p>
        </div>
      </div>

      {(hasManagedCounts || isAdmin) && (
        <div
          data-managed-sandboxes=""
          className="flex flex-wrap items-center justify-between gap-3 border-t border-border/50 pt-3.5"
        >
          {hasManagedCounts ? (
            <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs">
              {managedMetrics.map((metric, idx) => (
                <Fragment key={metric.key}>
                  {idx > 0 && (
                    <span aria-hidden="true" className="text-border-strong">
                      ·
                    </span>
                  )}
                  <span className="inline-flex items-baseline gap-2">
                    <span className="text-muted-foreground">{translate(metric.labelKey)}</span>
                    <span
                      {...metric.attrs}
                      className={`font-mono text-sm font-medium tabular-nums ${
                        (metric.value ?? 0) > 0 ? "text-warning" : "text-foreground"
                      }`}
                    >
                      {metric.value ?? 0}
                    </span>
                  </span>
                </Fragment>
              ))}
            </div>
          ) : (
            <span className="text-xs text-muted-foreground">
              {translate("system:engineDoctorSandboxCleanupHint")}
            </span>
          )}

          {isAdmin && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={cleaningSandboxes}
              onClick={onCleanupSandboxes}
              className="h-8 border border-warning/40 bg-warning/10 text-warning hover:bg-warning/20"
            >
              <Trash2 className="h-3.5 w-3.5 mr-1.5" />
              {cleaningSandboxes
                ? translate("system:engineDoctorSandboxCleaning")
                : translate("system:engineDoctorSandboxCleanup")}
            </Button>
          )}
        </div>
      )}

      {docker.error && (
        <div className="border-l-2 border-rose-500/60 bg-rose-500/5 px-4 py-2.5">
          <p className="font-mono text-xs text-rose-700 dark:text-rose-300/90 break-words">
            {docker.error}
          </p>
        </div>
      )}
    </section>
  );
}
