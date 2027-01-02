import type { AgentTask } from "@/shared/api/agentTasks";
import type {
  AttackSurfaceDriftResult,
  AuthProtectionRecord,
  DriftBaselineCandidate,
  ExposedRouteRecord,
} from "./types";
import {
  HTTP_METHOD_PREFIX_RE,
  PROTECTED_GUARD_STATUSES,
  UNPROTECTED_GUARD_STATUSES,
  asPositiveLine,
  asRecord,
  asStringArray,
} from "./utils";

function resolveRecon(
  repoStats?: Record<string, unknown> | null,
  attackSurfaceSummary?: Record<string, unknown> | null,
): Record<string, unknown> | null {
  return asRecord(repoStats?.recon_model) ?? asRecord(attackSurfaceSummary?.recon_model);
}

function normalizeRouteKey(method: string, path: string): string {
  return `${method.trim().toUpperCase() || "ANY"} ${path.trim()}`;
}

function extractExposedRoutes(
  repoStats?: Record<string, unknown> | null,
  attackSurfaceSummary?: Record<string, unknown> | null,
): { present: boolean; routes: Map<string, ExposedRouteRecord> } {
  const recon = resolveRecon(repoStats, attackSurfaceSummary);
  const routes = new Map<string, ExposedRouteRecord>();
  let present = false;

  const addRoute = (entry: ExposedRouteRecord) => {
    const existing = routes.get(entry.key);
    if (!existing) {
      routes.set(entry.key, entry);
      return;
    }
    const mergedGuards = Array.from(new Set([...existing.guards, ...entry.guards]));
    routes.set(entry.key, {
      ...existing,
      file_path: existing.file_path || entry.file_path,
      line: existing.line ?? entry.line,
      guard_status: existing.guard_status || entry.guard_status,
      guards: mergedGuards,
    });
  };

  const ingestRouteItem = (raw: unknown) => {
    if (typeof raw === "string") {
      const trimmed = raw.trim();
      if (!trimmed) return;
      const match = HTTP_METHOD_PREFIX_RE.exec(trimmed);
      const method = match ? match[1].toUpperCase() : "ANY";
      const path = match ? match[2].trim() : trimmed;
      addRoute({
        key: normalizeRouteKey(method, path),
        method,
        path,
        file_path: "",
        line: null,
        guard_status: "",
        guards: [],
      });
      return;
    }
    const obj = asRecord(raw);
    if (!obj) return;
    const rawMethod = typeof obj.method === "string" ? obj.method.trim().toUpperCase() : "";
    const rawPath = typeof obj.path === "string" ? obj.path.trim() : "";
    const rawSymbol = typeof obj.symbol === "string" ? obj.symbol.trim() : "";
    const rawKind = typeof obj.kind === "string" ? obj.kind.trim().toLowerCase() : "";
    const filePath = typeof obj.file_path === "string" ? obj.file_path.trim() : "";
    const line = asPositiveLine(obj.line);
    const guardStatus =
      typeof obj.guard_status === "string" ? obj.guard_status.trim().toLowerCase() : "";
    const guards = [
      ...asStringArray(obj.guards),
      ...asStringArray(obj.auth_annotations),
      ...asStringArray(obj.authz_annotations),
    ];

    if (rawPath) {
      const method = rawMethod || "ANY";
      addRoute({
        key: normalizeRouteKey(method, rawPath),
        method,
        path: rawPath,
        file_path: filePath,
        line,
        guard_status: guardStatus,
        guards: Array.from(new Set(guards)),
      });
      return;
    }

    if (rawSymbol) {
      const match = HTTP_METHOD_PREFIX_RE.exec(rawSymbol);
      if (match || rawKind === "route") {
        const method = match ? match[1].toUpperCase() : rawMethod || "ANY";
        const path = match ? match[2].trim() : rawSymbol;
        addRoute({
          key: normalizeRouteKey(method, path),
          method,
          path,
          file_path: filePath,
          line,
          guard_status: guardStatus,
          guards: Array.from(new Set(guards)),
        });
      }
    }
  };

  const routeSources = [
    repoStats?.routes,
    recon?.routes,
    repoStats?.route_anomalies,
    recon?.route_anomalies,
    repoStats?.entrypoints,
    recon?.entrypoints,
    attackSurfaceSummary?.entrypoints,
    attackSurfaceSummary?.entry_points,
  ];

  for (const src of routeSources) {
    if (Array.isArray(src)) {
      present = true;
      for (const item of src) ingestRouteItem(item);
    }
  }

  return { present, routes };
}

function extractAuthProtections(
  repoStats?: Record<string, unknown> | null,
  attackSurfaceSummary?: Record<string, unknown> | null,
): { present: boolean; protections: Map<string, AuthProtectionRecord> } {
  const recon = resolveRecon(repoStats, attackSurfaceSummary);
  const projectMap = asRecord(repoStats?.project_map) ?? asRecord(recon?.baseline_project_map);
  const protections = new Map<string, AuthProtectionRecord>();
  let present = false;

  const addProtection = (rec: Omit<AuthProtectionRecord, "key">) => {
    const normName = rec.name.trim();
    if (!normName) return;
    const normScope = rec.scope.trim();
    const normFile = rec.file_path.trim();
    const key = `${normName.toLowerCase()}::${normScope.toLowerCase()}::${normFile.toLowerCase()}`;
    if (!protections.has(key)) {
      protections.set(key, {
        key,
        name: normName,
        category: rec.category.trim(),
        scope: normScope,
        file_path: normFile,
        line: rec.line,
      });
    }
  };

  const ingestDefenseList = (raw: unknown) => {
    if (!Array.isArray(raw)) return;
    present = true;
    for (const item of raw) {
      if (typeof item === "string" && item.trim()) {
        addProtection({ name: item.trim(), category: "authz", scope: "", file_path: "", line: null });
        continue;
      }
      const obj = asRecord(item);
      if (!obj) continue;
      const name =
        typeof obj.name === "string"
          ? obj.name
          : typeof obj.annotation === "string"
            ? obj.annotation
            : "";
      const category = typeof obj.category === "string" ? obj.category : "authz";
      const scope = typeof obj.scope === "string" ? obj.scope : "";
      const filePath = typeof obj.file_path === "string" ? obj.file_path : "";
      const line = asPositiveLine(obj.line);
      if (name) {
        addProtection({ name, category, scope, file_path: filePath, line });
      }
    }
  };

  ingestDefenseList(repoStats?.defenses);
  ingestDefenseList(recon?.defenses);
  ingestDefenseList(repoStats?.auth_annotations);
  ingestDefenseList(recon?.auth_annotations);
  ingestDefenseList(projectMap?.security_controls);

  const routeSources = [repoStats?.routes, recon?.routes];
  for (const src of routeSources) {
    if (!Array.isArray(src)) continue;
    present = true;
    for (const raw of src) {
      const obj = asRecord(raw);
      if (!obj) continue;
      const method = typeof obj.method === "string" ? obj.method.trim().toUpperCase() : "ANY";
      const path = typeof obj.path === "string" ? obj.path.trim() : "";
      const scope = path ? `${method} ${path}` : "";
      const filePath = typeof obj.file_path === "string" ? obj.file_path.trim() : "";
      const line = asPositiveLine(obj.line);
      const guardStatus =
        typeof obj.guard_status === "string" ? obj.guard_status.trim().toLowerCase() : "";
      const guards = [
        ...asStringArray(obj.guards),
        ...asStringArray(obj.auth_annotations),
        ...asStringArray(obj.authz_annotations),
      ];
      if (guards.length > 0) {
        for (const guard of guards) {
          addProtection({
            name: guard,
            category: guardStatus || "explicit_authz",
            scope,
            file_path: filePath,
            line,
          });
        }
      } else if (PROTECTED_GUARD_STATUSES.has(guardStatus) && scope) {
        addProtection({
          name: guardStatus,
          category: guardStatus,
          scope,
          file_path: filePath,
          line,
        });
      }
    }
  }

  return { present, protections };
}

export function computeAttackSurfaceDrift(
  baseline: Pick<DriftBaselineCandidate, "repo_stats" | "attack_surface_summary"> | null | undefined,
  current: Pick<AgentTask, "repo_stats" | "attack_surface_summary">,
): AttackSurfaceDriftResult {
  if (!baseline) {
    return {
      hasRouteData: false,
      hasDefenseData: false,
      newExposedRoutes: [],
      removedAuthProtections: [],
    };
  }

  const baseRoutes = extractExposedRoutes(baseline.repo_stats, baseline.attack_surface_summary);
  const currRoutes = extractExposedRoutes(current.repo_stats, current.attack_surface_summary);
  const hasRouteData = baseRoutes.present && currRoutes.present;

  const newExposedRoutes: ExposedRouteRecord[] = [];
  if (hasRouteData) {
    for (const [key, route] of currRoutes.routes) {
      if (!baseRoutes.routes.has(key)) {
        newExposedRoutes.push(route);
      }
    }
    newExposedRoutes.sort((a, b) => a.key.localeCompare(b.key));
  }

  const baseDef = extractAuthProtections(baseline.repo_stats, baseline.attack_surface_summary);
  const currDef = extractAuthProtections(current.repo_stats, current.attack_surface_summary);
  const hasDefenseData = (baseDef.present && currDef.present) || hasRouteData;

  const removedMap = new Map<string, AuthProtectionRecord>();
  if (baseDef.present && currDef.present) {
    for (const [key, prot] of baseDef.protections) {
      if (!currDef.protections.has(key)) {
        removedMap.set(key, prot);
      }
    }
  }

  // Also detect routes whose guard_status downgraded from protected -> unprotected
  if (hasRouteData) {
    for (const [key, baseRoute] of baseRoutes.routes) {
      const currRoute = currRoutes.routes.get(key);
      if (!currRoute) continue;
      const wasProtected =
        PROTECTED_GUARD_STATUSES.has(baseRoute.guard_status) || baseRoute.guards.length > 0;
      const nowUnprotected =
        (currRoute.guard_status !== "" && UNPROTECTED_GUARD_STATUSES.has(currRoute.guard_status)) ||
        (baseRoute.guards.length > 0 &&
          currRoute.guards.length === 0 &&
          !PROTECTED_GUARD_STATUSES.has(currRoute.guard_status));
      if (wasProtected && nowUnprotected) {
        const name = baseRoute.guards.join(", ") || baseRoute.guard_status || "auth_guard";
        const filePath = currRoute.file_path || baseRoute.file_path;
        const dedupeKey = `${name.toLowerCase()}::${key.toLowerCase()}::${filePath.toLowerCase()}`;
        if (!removedMap.has(dedupeKey)) {
          removedMap.set(dedupeKey, {
            key: dedupeKey,
            name,
            category: "guard_removed",
            scope: key,
            file_path: filePath,
            line: currRoute.line ?? baseRoute.line,
          });
        }
      }
    }
  }

  const removedAuthProtections = Array.from(removedMap.values()).sort(
    (a, b) => a.scope.localeCompare(b.scope) || a.name.localeCompare(b.name),
  );

  return {
    hasRouteData,
    hasDefenseData,
    newExposedRoutes,
    removedAuthProtections,
  };
}
