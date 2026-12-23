import { useEffect, useState } from "react";
import { apiClient } from "@/shared/api/serverClient";

export interface BrandingConfig {
  appName: string;
  license: string;
  sourceRepoUrl: string;
  upstreamRepoUrl: string;
  publicRegistrationEnabled: boolean;
}

export const GNU_AGPL_V3_URL = "https://www.gnu.org/licenses/agpl-3.0.html";

export const DEFAULT_BRANDING: BrandingConfig = {
  appName: "ShadowLens",
  license: "AGPL-3.0",
  sourceRepoUrl: "https://github.com/XavierJu007/DeepAudit",
  upstreamRepoUrl: "https://github.com/lintsinghua/DeepAudit",
  publicRegistrationEnabled: false,
};

function sanitizeHttpUrl(value: unknown): string {
  if (typeof value !== "string") return "";
  const trimmed = value.trim();
  if (!trimmed) return "";
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
  } catch {
    // Reject malformed URLs
  }
  return "";
}

function parseBrandingPayload(raw: unknown): BrandingConfig {
  if (!raw || typeof raw !== "object") {
    return DEFAULT_BRANDING;
  }
  const data = raw as Record<string, unknown>;

  const appName =
    typeof data.appName === "string" && data.appName.trim().length > 0
      ? data.appName.trim()
      : DEFAULT_BRANDING.appName;

  const license =
    typeof data.license === "string" && data.license.trim().length > 0
      ? data.license.trim()
      : DEFAULT_BRANDING.license;

  // NEVER fallback sourceRepoUrl to upstreamRepoUrl (AGPL-3.0 compliance).
  const sourceRepoUrl =
    "sourceRepoUrl" in data
      ? sanitizeHttpUrl(data.sourceRepoUrl)
      : DEFAULT_BRANDING.sourceRepoUrl;

  const upstreamRepoUrl =
    "upstreamRepoUrl" in data
      ? sanitizeHttpUrl(data.upstreamRepoUrl)
      : DEFAULT_BRANDING.upstreamRepoUrl;

  const publicRegistrationEnabled = data.publicRegistrationEnabled !== false;

  return {
    appName,
    license,
    sourceRepoUrl,
    upstreamRepoUrl,
    publicRegistrationEnabled,
  };
}

let cachedBranding: BrandingConfig | null = null;
let inFlightRequest: Promise<BrandingConfig> | null = null;

function fetchBrandingDefaults(): Promise<BrandingConfig> {
  if (cachedBranding) {
    return Promise.resolve(cachedBranding);
  }
  if (!inFlightRequest) {
    inFlightRequest = apiClient
      .get("/config/defaults")
      .then(({ data }) => {
        const parsed = parseBrandingPayload(data);
        cachedBranding = parsed;
        return parsed;
      })
      .catch(() => {
        // Clear in-flight reference so subsequent callers can retry after transient failures.
        inFlightRequest = null;
        return DEFAULT_BRANDING;
      });
  }
  return inFlightRequest;
}

export function useBranding(): BrandingConfig {
  const [branding, setBranding] = useState<BrandingConfig>(
    () => cachedBranding ?? DEFAULT_BRANDING
  );

  useEffect(() => {
    if (cachedBranding) {
      setBranding(cachedBranding);
      return;
    }
    let cancelled = false;
    void fetchBrandingDefaults().then((resolved) => {
      if (!cancelled) {
        setBranding(resolved);
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  return branding;
}
