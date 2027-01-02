const ALLOWED_HOSTS = new Set([
  "api.partners.example.com",
  "reports.partners.example.org",
]);

export interface PartnerMetadata {
  hostname: string;
  status: number;
}

export async function fetchPartnerMetadata(rawUrl: string): Promise<PartnerMetadata> {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "https:") {
    throw new Error("HTTPS protocol required");
  }
  if (parsed.port && parsed.port !== "443") {
    throw new Error("Non-standard port blocked");
  }
  if (!ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error("Partner host not allowlisted");
  }
  const safeUrl = parsed.toString();
  const response = await fetch(safeUrl, { redirect: "manual" });
  return { hostname: parsed.hostname, status: response.status };
}
