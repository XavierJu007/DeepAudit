import { dispatchPreviewFetch, type PreviewResult } from "../clients/outbound_client";

export function normalizePreviewTarget(rawUrl: string): Promise<PreviewResult> {
  const trimmed = rawUrl.trim();
  const normalized = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
  return Promise.resolve(normalized).then(dispatchPreviewFetch);
}
