import { normalizePreviewTarget } from "./target_normalizer";
import type { PreviewResult } from "../clients/outbound_client";

export function schedulePreviewFetch(rawUrl: string): Promise<PreviewResult> {
  return Promise.resolve(rawUrl).then(normalizePreviewTarget);
}
