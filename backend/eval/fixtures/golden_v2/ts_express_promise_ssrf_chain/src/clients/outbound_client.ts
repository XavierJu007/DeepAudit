export interface PreviewResult {
  status: number;
  contentType: string;
  bytes: number;
}

export async function dispatchPreviewFetch(targetUrl: string): Promise<PreviewResult> {
  const response = await fetch(targetUrl);
  const body = await response.text();
  return {
    status: response.status,
    contentType: response.headers.get("content-type") ?? "application/octet-stream",
    bytes: body.length,
  };
}
