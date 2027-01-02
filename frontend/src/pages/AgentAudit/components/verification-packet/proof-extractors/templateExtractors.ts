import {
  isStaticVerificationTemplate,
  type VerificationFindingLike,
} from "./verificationStatus";

const HTTP_REQUEST_LINE_RE = /^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+\S+\s+HTTP\/1\.[01]\b/i;

function extractCurlFromText(text: string): string | null {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trimStart();
    if (!/^curl\b/i.test(trimmed)) continue;
    const collected = [trimmed];
    while (i + 1 < lines.length && lines[i].trimEnd().endsWith("\\")) {
      i += 1;
      collected.push(lines[i]);
    }
    return collected.join("\n").trim();
  }
  return null;
}

function extractHttpRawFromText(text: string): string | null {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    if (!HTTP_REQUEST_LINE_RE.test(lines[i].trim())) continue;
    const collected: string[] = [lines[i].trimEnd()];
    let sawBlank = false;
    for (let j = i + 1; j < lines.length; j += 1) {
      const line = lines[j];
      const trimmed = line.trim();
      if (trimmed.startsWith("```") || /^curl\b/i.test(trimmed) || /^#\s/.test(trimmed)) break;
      if (trimmed === "") {
        if (sawBlank) break;
        sawBlank = true;
        collected.push("");
        continue;
      }
      if (!sawBlank && !/^[A-Za-z0-9-]+:\s*/.test(line)) break;
      collected.push(line);
    }
    return collected.join("\n").trim();
  }
  return null;
}

export interface ExtractedVerificationTemplates {
  curlCommand: string | null;
  httpRaw: string | null;
  rawScript: string | null;
  steps: string[];
  expectedObservation: string | null;
  sandboxOutput: string | null;
}

export function extractVerificationTemplates(
  finding: VerificationFindingLike,
): ExtractedVerificationTemplates {
  const artifact = finding.verification_artifact ?? null;
  const rawPoc = (finding.poc_code ?? finding.poc_script ?? "").trim();
  const curlCommand =
    artifact?.curl_command?.trim() || (rawPoc ? extractCurlFromText(rawPoc) : null);
  const httpRaw =
    artifact?.http_raw?.trim() || (rawPoc ? extractHttpRawFromText(rawPoc) : null);
  const rawScript = !curlCommand && !httpRaw && rawPoc ? rawPoc : null;
  const steps = (finding.poc_steps ?? [])
    .filter((step): step is string => typeof step === "string" && step.trim().length > 0)
    .map((step) => step.trim());
  const expectedObservation =
    artifact?.expected_observation?.trim() || finding.expected_observation?.trim() || null;
  const isStatic = isStaticVerificationTemplate(finding);
  const sandboxOutput = !isStatic && finding.poc_output?.trim() ? finding.poc_output.trim() : null;

  return {
    curlCommand,
    httpRaw,
    rawScript,
    steps,
    expectedObservation,
    sandboxOutput,
  };
}
