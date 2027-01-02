import type {
  MaskingCategories,
  MaskingConfig,
  MaskingEnforcement,
} from "@/shared/api/llmConfig";

export const DEFAULT_PREVIEW_SAMPLE = [
  "OPENAI_API_KEY=sk-proj-DemoFakeKey1234567890abcdef",
  "contact: alice@acme-internal.org",
  "mobile: 13829475610",
  "note: Basic authentication is enabled for the internal health endpoint.",
].join("\n");

export const SECRET_CATEGORIES: ReadonlyArray<{ key: keyof MaskingCategories; labelKey: string }> = [
  { key: "credentials", labelKey: "system:maskingCatCredentials" },
  { key: "privateKeys", labelKey: "system:maskingCatPrivateKeys" },
  { key: "authorization", labelKey: "system:maskingCatAuthorization" },
  { key: "webhooks", labelKey: "system:maskingCatWebhooks" },
];

export const PII_CATEGORIES: ReadonlyArray<{ key: keyof MaskingCategories; labelKey: string }> = [
  { key: "email", labelKey: "system:maskingCatEmail" },
  { key: "phone", labelKey: "system:maskingCatPhone" },
  { key: "idCard", labelKey: "system:maskingCatIdCard" },
  { key: "bankCard", labelKey: "system:maskingCatBankCard" },
  { key: "privateIp", labelKey: "system:maskingCatPrivateIp" },
];

export function parseEntryList(draft: string): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const part of draft.split(/[\n,]+/)) {
    const trimmed = part.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    seen.add(trimmed);
    result.push(trimmed);
  }
  return result;
}

export function arraysEqual(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((item, idx) => item === b[idx]);
}

export function formatElapsedMs(ms: number): string {
  return Number.isInteger(ms) ? String(ms) : ms.toFixed(1);
}

export interface MaskingPolicyState {
  isForced: boolean;
  isServerDisabled: boolean;
  effectiveEnabled: boolean;
  effectiveSecrets: boolean;
  effectivePersonal: boolean;
  allowLocalBypass: boolean;
  controlsDisabled: boolean;
  masterDisabled: boolean;
  secretsDisabled: boolean;
  secretCategoriesDisabled: boolean;
  personalDisabled: boolean;
  piiCategoriesDisabled: boolean;
  skipLocalDisabled: boolean;
}

export function resolveMaskingPolicy(
  value: MaskingConfig,
  enforcement: MaskingEnforcement | undefined,
  disabled: boolean,
): MaskingPolicyState {
  const isForced = enforcement?.mode === "force";
  const isServerDisabled = enforcement?.mode === "disabled";
  const effectiveEnabled = isForced ? true : isServerDisabled ? false : value.enabled;
  const effectiveSecrets = isForced ? true : isServerDisabled ? false : value.secrets;
  const effectivePersonal = isServerDisabled
    ? false
    : enforcement?.forcePii
      ? true
      : value.personal;
  const allowLocalBypass = Boolean(enforcement?.allowLocalBypass) && !isForced;

  const controlsDisabled = disabled || isServerDisabled || !effectiveEnabled;
  const masterDisabled = disabled || Boolean(enforcement?.locked);
  const secretsDisabled = controlsDisabled || isForced;
  const secretCategoriesDisabled = secretsDisabled || !effectiveSecrets;
  const personalDisabled = controlsDisabled || Boolean(enforcement?.forcePii);
  const piiCategoriesDisabled = controlsDisabled || !effectivePersonal;
  const skipLocalDisabled = controlsDisabled || !allowLocalBypass;

  return {
    isForced,
    isServerDisabled,
    effectiveEnabled,
    effectiveSecrets,
    effectivePersonal,
    allowLocalBypass,
    controlsDisabled,
    masterDisabled,
    secretsDisabled,
    secretCategoriesDisabled,
    personalDisabled,
    piiCategoriesDisabled,
    skipLocalDisabled,
  };
}
