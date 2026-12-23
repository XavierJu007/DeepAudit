import { useState } from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import enSystem from "@/i18n/locales/en/system";
import zhSystem from "@/i18n/locales/zh/system";
import { api } from "@/shared/api/database";
import {
  DEFAULT_MASKING_CONFIG,
  type MaskingConfig,
  type MaskingEnforcement,
  type MaskingPreviewResponse,
} from "@/shared/api/llmConfig";
import { LLMMaskingPanel } from "../LLMMaskingPanel";

const DEFAULT_ENFORCEMENT: MaskingEnforcement = {
  mode: "default",
  locked: false,
  forcePii: false,
  allowLocalBypass: false,
  allowCustomRegex: false,
};

function makeConfig(overrides: Partial<MaskingConfig> = {}): MaskingConfig {
  return {
    ...DEFAULT_MASKING_CONFIG,
    ...overrides,
    categories: {
      ...DEFAULT_MASKING_CONFIG.categories,
      ...(overrides.categories ?? {}),
    },
    words: [...(overrides.words ?? DEFAULT_MASKING_CONFIG.words)],
    allow: [...(overrides.allow ?? DEFAULT_MASKING_CONFIG.allow)],
    extraPatterns: (overrides.extraPatterns ?? DEFAULT_MASKING_CONFIG.extraPatterns).map(item => ({
      ...item,
    })),
  };
}

function makePreviewResponse(
  overrides: Partial<MaskingPreviewResponse> = {},
): MaskingPreviewResponse {
  return {
    masked: "OPENAI_API_KEY={{CREDENTIAL_1}}\ncontact: {{EMAIL_1}}",
    count: 2,
    hits: [
      {
        kind: "credentials",
        by: "rule:openai_key",
        placeholder: "{{CREDENTIAL_1}}",
        head: "sk-proj",
        length: 34,
      },
      {
        kind: "email",
        by: "rule:email",
        placeholder: "{{EMAIL_1}}",
        head: "ali***",
        length: 23,
      },
    ],
    roundtripOk: true,
    elapsedMs: 12,
    enforcement: DEFAULT_ENFORCEMENT,
    ...overrides,
  };
}

function extractPlaceholders(template: string): string[] {
  const matches = template.match(/\{\{[^}]+\}\}/g) ?? [];
  return [...new Set(matches)].sort();
}

function renderControlled(
  initial: MaskingConfig,
  enforcement?: MaskingEnforcement,
  onChangeSpy?: (next: MaskingConfig) => void,
  disabled = false,
) {
  function Harness() {
    const [config, setConfig] = useState(initial);
    return (
      <LLMMaskingPanel
        value={config}
        enforcement={enforcement}
        disabled={disabled}
        onChange={next => {
          onChangeSpy?.(next);
          setConfig(next);
        }}
      />
    );
  }
  return render(<Harness />);
}

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
  localStorage.clear();
  vi.spyOn(api, "previewMasking").mockResolvedValue(makePreviewResponse());
});

afterEach(() => {
  localStorage.clear();
  vi.restoreAllMocks();
});

describe("LLMMaskingPanel", () => {
  it("renders status badges, categories, options, word/allowlist inputs, and live previewer", () => {
    const { rerender } = render(
      <LLMMaskingPanel value={makeConfig({ enabled: true })} onChange={vi.fn()} />,
    );

    expect(screen.getByText("LLM data masking")).toBeInTheDocument();
    expect(screen.getByText("Enabled")).toBeInTheDocument();

    for (const label of [
      "Credentials & API keys",
      "Private keys",
      "Authorization headers",
      "Webhook URLs",
      "Email addresses",
      "Phone numbers",
      "ID card numbers",
      "Bank card numbers",
      "Private IP addresses",
    ]) {
      expect(screen.getByRole("checkbox", { name: label })).toBeInTheDocument();
    }

    expect(screen.getByRole("switch", { name: "Format-preserving stand-ins" })).toBeInTheDocument();
    expect(
      screen.getByRole("switch", { name: "Skip masking for trusted local endpoints" }),
    ).toBeInTheDocument();
    expect(screen.getByLabelText("Custom sensitive words")).toBeInTheDocument();
    expect(screen.getByLabelText("Allowlist")).toBeInTheDocument();
    expect(screen.getByText("Live dry-run preview")).toBeInTheDocument();
    expect(screen.getByLabelText("Sample input")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Preview masking" })).toBeEnabled();

    rerender(<LLMMaskingPanel value={makeConfig({ enabled: false })} onChange={vi.fn()} />);
    expect(screen.getByText("Disabled")).toBeInTheDocument();

    rerender(
      <LLMMaskingPanel
        value={makeConfig({ enabled: false })}
        enforcement={{ ...DEFAULT_ENFORCEMENT, mode: "force", locked: true }}
        onChange={vi.fn()}
      />,
    );
    expect(screen.getByText("Server enforced")).toBeInTheDocument();
  });

  it("emits immutable config updates when toggling switches and category checkboxes", async () => {
    const user = userEvent.setup();
    const initial = makeConfig({
      enabled: true,
      secrets: true,
      personal: true,
      shape: false,
      wordsAnyCase: false,
      wordsWhole: false,
      skipTrustedLocal: false,
    });
    const originalSnapshot = JSON.stringify(initial);
    const changes: MaskingConfig[] = [];
    renderControlled(
      initial,
      { ...DEFAULT_ENFORCEMENT, allowLocalBypass: true },
      next => changes.push(next),
    );

    await user.click(screen.getByRole("checkbox", { name: "Credentials & API keys" }));
    expect(changes[changes.length - 1].categories.credentials).toBe(false);

    await user.click(screen.getByRole("checkbox", { name: "Private IP addresses" }));
    expect(changes[changes.length - 1].categories.privateIp).toBe(true);

    await user.click(screen.getByRole("switch", { name: "Format-preserving stand-ins" }));
    expect(changes[changes.length - 1].shape).toBe(true);

    await user.click(
      screen.getByRole("switch", { name: "Skip masking for trusted local endpoints" }),
    );
    expect(changes[changes.length - 1].skipTrustedLocal).toBe(true);

    await user.click(screen.getByRole("checkbox", { name: "Case-insensitive" }));
    expect(changes[changes.length - 1].wordsAnyCase).toBe(true);

    await user.click(screen.getByRole("checkbox", { name: "Whole word only" }));
    expect(changes[changes.length - 1].wordsWhole).toBe(true);

    await user.click(screen.getByRole("switch", { name: "Mask secrets & credentials" }));
    expect(changes[changes.length - 1].secrets).toBe(false);
    expect(screen.getByRole("checkbox", { name: "Private keys" })).toBeDisabled();

    await user.click(screen.getByRole("switch", { name: "Mask personal information (PII)" }));
    expect(changes[changes.length - 1].personal).toBe(false);
    expect(screen.getByRole("checkbox", { name: "Email addresses" })).toBeDisabled();

    await user.click(screen.getByRole("switch", { name: "Enable data masking" }));
    expect(changes[changes.length - 1].enabled).toBe(false);

    expect(changes.length).toBe(9);
    expect(JSON.stringify(initial)).toBe(originalSnapshot);
    expect(changes[0]).not.toBe(initial);
    expect(changes[0].categories).not.toBe(initial.categories);
    expect(changes[1]).not.toBe(changes[0]);
    expect(changes[1].categories).not.toBe(changes[0].categories);
  });

  it("enforces server force, forcePii, allowLocalBypass=false, and disabled policies", () => {
    const baseConfig = makeConfig({
      enabled: false,
      secrets: false,
      personal: false,
      skipTrustedLocal: true,
      categories: {
        ...DEFAULT_MASKING_CONFIG.categories,
        credentials: false,
        privateKeys: false,
        authorization: false,
        webhooks: false,
      },
    });

    const { rerender } = render(
      <LLMMaskingPanel
        value={baseConfig}
        enforcement={{
          mode: "force",
          locked: true,
          forcePii: true,
          allowLocalBypass: true,
          allowCustomRegex: false,
        }}
        onChange={vi.fn()}
      />,
    );

    expect(screen.getByText("Server enforced")).toBeInTheDocument();
    const notes = screen.getAllByRole("note");
    expect(notes[0]).toHaveTextContent(
      "Server policy enforces data masking. Secret protection cannot be disabled.",
    );
    expect(notes[0]).toHaveTextContent("Personal data masking is also required by server policy.");
    expect(notes[1]).toHaveTextContent(
      "Server enforcement still masks built-in secret patterns even if listed in the allowlist.",
    );

    const masterSwitch = screen.getByRole("switch", { name: "Enable data masking" });
    const secretsSwitch = screen.getByRole("switch", { name: "Mask secrets & credentials" });
    const personalSwitch = screen.getByRole("switch", { name: "Mask personal information (PII)" });
    const skipLocalSwitch = screen.getByRole("switch", {
      name: "Skip masking for trusted local endpoints",
    });

    expect(masterSwitch).toBeChecked();
    expect(masterSwitch).toBeDisabled();
    expect(secretsSwitch).toBeChecked();
    expect(secretsSwitch).toBeDisabled();
    expect(personalSwitch).toBeChecked();
    expect(personalSwitch).toBeDisabled();
    expect(skipLocalSwitch).not.toBeChecked();
    expect(skipLocalSwitch).toBeDisabled();
    expect(screen.getByText("Disabled by server policy.")).toBeInTheDocument();

    for (const label of [
      "Credentials & API keys",
      "Private keys",
      "Authorization headers",
      "Webhook URLs",
    ]) {
      const checkbox = screen.getByRole("checkbox", { name: label });
      expect(checkbox).toBeChecked();
      expect(checkbox).toBeDisabled();
    }

    // forcePii locks the 4 forced PII categories checked & disabled, leaving private IP editable.
    for (const label of [
      "Email addresses",
      "Phone numbers",
      "ID card numbers",
      "Bank card numbers",
    ]) {
      const checkbox = screen.getByRole("checkbox", { name: label });
      expect(checkbox).toBeChecked();
      expect(checkbox).toBeDisabled();
    }
    expect(screen.getByRole("checkbox", { name: "Private IP addresses" })).toBeEnabled();

    // mode="default" with forcePii=true and allowLocalBypass=false keeps master/secrets editable.
    rerender(
      <LLMMaskingPanel
        value={makeConfig({ enabled: true, personal: false, skipTrustedLocal: true })}
        enforcement={{
          mode: "default",
          locked: false,
          forcePii: true,
          allowLocalBypass: false,
          allowCustomRegex: false,
        }}
        onChange={vi.fn()}
      />,
    );

    expect(screen.getByText("Enabled")).toBeInTheDocument();
    expect(screen.queryByRole("note")).toBeNull();
    expect(screen.getByRole("switch", { name: "Enable data masking" })).toBeEnabled();
    expect(screen.getByRole("switch", { name: "Mask secrets & credentials" })).toBeEnabled();
    expect(screen.getByRole("switch", { name: "Mask personal information (PII)" })).toBeChecked();
    expect(screen.getByRole("switch", { name: "Mask personal information (PII)" })).toBeDisabled();
    expect(
      screen.getByRole("switch", { name: "Skip masking for trusted local endpoints" }),
    ).toBeDisabled();
    expect(
      screen.getByRole("switch", { name: "Skip masking for trusted local endpoints" }),
    ).not.toBeChecked();

    // mode="disabled" locks all policy controls and shows the disabled policy banner.
    rerender(
      <LLMMaskingPanel
        value={makeConfig({ enabled: true, secrets: true, personal: true })}
        enforcement={{
          mode: "disabled",
          locked: true,
          forcePii: true,
          allowLocalBypass: true,
          allowCustomRegex: false,
        }}
        onChange={vi.fn()}
      />,
    );

    expect(screen.getByText("Disabled")).toBeInTheDocument();
    expect(screen.getByRole("note")).toHaveTextContent(
      "Data masking is disabled by server policy.",
    );
    expect(screen.getByRole("switch", { name: "Enable data masking" })).toBeDisabled();
    expect(screen.getByRole("switch", { name: "Mask secrets & credentials" })).toBeDisabled();
    expect(screen.getByRole("switch", { name: "Mask personal information (PII)" })).toBeDisabled();
    expect(screen.getByRole("switch", { name: "Format-preserving stand-ins" })).toBeDisabled();
    expect(
      screen.getByRole("switch", { name: "Skip masking for trusted local endpoints" }),
    ).toBeDisabled();
    expect(screen.getByRole("checkbox", { name: "Credentials & API keys" })).toBeDisabled();
    expect(screen.getByRole("checkbox", { name: "Email addresses" })).toBeDisabled();
    expect(screen.getByLabelText("Custom sensitive words")).toBeDisabled();
    expect(screen.getByLabelText("Allowlist")).toBeDisabled();
    expect(screen.getByRole("checkbox", { name: "Case-insensitive" })).toBeDisabled();
    expect(screen.getByRole("checkbox", { name: "Whole word only" })).toBeDisabled();
  });

  it("preserves smooth draft typing, parses comma/newline entries, and syncs external updates", () => {
    const onChange = vi.fn();
    const { rerender } = render(<LLMMaskingPanel value={makeConfig()} onChange={onChange} />);

    const wordsInput = screen.getByLabelText("Custom sensitive words");
    fireEvent.change(wordsInput, { target: { value: "codename-a, " } });
    expect(wordsInput).toHaveValue("codename-a, ");
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(onChange.mock.calls[0][0].words).toEqual(["codename-a"]);

    // Extra delimiter/whitespace without changing parsed tokens must not re-emit or strip draft.
    fireEvent.change(wordsInput, { target: { value: "codename-a,  \n" } });
    expect(wordsInput).toHaveValue("codename-a,  \n");
    expect(onChange).toHaveBeenCalledTimes(1);

    fireEvent.change(wordsInput, { target: { value: "codename-a,  tenant-b\n  secret-c  ," } });
    expect(wordsInput).toHaveValue("codename-a,  tenant-b\n  secret-c  ,");
    expect(onChange).toHaveBeenCalledTimes(2);
    expect(onChange.mock.calls[1][0].words).toEqual(["codename-a", "tenant-b", "secret-c"]);

    const allowInput = screen.getByLabelText("Allowlist");
    fireEvent.change(allowInput, { target: { value: "example-token-*, \n  public-demo-key  ," } });
    expect(allowInput).toHaveValue("example-token-*, \n  public-demo-key  ,");
    expect(onChange).toHaveBeenCalledTimes(3);
    expect(onChange.mock.calls[2][0].allow).toEqual(["example-token-*", "public-demo-key"]);

    rerender(
      <LLMMaskingPanel
        value={makeConfig({ words: ["synced-word"], allow: ["demo-*"] })}
        onChange={onChange}
      />,
    );
    expect(wordsInput).toHaveValue("synced-word");
    expect(allowInput).toHaveValue("demo-*");
  });

  it("calls previewMasking with enabled=true, displays hits/roundtrip/elapsedMs, and handles errors", async () => {
    const user = userEvent.setup();
    const config = makeConfig({ enabled: false, shape: true });
    render(<LLMMaskingPanel value={config} onChange={vi.fn()} />);

    const sampleInput = screen.getByLabelText("Sample input");
    const previewButton = screen.getByRole("button", { name: "Preview masking" });

    fireEvent.change(sampleInput, { target: { value: "   \n  " } });
    expect(previewButton).toBeDisabled();

    const sample = "token=sk-proj-TestFakeValue123456\nemail=alice@example.org";
    fireEvent.change(sampleInput, { target: { value: sample } });
    expect(previewButton).toBeEnabled();

    let resolveFirst: (res: MaskingPreviewResponse) => void = () => {};
    vi.mocked(api.previewMasking).mockImplementationOnce(
      () =>
        new Promise(resolve => {
          resolveFirst = resolve;
        }),
    );

    await user.click(previewButton);
    expect(screen.getByRole("button", { name: "Previewing…" })).toBeDisabled();
    expect(api.previewMasking).toHaveBeenCalledWith({
      text: sample,
      maskingConfig: { ...config, enabled: true },
    });

    resolveFirst(makePreviewResponse({ elapsedMs: 12, roundtripOk: true }));
    expect(await screen.findByText("Roundtrip OK")).toBeInTheDocument();
    expect(screen.getByText("2 matches")).toBeInTheDocument();
    expect(screen.getByText("12 ms")).toBeInTheDocument();
    expect(screen.getByText(/OPENAI_API_KEY=\{\{CREDENTIAL_1\}\}/)).toBeInTheDocument();

    const credBadge = screen.getByText("credentials · sk-proj · 34");
    expect(credBadge).toHaveAttribute("title", "rule:openai_key → {{CREDENTIAL_1}}");
    expect(screen.getByText("email · ali*** · 23")).toHaveAttribute(
      "title",
      "rule:email → {{EMAIL_1}}",
    );

    vi.mocked(api.previewMasking).mockResolvedValueOnce(
      makePreviewResponse({
        masked: "plain safe text",
        count: 0,
        hits: [],
        roundtripOk: false,
        elapsedMs: 4.26,
      }),
    );
    await user.click(screen.getByRole("button", { name: "Preview masking" }));
    expect(await screen.findByText("Roundtrip mismatch")).toBeInTheDocument();
    expect(screen.getByText("0 matches")).toBeInTheDocument();
    expect(screen.getByText("4.3 ms")).toBeInTheDocument();
    expect(screen.getByText("No sensitive items matched.")).toBeInTheDocument();
    expect(screen.getByText("plain safe text")).toBeInTheDocument();

    vi.mocked(api.previewMasking).mockRejectedValueOnce(new Error("Payload too large"));
    await user.click(screen.getByRole("button", { name: "Preview masking" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Preview failed: Payload too large",
    );
    expect(screen.queryByText("plain safe text")).toBeNull();

    vi.mocked(api.previewMasking).mockRejectedValueOnce("unexpected");
    await user.click(screen.getByRole("button", { name: "Preview masking" }));
    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent("Preview failed: Unknown error"),
    );
  });

  it("never writes preview sample text to localStorage", async () => {
    const user = userEvent.setup();
    const setItemSpy = vi.spyOn(Storage.prototype, "setItem");
    render(<LLMMaskingPanel value={makeConfig()} onChange={vi.fn()} />);

    const sentinelSample = "DO_NOT_PERSIST_SYNTHETIC_SECRET_987654321";
    fireEvent.change(screen.getByLabelText("Sample input"), { target: { value: sentinelSample } });
    await user.click(screen.getByRole("button", { name: "Preview masking" }));
    await screen.findByText("Roundtrip OK");

    expect(setItemSpy).not.toHaveBeenCalled();
    expect(localStorage.length).toBe(0);
    for (let i = 0; i < localStorage.length; i += 1) {
      const key = localStorage.key(i);
      const val = key ? localStorage.getItem(key) : null;
      expect(val ?? "").not.toContain(sentinelSample);
    }
  });

  it("keeps EN and ZH system locale key parity for dataMasking and all masking* keys", () => {
    const enRecord = enSystem as Record<string, string>;
    const zhRecord = zhSystem as Record<string, string>;
    const isMaskingKey = (key: string) => key === "dataMasking" || key.startsWith("masking");

    const enKeys = Object.keys(enRecord).filter(isMaskingKey).sort();
    const zhKeys = Object.keys(zhRecord).filter(isMaskingKey).sort();

    expect(enKeys.length).toBeGreaterThan(0);
    expect(enKeys).toEqual(zhKeys);

    for (const key of enKeys) {
      expect(enRecord[key].trim().length).toBeGreaterThan(0);
      expect(zhRecord[key].trim().length).toBeGreaterThan(0);
      expect(extractPlaceholders(enRecord[key])).toEqual(extractPlaceholders(zhRecord[key]));
    }
  });
});
