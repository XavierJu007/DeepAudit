import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import { AlertChannelsPanel } from "@/pages/project-detail/components/AlertChannelsPanel";
import type { AlertChannel } from "@/shared/api/automation";
import * as automationApi from "@/shared/api/automation";

function makeChannel(overrides: Partial<AlertChannel> = {}): AlertChannel {
  return {
    id: "ch-1",
    project_id: "p1",
    name: "Ops Slack",
    provider: "slack",
    url_masked: "https://hooks.slack.com/services/***",
    has_secret: true,
    secret_preview: "••••9f3a",
    enabled: true,
    events: ["audit_completed"],
    domains: ["all"],
    min_severity: "high",
    only_if_new_findings: false,
    created_at: "2026-06-01T00:00:00Z",
    updated_at: "2026-06-01T00:00:00Z",
    ...overrides,
  };
}

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("AlertChannelsPanel (decomposed)", () => {
  it("supports editing an existing channel, toggling clearSecret, and canceling edit", async () => {
    const user = userEvent.setup();
    vi.spyOn(automationApi, "getProjectAlertChannels").mockResolvedValue([makeChannel()]);
    const updateSpy = vi
      .spyOn(automationApi, "updateProjectAlertChannel")
      .mockResolvedValue(
        makeChannel({
          name: "Ops Slack Updated",
          has_secret: false,
          secret_preview: null,
          only_if_new_findings: true,
        }),
      );

    render(<AlertChannelsPanel projectId="p1" canManage />);

    const row = (await screen.findByText("Ops Slack")).closest("li")!;
    expect(row).toHaveAttribute("data-alert-channel-id", "ch-1");

    await user.click(screen.getByRole("button", { name: "Edit channel Ops Slack" }));

    expect(screen.getByText("Edit alert channel")).toBeInTheDocument();
    const nameInput = screen.getByLabelText("Channel name");
    expect(nameInput).toHaveValue("Ops Slack");

    const secretInput = screen.getByLabelText("Signing secret (optional)");
    const clearSecretCheckbox = screen.getByRole("checkbox", { name: "Clear stored secret" });
    await user.click(clearSecretCheckbox);
    expect(secretInput).toBeDisabled();

    await user.click(
      screen.getByRole("checkbox", { name: "Only alert when new findings are detected" }),
    );
    await user.clear(nameInput);
    await user.type(nameInput, "Ops Slack Updated");
    await user.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() => {
      expect(updateSpy).toHaveBeenCalledWith("p1", "ch-1", {
        name: "Ops Slack Updated",
        provider: "slack",
        clear_secret: true,
        events: ["audit_completed"],
        domains: ["all"],
        min_severity: "high",
        only_if_new_findings: true,
      });
    });

    expect(await screen.findByText("Ops Slack Updated")).toBeInTheDocument();
    expect(screen.getByText("Add alert channel")).toBeInTheDocument();
  });

  it("toggles enabled state, keeps at least one event/domain selected, and reports validation/test failures", async () => {
    const user = userEvent.setup();
    vi.spyOn(automationApi, "getProjectAlertChannels").mockResolvedValue([makeChannel()]);
    const toggleSpy = vi
      .spyOn(automationApi, "updateProjectAlertChannel")
      .mockResolvedValue(makeChannel({ enabled: false }));
    vi.spyOn(automationApi, "testProjectAlertChannel").mockResolvedValue({
      channel_id: "ch-1",
      provider: "slack",
      sent: false,
      status_code: 502,
      url_masked: "https://hooks.slack.com/services/***",
      error: "upstream timeout",
    });

    render(<AlertChannelsPanel projectId="p1" canManage />);
    await screen.findByText("Ops Slack");

    await user.click(screen.getByRole("button", { name: "Disable channel Ops Slack" }));
    await waitFor(() => {
      expect(toggleSpy).toHaveBeenCalledWith("p1", "ch-1", { enabled: false });
    });

    await user.click(screen.getByRole("button", { name: "Send test alert to Ops Slack" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Test delivery failed: upstream timeout");

    // Deselecting the only checked event keeps it checked
    const completedBox = screen.getByRole("checkbox", { name: "Audit completed" });
    expect(completedBox).toBeChecked();
    await user.click(completedBox);
    expect(completedBox).toBeChecked();

    // Non-HTTPS URL triggers validation alert
    await user.type(screen.getByLabelText("Channel name"), "Bad URL");
    await user.type(screen.getByLabelText("Webhook URL (HTTPS)"), "http://insecure.example.com");
    await user.click(screen.getByRole("button", { name: "Add channel" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Enter a channel name and an HTTPS webhook URL.",
    );
  });

  it("disables controls when canManage is false and resets state on projectId change", async () => {
    const getSpy = vi
      .spyOn(automationApi, "getProjectAlertChannels")
      .mockResolvedValueOnce([makeChannel()])
      .mockResolvedValueOnce([]);

    const { rerender } = render(<AlertChannelsPanel projectId="p1" canManage={false} />);
    await screen.findByText("Ops Slack");

    const section = screen.getByRole("region", { name: "Outbound Alert Channels" });
    expect(within(section).getByLabelText("Channel name")).toBeDisabled();
    expect(within(section).getByRole("button", { name: "Add channel" })).toBeDisabled();
    expect(within(section).getByRole("button", { name: "Edit channel Ops Slack" })).toBeDisabled();

    rerender(<AlertChannelsPanel projectId="p2" canManage />);
    await waitFor(() => {
      expect(getSpy).toHaveBeenCalledWith("p2", expect.any(AbortSignal));
    });
    expect(await screen.findByText("No alert channels configured yet.")).toBeInTheDocument();
  });
});
