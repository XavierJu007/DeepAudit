import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import { SFX_STORAGE_KEY } from "@/shared/audio/themeSfx";
import { CommandPalette, OPEN_COMMAND_PALETTE_EVENT } from "../CommandPalette";

const authState = { isAdmin: true };
const themeState = {
  theme: "nixie",
  setTheme: vi.fn((next: string) => {
    themeState.theme = next;
  }),
};

vi.mock("@/shared/context/AuthContext", () => ({
  useAuth: () => authState,
}));

vi.mock("next-themes", () => ({
  useTheme: () => themeState,
}));

function LocationDisplay() {
  const location = useLocation();
  return <div data-testid="current-path">{location.pathname}</div>;
}

function renderPalette(initialPath = "/dashboard") {
  return render(
    <MemoryRouter
      initialEntries={[initialPath]}
      future={{ v7_startTransition: true, v7_relativeSplatPath: true }}
    >
      <LocationDisplay />
      <CommandPalette />
    </MemoryRouter>
  );
}

beforeEach(async () => {
  authState.isAdmin = true;
  themeState.theme = "nixie";
  themeState.setTheme.mockClear();
  localStorage.removeItem(SFX_STORAGE_KEY);
  await act(() => i18n.changeLanguage("en"));
});

afterEach(async () => {
  await act(() => i18n.changeLanguage("zh"));
});

describe("CommandPalette", () => {
  it("opens on Ctrl+K and Meta+K and closes on Escape", () => {
    renderPalette();
    expect(screen.queryByRole("dialog")).toBeNull();

    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const dialog = screen.getByRole("dialog");
    expect(dialog).toHaveAttribute("aria-modal", "true");
    const input = screen.getByRole("combobox");
    expect(input).toHaveFocus();

    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();

    fireEvent.keyDown(window, { key: "k", metaKey: true });
    expect(screen.getByRole("dialog")).toBeVisible();

    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("opens via custom event and resets query on close", () => {
    renderPalette();
    act(() => {
      window.dispatchEvent(new CustomEvent(OPEN_COMMAND_PALETTE_EVENT));
    });
    const input = screen.getByRole("combobox");
    fireEvent.change(input, { target: { value: "projects" } });
    expect(input).toHaveValue("projects");

    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog")).toBeNull();

    act(() => {
      window.dispatchEvent(new CustomEvent(OPEN_COMMAND_PALETTE_EVENT));
    });
    expect(screen.getByRole("combobox")).toHaveValue("");
  });

  it("filters commands and navigates with ArrowDown + Enter", () => {
    renderPalette("/dashboard");
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });

    const input = screen.getByRole("combobox");
    fireEvent.change(input, { target: { value: "instant analysis" } });

    const listbox = screen.getByRole("listbox");
    const options = within(listbox).getAllByRole("option");
    expect(options.length).toBe(2);
    expect(options[0]).toHaveAttribute("aria-selected", "true");

    fireEvent.keyDown(input, { key: "ArrowDown" });
    expect(options[1]).toHaveAttribute("aria-selected", "true");
    expect(options[1]).toHaveTextContent(/Start Instant Analysis/i);

    fireEvent.keyDown(input, { key: "Enter" });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByTestId("current-path")).toHaveTextContent(
      "/instant-analysis"
    );
  });

  it("switches theme and toggles language and sound effects", async () => {
    renderPalette();
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });

    const input = screen.getByRole("combobox");
    fireEvent.change(input, { target: { value: "obsidian" } });
    fireEvent.keyDown(input, { key: "Enter" });
    expect(themeState.setTheme).toHaveBeenCalledWith("tactical");

    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const langInput = screen.getByRole("combobox");
    fireEvent.change(langInput, { target: { value: "switch to chinese" } });
    await act(async () => {
      fireEvent.keyDown(langInput, { key: "Enter" });
    });
    expect(i18n.resolvedLanguage).toBe("zh");

    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const sfxInput = screen.getByRole("combobox");
    fireEvent.change(sfxInput, { target: { value: "sfx" } });
    fireEvent.keyDown(sfxInput, { key: "Enter" });
    expect(localStorage.getItem(SFX_STORAGE_KEY)).toBe("off");
  });

  it("shows /admin to admins and hides it from non-admins", () => {
    authState.isAdmin = true;
    const { unmount } = renderPalette();
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(
      within(screen.getByRole("listbox")).getByRole("option", {
        name: /User Management/i,
      })
    ).toBeVisible();
    unmount();

    authState.isAdmin = false;
    renderPalette();
    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    expect(
      within(screen.getByRole("listbox")).queryByRole("option", {
        name: /User Management/i,
      })
    ).toBeNull();
  });
});
