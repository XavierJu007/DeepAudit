import { createRef } from "react";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import { apiClient } from "@/shared/api/serverClient";
import { LogCategory, logger } from "@/shared/utils/logger";
import Register from "@/pages/Register";
import { ErrorBoundary, withErrorBoundary } from "../ErrorBoundary";
import { AgentErrorBoundary } from "@/pages/AgentAudit/components/AgentErrorBoundary";

const toastSpies = vi.hoisted(() => ({
  success: vi.fn(),
  error: vi.fn(),
}));

const themeState = vi.hoisted(() => ({
  theme: "nixie",
  setTheme: vi.fn((next: string) => {
    themeState.theme = next;
  }),
}));

vi.mock("sonner", () => ({ toast: toastSpies }));
vi.mock("next-themes", () => ({ useTheme: () => themeState }));

const routerFuture = { v7_startTransition: true, v7_relativeSplatPath: true };
const originalLocation = window.location;

async function renderRegister() {
  const view = render(
    <MemoryRouter initialEntries={["/register"]} future={routerFuture}>
      <Routes>
        <Route path="/register" element={<Register />} />
        <Route path="/login" element={<div data-testid="login-page">Login Page</div>} />
      </Routes>
    </MemoryRouter>,
  );
  await act(async () => {
    await Promise.resolve();
  });
  return view;
}

function fillRequiredRegisterFields(
  overrides: { fullName?: string; username?: string; email?: string; password?: string } = {},
) {
  const fullNameInput = screen.getByLabelText("Name") as HTMLInputElement;
  const usernameInput = screen.getByLabelText("Username (optional)") as HTMLInputElement;
  const emailInput = screen.getByLabelText("Email address") as HTMLInputElement;
  const passwordInput = screen.getByLabelText("Password") as HTMLInputElement;

  fireEvent.change(fullNameInput, {
    target: { value: overrides.fullName ?? "Alice Analyst" },
  });
  if (overrides.username !== undefined) {
    fireEvent.change(usernameInput, { target: { value: overrides.username } });
  }
  fireEvent.change(emailInput, {
    target: { value: overrides.email ?? "alice@shadowlens.test" },
  });
  fireEvent.change(passwordInput, {
    target: { value: overrides.password ?? "StrongPass123!" },
  });

  return { fullNameInput, usernameInput, emailInput, passwordInput };
}

function Thrower({
  shouldThrow,
  error,
  label = "Recovered Content",
}: {
  shouldThrow: boolean;
  error?: Error;
  label?: string;
}) {
  if (shouldThrow) {
    throw error ?? new Error("Boom from child");
  }
  return <div data-testid="healthy-child">{label}</div>;
}

beforeEach(async () => {
  await act(() => i18n.changeLanguage("en"));
  toastSpies.success.mockClear();
  toastSpies.error.mockClear();
  themeState.theme = "nixie";
  themeState.setTheme.mockClear();
  logger.clearLogs();
});

afterEach(async () => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllEnvs();
  vi.stubGlobal("location", originalLocation);
  vi.restoreAllMocks();
  await act(() => i18n.changeLanguage("zh"));
});

describe("Register page", () => {
  it("renders inputs, theme variants, login navigation, legal notice dialog, and conditional source link", async () => {
    const user = userEvent.setup();
    vi.spyOn(apiClient, "get").mockRejectedValue(new Error("skip network"));

    themeState.theme = "tactical";
    const tacticalView = await renderRegister();
    expect(screen.getByRole("heading", { name: "Create workspace account" })).toBeInTheDocument();
    expect(screen.getByLabelText("Name")).toBeRequired();
    expect(screen.getByLabelText("Username (optional)")).not.toBeRequired();
    expect(screen.getByLabelText("Username (optional)")).toHaveAttribute(
      "pattern",
      "[A-Za-z0-9_.-]{3,32}",
    );
    expect(screen.getByLabelText("Email address")).toBeRequired();
    expect(screen.getByLabelText("Password")).toBeRequired();
    expect(screen.getByRole("link", { name: /Source/i })).toHaveAttribute(
      "href",
      "https://github.com/XavierJu007/DeepAudit",
    );

    // Open and close legal notice dialog
    await user.click(screen.getByRole("button", { name: "AGPL-3.0" }));
    const dialog = await screen.findByRole("dialog");
    expect(within(dialog).getByText("License & Source Code")).toBeInTheDocument();
    const closeButtons = within(dialog).getAllByRole("button", { name: "Close" });
    await user.click(closeButtons[closeButtons.length - 1]);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    tacticalView.unmount();

    // Daylight theme renders registration marks + editorial heading
    themeState.theme = "daylight";
    const daylightView = await renderRegister();
    expect(screen.getByRole("heading", { name: "Create account" })).toBeInTheDocument();
    // Clicking "Sign in" navigates to /login
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(screen.getByTestId("login-page")).toBeInTheDocument();
    daylightView.unmount();
  });

  it("rejects invalid usernames client-side and omits whitespace-only username from payload", async () => {
    vi.spyOn(apiClient, "get").mockRejectedValue(new Error("skip network"));
    const postSpy = vi.spyOn(apiClient, "post").mockResolvedValue({ data: { id: "u-1" } });

    const { container } = await renderRegister();
    const form = container.querySelector("form") as HTMLFormElement;

    // Invalid short username after trim -> toast.error and no API request
    const { usernameInput } = fillRequiredRegisterFields({ username: "  ab  " });
    fireEvent.submit(form);
    expect(toastSpies.error).toHaveBeenCalledWith(
      "Username must be 3–32 characters and use only letters, numbers, _, ., or -.",
    );
    expect(postSpy).not.toHaveBeenCalled();

    // Invalid characters in username
    toastSpies.error.mockClear();
    fireEvent.change(usernameInput, { target: { value: "bad name!" } });
    fireEvent.submit(form);
    expect(toastSpies.error).toHaveBeenCalledWith(
      "Username must be 3–32 characters and use only letters, numbers, _, ., or -.",
    );
    expect(postSpy).not.toHaveBeenCalled();

    // Whitespace-only username is omitted cleanly
    fireEvent.change(usernameInput, { target: { value: "   " } });
    await act(async () => {
      fireEvent.submit(form);
    });
    expect(postSpy).toHaveBeenCalledTimes(1);
    expect(postSpy).toHaveBeenCalledWith("/auth/register", {
      email: "alice@shadowlens.test",
      password: "StrongPass123!",
      full_name: "Alice Analyst",
    });
  });

  it("shows loading state while submitting, trims valid username, and navigates to /login on success", async () => {
    const user = userEvent.setup();
    vi.spyOn(apiClient, "get").mockRejectedValue(new Error("skip network"));

    let resolvePost!: (value: unknown) => void;
    const postSpy = vi.spyOn(apiClient, "post").mockImplementation(
      () =>
        new Promise((resolve) => {
          resolvePost = resolve;
        }),
    );

    await renderRegister();
    fillRequiredRegisterFields({ username: "  sec_lead-1.a  " });

    const submitBtn = screen.getByRole("button", { name: "Register" });
    await user.click(submitBtn);

    expect(postSpy).toHaveBeenCalledWith("/auth/register", {
      email: "alice@shadowlens.test",
      password: "StrongPass123!",
      full_name: "Alice Analyst",
      username: "sec_lead-1.a",
    });

    const pendingBtn = screen.getByRole("button", { name: /Registering/i });
    expect(pendingBtn).toBeDisabled();

    await act(async () => {
      resolvePost({ data: { id: "u-2" } });
    });

    await waitFor(() => expect(screen.getByTestId("login-page")).toBeInTheDocument());
    expect(toastSpies.success).toHaveBeenCalledWith("Account created. Sign in to continue.");
  });

  it("handles duplicate string, validation array, object detail, and network errors cleanly", async () => {
    vi.spyOn(apiClient, "get").mockRejectedValue(new Error("skip network"));
    const postSpy = vi.spyOn(apiClient, "post");

    const { container } = await renderRegister();
    const form = container.querySelector("form") as HTMLFormElement;
    fillRequiredRegisterFields({ username: "alice_sec" });

    // 1. Duplicate email / username string detail
    postSpy.mockRejectedValueOnce({
      response: { status: 409, data: { detail: "Email already registered" } },
    });
    await act(async () => {
      fireEvent.submit(form);
    });
    expect(toastSpies.error).toHaveBeenLastCalledWith("Email already registered");
    expect(screen.getByRole("button", { name: "Register" })).toBeEnabled();
    expect(screen.queryByTestId("login-page")).toBeNull();

    // 2. Validation array detail (msg, message, JSON fallback)
    postSpy.mockRejectedValueOnce({
      response: {
        status: 422,
        data: {
          detail: [
            { msg: "Invalid email" },
            { message: "Password too short" },
            { code: "BAD_FIELD" },
          ],
        },
      },
    });
    await act(async () => {
      fireEvent.submit(form);
    });
    expect(toastSpies.error).toHaveBeenLastCalledWith(
      'Invalid email; Password too short; {"code":"BAD_FIELD"}',
    );

    // 3. Empty array detail falls back to generic registrationFailed
    postSpy.mockRejectedValueOnce({ response: { status: 422, data: { detail: [] } } });
    await act(async () => {
      fireEvent.submit(form);
    });
    expect(toastSpies.error).toHaveBeenLastCalledWith("Registration failed");

    // 4. Object detail variants: .msg, .message, JSON.stringify
    postSpy.mockRejectedValueOnce({
      response: { status: 400, data: { detail: { msg: "Invite required" } } },
    });
    await act(async () => {
      fireEvent.submit(form);
    });
    expect(toastSpies.error).toHaveBeenLastCalledWith("Invite required");

    postSpy.mockRejectedValueOnce({
      response: { status: 400, data: { detail: { message: "Domain blocked" } } },
    });
    await act(async () => {
      fireEvent.submit(form);
    });
    expect(toastSpies.error).toHaveBeenLastCalledWith("Domain blocked");

    postSpy.mockRejectedValueOnce({
      response: { status: 400, data: { detail: { code: "USERNAME_TAKEN" } } },
    });
    await act(async () => {
      fireEvent.submit(form);
    });
    expect(toastSpies.error).toHaveBeenLastCalledWith('{"code":"USERNAME_TAKEN"}');

    // 5. Network failure with no response
    postSpy.mockRejectedValueOnce(new Error("Network Error"));
    await act(async () => {
      fireEvent.submit(form);
    });
    expect(toastSpies.error).toHaveBeenLastCalledWith("Registration failed");
    expect(screen.getByRole("button", { name: "Register" })).toBeEnabled();
  });

  it("omits source repository footer link when branding hides sourceRepoUrl", async () => {
    vi.spyOn(apiClient, "get").mockResolvedValue({
      data: {
        appName: "ShadowLens",
        license: "AGPL-3.0",
        sourceRepoUrl: "",
        upstreamRepoUrl: "",
        publicRegistrationEnabled: true,
      },
    });

    await renderRegister();
    await waitFor(() => expect(apiClient.get).toHaveBeenCalledWith("/config/defaults"));
    await waitFor(() => expect(screen.queryByRole("link", { name: /Source/i })).toBeNull());
  });
});

describe("ErrorBoundary and withErrorBoundary", () => {
  it("renders healthy children, supports custom fallback, and invokes onError + logger", () => {
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const logSpy = vi.spyOn(logger, "error");
    const onError = vi.fn();

    const { rerender } = render(
      <ErrorBoundary fallback={<div data-testid="custom-fallback">Custom Fallback</div>} onError={onError}>
        <Thrower shouldThrow={false} />
      </ErrorBoundary>,
    );
    expect(screen.getByTestId("healthy-child")).toBeInTheDocument();
    expect(onError).not.toHaveBeenCalled();

    const boom = new Error("Custom boom");
    rerender(
      <ErrorBoundary fallback={<div data-testid="custom-fallback">Custom Fallback</div>} onError={onError}>
        <Thrower shouldThrow={true} error={boom} />
      </ErrorBoundary>,
    );

    expect(screen.getByTestId("custom-fallback")).toHaveTextContent("Custom Fallback");
    expect(onError).toHaveBeenCalledWith(
      boom,
      expect.objectContaining({ componentStack: expect.any(String) }),
    );
    expect(logSpy).toHaveBeenCalledWith(
      LogCategory.CONSOLE_ERROR,
      "React component error: Custom boom",
      expect.objectContaining({
        error: "Error: Custom boom",
        componentStack: expect.any(String),
      }),
      boom.stack,
    );
    expect(consoleSpy).toHaveBeenCalled();
  });

  it("recovers on Retry reset, handles Go Home / Reload, and updates on i18n language change", async () => {
    const user = userEvent.setup();
    vi.spyOn(console, "error").mockImplementation(() => {});

    const reloadSpy = vi.fn();
    const locationMock = { href: "http://localhost/projects", reload: reloadSpy };
    vi.stubGlobal("location", locationMock);

    let shouldFail = true;
    function FlakyChild() {
      return <Thrower shouldThrow={shouldFail} error={new Error("Transient failure")} label="Back Online" />;
    }

    const { unmount } = render(
      <ErrorBoundary>
        <FlakyChild />
      </ErrorBoundary>,
    );

    expect(screen.getByRole("heading", { name: "Something went wrong" })).toBeInTheDocument();
    expect(screen.getByText("Transient failure")).toBeInTheDocument();
    expect(screen.getByText("The error has been logged.")).toBeInTheDocument();

    // Language switch updates fallback text via refreshLanguage
    await act(() => i18n.changeLanguage("zh"));
    expect(screen.getByRole("heading", { name: "出错了" })).toBeInTheDocument();
    await act(() => i18n.changeLanguage("en"));
    expect(screen.getByRole("heading", { name: "Something went wrong" })).toBeInTheDocument();

    // Go home & Reload actions
    await user.click(screen.getByRole("button", { name: /Go to home page/i }));
    expect(locationMock.href).toBe("/");

    await user.click(screen.getByRole("button", { name: /Reload page/i }));
    expect(reloadSpy).toHaveBeenCalledTimes(1);

    // Retry resets boundary and recovers when underlying fault is resolved
    shouldFail = false;
    await user.click(screen.getByRole("button", { name: /Retry/i }));
    expect(screen.getByTestId("healthy-child")).toHaveTextContent("Back Online");
    expect(screen.queryByRole("heading", { name: "Something went wrong" })).toBeNull();

    unmount();
    // Ensure listener was removed cleanly on unmount
    await act(() => i18n.changeLanguage("zh"));
  });

  it("shows stack traces in DEV mode, hides them in PROD mode, and scrubs secrets in logged entry", () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const secretError = new Error(
      "Fetch failed with Bearer secret-jwt-token at https://alice:hunter2@db.internal/v1?token=abc",
    );
    secretError.stack = "Error: secret-stack\n    at secretFrame (/app/src/SecretFile.tsx:42:9)";

    // DEV mode shows error stack & component stack details
    vi.stubEnv("DEV", true);
    const devView = render(
      <ErrorBoundary>
        <Thrower shouldThrow={true} error={secretError} />
      </ErrorBoundary>,
    );
    expect(screen.getByText("View error stack")).toBeInTheDocument();
    expect(screen.getByText("View component stack")).toBeInTheDocument();
    expect(screen.getByText(/secretFrame/)).toBeInTheDocument();

    // Logger entry must scrub credentials and URL query tokens across all captured entries
    const logs = logger.getLogs();
    const boundaryLogs = logs.filter((entry) => entry.message.startsWith("React component error:"));
    expect(boundaryLogs).toHaveLength(1);
    const serializedLogs = JSON.stringify(logs);
    expect(serializedLogs).not.toContain("secret-jwt-token");
    expect(serializedLogs).not.toContain("hunter2");
    expect(serializedLogs).not.toContain("token=abc");
    expect(JSON.stringify(boundaryLogs[0])).toContain("[REDACTED]");
    devView.unmount();

    // PROD mode omits error stack and component stack details completely
    vi.stubEnv("DEV", false);
    render(
      <ErrorBoundary>
        <Thrower shouldThrow={true} error={secretError} />
      </ErrorBoundary>,
    );
    expect(screen.getByRole("heading", { name: "Something went wrong" })).toBeInTheDocument();
    expect(screen.queryByText("View error stack")).toBeNull();
    expect(screen.queryByText("View component stack")).toBeNull();
    expect(screen.queryByText(/secretFrame/)).toBeNull();
  });

  it("withErrorBoundary wraps components and renders fallback on error", () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const Wrapped = withErrorBoundary(Thrower, <div data-testid="hoc-fallback">HOC Fallback</div>);

    const { rerender } = render(<Wrapped shouldThrow={false} label="HOC Healthy" />);
    expect(screen.getByTestId("healthy-child")).toHaveTextContent("HOC Healthy");

    rerender(<Wrapped shouldThrow={true} error={new Error("HOC crash")} />);
    expect(screen.getByTestId("hoc-fallback")).toHaveTextContent("HOC Fallback");
  });
});

describe("AgentErrorBoundary", () => {
  it("categorizes network, stream, render, and unknown errors with appropriate hints and metadata", () => {
    vi.spyOn(console, "error").mockImplementation(() => {});

    const cases = [
      {
        error: new TypeError("Failed to fetch agent state"),
        hint: "Check your network connection and try again",
        badgeClass: "border-severity-medium/30",
        taskId: "task-net-1",
      },
      {
        error: new Error("SSE stream closed unexpectedly"),
        hint: "The live connection was interrupted. Refresh to reconnect",
        badgeClass: "border-severity-critical/30",
        taskId: "task-sse-2",
      },
      {
        error: new Error("React component tree failed to render"),
        hint: "A display error occurred. Try refreshing the page",
        badgeClass: "border-severity-critical/30",
        taskId: undefined,
      },
      {
        error: new Error("Unhandled invariant violation"),
        hint: "An unexpected error occurred",
        badgeClass: "border-severity-critical/30",
        taskId: "task-unk-4",
      },
    ];

    for (const c of cases) {
      const { container, unmount } = render(
        <AgentErrorBoundary taskId={c.taskId}>
          <Thrower shouldThrow={true} error={c.error} />
        </AgentErrorBoundary>,
      );

      expect(screen.getByRole("heading", { name: "Agent Error" })).toBeInTheDocument();
      expect(screen.getByText(c.hint)).toBeInTheDocument();
      expect(screen.getByText(c.error.name)).toBeInTheDocument();
      expect(screen.getByText(c.error.message)).toBeInTheDocument();
      expect(container.querySelector(`.${c.badgeClass.replace("/", "\\/")}`)).not.toBeNull();

      if (c.taskId) {
        expect(screen.getByText(c.taskId)).toBeInTheDocument();
      } else {
        expect(screen.queryByText(/Task ID:/i)).toBeNull();
      }
      unmount();
    }
  });

  it("retries with exponential backoff, handles maxRetries exhaustion, and recovers via handleReset", async () => {
    vi.useFakeTimers();
    vi.spyOn(console, "error").mockImplementation(() => {});

    let shouldFail = true;
    const onRetry = vi.fn();
    const onReset = vi.fn();
    const boundaryRef = createRef<AgentErrorBoundary>();

    function FlakyAgentChild() {
      return (
        <Thrower
          shouldThrow={shouldFail}
          error={new Error("Network connection dropped")}
          label="Agent Stream Restored"
        />
      );
    }

    render(
      <AgentErrorBoundary
        ref={boundaryRef}
        taskId="task-retry-1"
        maxRetries={2}
        onRetry={onRetry}
        onReset={onReset}
      >
        <FlakyAgentChild />
      </AgentErrorBoundary>,
    );

    // Attempt 1 (delay = 1000ms) while still failing
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(screen.getByRole("button", { name: "Retrying..." })).toBeDisabled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(999);
    });
    expect(onRetry).not.toHaveBeenCalled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(1);
    });
    expect(onRetry).toHaveBeenCalledTimes(1);
    expect(screen.getByText("1/2")).toBeInTheDocument();

    // Attempt 2 (delay = 2000ms) exhausts maxRetries=2
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(screen.getByRole("button", { name: "Retrying..." })).toBeDisabled();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    expect(onRetry).toHaveBeenCalledTimes(2);
    expect(screen.getByText("2/2")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
    expect(
      screen.getByText("Maximum retry attempts reached. Please refresh the page or contact support."),
    ).toBeInTheDocument();

    // Direct handleRetry() call when exhausted is a no-op
    await act(async () => {
      await boundaryRef.current?.handleRetry();
    });
    expect(onRetry).toHaveBeenCalledTimes(2);

    // Calling handleReset() resets retryCount to 0 and recovers children when fault clears
    shouldFail = false;
    act(() => {
      boundaryRef.current?.handleReset();
    });
    expect(onReset).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("healthy-child")).toHaveTextContent("Agent Stream Restored");
  });

  it("recovers on Retry when underlying issue resolves and clears pending timer on unmount", async () => {
    vi.useFakeTimers();
    vi.spyOn(console, "error").mockImplementation(() => {});

    let shouldFail = true;
    const onRetry = vi.fn();

    function RecoverableChild() {
      return <Thrower shouldThrow={shouldFail} error={new Error("Temporary stream glitch")} label="Recovered" />;
    }

    const { rerender, unmount } = render(
      <AgentErrorBoundary onRetry={onRetry}>
        <RecoverableChild />
      </AgentErrorBoundary>,
    );

    shouldFail = false;
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1000);
    });
    expect(onRetry).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("healthy-child")).toHaveTextContent("Recovered");

    // Trigger another error and unmount mid-retry to verify timer cleanup
    shouldFail = true;
    rerender(
      <AgentErrorBoundary onRetry={onRetry}>
        <Thrower shouldThrow={true} error={new Error("Second glitch")} />
      </AgentErrorBoundary>,
    );
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(screen.getByRole("button", { name: "Retrying..." })).toBeDisabled();
    unmount();

    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it("supports Go Back, Refresh Page, and language change localization", async () => {
    const user = userEvent.setup();
    vi.spyOn(console, "error").mockImplementation(() => {});

    const backSpy = vi.spyOn(window.history, "back").mockImplementation(() => {});
    const reloadSpy = vi.fn();
    vi.stubGlobal("location", { ...originalLocation, reload: reloadSpy });

    render(
      <AgentErrorBoundary>
        <Thrower shouldThrow={true} error={new Error("Unknown agent failure")} />
      </AgentErrorBoundary>,
    );

    await user.click(screen.getByRole("button", { name: "Go Back" }));
    expect(backSpy).toHaveBeenCalledTimes(1);

    await user.click(screen.getByRole("button", { name: "Refresh Page" }));
    expect(reloadSpy).toHaveBeenCalledTimes(1);

    await act(() => i18n.changeLanguage("zh"));
    expect(screen.getByRole("heading", { name: "Agent 错误" })).toBeInTheDocument();
  });

  it("scrubs stack trace, component stack, and error report console output in PROD vs DEV", () => {
    const consoleSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const err = new Error("Agent crash");
    err.stack = "Error: Agent crash\n    at internalRunner (/app/src/AgentAudit/Runner.tsx:99:5)";

    // DEV mode: renders stack trace + component stack and logs structured Error Report
    vi.stubEnv("DEV", true);
    const devView = render(
      <AgentErrorBoundary taskId="task-dev-1">
        <Thrower shouldThrow={true} error={err} />
      </AgentErrorBoundary>,
    );
    expect(screen.getByText("Stack Trace")).toBeInTheDocument();
    expect(screen.getByText("Component Stack")).toBeInTheDocument();
    expect(screen.getByText(/internalRunner/)).toBeInTheDocument();
    expect(consoleSpy).toHaveBeenCalledWith(
      "[AgentErrorBoundary] Error Report:",
      expect.objectContaining({
        taskId: "task-dev-1",
        error: expect.objectContaining({
          name: "Error",
          message: "Agent crash",
          stack: expect.stringContaining("internalRunner"),
        }),
        componentStack: expect.any(String),
      }),
    );
    devView.unmount();
    consoleSpy.mockClear();

    // PROD mode: omits stack trace, component stack, and DEV Error Report log
    vi.stubEnv("DEV", false);
    render(
      <AgentErrorBoundary taskId="task-prod-1">
        <Thrower shouldThrow={true} error={err} />
      </AgentErrorBoundary>,
    );
    expect(screen.getByRole("heading", { name: "Agent Error" })).toBeInTheDocument();
    expect(screen.getByText("Agent crash")).toBeInTheDocument();
    expect(screen.queryByText("Stack Trace")).toBeNull();
    expect(screen.queryByText("Component Stack")).toBeNull();
    expect(screen.queryByText(/internalRunner/)).toBeNull();
    expect(consoleSpy).not.toHaveBeenCalledWith(
      "[AgentErrorBoundary] Error Report:",
      expect.anything(),
    );
  });
});
