import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import enProjects from "@/i18n/locales/en/projects";
import zhProjects from "@/i18n/locales/zh/projects";
import * as routeMatrixApi from "@/shared/api/routeMatrix";
import type { RouteMatrixResponse } from "@/shared/api/routeMatrix";
import { RouteMatrixTab } from "../RouteMatrixTab";

function makeMatrix(overrides: Partial<RouteMatrixResponse> = {}): RouteMatrixResponse {
  return {
    project_id: "proj-42",
    source_type: "zip",
    files_scanned: 14,
    frameworks: ["fastapi", "express"],
    routes: [
      {
        method: "GET",
        path: "/api/users",
        file_path: "app/api/users.py",
        line: 22,
        handler: "list_users",
        framework: "fastapi",
        guard_status: "explicit_authz",
        guards: ["require_project_permission"],
        has_input_validation: true,
        risk_score: 10,
        anomaly: false,
        anomaly_reason: null,
        recommended_action: "No action needed.",
      },
      {
        method: "DELETE",
        path: "/api/users/{user_id}",
        file_path: "app/api/users.py",
        line: 58,
        handler: "delete_user",
        framework: "fastapi",
        guard_status: "missing_guard",
        guards: [],
        has_input_validation: false,
        risk_score: 92,
        anomaly: true,
        anomaly_reason: "Sibling route /api/users enforces authz while DELETE lacks any guard.",
        recommended_action: "Add require_project_permission guard to delete_user.",
      },
      {
        method: "GET",
        path: "/api/profile",
        file_path: "app/api/profile.py",
        line: 14,
        handler: "get_profile",
        framework: "fastapi",
        guard_status: "authenticated_only",
        guards: ["get_current_user"],
        has_input_validation: true,
        risk_score: 30,
        anomaly: false,
        anomaly_reason: null,
        recommended_action: "Confirm object-level ownership check.",
      },
      {
        method: "GET",
        path: "/health",
        file_path: "app/main.py",
        line: 9,
        handler: "healthz",
        framework: "fastapi",
        guard_status: "public_declared",
        guards: ["@public"],
        has_input_validation: false,
        risk_score: 0,
        anomaly: false,
        anomaly_reason: null,
        recommended_action: "None.",
      },
      {
        method: "POST",
        path: "/api/admin/sync",
        file_path: "web/routes/admin.ts",
        line: 33,
        handler: "triggerSync",
        framework: "express",
        guard_status: "router_inherited",
        guards: ["router.use(requireAuth)"],
        has_input_validation: true,
        risk_score: 25,
        anomaly: false,
        anomaly_reason: null,
        recommended_action: "Verify admin role check inside middleware.",
      },
      {
        method: "POST",
        path: "/api/dynamic",
        file_path: "web/routes/dynamic.ts",
        line: 71,
        handler: "dynamicDispatch",
        framework: "express",
        guard_status: "unknown",
        guards: [],
        has_input_validation: false,
        risk_score: 60,
        anomaly: false,
        anomaly_reason: null,
        recommended_action: "Review dynamic route registration manually.",
      },
    ],
    summary: {
      total_routes: 6,
      explicit_authz: 1,
      authenticated_only: 1,
      public_declared: 1,
      missing_guard: 1,
      router_inherited: 1,
      unknown: 1,
      anomalies: 1,
    },
    ...overrides,
  };
}

function LocationProbe() {
  const location = useLocation();
  return <div data-testid="navigated-location">{location.pathname + location.search}</div>;
}

function renderWithRouter(projectId = "proj-42") {
  return render(
    <MemoryRouter initialEntries={[`/projects/${projectId}`]}>
      <Routes>
        <Route path="/projects/:id" element={<RouteMatrixTab projectId={projectId} />} />
        <Route path="/agent-audit" element={<LocationProbe />} />
      </Routes>
    </MemoryRouter>,
  );
}

function extractPlaceholders(template: string): string[] {
  const matches = template.match(/\{\{[^}]+\}\}/g) ?? [];
  return [...new Set(matches)].sort();
}

beforeEach(async () => {
  await i18n.changeLanguage("en-US");
  vi.spyOn(routeMatrixApi, "getProjectRouteMatrix").mockResolvedValue(makeMatrix());
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("RouteMatrixTab", () => {
  it("shows loading state then renders summary metrics, routes, guards, and anomaly warning", async () => {
    let resolveMatrix: (data: RouteMatrixResponse) => void = () => {};
    vi.mocked(routeMatrixApi.getProjectRouteMatrix).mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveMatrix = resolve;
        }),
    );

    renderWithRouter();
    expect(screen.getByRole("status")).toBeInTheDocument();

    resolveMatrix(makeMatrix());
    expect(await screen.findByText("Route & authorization matrix")).toBeInTheDocument();
    expect(screen.getByText("14 files scanned")).toBeInTheDocument();
    expect(screen.getByText("fastapi · express")).toBeInTheDocument();

    // Summary counts: Total=6, Protected=3 (explicit_authz + authenticated_only + router_inherited), Missing=1, Anomalies=1
    const totalCard = screen.getByText("Total routes").parentElement!;
    expect(within(totalCard).getByText("6")).toBeInTheDocument();
    const protectedCard = screen.getByText("Protected").parentElement!;
    expect(within(protectedCard).getByText("3")).toBeInTheDocument();
    const missingCard = screen.getByText("Missing guard").parentElement!;
    expect(within(missingCard).getByText("1")).toBeInTheDocument();
    const anomalyCard = screen.getByText("Anomalies").parentElement!;
    expect(within(anomalyCard).getByText("1")).toBeInTheDocument();

    // Anomaly warning and recommended action
    expect(
      screen.getByText("Sibling route /api/users enforces authz while DELETE lacks any guard."),
    ).toBeInTheDocument();
    expect(
      screen.getByText("Add require_project_permission guard to delete_user."),
    ).toBeInTheDocument();

    // All 6 routes visible initially
    expect(screen.getByText("6 / 6 routes")).toBeInTheDocument();
    expect(screen.getByText("app/api/users.py:58")).toBeInTheDocument();
    expect(screen.getByText("require_project_permission")).toBeInTheDocument();
    expect(screen.getByText("router.use(requireAuth)")).toBeInTheDocument();
  });

  it("filters by guard status, anomalies-only toggle, and search query, then resets cleanly", async () => {
    const user = userEvent.setup();
    renderWithRouter();
    await screen.findByText("/api/users/{user_id}");

    // Filter by guard status
    const guardSelect = screen.getByRole("combobox", { name: "Filter by guard status" });
    await user.click(guardSelect);
    await user.click(await screen.findByRole("option", { name: "missing_guard" }));
    expect(screen.getByText("1 / 6 routes")).toBeInTheDocument();
    expect(screen.getByText("/api/users/{user_id}")).toBeInTheDocument();
    expect(screen.queryByText("/health")).toBeNull();

    // Reset via Reset button
    await user.click(screen.getByRole("button", { name: "Reset" }));
    expect(screen.getByText("6 / 6 routes")).toBeInTheDocument();

    // Toggle Anomalies only
    const anomaliesToggle = screen.getByRole("button", { name: "Anomalies only" });
    expect(anomaliesToggle).toHaveAttribute("aria-pressed", "false");
    await user.click(anomaliesToggle);
    expect(anomaliesToggle).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByText("1 / 6 routes")).toBeInTheDocument();
    expect(screen.getByText("delete_user")).toBeInTheDocument();
    expect(screen.queryByText("triggerSync")).toBeNull();

    // Toggle off and filter by search query matching handler/file
    await user.click(anomaliesToggle);
    const searchInput = screen.getByLabelText("Filter path, file, handler…");
    await user.type(searchInput, "dynamicDispatch");
    expect(screen.getByText("1 / 6 routes")).toBeInTheDocument();
    expect(screen.getByText("/api/dynamic")).toBeInTheDocument();
    expect(screen.queryByText("/api/users/{user_id}")).toBeNull();

    // Non-matching search shows empty-filter message and reset
    await user.clear(searchInput);
    await user.type(searchInput, "does-not-exist");
    expect(screen.getByText("No routes match the current filters.")).toBeInTheDocument();
    await user.click(screen.getAllByRole("button", { name: "Reset" })[0]);
    expect(screen.getByText("6 / 6 routes")).toBeInTheDocument();
  });

  it("navigates to /agent-audit with projectId and encoded targetFile when Audit route is clicked", async () => {
    const user = userEvent.setup();
    renderWithRouter("proj-42");

    const anomalyRow = (await screen.findByText("/api/users/{user_id}")).closest("tr");
    expect(anomalyRow).not.toBeNull();

    await user.click(within(anomalyRow!).getByRole("button", { name: "Audit route" }));

    expect(screen.getByTestId("navigated-location")).toHaveTextContent(
      "/agent-audit?projectId=proj-42&targetFile=app%2Fapi%2Fusers.py",
    );
  });

  it("renders error alert on failure and retries loading", async () => {
    const user = userEvent.setup();
    vi.mocked(routeMatrixApi.getProjectRouteMatrix)
      .mockRejectedValueOnce(new Error("Matrix endpoint failed"))
      .mockResolvedValueOnce(makeMatrix());

    renderWithRouter();
    expect(await screen.findByRole("alert")).toHaveTextContent("Matrix endpoint failed");

    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("/api/users/{user_id}")).toBeInTheDocument();
    expect(routeMatrixApi.getProjectRouteMatrix).toHaveBeenCalledTimes(2);
  });

  it("maintains EN/ZH key and placeholder parity for routeMatrix keys", () => {
    const enKeys = Object.keys(enProjects).filter((key) => key.startsWith("routeMatrix")).sort();
    const zhKeys = Object.keys(zhProjects).filter((key) => key.startsWith("routeMatrix")).sort();

    expect(enKeys.length).toBeGreaterThanOrEqual(20);
    expect(zhKeys).toEqual(enKeys);

    for (const key of enKeys) {
      const enValue = enProjects[key as keyof typeof enProjects];
      const zhValue = zhProjects[key as keyof typeof zhProjects];
      expect(extractPlaceholders(zhValue)).toEqual(extractPlaceholders(enValue));
    }
  });
});
