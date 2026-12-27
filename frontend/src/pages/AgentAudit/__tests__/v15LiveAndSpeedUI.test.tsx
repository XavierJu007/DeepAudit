import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import zhAgent from "@/i18n/locales/zh/agent";
import enAgent from "@/i18n/locales/en/agent";
import {
  StageReportingView,
  StageVerificationView,
} from "../components/StageExecutionViews";
import { finding, task, treeNodes } from "./fixtures";

function extractPlaceholders(template: string): string[] {
  const matches = template.match(/\{\{[^}]+\}\}/g) ?? [];
  return [...new Set(matches)].sort();
}

beforeEach(async () => {
  await act(() => i18n.changeLanguage("zh"));
});

afterEach(async () => {
  cleanup();
  vi.restoreAllMocks();
  await act(() => i18n.changeLanguage("zh"));
});

describe("StageVerificationView — v15 live multi-role authz & stack panel", () => {
  it("omits live authz panel cleanly when absent (legacy tasks)", () => {
    const { container } = render(
      <StageVerificationView
        task={task({ repo_stats: null, attack_surface_summary: null })}
        findings={[]}
        onSelectFinding={vi.fn()}
      />,
    );
    expect(container.querySelector("[data-live-authz-panel]")).toBeNull();
  });

  it("renders Round 2 live_authz_probe counts, skipped role labels, and booted ManagedLiveStack", () => {
    const round2GoTask = task({
      repo_stats: {
        live_authz_probe: {
          routes_probed: 21,
          mutations_allowed: true,
          findings: [],
          guarded_routes: [
            { method: "GET", path: "/health", verdict: "confirmed_guarded" },
            { method: "GET", path: "/api/ping", verdict: "confirmed_guarded" },
            { method: "POST", path: "/login", verdict: "confirmed_guarded" },
          ],
          skipped_routes: [],
          inconclusive_routes: Array.from({ length: 18 }, (_, i) => ({
            method: "GET",
            path: `/route-${i}`,
            verdict: "inconclusive",
          })),
          sessions: {
            roles: [],
            sessions: {},
            skipped_roles: {
              admin: "bootstrap failed",
              user_a: "bootstrap failed",
              user_b: "bootstrap failed",
            },
            notes: ["Skipped role 'admin'"],
          },
          summary: {
            total_routes_input: 35,
            routes_evaluated: 21,
            routes_probed: 21,
            confirmed_guarded: 3,
            inconclusive: 18,
            findings_count: 0,
          },
        } as unknown as NonNullable<NonNullable<Parameters<typeof task>[0]>["repo_stats"]>["live_authz_probe"],
        blind_live_reproduction: {
          mode: "managed_stack",
          attempted: 1,
          live_reproduced: 0,
          unreproducible_likely_fp: 0,
          env_error: 1,
          skipped: 0,
          error: null,
          sessions: {
            roles: [],
            sessions: {},
            skipped_roles: {
              admin: "bootstrap failed",
              user_a: "bootstrap failed",
              user_b: "bootstrap failed",
            },
          },
        },
      },
    });

    const { container } = render(
      <StageVerificationView
        task={round2GoTask}
        findings={[]}
        onSelectFinding={vi.fn()}
      />,
    );

    const panel = container.querySelector("[data-live-authz-panel]") as HTMLElement;
    expect(panel).not.toBeNull();
    expect(panel.querySelector('[data-authz-metric="routes_probed"]')).toHaveTextContent("21");
    expect(panel.querySelector('[data-authz-metric="guarded_routes"]')).toHaveTextContent("3");
    expect(panel.querySelector('[data-authz-metric="anomalies"]')).toHaveTextContent("0");
    expect(panel.querySelector('[data-authz-metric="inconclusive"]')).toHaveTextContent("18");

    const roles = panel.querySelector("[data-live-authz-roles]") as HTMLElement;
    expect(roles).toHaveTextContent("未签发认证角色");
    expect(roles).toHaveTextContent("admin · user_a · user_b");

    const stack = panel.querySelector('[data-live-stack-status="booted"]') as HTMLElement;
    expect(stack).not.toBeNull();
    expect(stack).toHaveTextContent("ManagedLiveStack");
    expect(stack).toHaveTextContent("已启动");
    expect(stack).toHaveTextContent("尝试 1 · 复现 0 · 无法复现 0 · 环境异常 1");
  });

  it("renders provisioned role labels only and never leaks tokens, cookies, passwords, or raw headers", async () => {
    const user = userEvent.setup();
    const secretJwt = "eyJhbGciOiJIUzI1NiJ9.FAKE_PAYLOAD.FAKE_SIG";
    const secretCookie = "JSESSIONID=SUPER_SECRET_COOKIE_VAL";
    const secretPassword = "PlainTextSeedPassword!999";
    const secretHeader = "Bearer TOP_SECRET_BEARER_VALUE";

    const sensitiveTask = task({
      repo_stats: {
        live_authz_probe: {
          routes_probed: 12,
          mutations_allowed: false,
          findings: [
            {
              method: "GET",
              probed_path: "/api/admin/export",
              verdict: "confirmed_vertical_privesc",
              reason: "Low-privilege role accessed privileged route",
              file_path: "AdminController.java",
              line_start: 80,
              evidence: [
                {
                  role: "user_a",
                  headers: { Authorization: secretHeader, Cookie: secretCookie },
                  body_preview: secretPassword,
                },
              ],
            },
          ],
          guarded_routes: [
            { method: "GET", path: "/api/admin/users", verdict: "confirmed_guarded" },
          ],
          inconclusive_routes: [],
          sessions: {
            roles: ["admin", "user_a", "user_b", secretJwt, "cookie=bad"],
            sessions: {
              admin: {
                headers: { Authorization: secretHeader },
                cookies: { session: secretCookie },
                password: secretPassword,
                token: secretJwt,
              },
            },
            skipped_roles: {
              "evil:role=secret": "ignored",
            },
            notes: [`Leaked note ${secretPassword}`],
          },
          summary: {
            routes_probed: 12,
            confirmed_guarded: 1,
            inconclusive: 0,
            findings_count: 1,
          },
        } as unknown as NonNullable<NonNullable<Parameters<typeof task>[0]>["repo_stats"]>["live_authz_probe"],
      },
    });

    const { container } = render(
      <StageVerificationView
        task={sensitiveTask}
        findings={[]}
        onSelectFinding={vi.fn()}
      />,
    );

    const panel = container.querySelector("[data-live-authz-panel]") as HTMLElement;
    expect(panel).not.toBeNull();
    const roles = panel.querySelector("[data-live-authz-roles]") as HTMLElement;
    expect(roles).toHaveTextContent("admin");
    expect(roles).toHaveTextContent("user_a");
    expect(roles).toHaveTextContent("user_b");

    // Expand anomaly route list
    await user.click(within(panel).getByRole("button", { name: "展开异常路由 (1)" }));
    expect(panel).toHaveTextContent("GET /api/admin/export");
    expect(panel).toHaveTextContent("AdminController.java:80");

    // Assert zero secret rendering across DOM text and HTML
    const serialized = `${container.textContent ?? ""}\n${container.innerHTML}`;
    expect(serialized).not.toContain(secretJwt);
    expect(serialized).not.toContain(secretCookie);
    expect(serialized).not.toContain(secretPassword);
    expect(serialized).not.toContain(secretHeader);
    expect(serialized).not.toContain("cookie=bad");
    expect(serialized).not.toContain("evil:role=secret");
  });

  it("summarizes degraded ManagedLiveStack Maven Caused-by and Node missing_npm errors concisely", () => {
    const javaError = [
      "ManagedLiveStack failed: Maven build failed (exit=2):",
      "    at org.apache.maven.cli.MavenCli.main (MavenCli.java:207)",
      "Caused by: java.nio.file.AccessDeniedException: /m2/org",
    ].join("\n");

    const { container, rerender } = render(
      <StageVerificationView
        task={task({
          repo_stats: {
            blind_live_reproduction: {
              mode: "managed_stack",
              attempted: 0,
              live_reproduced: 0,
              unreproducible_likely_fp: 0,
              env_error: 2,
              error: javaError,
            },
          },
        })}
        findings={[]}
        onSelectFinding={vi.fn()}
      />,
    );

    const stack = container.querySelector('[data-live-stack-status="degraded"]') as HTMLElement;
    expect(stack).not.toBeNull();
    expect(stack).toHaveTextContent("降级 / 异常");
    expect(stack).toHaveTextContent(
      "ManagedLiveStack failed: Maven build failed (exit=2) · java.nio.file.AccessDeniedException: /m2/org",
    );
    expect(stack.querySelector("details")).not.toBeNull();

    rerender(
      <StageVerificationView
        task={task({
          repo_stats: {
            blind_live_reproduction: {
              mode: "managed_stack",
              attempted: 0,
              live_reproduced: 0,
              unreproducible_likely_fp: 0,
              env_error: 1,
              error:
                "ManagedLiveStack failed: Node project has package.json dependencies without node_modules (reason='missing_npm_in_sandbox_image')",
            },
          },
        })}
        findings={[]}
        onSelectFinding={vi.fn()}
      />,
    );

    expect(
      container.querySelector('[data-live-stack-status="degraded"]'),
    ).toHaveTextContent("missing_npm_in_sandbox_image");
  });
});

describe("StageReportingView — v15 patch auto-verification & role efficiency strip", () => {
  it("omits patch summary and role efficiency strip when absent", () => {
    const { container } = render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <StageReportingView
          task={task({ repo_stats: null })}
          findings={[]}
          treeNodes={[]}
          legacy={false}
          canTriage={false}
          focusId={null}
          refreshFindings={vi.fn()}
          onSelectFinding={vi.fn()}
        />
      </MemoryRouter>,
    );

    expect(container.querySelector("[data-patch-verify-summary]")).toBeNull();
    expect(container.querySelector("[data-role-efficiency-strip]")).toBeNull();
  });

  it("renders patch_verified / attempted / failed / skipped breakdown and sub-failure counts", () => {
    const { container } = render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <StageReportingView
          task={task({
            repo_stats: {
              patch_verification: {
                "f-1": { finding_id: "f-1", patch_status: "patch_verified", duration_ms: 420 },
                "f-2": { finding_id: "f-2", patch_status: "tests_failed", duration_ms: 910 },
                "f-3": { finding_id: "f-3", patch_status: "still_vulnerable", duration_ms: 500 },
                "f-4": { finding_id: "f-4", patch_status: "skipped", duration_ms: 10 },
              },
            },
          })}
          findings={[
            finding({
              id: "f-1",
              finding_metadata: {
                patch_verification: {
                  finding_id: "f-1",
                  patch_status: "patch_verified",
                  before_exploit_succeeded: true,
                  after_exploit_blocked: true,
                  tests_passed: true,
                  duration_ms: 420,
                  summary_excerpt: "ok",
                  language: "go",
                },
              },
            }),
          ]}
          legacy={false}
          canTriage={false}
          focusId={null}
          refreshFindings={vi.fn()}
          onSelectFinding={vi.fn()}
        />
      </MemoryRouter>,
    );

    const strip = container.querySelector("[data-patch-verify-summary]") as HTMLElement;
    expect(strip).not.toBeNull();
    expect(strip.querySelector('[data-patch-metric="attempted"]')).toHaveTextContent("4");
    expect(strip.querySelector('[data-patch-metric="patch_verified"]')).toHaveTextContent("1");
    expect(strip.querySelector('[data-patch-metric="failed"]')).toHaveTextContent("2");
    expect(strip.querySelector('[data-patch-metric="skipped"]')).toHaveTextContent("1");
    expect(strip).toHaveTextContent("漏洞仍可复现 1");
    expect(strip).toHaveTextContent("回归测试失败 1");
  });

  it("computes accurate per-role count, tokens, share %, and duration from treeNodes excluding orchestrator", async () => {
    const sampleTree = treeNodes([
      {
        agent_id: "orchestrator",
        agent_name: "Audit orchestrator",
        role: "orchestrator",
        agent_type: "orchestrator",
        tokens_used: 0,
        duration_ms: 3_201_021,
        children: [
          {
            agent_id: "architect-1",
            role: "architect",
            agent_type: "architect",
            tokens_used: 220_974,
            duration_ms: 196_523,
          },
          ...Array.from({ length: 6 }, (_, i) => ({
            agent_id: `hunter-${i}`,
            role: "hunter",
            agent_type: "hunter",
            tokens_used: i === 0 ? 247_739 : 247_737, // sums to 1,486,424
            duration_ms: i === 0 ? 310_850 : 310_846, // sums to 1,865,080
          })),
          ...Array.from({ length: 7 }, (_, i) => ({
            agent_id: `critic-${i}`,
            role: "critic",
            agent_type: "critic",
            tokens_used: i === 0 ? 478_028 : 0, // sums to 478,028
            duration_ms: i === 0 ? 91_892 : 91_891, // sums to 643,238
          })),
          ...Array.from({ length: 6 }, (_, i) => ({
            agent_id: `verifier-${i}`,
            role: "verifier",
            agent_type: "verifier",
            tokens_used: i === 0 ? 330_214 : 330_210, // sums to 1,981,264
            duration_ms: i === 0 ? 250_291 : 250_291, // sums to 1,501,746
          })),
        ],
      },
    ]);

    const { container } = render(
      <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <StageReportingView
          task={task({ repo_stats: null })}
          findings={[]}
          treeNodes={sampleTree}
          legacy={false}
          canTriage={false}
          focusId={null}
          refreshFindings={vi.fn()}
          onSelectFinding={vi.fn()}
        />
      </MemoryRouter>,
    );

    const strip = container.querySelector("[data-role-efficiency-strip]") as HTMLElement;
    expect(strip).not.toBeNull();
    expect(strip).toHaveTextContent("20 个 Agent · 4.17M tokens");
    expect(strip.querySelector('[data-role-metric="orchestrator"]')).toBeNull();

    const arch = strip.querySelector('[data-role-metric="architect"]') as HTMLElement;
    expect(arch).toHaveTextContent("架构师");
    expect(arch).toHaveTextContent("5.3%");
    expect(arch).toHaveTextContent("1 个 · 221.0k");
    expect(arch).toHaveTextContent("3m 16s");

    const hunter = strip.querySelector('[data-role-metric="hunter"]') as HTMLElement;
    expect(hunter).toHaveTextContent("狩猎员");
    expect(hunter).toHaveTextContent("35.7%");
    expect(hunter).toHaveTextContent("6 个 · 1.49M");
    expect(hunter).toHaveTextContent("31m 5s");

    const critic = strip.querySelector('[data-role-metric="critic"]') as HTMLElement;
    expect(critic).toHaveTextContent("复核员");
    expect(critic).toHaveTextContent("11.5%");
    expect(critic).toHaveTextContent("7 个 · 478.0k");
    expect(critic).toHaveTextContent("10m 43s");

    const verifier = strip.querySelector('[data-role-metric="verifier"]') as HTMLElement;
    expect(verifier).toHaveTextContent("验证员");
    expect(verifier).toHaveTextContent("47.6%"); // 1,981,264 / 4,166,690 = 47.5500...%
    expect(verifier).toHaveTextContent("6 个 · 1.98M");
    expect(verifier).toHaveTextContent("25m 1s");

    // Verify EN locale rendering
    await act(() => i18n.changeLanguage("en"));
    expect(strip).toHaveTextContent("Role efficiency & token share");
    expect(strip).toHaveTextContent("20 agents · 4.17M tokens");
    expect(verifier).toHaveTextContent("Verifier");
  });
});

describe("v15 ZH/EN i18n parity", () => {
  it("maintains exact key and placeholder parity and avoids plural count conflicts on v15 keys", () => {
    const zh = zhAgent as Record<string, string>;
    const en = enAgent as Record<string, string>;
    expect(Object.keys(en).sort()).toEqual(Object.keys(zh).sort());
    for (const key of Object.keys(zh)) {
      expect(extractPlaceholders(en[key]), key).toEqual(extractPlaceholders(zh[key]));
    }
    const v15Keys = Object.keys(zh).filter((k) => k.startsWith("v15"));
    expect(v15Keys.length).toBeGreaterThanOrEqual(20);
    for (const key of v15Keys) {
      expect(zh[key], `avoid {{count}} in ${key}`).not.toContain("{{count}}");
      expect(en[key], `avoid {{count}} in ${key}`).not.toContain("{{count}}");
    }
  });
});
