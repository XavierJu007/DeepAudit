import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import i18n from "@/i18n";
import { StageArchitectView } from "../components/StageArchitectView";
import {
  controlStatusTone,
  SecurityControlsSection,
} from "../components/stage-architect/SecurityControlsSection";
import { task } from "./fixtures";

beforeEach(async () => {
  await act(() => i18n.changeLanguage("zh"));
});

afterEach(async () => {
  cleanup();
  await act(() => i18n.changeLanguage("zh"));
});

describe("StageArchitectView security_controls categorized cards", () => {
  it("groups controls into categorized mechanism cards with counts, scopes, statuses, and custom fallback", () => {
    const onOpenSource = vi.fn();

    render(
      <StageArchitectView
        task={task({
          current_phase: "architect",
          repo_stats: {
            project_map: {
              source: "architect",
              security_controls: [
                {
                  name: "SessionCookieGuard",
                  category: "auth",
                  scope: "POST /api/login, /api/session/*",
                  file_path: "app/auth/session.py",
                  line: 42,
                  status: "verified",
                },
                {
                  name: "JwtBearerVerifier",
                  category: "session",
                  scope: "/api/v1/*",
                  file_path: "app/auth/jwt.py",
                  line: 19,
                  status: "enforced",
                },
                {
                  name: "BCryptVerifier",
                  category: "password",
                  scope: "user credential check",
                  file_path: "app/auth/password.py",
                  line: 88,
                  status: "active",
                },
                {
                  name: "ImageCaptchaGate",
                  category: "captcha",
                  scope: "POST /api/login",
                  file_path: "app/auth/captcha.py",
                  line: 33,
                  status: "weak",
                },
                {
                  name: "ShiroFilterFactoryBean",
                  category: "authz",
                  scope: "global route filter chain",
                  file_path: "ruoyi-framework/ShiroConfig.java",
                  line: 74,
                  status: "partial",
                },
                {
                  name: "AesGcmCipher",
                  category: "crypto",
                  scope: "at-rest secret fields",
                  file_path: "app/crypto/cipher.py",
                  line: 15,
                  status: "verified",
                },
                {
                  name: "TelemetryRedactionHook",
                  category: "telemetry_audit",
                  scope: "audit log sink",
                  file_path: null,
                  line: null,
                  status: "detected",
                },
              ],
            },
          },
        })}
        slices={[]}
        notes={[]}
        onOpenSource={onOpenSource}
      />,
    );

    const section = screen.getByTestId("security-controls-section");

    const authCard = section.querySelector('[data-control-category="auth_session"]') as HTMLElement;
    expect(authCard).not.toBeNull();
    expect(within(authCard).getByText("登录与会话")).toBeVisible();
    expect(within(authCard).getByTestId("control-category-count")).toHaveTextContent("2");
    expect(within(authCard).getByText("SessionCookieGuard")).toBeVisible();
    expect(within(authCard).getByText("JwtBearerVerifier")).toBeVisible();
    expect(within(authCard).getByText("POST /api/login, /api/session/*")).toBeVisible();

    const passwordCard = section.querySelector('[data-control-category="password"]') as HTMLElement;
    expect(within(passwordCard).getByText("口令校验")).toBeVisible();
    expect(within(passwordCard).getByTestId("control-category-count")).toHaveTextContent("1");

    const captchaCard = section.querySelector('[data-control-category="captcha"]') as HTMLElement;
    expect(within(captchaCard).getByText("验证码")).toBeVisible();
    expect(within(captchaCard).getByText("weak")).toBeVisible();
    expect(within(captchaCard).getByTitle("1 项存在风险或缺失")).toBeVisible();

    const authzCard = section.querySelector('[data-control-category="authz"]') as HTMLElement;
    expect(within(authzCard).getByText("权限与过滤")).toBeVisible();
    expect(within(authzCard).getByText("partial")).toBeVisible();
    expect(within(authzCard).getByTitle("1 项需复核或部分生效")).toBeVisible();

    const cryptoCard = section.querySelector('[data-control-category="crypto"]') as HTMLElement;
    expect(within(cryptoCard).getByText("加密与密钥")).toBeVisible();

    const customCard = section.querySelector(
      '[data-control-category="custom:telemetry_audit"]',
    ) as HTMLElement;
    expect(customCard).not.toBeNull();
    expect(within(customCard).getByText("telemetry_audit")).toBeVisible();
    expect(within(customCard).getByTestId("control-category-count")).toHaveTextContent("1");
    expect(within(customCard).getByText("无源码定位")).toBeVisible();
    expect(within(customCard).queryByRole("button")).toBeNull();
  });

  it("invokes onOpenSource with filePath and line (defaulting to 1) and degrades to plain text when absent", async () => {
    const user = userEvent.setup();
    const onOpenSource = vi.fn();

    render(
      <SecurityControlsSection
        controls={[
          {
            name: "JwtGuard",
            category: "auth",
            scope: "/api/*",
            file_path: "src/auth/jwt.ts",
            line: 58,
            status: "verified",
          },
          {
            name: "HeaderStripper",
            category: "authz",
            scope: "edge proxy",
            file_path: "src/proxy/headers.ts",
            line: null,
            status: "partial",
          },
          {
            name: "ExternalWafRule",
            category: "waf_edge",
            scope: "CDN layer",
            file_path: null,
            line: 12,
            status: "detected",
          },
        ]}
        onOpenSource={onOpenSource}
      />,
    );

    await user.click(screen.getByRole("button", { name: "src/auth/jwt.ts:58" }));
    expect(onOpenSource).toHaveBeenCalledWith({
      filePath: "src/auth/jwt.ts",
      lineStart: 58,
      lineEnd: 58,
    });

    await user.click(screen.getByRole("button", { name: "src/proxy/headers.ts" }));
    expect(onOpenSource).toHaveBeenLastCalledWith({
      filePath: "src/proxy/headers.ts",
      lineStart: 1,
      lineEnd: 1,
    });

    // Absent file_path renders plain text without any jump button
    expect(screen.getByText("无源码定位")).toBeVisible();
    expect(screen.getAllByRole("button")).toHaveLength(2);
  });

  it("renders plain text when onOpenSource callback is not provided", () => {
    render(
      <SecurityControlsSection
        controls={[
          {
            name: "CorsGuard",
            category: "csrf_cors",
            file_path: "src/cors.ts",
            line: 10,
            status: "enforced",
          },
        ]}
      />,
    );

    expect(screen.getByText("src/cors.ts:10")).toBeVisible();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("switches bilingual category and chrome labels between zh and en", async () => {
    await act(() => i18n.changeLanguage("en"));

    render(
      <SecurityControlsSection
        controls={[
          { name: "SessionCheck", category: "auth", scope: "global", status: "verified" },
          { name: "PasswordCheck", category: "password", status: "verified" },
          { name: "CaptchaCheck", category: "captcha", status: "partial" },
          { name: "AuthzFilter", category: "authz", status: "bypass" },
          { name: "KeyStore", category: "crypto", status: "active" },
          { name: "MiscCheck", category: "other", status: "detected" },
        ]}
      />,
    );

    expect(screen.getByText("Auth & Session")).toBeVisible();
    expect(screen.getByText("Password Verification")).toBeVisible();
    expect(screen.getByText("Captcha")).toBeVisible();
    expect(screen.getByText("Authorization & Filtering")).toBeVisible();
    expect(screen.getByText("Crypto & Keys")).toBeVisible();
    expect(screen.getByText("Other Controls")).toBeVisible();
    expect(screen.getAllByText("No source location")).toHaveLength(6);
    expect(screen.getByText("6 categories · 6 controls")).toBeVisible();
    expect(screen.getByText("Scope")).toBeVisible();
  });

  it("preserves controlStatusTone mappings and falls back to blackboard notes & recon defenses", () => {
    expect(controlStatusTone("bypass").dot).toBe("bg-severity-critical");
    expect(controlStatusTone("weak").text).toBe("text-severity-critical");
    expect(controlStatusTone("partial").dot).toBe("bg-warning");
    expect(controlStatusTone("verified").dot).toBe("bg-success");
    expect(controlStatusTone("detected").dot).toBe("bg-muted-foreground/60");

    render(
      <StageArchitectView
        task={task({
          current_phase: "architect",
          repo_stats: {
            recon_model: {
              defenses: [
                {
                  name: "DupGuard",
                  category: "authz",
                  scope: "from recon",
                  file_path: "a.py",
                  line: 1,
                },
                {
                  name: "RateLimiter",
                  category: "rate_limit",
                  scope: "/api/login",
                  file_path: "b.py",
                  line: 20,
                },
              ],
            },
          },
        })}
        slices={[]}
        notes={[
          {
            id: "n-1",
            task_id: "task",
            note_type: "defense_primitive",
            note_key: "dup",
            author_agent_id: null,
            payload: {
              name: "DupGuard",
              category: "authz",
              scope: "from note",
              file_path: "note.py",
              line_start: 7,
              status: "verified",
            },
            created_at: "2026-01-01T00:00:00Z",
          },
        ]}
        onOpenSource={vi.fn()}
      />,
    );

    // Note wins deduplication over recon fallback
    expect(screen.getByText("from note")).toBeVisible();
    expect(screen.queryByText("from recon")).toBeNull();
    expect(screen.getByRole("button", { name: "note.py:7" })).toBeVisible();
    expect(screen.getByRole("button", { name: "b.py:20" })).toBeVisible();
    expect(screen.getByText("限流与防刷")).toBeVisible();
  });

  it("infers builtin category from camelCase control name when category is missing or other", () => {
    render(
      <SecurityControlsSection
        controls={[
          { name: "BCryptPasswordEncoder", category: "other", status: "verified" },
          { name: "ImageCaptchaFilter", status: "partial" },
        ]}
      />,
    );

    expect(screen.getByText("口令校验")).toBeVisible();
    expect(screen.getByText("验证码")).toBeVisible();
  });

  it("renders cleanly across all 4 theme attribute wrappers", () => {
    for (const theme of ["daylight", "nixie", "tactical", "arcade"] as const) {
      const { unmount } = render(
        <div data-theme={theme}>
          <SecurityControlsSection
            controls={[
              {
                name: "AuthFilter",
                category: "authz",
                scope: "all routes",
                file_path: "src/filter.ts",
                line: 9,
                status: "verified",
              },
            ]}
            onOpenSource={vi.fn()}
          />
        </div>,
      );
      expect(screen.getByText("AuthFilter")).toBeVisible();
      expect(screen.getByRole("button", { name: "src/filter.ts:9" })).toBeVisible();
      unmount();
    }
  });
});
