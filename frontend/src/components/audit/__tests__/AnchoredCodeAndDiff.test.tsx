import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import enAgent from "@/i18n/locales/en/agent";
import enAudit from "@/i18n/locales/en/audit";
import enCommon from "@/i18n/locales/en/common";
import enDashboard from "@/i18n/locales/en/dashboard";
import enSystem from "@/i18n/locales/en/system";
import zhAgent from "@/i18n/locales/zh/agent";
import zhAudit from "@/i18n/locales/zh/audit";
import zhCommon from "@/i18n/locales/zh/common";
import zhDashboard from "@/i18n/locales/zh/dashboard";
import zhSystem from "@/i18n/locales/zh/system";
import type { FindingReview } from "@/shared/types";
import { AnchoredCodeBlock } from "../AnchoredCodeBlock";
import { FindingReviewTimeline } from "../FindingReviewTimeline";
import { FixDiffBlock } from "../FixDiffBlock";

const originalClipboardDescriptor = Object.getOwnPropertyDescriptor(navigator, "clipboard");

async function selectOption(user: ReturnType<typeof userEvent.setup>, combobox: HTMLElement, optionName: string) {
  await user.click(combobox);
  await user.click(await screen.findByRole("option", { name: optionName }));
}

function stubClipboard() {
  const writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", {
    configurable: true,
    writable: true,
    value: { writeText },
  });
  return writeText;
}

function collectKeys(obj: Record<string, unknown>, prefix = ""): string[] {
  const keys: string[] = [];
  for (const [key, value] of Object.entries(obj)) {
    const fullKey = prefix ? `${prefix}.${key}` : key;
    if (value !== null && typeof value === "object" && !Array.isArray(value)) {
      keys.push(...collectKeys(value as Record<string, unknown>, fullKey));
    } else {
      keys.push(fullKey);
    }
  }
  return keys.sort();
}

beforeEach(async () => {
  await i18n.changeLanguage("en");
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  if (originalClipboardDescriptor) {
    Object.defineProperty(navigator, "clipboard", originalClipboardDescriptor);
  } else {
    Reflect.deleteProperty(navigator, "clipboard");
  }
});

describe("AnchoredCodeBlock", () => {
  it("renders gutter line numbers, ±5 context lines, highlights exact range, and copies code", async () => {
    const writeText = stubClipboard();
    const contextLines = Array.from({ length: 12 }, (_, idx) => {
      const line = idx + 5; // 5..16 (±5 around 10..11)
      return {
        line,
        text: `const line_${line} = ${line === 10 || line === 11 ? "eval(input)" : "safe()"};`,
        highlighted: line >= 10 && line <= 11,
      };
    });

    render(
      <AnchoredCodeBlock
        filePath="src/api/handler.ts"
        lineStart={10}
        lineEnd={11}
        codeContext={JSON.stringify({ lines: contextLines })}
        groundingStatus="grounded"
      />,
    );

    expect(screen.getByText("src/api/handler.ts:10-11")).toBeVisible();
    expect(screen.getByText("Disk Anchored")).toBeVisible();

    for (const entry of contextLines) {
      expect(screen.getByText(String(entry.line))).toBeInTheDocument();
      const textNode = screen.getByText(entry.text);
      const row = textNode.parentElement!;
      if (entry.highlighted) {
        expect(row).toHaveClass("bg-rose-500/15", "border-rose-500");
        expect(row.firstElementChild).toHaveClass("font-semibold");
      } else {
        expect(row).toHaveClass("border-transparent");
        expect(row).not.toHaveClass("bg-rose-500/15");
      }
    }

    fireEvent.click(screen.getByRole("button", { name: "Copy" }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(contextLines.map(entry => entry.text).join("\n"));
    });
    expect(await screen.findByText("Copied")).toBeVisible();
  });

  it.each([
    ["grounded", "Disk Anchored"],
    ["reanchored", "Re-anchored"],
    ["ungrounded", "Needs Verification"],
  ] as const)("renders grounding pill for %s as %s", (status, label) => {
    render(
      <AnchoredCodeBlock
        filePath="app.py"
        lineStart={4}
        codeSnippet="cursor.execute(sql)"
        groundingStatus={status}
      />,
    );
    expect(screen.getByText(label)).toBeVisible();
  });

  it("falls back gracefully to plain codeSnippet numbered from lineStart on malformed JSON", () => {
    render(
      <AnchoredCodeBlock
        filePath="src/legacy.js"
        lineStart={42}
        lineEnd={44}
        codeContext="{not valid json"
        codeSnippet={"first()\nsecond()\nthird()"}
        groundingStatus="ungrounded"
      />,
    );

    expect(screen.getByText("src/legacy.js:42-44")).toBeVisible();
    expect(screen.getByText("Needs Verification")).toBeVisible();
    expect(screen.getByText("42")).toBeInTheDocument();
    expect(screen.getByText("43")).toBeInTheDocument();
    expect(screen.getByText("44")).toBeInTheDocument();
    expect(screen.getByText("first()").parentElement).toHaveClass("bg-rose-500/15");
    expect(screen.getByText("third()").parentElement).toHaveClass("bg-rose-500/15");
  });

  it("returns null when neither codeContext nor codeSnippet has lines", () => {
    const { container } = render(<AnchoredCodeBlock filePath="empty.ts" lineStart={1} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe("FixDiffBlock", () => {
  it("renders remediation prose, unified diff lines, and copies the unified patch", async () => {
    const writeText = stubClipboard();
    const diff = [
      "--- a/src/auth.py",
      "+++ b/src/auth.py",
      "@@ -10,3 +10,3 @@",
      " def query(db, user_id):",
      '-    return db.execute(f"SELECT * FROM users WHERE id={user_id}")',
      '+    return db.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
    ].join("\n");

    render(
      <FixDiffBlock
        filePath="src/auth.py"
        remediation="Use parameterized queries to prevent SQL injection."
        fixDiff={`\n${diff}\n`}
      />,
    );

    expect(screen.getByText("Remediation & Patch")).toBeVisible();
    expect(screen.getByText("src/auth.py")).toBeVisible();
    expect(screen.getByText("Use parameterized queries to prevent SQL injection.")).toBeVisible();

    const rawText = (value: string) => value;
    expect(screen.getByText("@@ -10,3 +10,3 @@")).toHaveClass("bg-primary/10");
    expect(
      screen.getByText('-    return db.execute(f"SELECT * FROM users WHERE id={user_id}")', {
        normalizer: rawText,
      }),
    ).toHaveClass("text-rose-700");
    expect(
      screen.getByText('+    return db.execute("SELECT * FROM users WHERE id = ?", (user_id,))', {
        normalizer: rawText,
      }),
    ).toHaveClass("text-emerald-700");

    fireEvent.click(screen.getByRole("button", { name: "Copy Patch" }));
    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(diff);
    });
    expect(await screen.findByText("Patch copied to clipboard")).toBeVisible();
  });
});

describe("FindingReviewTimeline", () => {
  const statusLabels: Record<string, string> = {
    needs_review: "Needs Review",
    confirmed: "Confirmed",
    accepted_risk: "Accepted Risk",
    closed: "Closed",
  };

  it("submits status and review note, expands review history, and renders transitions", async () => {
    const user = userEvent.setup();
    const onSubmitReview = vi.fn().mockResolvedValue(undefined);
    const reviews: FindingReview[] = [
      {
        id: "rev-1",
        finding_kind: "agent_finding",
        finding_id: "finding-1",
        task_id: "task-1",
        project_id: "proj-1",
        reviewer_id: "u-1",
        reviewer_name: "Alice Reviewer",
        from_status: "needs_review",
        to_status: "accepted_risk",
        note: "Compensating WAF rule enforced.",
        created_at: "2026-06-01T12:00:00Z",
      },
      {
        id: "rev-2",
        finding_kind: "agent_finding",
        finding_id: "finding-1",
        task_id: "task-1",
        project_id: "proj-1",
        reviewer_id: "u-2",
        reviewer_name: null,
        from_status: "accepted_risk",
        to_status: "closed",
        note: "Patched in release 2.4.",
        created_at: "2026-06-02T09:30:00Z",
      },
    ];
    const loadReviews = vi.fn().mockResolvedValue(reviews);

    render(
      <FindingReviewTimeline
        currentStatus="needs_review"
        statusOptions={["needs_review", "confirmed", "accepted_risk", "closed"]}
        onSubmitReview={onSubmitReview}
        loadReviews={loadReviews}
        statusLabel={status => statusLabels[status] ?? status}
      />,
    );

    const statusSelect = screen.getByRole("combobox", { name: "Review status" });
    const noteInput = screen.getByPlaceholderText("Optional review note…");
    const submitButton = screen.getByRole("button", { name: "Submit Review" });

    expect(submitButton).toBeDisabled();

    await selectOption(user, statusSelect, "Accepted Risk");
    await user.type(noteInput, "Compensating WAF rule enforced.");
    expect(submitButton).toBeEnabled();
    await user.click(submitButton);

    await waitFor(() => {
      expect(onSubmitReview).toHaveBeenCalledWith("accepted_risk", "Compensating WAF rule enforced.");
    });
    expect(noteInput).toHaveValue("");

    await selectOption(user, statusSelect, "Closed");
    await user.type(noteInput, "Patched in release 2.4.");
    await user.click(submitButton);
    await waitFor(() => {
      expect(onSubmitReview).toHaveBeenLastCalledWith("closed", "Patched in release 2.4.");
    });

    expect(loadReviews).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: /Review History/ }));
    await waitFor(() => {
      expect(loadReviews).toHaveBeenCalledTimes(1);
    });

    const list = await screen.findByRole("list");
    const items = within(list).getAllByRole("listitem");
    expect(items).toHaveLength(2);
    expect(items[0]).toHaveTextContent("Needs Review");
    expect(items[0]).toHaveTextContent("Accepted Risk");
    expect(items[0]).toHaveTextContent("Alice Reviewer");
    expect(items[0]).toHaveTextContent("Compensating WAF rule enforced.");
    expect(items[1]).toHaveTextContent("Accepted Risk");
    expect(items[1]).toHaveTextContent("Closed");
    expect(items[1]).toHaveTextContent("u-2");
    expect(items[1]).toHaveTextContent("Patched in release 2.4.");
  });
});

describe("Locale parity (EN vs ZH)", () => {
  it.each([
    ["agent", enAgent, zhAgent],
    ["audit", enAudit, zhAudit],
    ["system", enSystem, zhSystem],
    ["dashboard", enDashboard, zhDashboard],
    ["common", enCommon, zhCommon],
  ] as const)("keeps identical keys between EN and ZH for %s", (_ns, enDict, zhDict) => {
    expect(collectKeys(enDict)).toEqual(collectKeys(zhDict));
  });

  it("defines audit:reviewStatus in both EN and ZH", () => {
    expect(enAudit.reviewStatus).toBe("Review status");
    expect(zhAudit.reviewStatus).toBe("复核状态");
  });
});
