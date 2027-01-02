import { afterEach, expect, it, vi } from "vitest";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { apiClient } from "@/shared/api/serverClient";
import ReportExportDialog from "../components/ReportExportDialog";
import { task } from "./fixtures";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it("exports raw HTML as text and removes javascript links while preserving safe links", async () => {
  const rawImage = '<img src="invalid" onerror="example()">';
  const rawScript = "<script>example()</script>";
  const markdown = [rawImage, rawScript, "[unsafe](javascript:example)", "[reference](https://example.org/guide)"].join("\n\n");
  let finishMarkdown!: () => void;
  const pending = new Promise<void>(resolve => { finishMarkdown = resolve; });
  vi.spyOn(apiClient, "get").mockImplementationOnce(async () => {
    await pending;
    return { data: markdown };
  }).mockResolvedValue({ data: markdown });
  const download = vi.fn((_blob: Blob) => "blob:report");
  vi.stubGlobal("URL", class extends URL {
    static createObjectURL = download;
    static revokeObjectURL = vi.fn();
  });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  render(<ReportExportDialog open onOpenChange={vi.fn()} findings={[]} task={task({ name: rawScript })} />);
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: /^HTML/ }));
  const button = screen.getByRole("button", { name: "下载 HTML" });
  await waitFor(() => expect(button).toBeEnabled());
  // Resolve the initial raw Markdown request after HTML generation has finished.
  await act(async () => { finishMarkdown(); });
  await user.click(button);
  expect(download).toHaveBeenCalledTimes(1);
  const blob = download.mock.calls[0][0];
  expect(blob.type).toBe("text/html");
  const html = await new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
  const report = new DOMParser().parseFromString(html, "text/html");
  expect(report.querySelector("script, img[onerror], [onerror]")).toBeNull();
  expect(report.body.textContent).toContain(rawImage);
  expect(report.body.textContent).toContain(rawScript);
  expect(report.body.textContent).toContain("unsafe");
  expect(html).not.toMatch(/javascript:/i);
  expect(html).toContain("ShadowLens");
  expect(html).toContain("prefers-color-scheme: dark");
  expect(html).not.toMatch(/DeepAudit|#ff6b2c/i);
  expect(report.querySelector("header svg")).not.toBeNull();
  expect(report.querySelector('a[href="https://example.org/guide"]')?.textContent).toBe("reference");
});

it("revokes stale previews and uses the selected options for copy, downloads and PDF printing", async () => {
  const report = {
    report_metadata: { project_name: "private-project" },
    summary: { total_findings: 1 },
    findings: [{ title: "Visible finding", description: "Visible explanation", severity: "low",
      suggestion: "private-advice", code_snippet: "private-snippet", file_path: "private-path",
      evidence_chain: [{ step: 1, role: "source", code_snippet: "private-chain", explanation: "Visible evidence" }] }],
  };
  let failRead!: () => void;
  const pending = new Promise<never>((_, reject) => { failRead = () => reject(new Error("offline")); });
  const get = vi.spyOn(apiClient, "get")
    .mockResolvedValueOnce({ data: "# private-project\n\nprivate-snippet" })
    .mockReturnValueOnce(pending)
    .mockResolvedValue({ data: report });
  const download = vi.fn((_blob: Blob) => "blob:report");
  vi.stubGlobal("URL", class extends URL {
    static createObjectURL = download;
    static revokeObjectURL = vi.fn();
  });
  let filename = "";
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) { filename = this.download; });
  const user = userEvent.setup();
  const copy = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue();
  render(<ReportExportDialog open onOpenChange={vi.fn()} findings={[]} task={task({ name: "private-task" })} />);
  await screen.findByText("private-snippet");
  await user.click(screen.getByRole("button", { name: "导出选项" }));
  const switches = screen.getAllByRole("switch");
  await user.click(switches[0]);
  expect(screen.queryByText("private-snippet")).toBeNull();
  await user.keyboard("{Control>}c{/Control}{Control>}s{/Control}");
  expect(copy).not.toHaveBeenCalled();
  expect(download).not.toHaveBeenCalled();
  await act(async () => failRead());
  expect(screen.getByRole("button", { name: "复制" })).toBeDisabled();
  await user.click(switches[1]);
  await user.click(switches[2]);
  await user.click(switches[3]);

  for (const format of ["Markdown", "JSON", "HTML"]) {
    await user.click(screen.getByRole("button", { name: new RegExp("^" + format) }));
    await waitFor(() => expect(screen.getByRole("button", { name: /复制|已复制/ })).toBeEnabled());
    await user.keyboard("{Control>}c{/Control}{Control>}s{/Control}");
    const content = copy.mock.lastCall![0];
    expect(content).not.toMatch(/private-/);
    expect(content).toContain("Visible finding");
    expect(content).toContain("Visible evidence");
    if (format === "JSON") expect(content).not.toContain("\n");
    const reader = new FileReader();
    const downloaded = new Promise(resolve => { reader.onload = () => resolve(reader.result); });
    reader.readAsText(download.mock.lastCall![0]);
    expect(await downloaded).toBe(content);
    expect(filename).toBe("shadowlens-report." + (format === "Markdown" ? "md" : format.toLowerCase()));
    if (format === "HTML") {
      await user.click(screen.getByRole("button", { name: /打印.*PDF|Print.*PDF/ }));
      const frame = document.querySelector("iframe");
      expect(frame?.srcdoc).toBe(content);
      expect(frame?.srcdoc).not.toContain('<div class="header-meta">');
      const print = vi.spyOn(frame!.contentWindow!, "print").mockImplementation(() => {});
      fireEvent.load(frame!);
      expect(print).toHaveBeenCalledOnce();
    }
  }
  const reads = get.mock.calls.length;
  await user.click(screen.getByRole("button", { name: /^JSON/ }));
  expect(get).toHaveBeenCalledTimes(reads);
});

it("exports the interactive OWASP/CWE HTML report via format=html", async () => {
  const sampleTask = task({ id: "12345678-abcd-ef01-2345-6789abcdef01", name: "owasp-task" });
  const get = vi.spyOn(apiClient, "get").mockImplementation(async (_url, config) => {
    if (config?.params?.format === "html") {
      return { data: new Blob(["<!DOCTYPE html><html><body>OWASP Report</body></html>"], { type: "text/html" }) };
    }
    return { data: "# Report" };
  });
  const createUrl = vi.fn((_blob: Blob) => "blob:interactive-html");
  vi.stubGlobal("URL", class extends URL {
    static createObjectURL = createUrl;
    static revokeObjectURL = vi.fn();
  });
  let filename = "";
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) {
    filename = this.download;
  });

  render(<ReportExportDialog open onOpenChange={vi.fn()} findings={[]} task={sampleTask} />);
  const user = userEvent.setup();
  const exportBtn = screen.getByRole("button", { name: "交互式 HTML 报告 (OWASP / CWE)" });
  await user.click(exportBtn);

  await waitFor(() => {
    expect(get).toHaveBeenCalledWith(
      `/agent-tasks/${sampleTask.id}/report`,
      expect.objectContaining({
        params: expect.objectContaining({ format: "html" }),
        responseType: "blob",
      }),
    );
  });
  await waitFor(() => expect(createUrl).toHaveBeenCalledTimes(1));
  const exportedBlob = createUrl.mock.calls[0][0];
  expect(exportedBlob.type).toBe("text/html");
  expect(filename).toBe("shadowlens-report-12345678.html");
});
