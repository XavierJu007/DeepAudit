import { useState } from "react";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import { ChoiceIndicator } from "../ChoiceIndicator";
import { FileUploadField } from "../FileUploadField";
import { ThemedSelect } from "../ThemedSelect";

beforeEach(async () => {
  await i18n.changeLanguage("en");
});

afterEach(() => {
  cleanup();
});

describe("ThemedSelect", () => {
  it("maps empty string options through the internal sentinel without throwing", async () => {
    const user = userEvent.setup();
    const onValueChange = vi.fn();

    function Harness() {
      const [value, setValue] = useState("");
      return (
        <ThemedSelect
          ariaLabel="Severity filter"
          value={value}
          onValueChange={(next) => {
            setValue(next);
            onValueChange(next);
          }}
          options={[
            { value: "", label: "All severities" },
            { value: "critical", label: "Critical" },
            { value: "low", label: "Low", disabled: true },
          ]}
        />
      );
    }

    render(<Harness />);

    const trigger = screen.getByRole("combobox", { name: "Severity filter" });
    expect(trigger).toHaveTextContent("All severities");

    await user.click(trigger);
    expect(screen.getByRole("option", { name: "Low" })).toHaveAttribute("aria-disabled", "true");
    await user.click(screen.getByRole("option", { name: "Critical" }));
    expect(onValueChange).toHaveBeenLastCalledWith("critical");
    expect(trigger).toHaveTextContent("Critical");

    await user.click(trigger);
    await user.click(screen.getByRole("option", { name: "All severities" }));
    expect(onValueChange).toHaveBeenLastCalledWith("");
    expect(trigger).toHaveTextContent("All severities");
  });

  it("displays placeholder when value is empty and options omit empty value", () => {
    render(
      <ThemedSelect
        ariaLabel="Engine"
        placeholder="Select an engine"
        value=""
        onValueChange={vi.fn()}
        options={[{ value: "semgrep", label: "Semgrep" }]}
      />,
    );

    expect(screen.getByRole("combobox", { name: "Engine" })).toHaveTextContent("Select an engine");
  });
});

describe("FileUploadField", () => {
  it("supports file selection, clear button, external reset, and drag-and-drop", async () => {
    const user = userEvent.setup();
    const onFileChange = vi.fn();
    const onClear = vi.fn();

    function Harness() {
      const [file, setFile] = useState<File | null>(null);
      return (
        <div>
          <label htmlFor="bundle-input">Bundle archive</label>
          <FileUploadField
            id="bundle-input"
            accept=".json,.zip"
            file={file}
            hint=".json / .zip"
            onFileChange={(next, input) => {
              setFile(next);
              onFileChange(next, input);
            }}
            onClear={() => {
              setFile(null);
              onClear();
            }}
          />
          <button type="button" onClick={() => setFile(null)}>
            External reset
          </button>
        </div>
      );
    }

    render(<Harness />);

    expect(screen.getByText("Click to choose or drop a file")).toBeVisible();
    expect(screen.getByText(".json / .zip")).toBeVisible();

    const input = screen.getByLabelText("Bundle archive") as HTMLInputElement;
    expect(input).toHaveClass("sr-only");
    expect(input).toHaveAttribute("accept", ".json,.zip");

    const file = new File(["x".repeat(2048)], "bundle.zip", { type: "application/zip" });
    await user.upload(input, file);
    expect(onFileChange).toHaveBeenCalledTimes(1);
    expect(screen.getByText("bundle.zip")).toBeVisible();
    expect(screen.getByText("2.00 KB")).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Clear selected file" }));
    expect(onClear).toHaveBeenCalledTimes(1);
    expect(input.value).toBe("");
    expect(screen.getByText("Click to choose or drop a file")).toBeVisible();

    // External reset clears native input.value as well.
    await user.upload(input, file);
    expect(input.value).not.toBe("");
    await user.click(screen.getByRole("button", { name: "External reset" }));
    expect(input.value).toBe("");

    // Drag and drop forwards dropped file.
    const dropZone = input.parentElement!;
    fireEvent.dragOver(dropZone);
    expect(dropZone).toHaveClass("border-primary");
    fireEvent.drop(dropZone, { dataTransfer: { files: [file] } });
    expect(screen.getByText("bundle.zip")).toBeVisible();
  });

  it("hides clear control and disables input when disabled", () => {
    const file = new File(["{}"], "rules.json", { type: "application/json" });
    render(
      <FileUploadField
        ariaLabel="Rules file"
        file={file}
        disabled
        onFileChange={vi.fn()}
        onClear={vi.fn()}
      />,
    );

    expect(screen.getByLabelText("Rules file")).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Clear selected file" })).toBeNull();
  });
});

describe("ChoiceIndicator", () => {
  it("supports accessible checkbox toggling and disabled state", async () => {
    const user = userEvent.setup();
    function Harness() {
      const [checked, setChecked] = useState(false);
      return (
        <label>
          <ChoiceIndicator
            type="checkbox"
            checked={checked}
            onChange={(event) => setChecked(event.target.checked)}
          />
          <span>Remember choice</span>
        </label>
      );
    }

    render(<Harness />);
    const checkbox = screen.getByRole("checkbox", { name: "Remember choice" });
    expect(checkbox).not.toBeChecked();
    await user.click(checkbox);
    expect(checkbox).toBeChecked();

    render(<ChoiceIndicator type="checkbox" ariaLabel="Locked option" disabled checked={false} onChange={vi.fn()} />);
    expect(screen.getByRole("checkbox", { name: "Locked option" })).toBeDisabled();
  });

  it("supports accessible radio group selection", async () => {
    const user = userEvent.setup();
    function Harness() {
      const [choice, setChoice] = useState("a");
      return (
        <div>
          <label>
            <ChoiceIndicator type="radio" name="mode" value="a" checked={choice === "a"} onChange={() => setChoice("a")} />
            <span>Alpha</span>
          </label>
          <label>
            <ChoiceIndicator type="radio" name="mode" value="b" checked={choice === "b"} onChange={() => setChoice("b")} />
            <span>Beta</span>
          </label>
        </div>
      );
    }

    render(<Harness />);
    const alpha = screen.getByRole("radio", { name: "Alpha" });
    const beta = screen.getByRole("radio", { name: "Beta" });
    expect(alpha).toBeChecked();
    expect(beta).not.toBeChecked();

    await user.click(beta);
    expect(alpha).not.toBeChecked();
    expect(beta).toBeChecked();
  });
});
