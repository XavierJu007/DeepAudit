import { useEffect, useId, useRef, useState, type DragEvent } from "react";
import { useTranslation } from "react-i18next";
import { FileArchive, Upload, X } from "lucide-react";
import { cn } from "@/shared/utils/utils";

export interface FileUploadFieldProps {
  accept?: string;
  disabled?: boolean;
  file?: File | null;
  fileName?: string | null;
  placeholder?: string;
  hint?: string;
  id?: string;
  ariaLabel?: string;
  className?: string;
  onFileChange: (file: File | null, input: HTMLInputElement) => void;
  onClear?: () => void;
}

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(2)} KB`;
  }
  return `${bytes} B`;
}

export function FileUploadField({
  accept,
  disabled = false,
  file = null,
  fileName = null,
  placeholder,
  hint,
  id,
  ariaLabel,
  className,
  onFileChange,
  onClear,
}: FileUploadFieldProps) {
  const { t: translate } = useTranslation();
  const generatedId = useId();
  const inputId = id ?? generatedId;
  const inputRef = useRef<HTMLInputElement>(null);
  const prevFileRef = useRef<File | null>(file);
  const [dragging, setDragging] = useState(false);

  useEffect(() => {
    if (prevFileRef.current && !file && inputRef.current) {
      inputRef.current.value = "";
    }
    prevFileRef.current = file;
  }, [file]);

  const displayName = file?.name ?? fileName ?? null;
  const hasSelection = Boolean(displayName);
  const canClear = Boolean(file || (fileName && onClear));

  const handleClear = () => {
    if (disabled) return;
    if (inputRef.current) {
      inputRef.current.value = "";
    }
    if (onClear) {
      onClear();
    } else if (inputRef.current) {
      onFileChange(null, inputRef.current);
    }
  };

  const handleDragOver = (event: DragEvent<HTMLDivElement>) => {
    if (disabled) return;
    event.preventDefault();
    event.stopPropagation();
    if (!dragging) setDragging(true);
  };

  const handleDragLeave = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    event.stopPropagation();
    const related = event.relatedTarget as Node | null;
    if (!related || !event.currentTarget.contains(related)) {
      setDragging(false);
    }
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    if (disabled) return;
    event.preventDefault();
    event.stopPropagation();
    setDragging(false);
    const dropped = event.dataTransfer.files?.[0] ?? null;
    if (inputRef.current) {
      onFileChange(dropped, inputRef.current);
    }
  };

  return (
    <div
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
      className={cn(
        "flex min-h-9 w-full items-center gap-2 rounded-sm border px-2.5 py-1.5 text-sm font-mono transition-colors focus-within:ring-2 focus-within:ring-primary/50 focus-within:ring-offset-1 focus-within:ring-offset-background",
        dragging
          ? "border-solid border-primary bg-primary/[0.07]"
          : hasSelection
            ? "border-solid border-border/90 bg-muted/25"
            : "border-dashed border-border/80 bg-background/80 hover:border-primary/50 hover:bg-muted/30",
        disabled && "cursor-not-allowed opacity-60",
        className
      )}
    >
      <input
        ref={inputRef}
        id={inputId}
        type="file"
        accept={accept}
        disabled={disabled}
        aria-label={ariaLabel}
        className="sr-only"
        onChange={(event) => {
          const nextFile = event.target.files?.[0] ?? null;
          onFileChange(nextFile, event.target);
        }}
      />
      <label
        htmlFor={inputId}
        className={cn(
          "flex min-w-0 flex-1 items-center gap-2",
          disabled ? "cursor-not-allowed" : "cursor-pointer"
        )}
      >
        {hasSelection ? (
          <FileArchive className="h-4 w-4 shrink-0 text-primary" aria-hidden="true" />
        ) : (
          <Upload className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
        )}
        <span className="min-w-0 flex-1">
          {hasSelection ? (
            <span className="flex min-w-0 items-baseline gap-2">
              <span className="truncate text-xs font-medium text-foreground">
                {displayName}
              </span>
              {file && (
                <span className="shrink-0 text-[11px] text-muted-foreground">
                  {formatBytes(file.size)}
                </span>
              )}
            </span>
          ) : (
            <span className="block truncate text-xs text-muted-foreground">
              {placeholder ?? translate("common:dropFileOrClick")}
            </span>
          )}
          {!hasSelection && hint && (
            <span className="block truncate text-[11px] text-muted-foreground/80">
              {hint}
            </span>
          )}
        </span>
        {!hasSelection && (
          <span className="shrink-0 text-[11px] text-primary">
            {translate("common:chooseFile")}
          </span>
        )}
      </label>
      {canClear && !disabled && (
        <button
          type="button"
          onClick={handleClear}
          aria-label={translate("common:clearFile")}
          className="flex h-6 w-6 shrink-0 items-center justify-center rounded-sm text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-primary/60"
        >
          <X className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
