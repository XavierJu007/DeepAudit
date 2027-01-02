import { memo, useCallback } from "react";
import { useTranslation } from "react-i18next";
import { Terminal } from "lucide-react";

export const PreviewSkeleton = memo(function PreviewSkeleton() {
  return (
    <div className="space-y-4 p-6 animate-pulse">
      <div className="h-5 bg-muted/40 rounded w-2/3" />
      <div className="space-y-2">
        <div className="h-3.5 bg-muted/30 rounded w-full" />
        <div className="h-3.5 bg-muted/30 rounded w-5/6" />
        <div className="h-3.5 bg-muted/30 rounded w-4/6" />
      </div>
      <div className="h-24 bg-muted/25 rounded" />
      <div className="space-y-2">
        <div className="h-3.5 bg-muted/30 rounded w-full" />
        <div className="h-3.5 bg-muted/30 rounded w-3/4" />
      </div>
    </div>
  );
});

export const MarkdownPreview = memo(function MarkdownPreview({
  content,
  searchQuery = "",
}: {
  content: string;
  searchQuery?: string;
}) {
  const highlightText = useCallback((text: string, query: string) => {
    if (!query) return text;
    const regex = new RegExp(`(${query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "gi");
    return text.split(regex).map((part, i) =>
      i % 2 === 1 ? (
        <mark key={i} className="bg-primary/30 text-foreground px-0.5 rounded">
          {part}
        </mark>
      ) : (
        part
      ),
    );
  }, []);

  const renderInline = (text: string) => {
    const tokens = text.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
    return tokens.map((token, i) => {
      if (token.startsWith("**") && token.endsWith("**") && token.length > 4) {
        return (
          <strong key={i} className="text-foreground font-semibold">
            {highlightText(token.slice(2, -2), searchQuery)}
          </strong>
        );
      }
      if (token.startsWith("`") && token.endsWith("`") && token.length > 2) {
        return (
          <code
            key={i}
            className="px-1 py-0.5 mx-0.5 rounded bg-surface-sunken border border-border/60 font-mono text-xs text-foreground"
          >
            {highlightText(token.slice(1, -1), searchQuery)}
          </code>
        );
      }
      return <span key={i}>{highlightText(token, searchQuery)}</span>;
    });
  };

  const lines = content.split("\n");
  const elements: React.ReactNode[] = [];
  let inCodeBlock = false;
  let codeContent: string[] = [];
  let codeLanguage = "";

  lines.forEach((line, index) => {
    if (line.startsWith("```")) {
      if (inCodeBlock) {
        elements.push(
          <div
            key={`code-${index}`}
            className="my-3 rounded border border-border/60 bg-surface-sunken overflow-hidden"
          >
            <div className="flex items-center justify-between px-3 py-1.5 border-b border-border/50 text-[11px] font-mono text-muted-foreground uppercase">
              <span>{codeLanguage || "code"}</span>
              <Terminal className="w-3 h-3" />
            </div>
            <pre className="p-3 text-xs font-mono text-foreground overflow-x-auto leading-5">
              {codeContent.map((codeLine, i) => (
                <div key={i}>{highlightText(codeLine, searchQuery) || " "}</div>
              ))}
            </pre>
          </div>,
        );
        codeContent = [];
        codeLanguage = "";
        inCodeBlock = false;
      } else {
        inCodeBlock = true;
        codeLanguage = line.slice(3).trim();
      }
      return;
    }

    if (inCodeBlock) {
      codeContent.push(line);
      return;
    }

    if (line.startsWith("# ")) {
      elements.push(
        <h1
          key={index}
          className="text-lg font-semibold text-foreground mt-5 first:mt-0 mb-3 pb-2 border-b border-border/60"
        >
          {highlightText(line.slice(2), searchQuery)}
        </h1>,
      );
      return;
    }
    if (line.startsWith("## ")) {
      elements.push(
        <h2 key={index} className="text-base font-semibold text-foreground mt-5 mb-2">
          {highlightText(line.slice(3), searchQuery)}
        </h2>,
      );
      return;
    }
    if (line.startsWith("### ")) {
      elements.push(
        <h3
          key={index}
          className="text-sm font-semibold text-foreground mt-4 mb-1.5 pl-2.5 border-l-2 border-primary/60"
        >
          {highlightText(line.slice(4), searchQuery)}
        </h3>,
      );
      return;
    }
    if (/^---+$/.test(line)) {
      elements.push(<hr key={index} className="my-4 border-border/60" />);
      return;
    }
    if (/^[-*]\s/.test(line)) {
      elements.push(
        <div key={index} className="flex gap-2.5 text-sm text-foreground ml-2 my-1">
          <span className="text-primary mt-1.5 text-[10px]">●</span>
          <span className="flex-1 leading-relaxed">{renderInline(line.slice(2))}</span>
        </div>,
      );
      return;
    }
    if (line.includes("**") || line.includes("`")) {
      elements.push(
        <p key={index} className="text-sm text-foreground my-1.5 leading-relaxed">
          {renderInline(line)}
        </p>,
      );
      return;
    }
    if (line.trim() === "") {
      elements.push(<div key={index} className="h-2" />);
      return;
    }
    elements.push(
      <p key={index} className="text-sm text-foreground my-1.5 leading-relaxed">
        {highlightText(line, searchQuery)}
      </p>,
    );
  });

  return <div className="max-w-none">{elements}</div>;
});

export const JsonPreview = memo(function JsonPreview({
  content,
  searchQuery = "",
}: {
  content: string;
  searchQuery?: string;
}) {
  const renderHighlightedJson = (jsonText: string) => {
    if (searchQuery) {
      const regex = new RegExp(`(${searchQuery.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "gi");
      return jsonText.split(regex).map((part, idx) =>
        idx % 2 === 1 ? (
          <mark key={idx} className="bg-primary/30 text-foreground px-0.5 rounded">
            {part}
          </mark>
        ) : (
          <span key={idx}>{part}</span>
        ),
      );
    }
    const tokenRegex =
      /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
    const nodes: React.ReactNode[] = [];
    let lastIndex = 0;
    let key = 0;
    let match: RegExpExecArray | null;
    while ((match = tokenRegex.exec(jsonText)) !== null) {
      if (match.index > lastIndex) nodes.push(jsonText.slice(lastIndex, match.index));
      const [full, strToken, colonSuffix, boolNull] = match;
      if (strToken !== undefined) {
        if (colonSuffix) {
          nodes.push(
            <span key={key++} className="text-violet-600 dark:text-violet-400">
              {strToken}
            </span>,
          );
          nodes.push(colonSuffix);
        } else {
          nodes.push(
            <span key={key++} className="text-emerald-600 dark:text-emerald-400">
              {strToken}
            </span>,
          );
        }
      } else if (boolNull !== undefined) {
        nodes.push(
          <span
            key={key++}
            className={
              boolNull === "null" ? "text-muted-foreground" : "text-sky-600 dark:text-sky-400"
            }
          >
            {boolNull}
          </span>,
        );
      } else {
        nodes.push(
          <span key={key++} className="text-amber-600 dark:text-amber-400">
            {full}
          </span>,
        );
      }
      lastIndex = match.index + full.length;
    }
    if (lastIndex < jsonText.length) nodes.push(jsonText.slice(lastIndex));
    return nodes;
  };

  return (
    <pre className="text-xs font-mono text-foreground whitespace-pre-wrap leading-5">
      {renderHighlightedJson(content)}
    </pre>
  );
});

export const HtmlSourcePreview = memo(function HtmlSourcePreview({
  content,
  searchQuery = "",
}: {
  content: string;
  searchQuery?: string;
}) {
  const { t: translate } = useTranslation();
  const truncatedContent = content.slice(0, 5000);
  const isTruncated = content.length > 5000;

  const renderHighlightedHtml = (html: string) => {
    if (searchQuery) {
      const regex = new RegExp(`(${searchQuery.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "gi");
      return html.split(regex).map((part, idx) =>
        idx % 2 === 1 ? (
          <mark key={idx} className="bg-primary/30 text-foreground px-0.5 rounded">
            {part}
          </mark>
        ) : (
          <span key={idx}>{part}</span>
        ),
      );
    }
    const tokenRegex =
      /(<!DOCTYPE[^>]*>|<\/?[a-zA-Z][a-zA-Z0-9-]*|\s+[a-zA-Z-:]+(?==)|"[^"]*"|\/?>)/gi;
    const nodes: React.ReactNode[] = [];
    let lastIndex = 0;
    let key = 0;
    let match: RegExpExecArray | null;
    while ((match = tokenRegex.exec(html)) !== null) {
      if (match.index > lastIndex) nodes.push(html.slice(lastIndex, match.index));
      const token = match[0];
      let cls = "text-muted-foreground";
      if (token.startsWith("<!DOCTYPE")) cls = "text-muted-foreground";
      else if (token.startsWith("<") || token === ">" || token === "/>")
        cls = "text-rose-500 dark:text-rose-400";
      else if (token.startsWith('"')) cls = "text-emerald-600 dark:text-emerald-400";
      else cls = "text-amber-600 dark:text-amber-400";
      nodes.push(
        <span key={key++} className={cls}>
          {token}
        </span>,
      );
      lastIndex = match.index + token.length;
    }
    if (lastIndex < html.length) nodes.push(html.slice(lastIndex));
    return nodes;
  };

  return (
    <div>
      <pre className="text-xs font-mono text-muted-foreground whitespace-pre-wrap leading-5">
        {renderHighlightedHtml(truncatedContent)}
      </pre>
      {isTruncated && (
        <p className="mt-4 pt-3 border-t border-border/60 text-center text-xs text-muted-foreground">
          {translate("agent:previewTruncatedDownloadTheReportToSeeTheFull")}
        </p>
      )}
    </div>
  );
});
