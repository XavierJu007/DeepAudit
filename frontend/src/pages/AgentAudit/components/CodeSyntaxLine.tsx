import { memo } from "react";
import { cn } from "@/shared/utils/utils";

export type CodeLanguage =
  | "python"
  | "javascript"
  | "typescript"
  | "java"
  | "kotlin"
  | "go"
  | "php"
  | "c"
  | "cpp"
  | "rust"
  | "sql"
  | "yaml"
  | "json"
  | "generic";

export type CodeTokenKind =
  | "plain"
  | "keyword"
  | "string"
  | "comment"
  | "number"
  | "decorator"
  | "call"
  | "key";

export interface CodeToken {
  kind: CodeTokenKind;
  value: string;
}

const LANGUAGE_ALIASES: Record<string, CodeLanguage> = {
  py: "python",
  python: "python",
  python3: "python",
  pyi: "python",
  js: "javascript",
  jsx: "javascript",
  mjs: "javascript",
  cjs: "javascript",
  javascript: "javascript",
  ts: "typescript",
  tsx: "typescript",
  mts: "typescript",
  cts: "typescript",
  typescript: "typescript",
  java: "java",
  kt: "kotlin",
  kts: "kotlin",
  kotlin: "kotlin",
  go: "go",
  golang: "go",
  php: "php",
  phtml: "php",
  c: "c",
  h: "c",
  cpp: "cpp",
  cc: "cpp",
  cxx: "cpp",
  hpp: "cpp",
  hxx: "cpp",
  "c++": "cpp",
  rs: "rust",
  rust: "rust",
  sql: "sql",
  postgres: "sql",
  postgresql: "sql",
  mysql: "sql",
  sqlite: "sql",
  yaml: "yaml",
  yml: "yaml",
  json: "json",
  jsonc: "json",
};

const KEYWORDS_BY_LANG: Record<CodeLanguage, ReadonlySet<string>> = {
  python: new Set([
    "and", "as", "assert", "async", "await", "break", "case", "class", "continue",
    "def", "del", "elif", "else", "except", "False", "finally", "for", "from",
    "global", "if", "import", "in", "is", "lambda", "match", "None", "nonlocal",
    "not", "or", "pass", "raise", "return", "self", "True", "try", "while", "with",
    "yield",
  ]),
  javascript: new Set([
    "async", "await", "break", "case", "catch", "class", "const", "continue",
    "debugger", "default", "delete", "do", "else", "export", "extends", "false",
    "finally", "for", "from", "function", "if", "import", "in", "instanceof", "let",
    "new", "null", "of", "return", "static", "super", "switch", "this", "throw",
    "true", "try", "typeof", "undefined", "var", "void", "while", "with", "yield",
  ]),
  typescript: new Set([
    "abstract", "any", "as", "async", "await", "boolean", "break", "case", "catch",
    "class", "const", "continue", "debugger", "declare", "default", "delete", "do",
    "else", "enum", "export", "extends", "false", "finally", "for", "from",
    "function", "if", "implements", "import", "in", "instanceof", "interface", "is",
    "keyof", "let", "module", "namespace", "never", "new", "null", "number", "of",
    "override", "private", "protected", "public", "readonly", "return", "satisfies",
    "static", "string", "super", "switch", "this", "throw", "true", "try", "type",
    "typeof", "undefined", "unknown", "var", "void", "while", "with", "yield",
  ]),
  java: new Set([
    "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char",
    "class", "const", "continue", "default", "do", "double", "else", "enum",
    "extends", "false", "final", "finally", "float", "for", "if", "implements",
    "import", "instanceof", "int", "interface", "long", "native", "new", "null",
    "package", "private", "protected", "public", "record", "return", "sealed",
    "short", "static", "super", "switch", "synchronized", "this", "throw", "throws",
    "transient", "true", "try", "var", "void", "volatile", "while",
  ]),
  kotlin: new Set([
    "abstract", "annotation", "as", "break", "by", "catch", "class", "companion",
    "const", "constructor", "continue", "data", "do", "else", "enum", "false",
    "final", "finally", "for", "fun", "if", "import", "in", "init", "inline",
    "interface", "internal", "is", "lateinit", "null", "object", "open", "out",
    "override", "package", "private", "protected", "public", "return", "sealed",
    "super", "suspend", "this", "throw", "true", "try", "typealias", "val", "var",
    "when", "where", "while",
  ]),
  go: new Set([
    "break", "case", "chan", "const", "continue", "default", "defer", "else",
    "fallthrough", "false", "for", "func", "go", "goto", "if", "import",
    "interface", "iota", "map", "nil", "package", "range", "return", "select",
    "struct", "switch", "true", "type", "var",
  ]),
  php: new Set([
    "abstract", "and", "array", "as", "break", "callable", "case", "catch", "class",
    "clone", "const", "continue", "declare", "default", "die", "do", "echo", "else",
    "elseif", "empty", "enum", "extends", "false", "final", "finally", "fn", "for",
    "foreach", "function", "global", "if", "implements", "include", "include_once",
    "instanceof", "interface", "isset", "match", "namespace", "new", "null", "or",
    "print", "private", "protected", "public", "readonly", "require", "require_once",
    "return", "self", "static", "switch", "throw", "trait", "true", "try", "unset",
    "use", "var", "while", "xor", "yield",
  ]),
  c: new Set([
    "auto", "break", "case", "char", "const", "continue", "default", "do", "double",
    "else", "enum", "extern", "float", "for", "goto", "if", "inline", "int", "long",
    "NULL", "register", "restrict", "return", "short", "signed", "sizeof", "static",
    "struct", "switch", "typedef", "union", "unsigned", "void", "volatile", "while",
    "true", "false",
  ]),
  cpp: new Set([
    "alignas", "alignof", "auto", "bool", "break", "case", "catch", "char", "class",
    "const", "constexpr", "consteval", "continue", "decltype", "default", "delete",
    "do", "double", "else", "enum", "explicit", "extern", "false", "final", "float",
    "for", "friend", "goto", "if", "inline", "int", "long", "mutable", "namespace",
    "new", "noexcept", "NULL", "nullptr", "operator", "override", "private",
    "protected", "public", "register", "return", "short", "signed", "sizeof",
    "static", "struct", "switch", "template", "this", "throw", "true", "try",
    "typedef", "typename", "union", "unsigned", "using", "virtual", "void",
    "volatile", "while",
  ]),
  rust: new Set([
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else",
    "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop",
    "match", "mod", "move", "mut", "pub", "ref", "return", "Self", "self", "static",
    "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while",
  ]),
  sql: new Set([
    "add", "all", "alter", "and", "as", "asc", "between", "by", "case", "cast",
    "constraint", "create", "cross", "default", "delete", "desc", "distinct",
    "drop", "else", "end", "exists", "false", "from", "full", "group", "having",
    "in", "index", "inner", "insert", "into", "is", "join", "key", "left", "like",
    "limit", "not", "null", "offset", "on", "or", "order", "outer", "primary",
    "right", "select", "set", "table", "then", "true", "union", "unique", "update",
    "values", "view", "when", "where", "with",
  ]),
  yaml: new Set(["true", "false", "null", "yes", "no", "on", "off"]),
  json: new Set(["true", "false", "null"]),
  generic: new Set([
    "async", "await", "break", "case", "catch", "class", "const", "continue",
    "def", "default", "else", "export", "false", "False", "for", "from", "func",
    "function", "if", "import", "in", "interface", "let", "new", "nil", "None",
    "null", "private", "public", "return", "static", "struct", "switch", "throw",
    "true", "True", "try", "type", "var", "void", "while",
  ]),
};

const SLASH_COMMENT_LANGS = new Set<CodeLanguage>([
  "javascript", "typescript", "java", "kotlin", "go", "php", "c", "cpp", "rust",
  "json", "generic",
]);

const HASH_COMMENT_LANGS = new Set<CodeLanguage>(["python", "php", "yaml", "generic"]);

const DECORATOR_LANGS = new Set<CodeLanguage>([
  "python", "javascript", "typescript", "java", "kotlin", "php", "generic",
]);

const BACKTICK_LANGS = new Set<CodeLanguage>(["javascript", "typescript", "go", "sql", "generic"]);

const TOKEN_CLASS: Record<CodeTokenKind, string> = {
  plain: "",
  keyword: "font-medium text-primary",
  string: "text-diff-add",
  comment: "italic text-muted-foreground",
  number: "text-severity-low",
  decorator: "text-severity-medium",
  call: "text-brand-secondary",
  key: "text-severity-high",
};

function isIdentStart(ch: string, lang: CodeLanguage): boolean {
  if (/[A-Za-z_]/.test(ch)) return true;
  if (lang === "php" && ch === "$") return true;
  return false;
}

function isIdentPart(ch: string): boolean {
  return /[A-Za-z0-9_]/.test(ch);
}

function isDigit(ch: string): boolean {
  return ch >= "0" && ch <= "9";
}

function isHexDigit(ch: string): boolean {
  return /[0-9A-Fa-f_]/.test(ch);
}

function pushToken(tokens: CodeToken[], kind: CodeTokenKind, value: string): void {
  if (!value) return;
  const last = tokens[tokens.length - 1];
  if (last && last.kind === kind && kind === "plain") {
    last.value += value;
    return;
  }
  tokens.push({ kind, value });
}

function readQuotedString(text: string, start: number, quote: string): number {
  const len = text.length;
  // Handle Python-style triple quotes on a single line.
  if (
    (quote === '"' || quote === "'") &&
    text[start + 1] === quote &&
    text[start + 2] === quote
  ) {
    const closeIdx = text.indexOf(quote.repeat(3), start + 3);
    return closeIdx === -1 ? len : closeIdx + 3;
  }
  let i = start + 1;
  while (i < len) {
    const ch = text[i];
    if (ch === "\\") {
      i += 2;
      continue;
    }
    if (ch === quote) {
      return i + 1;
    }
    i += 1;
  }
  return len;
}

function readRustCharOrSkipLifetime(text: string, start: number): number | null {
  if (start + 2 >= text.length) return null;
  if (text[start + 1] === "\\") {
    let i = start + 2;
    while (i < text.length && i <= start + 8) {
      if (text[i] === "'") return i + 1;
      i += 1;
    }
    return null;
  }
  if (text[start + 2] === "'") {
    return start + 3;
  }
  return null;
}

function readNumber(text: string, start: number): number {
  const len = text.length;
  let i = start;
  if (text[i] === "0" && i + 1 < len) {
    const next = text[i + 1].toLowerCase();
    if (next === "x") {
      i += 2;
      while (i < len && isHexDigit(text[i])) i += 1;
      return i;
    }
    if (next === "b") {
      i += 2;
      while (i < len && /[01_]/.test(text[i])) i += 1;
      return i;
    }
    if (next === "o") {
      i += 2;
      while (i < len && /[0-7_]/.test(text[i])) i += 1;
      return i;
    }
  }
  while (i < len && (isDigit(text[i]) || text[i] === "_")) i += 1;
  if (i < len && text[i] === "." && i + 1 < len && isDigit(text[i + 1])) {
    i += 1;
    while (i < len && (isDigit(text[i]) || text[i] === "_")) i += 1;
  }
  if (i < len && (text[i] === "e" || text[i] === "E")) {
    let exp = i + 1;
    if (exp < len && (text[exp] === "+" || text[exp] === "-")) exp += 1;
    if (exp < len && isDigit(text[exp])) {
      i = exp + 1;
      while (i < len && isDigit(text[i])) i += 1;
    }
  }
  while (i < len && /[uifLln]/.test(text[i])) i += 1;
  return i;
}

export function resolveCodeLanguage(language?: string, filePath?: string): CodeLanguage {
  if (language) {
    const normalized = language.trim().toLowerCase();
    if (Object.prototype.hasOwnProperty.call(LANGUAGE_ALIASES, normalized)) {
      return LANGUAGE_ALIASES[normalized];
    }
  }
  if (filePath) {
    const dot = filePath.lastIndexOf(".");
    if (dot !== -1 && dot < filePath.length - 1) {
      const ext = filePath.slice(dot + 1).toLowerCase();
      if (Object.prototype.hasOwnProperty.call(LANGUAGE_ALIASES, ext)) {
        return LANGUAGE_ALIASES[ext];
      }
    }
  }
  return "generic";
}

export function tokenizeCodeLine(text: string, language?: string): CodeToken[] {
  const lang = resolveCodeLanguage(language);
  const keywords = KEYWORDS_BY_LANG[lang];
  const tokens: CodeToken[] = [];
  const len = text.length;
  let i = 0;

  // Handle YAML key prefix cleanly before general tokenization.
  if (lang === "yaml") {
    const yamlMatch = text.match(/^(\s*(?:-\s+)?)([A-Za-z0-9_."'-]+)(?=\s*:(?:\s|$))/);
    if (yamlMatch && !yamlMatch[2].startsWith("#")) {
      if (yamlMatch[1]) pushToken(tokens, "plain", yamlMatch[1]);
      pushToken(tokens, "key", yamlMatch[2]);
      i = yamlMatch[0].length;
    }
  }

  // Handle C/C++ preprocessor directives and Rust attributes.
  if (lang === "c" || lang === "cpp") {
    const preprocMatch = text.match(/^(\s*)(#[A-Za-z_][A-Za-z0-9_]*)/);
    if (preprocMatch) {
      if (preprocMatch[1]) pushToken(tokens, "plain", preprocMatch[1]);
      pushToken(tokens, "decorator", preprocMatch[2]);
      i = preprocMatch[0].length;
    }
  } else if (lang === "rust") {
    const attrMatch = text.match(/^(\s*)(#!?\[[^\]]*\]?)/);
    if (attrMatch) {
      if (attrMatch[1]) pushToken(tokens, "plain", attrMatch[1]);
      pushToken(tokens, "decorator", attrMatch[2]);
      i = attrMatch[0].length;
    }
  }

  while (i < len) {
    const ch = text[i];
    const next = i + 1 < len ? text[i + 1] : "";

    // Line comments: // ...
    if (SLASH_COMMENT_LANGS.has(lang) && ch === "/" && next === "/") {
      pushToken(tokens, "comment", text.slice(i));
      break;
    }

    // Block comment slice on a single line: /* ... */
    if (SLASH_COMMENT_LANGS.has(lang) && ch === "/" && next === "*") {
      const closeIdx = text.indexOf("*/", i + 2);
      const end = closeIdx === -1 ? len : closeIdx + 2;
      pushToken(tokens, "comment", text.slice(i, end));
      i = end;
      continue;
    }

    // SQL line comments: -- ...
    if (lang === "sql" && ch === "-" && next === "-") {
      pushToken(tokens, "comment", text.slice(i));
      break;
    }

    // Hash comments (Python, PHP, YAML, generic). In YAML require start-of-line or leading whitespace.
    if (
      HASH_COMMENT_LANGS.has(lang) &&
      ch === "#" &&
      (lang !== "yaml" || i === 0 || /\s/.test(text[i - 1]))
    ) {
      pushToken(tokens, "comment", text.slice(i));
      break;
    }

    // Decorators / annotations: @decorator
    if (DECORATOR_LANGS.has(lang) && ch === "@" && /[A-Za-z_]/.test(next)) {
      let end = i + 2;
      while (end < len && (isIdentPart(text[end]) || text[end] === ".")) end += 1;
      pushToken(tokens, "decorator", text.slice(i, end));
      i = end;
      continue;
    }

    // Python prefixed string literals (f"...", r"...", b"...", u"...").
    if (
      lang === "python" &&
      /[rRbBfFuU]/.test(ch) &&
      (next === '"' || next === "'") &&
      (i === 0 || !isIdentPart(text[i - 1]))
    ) {
      const end = readQuotedString(text, i + 1, next);
      pushToken(tokens, "string", text.slice(i, end));
      i = end;
      continue;
    }

    // Rust char literals vs lifetimes.
    if (lang === "rust" && ch === "'") {
      const charEnd = readRustCharOrSkipLifetime(text, i);
      if (charEnd !== null) {
        pushToken(tokens, "string", text.slice(i, charEnd));
        i = charEnd;
        continue;
      }
      pushToken(tokens, "plain", ch);
      i += 1;
      continue;
    }

    // Quoted strings (double, single, or language-enabled backtick).
    if (ch === '"' || ch === "'" || (ch === "`" && BACKTICK_LANGS.has(lang))) {
      const end = readQuotedString(text, i, ch);
      const tokenText = text.slice(i, end);
      if (lang === "json" && ch === '"') {
        let look = end;
        while (look < len && (text[look] === " " || text[look] === "\t")) look += 1;
        if (text[look] === ":") {
          pushToken(tokens, "key", tokenText);
          i = end;
          continue;
        }
      }
      pushToken(tokens, "string", tokenText);
      i = end;
      continue;
    }

    // Numbers
    if (isDigit(ch) && (i === 0 || !isIdentPart(text[i - 1]))) {
      const end = readNumber(text, i);
      pushToken(tokens, "number", text.slice(i, end));
      i = end;
      continue;
    }

    // Identifiers, keywords, and function calls
    if (isIdentStart(ch, lang)) {
      let end = i + 1;
      while (end < len && isIdentPart(text[end])) end += 1;
      const word = text.slice(i, end);
      const isKeyword =
        lang === "sql" || lang === "yaml"
          ? keywords.has(word.toLowerCase()) || keywords.has(word)
          : keywords.has(word);
      if (isKeyword) {
        pushToken(tokens, "keyword", word);
      } else if (text[end] === "(") {
        pushToken(tokens, "call", word);
      } else {
        pushToken(tokens, "plain", word);
      }
      i = end;
      continue;
    }

    pushToken(tokens, "plain", ch);
    i += 1;
  }

  return tokens;
}

export interface CodeSyntaxLineProps {
  text: string;
  language?: string;
  className?: string;
}

export const CodeSyntaxLine = memo(function CodeSyntaxLine({
  text,
  language,
  className,
}: CodeSyntaxLineProps) {
  if (!text) {
    return <span className={cn("whitespace-pre", className)} />;
  }
  const tokens = tokenizeCodeLine(text, language);
  return (
    <span className={cn("whitespace-pre", className)}>
      {tokens.map((token, idx) =>
        token.kind === "plain" ? (
          token.value
        ) : (
          <span key={idx} className={TOKEN_CLASS[token.kind]}>
            {token.value}
          </span>
        ),
      )}
    </span>
  );
});
