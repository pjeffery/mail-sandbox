/**
 * Repository-wide named-import layout formatter.
 *
 * Prettier 3 reflows short named imports into one line and longer imports into
 * multiple lines. Our convention is independent of width: two or more named
 * bindings means one name per line, including `import type` and aliased names.
 *
 * Run with --write after Prettier; use --check in CI. This deliberately handles
 * only syntax-level import declarations, not text matched by a regex, and does
 * not reorder, rename or merge imports.
 */
import {
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import ts from "typescript";

const codeExtension = /\.(?:[cm]?[jt]s|[jt]sx)$/;

// This must work inside the minimal Docker build stage. Neither the Git
// executable nor the .git directory is available in that image.
const ignoredDirectories = new Set([
  ".git", ".github", "node_modules", "dist", "var", "coverage",
  "vendor", "test-results", "playwright-report", ".cache", ".tmp",
]);

export function sourceFiles(): string[] {
  const files: string[] = [];
  const walk = (directory: string) => {
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
      const path = directory === "." ? entry.name : `${directory}/${entry.name}`;
      if (entry.isDirectory()) {
        if (!ignoredDirectories.has(entry.name) && !entry.name.startsWith("."))
          walk(path);
      } else if (entry.isFile() && codeExtension.test(path)) {
        files.push(path);
      }
    }
  };
  walk(".");
  return files.sort();
}

export function normalizeNamedImports(filename: string, text: string): string {
  const source = ts.createSourceFile(
    filename,
    text,
    ts.ScriptTarget.Latest,
    true,
  );
  const replacements: Array<{ start: number; end: number; value: string }> = [];
  const lineEnding = text.includes("\r\n") ? "\r\n" : "\n";

  for (const node of source.statements) {
    if (!ts.isImportDeclaration(node)) continue;
    const named = node.importClause?.namedBindings;
    if (!named || !ts.isNamedImports(named) || named.elements.length < 2)
      continue;

    const start = named.getStart(source);
    const end = named.getEnd();
    const names = named.elements.map((element) => element.getText(source));
    // Never drop future comments inside a named import by rebuilding it.
    const original = text.slice(start, end);
    if (original.includes("/*") || original.includes("//")) {
      throw new Error(
        `${filename}:${source.getLineAndCharacterOfPosition(start).line + 1}: ` +
          "Named import contains comments; format this declaration manually",
      );
    }
    const indentStart = text.lastIndexOf("\n", start - 1) + 1;
    const baseIndent = /^\s*/.exec(text.slice(indentStart, start))?.[0] ?? "";
    const desired = [
      "{",
      ...names.map((name) => `${baseIndent}  ${name},`),
      `${baseIndent}}`,
    ].join(lineEnding);

    if (original !== desired) {
      replacements.push({ start, end, value: desired });
    }
  }

  let result = text;
  // Reverse-order substitution preserves the original AST offsets.
  for (const edit of replacements.reverse()) {
    result = result.slice(0, edit.start) + edit.value + result.slice(edit.end);
  }
  return result;
}

export function inconsistentImports(): string[] {
  const problems: string[] = [];
  for (const filename of sourceFiles()) {
    const original = readFileSync(filename, "utf8");
    if (normalizeNamedImports(filename, original) !== original)
      problems.push(filename);
  }
  return problems;
}

if (
  process.argv[1]?.replace(/\\/g, "/").endsWith("/scripts/format-imports.ts")
) {
  const mode = process.argv[2];
  if (mode !== "--write" && mode !== "--check") {
    console.error("Usage: tsx scripts/format-imports.ts --write|--check");
    process.exitCode = 2;
  } else {
    const changed: string[] = [];
    for (const filename of sourceFiles()) {
      const original = readFileSync(filename, "utf8");
      const normalized = normalizeNamedImports(filename, original);
      if (normalized === original) continue;
      changed.push(filename);
      if (mode === "--write") writeFileSync(filename, normalized);
    }
    if (changed.length) {
      console.log(
        `${mode === "--write" ? "Formatted" : "Incorrect import layout in"} ` +
          `${changed.length} file(s):\n${changed.join("\n")}`,
      );
      if (mode === "--check") process.exitCode = 1;
    } else {
      console.log("Named imports are consistently one-per-line");
    }
  }
}
