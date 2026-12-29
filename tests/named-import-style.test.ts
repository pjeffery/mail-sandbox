import { test } from "node:test";
import assert from "node:assert/strict";
import {
  inconsistentImports,
  normalizeNamedImports,
  sourceFiles,
} from "../scripts/format-imports.js";

test("all repository multi-name imports use one name per line", () => {
  assert.deepEqual(
    inconsistentImports(),
    [],
    "Run npm run format:imports to normalise named imports across the repository",
  );
});

test("the formatter handles value/type imports, aliases, and inline-to-multiline transitions", () => {
  const input = [
    'import type { First, Second } from "lib";',
    'import { foo as bar, type Baz } from "another";',
    'import { unchanged } from "third";',
    "",
  ].join("\n");
  const output = normalizeNamedImports("fixture.ts", input);
  assert.equal(
    output,
    [
      "import type {",
      "  First,",
      "  Second,",
      '} from "lib";',
      "import {",
      "  foo as bar,",
      "  type Baz,",
      '} from "another";',
      'import { unchanged } from "third";',
      "",
    ].join("\n"),
  );
  assert.equal(normalizeNamedImports("fixture.ts", output), output);
});

test("import formatter preserves import comments rather than dropping them", () => {
  assert.throws(
    () =>
      normalizeNamedImports(
        "commented.ts",
        'import { one, /* reason */ two } from "mod";',
      ),
    /format this declaration manually/,
  );
});


test("source discovery works without Git or repository metadata (Docker build)", () => {
  const original = process.env.PATH;
  try {
    process.env.PATH = "/nonexistent";
    const files = sourceFiles();
    assert.ok(files.length >= 80, "all application and test source is scanned");
    assert.ok(files.includes("apps/api/src/send.ts"));
    assert.ok(files.includes("scripts/format-imports.ts"));
    assert.ok(files.every((name) => !name.startsWith("node_modules/") && !name.startsWith("dist/")));
  } finally {
    process.env.PATH = original;
  }
});
