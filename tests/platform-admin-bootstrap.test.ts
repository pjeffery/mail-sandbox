import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

test("Platform Admin initialises administration activity before bootstrap", async () => {
  const source = await readFile("apps/web/public/platform.js", "utf8");

  const declaration = source.indexOf(
    "let loadAdministrationActivity = async () => {};",
  );
  const assignment = source.indexOf(
    "loadAdministrationActivity = async function loadAdministrationActivityImpl()",
  );
  const bootstrap = source.lastIndexOf("void bootstrap();");

  assert.notEqual(declaration, -1, "shared activity loader declaration is missing");
  assert.notEqual(assignment, -1, "activity loader implementation is not exported to shared scope");
  assert.notEqual(bootstrap, -1, "Platform Admin bootstrap call is missing");
  assert.ok(
    declaration < assignment && assignment < bootstrap,
    "activity loader must be initialised before Platform Admin bootstrap runs",
  );
  assert.equal(
    source.includes("async function loadAdministrationActivity()"),
    false,
    "activity loader must not be trapped inside the Tenant-management closure",
  );
});
