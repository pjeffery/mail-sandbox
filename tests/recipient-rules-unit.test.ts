import test from "node:test";
import assert from "node:assert/strict";

process.env.DATABASE_URL ??= "postgresql://localhost/unused";
const { normalizeRecipientPattern, recipientPatternMatches } =
  await import("../packages/database/src/recipient-rules.js");

test("recipient rules require explicit domain and bounded local wildcard", () => {
  assert.equal(
    normalizeRecipientPattern("PJEFFERY+*@GMAIL.COM"),
    "pjeffery+*@gmail.com",
  );
  assert.equal(
    recipientPatternMatches(
      "pjeffery+*@gmail.com",
      "pjeffery+sample-school@gmail.com",
    ),
    true,
  );
  assert.equal(
    recipientPatternMatches("pjeffery+*@gmail.com", "other@gmail.com"),
    false,
  );
  assert.throws(() => normalizeRecipientPattern("*@gmail.com"), /bounded/);
  assert.throws(
    () => normalizeRecipientPattern("pjeffery+*@*.com"),
    /domain must be explicit/,
  );
});
