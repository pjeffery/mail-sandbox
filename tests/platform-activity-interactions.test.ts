import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { runInNewContext } from "node:vm";
import { createRequire } from "node:module";

type TestWindow = {
  document: Document;
  Event: new (type: string) => Event;
  close: () => void;
};
const require = createRequire(import.meta.url);
const { JSDOM } = require("jsdom") as {
  JSDOM: new (html: string) => { window: TestWindow };
};

test("hover previews day figures, click pins selection and restore returns period totals", async () => {
  const script = await readFile(
    new URL("../apps/web/public/platform.js", import.meta.url),
    "utf8",
  );
  const start = script.indexOf("function formatActivityDay(");
  const end = script.indexOf("function renderDomainList()", start);
  assert.ok(start >= 0 && end > start, "activity renderer source available");

  const dom = new JSDOM(`<!doctype html>
    <div id="daily-chart"></div>
    <div id="activity-caption"></div>
    <div id="activity-selection-status"></div>
    <button id="activity-reset" disabled>Restore period totals</button>
    <div id="activity-summary"></div>
    <div id="delivery-chart"></div>`);
  const { document } = dom.window;
  const node = (tag: string, value?: string | number, className?: string) => {
    const el = document.createElement(tag);
    if (value !== undefined) el.textContent = String(value);
    if (className) el.className = className;
    return el;
  };
  const context = {
    document,
    node,
    $: (id: string) => document.getElementById(id),
    currentActivity: null,
    selectedActivityDay: null,
    hoveredActivityDay: null,
  };
  runInNewContext(script.slice(start, end), context);
  // Explicitly wire the restore button as Platform Admin does during bootstrap.
  document.getElementById("activity-reset")!.addEventListener(
    "click",
    () => runInNewContext("resetActivitySelection()", context),
  );

  const activity = {
    timeZone: "Australia/Sydney",
    start: "2026-10-15",
    end: "2026-10-17",
    days: [
      { date: "2026-10-15", smtp: 2, api: 1, web: 0, accepted: 3, internal_deliveries: 4 },
      { date: "2026-10-16", smtp: 0, api: 5, web: 1, accepted: 6, internal_deliveries: 2 },
      { date: "2026-10-17", smtp: 0, api: 0, web: 0, accepted: 0, internal_deliveries: 0 },
    ],
    totals: { smtp: 2, api: 6, web: 1, accepted: 9, internal_deliveries: 6 },
  };
  (context as { fixture?: unknown }).fixture = activity;
  runInNewContext("renderActivity(fixture)", context);

  const summary = () =>
    [...document.querySelectorAll("#activity-summary strong")].map((el) => Number(el.textContent));
  const sources = () =>
    [...document.querySelectorAll("#delivery-chart .activity-bar-value strong")]
      .map((el) => Number(el.textContent));
  const status = () => document.getElementById("activity-selection-status")!.textContent ?? "";
  const restore = document.getElementById("activity-reset") as HTMLButtonElement;
  const bars = [...document.querySelectorAll<HTMLButtonElement>(".daily-bar")];
  const [first, second, empty] = bars;
  assert.equal(bars.length, 3);
  assert.deepEqual(summary(), [9, 9, 6]);
  assert.deepEqual(sources(), [2, 6, 1]);
  assert.equal(restore.disabled, true);

  first.dispatchEvent(new dom.window.Event("pointerenter"));
  assert.deepEqual(summary(), [3, 3, 4]);
  assert.deepEqual(sources(), [2, 1, 0]);
  assert.match(status(), /Previewing/);
  assert.equal(first.getAttribute("aria-pressed"), "false");
  assert.equal(restore.disabled, false);

  first.dispatchEvent(new dom.window.Event("pointerleave"));
  assert.deepEqual(sources(), [2, 6, 1]);
  assert.equal(restore.disabled, true);

  second.click();
  assert.equal(second.getAttribute("aria-pressed"), "true");
  assert.deepEqual(summary(), [6, 6, 2]);
  assert.deepEqual(sources(), [0, 5, 1]);

  first.dispatchEvent(new dom.window.Event("pointerenter"));
  assert.deepEqual(sources(), [2, 1, 0]);
  assert.match(status(), /Previewing/);
  first.dispatchEvent(new dom.window.Event("pointerleave"));
  assert.deepEqual(sources(), [0, 5, 1]);
  assert.match(status(), /Showing/);

  // An explicit restore clears both a pinned selection and any hover preview.
  first.dispatchEvent(new dom.window.Event("pointerenter"));
  restore.click();
  assert.deepEqual(summary(), [9, 9, 6]);
  assert.deepEqual(sources(), [2, 6, 1]);
  assert.equal(second.getAttribute("aria-pressed"), "false");
  assert.equal(restore.disabled, true);

  empty.dispatchEvent(new dom.window.Event("focus"));
  assert.deepEqual(summary(), [0, 0, 0]);
  assert.deepEqual(sources(), [0, 0, 0]);
  empty.dispatchEvent(new dom.window.Event("blur"));
  assert.deepEqual(sources(), [2, 6, 1]);

  first.click();
  assert.equal(first.getAttribute("aria-pressed"), "true");
  first.click();
  assert.equal(first.getAttribute("aria-pressed"), "false");
  assert.deepEqual(sources(), [2, 6, 1]);

  second.click();
  runInNewContext("renderActivity(fixture)", context);
  assert.equal(document.querySelectorAll(".daily-bar")[1]?.getAttribute("aria-pressed"), "false");
  assert.deepEqual(sources(), [2, 6, 1]);
  assert.equal(restore.disabled, true);
  dom.window.close();
});
