import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

const root = new URL("../", import.meta.url);
const source = (path: string) => readFile(new URL(path, root), "utf8");

test("mailbox, Platform Admin and release notes use one repository release-notes source", async () => {
  const [app, serviceVersion, platform, page, script, data] = await Promise.all(
    [
      source("apps/web/src/App.tsx"),
      source("apps/web/src/ServiceVersion.tsx"),
      source("apps/web/public/platform.html"),
      source("apps/web/public/release-notes.html"),
      source("apps/web/public/release-notes.js"),
      source("apps/web/public/release-notes.json"),
    ],
  );

  assert.match(app, /<ServiceVersion \/>/);
  assert.match(serviceVersion, /href=\{appPath\("\/release-notes\.html"\)\}/);
  assert.match(platform, /href="\/release-notes\.html"/);
  assert.match(page, /href="\/theme\.css"/);
  assert.match(page, /src="\/theme-bootstrap\.js"/);
  assert.match(script, /fetch\("\/release-notes\.json"\)/);

  const parsed = JSON.parse(data) as {
    currentVersion?: unknown;
    releases: Array<{ version: string; changes: string[] }>;
  };
  assert.equal(parsed.currentVersion, undefined);
  assert.match(script, /fetch\("\/api\/v1\/info"\)/);
  assert.ok(parsed.releases[0]?.version);
  assert.ok(parsed.releases[0]?.changes.length);
});

test("release notes preserve the existing Mail Sandbox theme preference", async () => {
  const [page, script, css] = await Promise.all([
    source("apps/web/public/release-notes.html"),
    source("apps/web/public/release-notes.js"),
    source("apps/web/public/release-notes.css"),
  ]);

  for (const theme of [
    "forest",
    "midnight",
    "parchment",
    "studio",
    "control",
  ]) {
    assert.match(page, new RegExp(`data-theme-option="${theme}"`));
    assert.match(script, new RegExp(`"${theme}"`));
  }
  assert.match(page, /class="ui-picker"/);
  assert.match(page, /aria-label="Choose theme"/);
  assert.match(script, /sandbox_theme/);
  assert.match(css, /var\(--page\)/);
  assert.match(css, /var\(--surface\)/);
});

test("the newest public release notes match the application version", async () => {
  const [packageJson, notesJson] = await Promise.all([
    source("package.json"),
    source("apps/web/public/release-notes.json"),
  ]);
  const version = (JSON.parse(packageJson) as { version: string }).version;
  const notes = JSON.parse(notesJson) as {
    releases: Array<{ version: string; date: string; summary: string; changes: string[] }>;
  };
  const latest = notes.releases[0];
  assert.ok(latest, "Release notes cannot be empty");
  assert.equal(latest.version, version,
    "The newest release-note entry must match package.json before deployment");
  assert.match(latest.date, /^\d{4}-\d{2}-\d{2}$/);
  assert.ok(latest.summary.trim());
  assert.ok(latest.changes.length >= 1);
  assert.equal(new Set(notes.releases.map((entry) => entry.version)).size,
    notes.releases.length, "Release-note versions must not be duplicated");
});


test("release notes use one selectable MailAdmin-style panel rather than stacked cards", async () => {
  const [page, script, css, data] = await Promise.all([
    source("apps/web/public/release-notes.html"),
    source("apps/web/public/release-notes.js"),
    source("apps/web/public/release-notes.css"),
    source("apps/web/public/release-notes.json"),
  ]);
  assert.match(page, /class="release-panel"/);
  assert.match(page, /<h1 id="release-heading">Release notes<\/h1>/);
  assert.match(page, /<label for="release-version">Version<\/label>/);
  assert.match(page, /<select id="release-version"[^>]*disabled/);
  for (const id of ["release-product", "release-date", "release-summary", "release-changes", "release-deployment", "release-deployment-notes", "release-technical", "release-technical-changes"]) {
    assert.match(page, new RegExp(`id="${id}"`));
  }
  assert.doesNotMatch(page, /id="release-list"/);
  assert.match(script, /new Map\(releases\.map/);
  assert.match(script, /byVersion\.has\(info\?\.version\)/);
  assert.match(script, /selector\.addEventListener\("change"/);
  assert.match(script, /date\.dateTime = release\.date/);
  assert.match(script, /technical\.hidden = deploymentChanges\.length === 0/);
  assert.match(script, /deployment\.hidden = deploymentNotes\.length === 0/);
  assert.match(script, /technical\.open = false/);
  assert.match(css, /\.release-version-control/);
  assert.match(css, /\.release-select-wrap::after/);
  assert.match(css, /\.release-technical summary/);
  const releases = JSON.parse(data).releases as Array<{ version: string; deploymentNotes?: string[]; deploymentChanges?: string[] }>;
  assert.ok(releases.length > 2);
  const detailedRelease = releases.find((release) => release.version === "0.2.83");
  assert.ok((detailedRelease?.deploymentNotes?.length ?? 0) > 0);
  assert.ok((detailedRelease?.deploymentChanges?.length ?? 0) > 0);
  const legacyRelease = releases.find((release) => release.version === "0.2.82");
  assert.equal(legacyRelease?.deploymentNotes, undefined, "historical notes are not invented");
});


test("version selector chevron has a theme-accent background as well as a coloured arrow", async () => {
  const css = await source("apps/web/public/release-notes.css");
  assert.match(css, /\.release-select-wrap::before \{[^}]*width: 35px;[^}]*background: color-mix\(in srgb, var\(--accent\) 16%, var\(--surface\)\)/);
  assert.match(css, /\.release-select-wrap::after \{[^}]*border-right: 2px solid var\(--accent-strong\);[^}]*border-bottom: 2px solid var\(--accent-strong\)/);
});
