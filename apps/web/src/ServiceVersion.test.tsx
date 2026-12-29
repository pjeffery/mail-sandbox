// @vitest-environment jsdom
import {
  afterEach,
  expect,
  test,
  vi,
} from "vitest";
import {
  cleanup,
  render,
  screen,
} from "@testing-library/react";
import { ServiceVersion } from "./ServiceVersion";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

test("shows the running version as the release-notes link", async () => {
  vi.spyOn(globalThis, "fetch").mockResolvedValue(
    new Response(JSON.stringify({ name: "Mail Sandbox", version: "0.1.0" }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    }),
  );

  render(<ServiceVersion />);

  const link = await screen.findByRole("link", { name: "Version 0.1.0" });
  expect(link.getAttribute("href")).toBe("/release-notes.html");
  expect(link.getAttribute("title")).toBe("Mail Sandbox 0.1.0 — release notes");
});
