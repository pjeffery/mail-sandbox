// @vitest-environment jsdom
import React from "react";
import {
  afterEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { SignupDomainPicker } from "./SignupDomainPicker";

afterEach(cleanup);

describe("SignupDomainPicker", () => {
  it("renders Random first and friendly configured domains in product order", () => {
    const onChange = vi.fn();
    render(
      <SignupDomainPicker
        value=""
        onChange={onChange}
        domains={[
          "cloudmail.internal",
          "freemail.example",
          "shortlink.internal",
          "sample-travel.internal",
          "sample-app.internal",
          "sample-school.internal",
        ]}
      />,
    );

    const select = screen.getByLabelText("Email domain") as HTMLSelectElement;
    expect([...select.options].map((o) => o.text)).toEqual([
      "Random",
      "Sample-App",
      "Sample-School",
      "Sample-Travel",
      "ShortLink",
      "FreeMail",
      "CloudMail",
    ]);

    fireEvent.change(select, { target: { value: "shortlink.internal" } });
    expect(onChange).toHaveBeenCalledWith("shortlink.internal");
  });

  it("keeps additional configured domains visible", () => {
    render(
      <SignupDomainPicker
        value=""
        onChange={() => {}}
        domains={["other.internal", "sample-app.internal"]}
      />,
    );
    expect(screen.getByRole("option", { name: "other.internal" })).toBeTruthy();
  });
});
