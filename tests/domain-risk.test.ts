import test from "node:test";
import assert from "node:assert/strict";
import {
  classifyDomain,
  requireDomainRiskAcknowledgement,
  tldSnapshot,
} from "../packages/shared/src/domain-risk.js";

test("versioned IANA classification distinguishes reserved, delegated and unknown domains", () => {
  assert.match(tldSnapshot, /^Version /);
  assert.equal(classifyDomain("MAIL-SANDBOX.INTERNAL").riskClass, "reserved");
  assert.equal(classifyDomain("mailtest.example").riskClass, "reserved");
  assert.equal(classifyDomain("SCHOOL.EXAMPLE").riskClass, "delegated");
  assert.equal(classifyDomain("example.com.au").tld, "au");
  assert.equal(classifyDomain("hogwarts.magic").riskClass, "unreserved");
  assert.equal(classifyDomain("gmail.com").riskClass, "delegated");
});
test("server-side approval is mandatory only for risky domains and never fixes syntax", () => {
  assert.equal(
    requireDomainRiskAcknowledgement("foo.internal").riskClass,
    "reserved",
  );
  assert.throws(
    () => requireDomainRiskAcknowledgement("school.example"),
    /acknowledgement/,
  );
  assert.throws(
    () => requireDomainRiskAcknowledgement("hogwarts.magic"),
    /acknowledgement/,
  );
  assert.equal(
    requireDomainRiskAcknowledgement("school.example", true).riskClass,
    "delegated",
  );
  for (const bad of [
    "invalid_label.internal",
    "-bad.internal",
    "bad..internal",
    "x",
    "bad.com.",
  ])
    assert.throws(
      () => requireDomainRiskAcknowledgement(bad, true),
      /Invalid mail domain/,
    );
});
