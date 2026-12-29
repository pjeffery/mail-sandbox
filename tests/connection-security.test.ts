import assert from "node:assert/strict";
import { test } from "node:test";
import { validateKnownNetwork } from "../packages/database/src/connection-security.js";

test("known IP validation accepts precise addresses and CIDR ranges", () => {
  assert.equal(validateKnownNetwork(" 192.168.0.18 "), "192.168.0.18/32");
  assert.equal(validateKnownNetwork("192.168.0.0/24"), "192.168.0.0/24");
  assert.equal(validateKnownNetwork("2001:db8::1"), "2001:db8::1/128");
  assert.equal(validateKnownNetwork("2001:db8::/64"), "2001:db8::/64");
});

test("known IP validation rejects hostnames, invalid masks and malformed networks", () => {
  for (const value of ["localhost", "192.168.0.2/33", "::1/129", "192.168.1.1/-1",
    "192.168.1.1/24/2", "192.168.1.1/abc", "10.0.0.1/01", ""]) {
    assert.throws(() => validateKnownNetwork(value), value);
  }
});
