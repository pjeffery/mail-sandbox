/** Versioned IANA root-zone snapshot; no DNS/network dependency during a mutation.
 * Source: https://data.iana.org/TLD/tlds-alpha-by-domain.txt
 */
import { readFileSync } from "node:fs";
const snapshot = readFileSync("data/iana-tlds-alpha-by-domain.txt", "utf8");
const [version, ...names] = snapshot.trim().split(/\r?\n/);
export const tldSnapshot = version.replace(/^#\s*/, "");
const publicTlds = new Set(names.map((tld) => tld.toLowerCase()));
const reservedTlds = new Set([
  "internal",
  "example",
  "test",
  "invalid",
  "localhost",
]);
const domainPattern =
  /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
export type DomainRiskClass = "reserved" | "delegated" | "unreserved";
const fail = (statusCode: number, message: string) =>
  Object.assign(new Error(message), { statusCode });

export function classifyDomain(value: string) {
  const domain = value.trim().toLowerCase();
  if (!domainPattern.test(domain))
    throw fail(400, "Invalid mail domain; use DNS-style ASCII labels");
  const tld = domain.split(".").at(-1)!;
  const riskClass: DomainRiskClass = reservedTlds.has(tld)
    ? "reserved"
    : publicTlds.has(tld)
      ? "delegated"
      : "unreserved";
  return {
    domain,
    tld,
    riskClass,
    tldSnapshot,
    requiresAcknowledgement: riskClass !== "reserved",
  };
}
export function requireDomainRiskAcknowledgement(
  value: string,
  acknowledged = false,
) {
  const risk = classifyDomain(value);
  if (risk.requiresAcknowledgement && acknowledged !== true)
    throw fail(
      400,
      "Explicit public/unknown TLD risk acknowledgement is required",
    );
  return risk;
}
