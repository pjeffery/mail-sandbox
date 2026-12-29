import { randomInt } from "node:crypto";

/**
 * Choose an account identity domain from the configured internal pool.
 * A caller may request one configured domain explicitly; omitted or "random"
 * selection is allocated from the pool. Arbitrary domains are never accepted.
 */
export function selectInternalMailDomain(
  domains: readonly string[],
  requested?: string,
) {
  if (!domains.length) throw new Error("No internal mail domains are configured");
  if (!requested || requested.trim().toLowerCase() === "random")
    return domains[randomInt(domains.length)];
  const normalized = requested.trim().toLowerCase();
  if (!domains.includes(normalized))
    throw new Error(`Internal mail domain is not configured: ${requested}`);
  return normalized;
}
