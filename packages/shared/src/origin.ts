/**
 * Browser Origin validation for state-changing HTTP requests.
 * This complements cookie/CSRF checks; it is not a CORS allowlist. Server-side clients
 * without an Origin header are handled by the caller in apps/api/src/server.ts.
 */
const loopbackHosts = new Set(["localhost", "127.0.0.1", "::1", "[::1]"]);

/** Match the configured origin, allowing narrow loopback aliases only outside production. */
export function isTrustedOrigin(
  origin: string,
  settings: {
    PUBLIC_BASE_URL: string;
    HTTP_TRUSTED_ORIGINS?: readonly string[];
    HTTP_HOST: string;
    NODE_ENV: string;
  },
): boolean {
  const expected = new URL(settings.PUBLIC_BASE_URL);
  if (origin === expected.origin) return true;

  // Explicit origins are exact allowlist entries. They are configuration,
  // never derived from Host or forwarded request headers.
  if (settings.HTTP_TRUSTED_ORIGINS?.includes(origin)) return true;

  // Only a local development listener may accept equivalent loopback names.
  // Never trust the request Host/forwarded headers or arbitrary localhost ports.
  if (
    settings.NODE_ENV === "production" ||
    !loopbackHosts.has(settings.HTTP_HOST) ||
    !loopbackHosts.has(expected.hostname)
  )
    return false;
  try {
    const candidate = new URL(origin);
    return (
      candidate.origin === origin &&
      loopbackHosts.has(candidate.hostname) &&
      candidate.protocol === expected.protocol &&
      candidate.port === expected.port
    );
  } catch {
    return false;
  }
}
