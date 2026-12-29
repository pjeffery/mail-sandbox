/**
 * Separate sign-ins for the browser and the installed app (HLP-381). The installed
 * app runs under /app, which reaches the same routes with its own session cookie,
 * scoped to that path. The request path is the only thing that selects the cookie.
 * This keeps the two sign-ins independent; it is not a barrier between scripts of
 * the same origin, and each session still has its own CSRF value.
 */
import type { IncomingMessage } from "node:http";
import type { FastifyRequest } from "fastify";

const appRequests = new WeakSet<IncomingMessage>();

/** Fastify rewriteUrl hook: remember the app context, then route without its prefix. */
export function rewriteAppUrl(raw: IncomingMessage) {
  const url = raw.url ?? "/";
  if (!/^\/app(?=$|[/?])/.test(url)) return url;
  appRequests.add(raw);
  const rest = url.slice("/app".length);
  return rest.startsWith("/") ? rest : `/${rest}`;
}

export function sessionCookie(req: FastifyRequest) {
  return appRequests.has(req.raw)
    ? { name: "sandbox_session_app", path: "/app" }
    : { name: "sandbox_session", path: "/" };
}

export function sessionSecret(req: FastifyRequest) {
  return req.cookies[sessionCookie(req).name];
}
