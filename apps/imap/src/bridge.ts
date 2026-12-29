/** Private credential-verification endpoint for Dovecot's Lua passdb.
 * It is never publicly published. The bearer secret is read from a mounted file.
 * Only mailbox accounts are accepted (not Application submission keys).
 */
import {
  createServer,
  type IncomingMessage,
} from "node:http";
import { timingSafeEqual } from "node:crypto";
import type { Server } from "node:http";

function equalSecret(value: string | undefined, expected: string) {
  const supplied = Buffer.from(value || "", "utf8");
  const correct = Buffer.from(`Bearer ${expected}`, "utf8");
  return supplied.length === correct.length && timingSafeEqual(supplied, correct);
}

export function createImapAuthBridge(
  expectedToken: string,
  authenticate: (username: string, password: string) => Promise<string | null>,
  healthy: () => boolean = () => true,
): Server {
  if (expectedToken.length < 32 || /\s/.test(expectedToken)) throw new Error("Weak IMAP bridge token");
  return createServer(async (req: IncomingMessage, res) => {
    res.setHeader("Cache-Control", "no-store");
    if (req.method === "GET" && req.url === "/health") {
      res.writeHead(healthy() ? 200 : 503).end(healthy() ? "ready" : "session check failing");
      return;
    }
    if (req.method !== "POST" || req.url !== "/verify") {
      res.writeHead(404).end();
      return;
    }
    if (!equalSecret(req.headers.authorization, expectedToken)) {
      res.writeHead(403).end();
      req.resume();
      return;
    }
    try {
      const chunks: Buffer[] = [];
      let total = 0;
      for await (const chunk of req) {
        total += chunk.length;
        if (total > 2048) {
          res.writeHead(413).end();
          return;
        }
        chunks.push(Buffer.from(chunk));
      }
      const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
      if (typeof body.username !== "string" || typeof body.password !== "string" ||
          body.username.length > 254 || body.password.length > 512) {
        res.writeHead(400).end();
        return;
      }
      const id = await authenticate(body.username, body.password);
      if (!id) {
        res.writeHead(401).end();
        return;
      }
      if (!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id)) {
        res.writeHead(500).end();
        return;
      }
      res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" }).end(id.toLowerCase());
    } catch {
      // No request details or passwords in logs or responses.
      res.writeHead(503).end();
    }
  });
}
