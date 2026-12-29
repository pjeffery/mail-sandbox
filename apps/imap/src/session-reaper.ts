/** HLP-383: end IMAP sessions whose mailbox is no longer allowed to sign in.
 * Only Node built-ins, so the disposable Dovecot test can run this file as is.
 */
import {
  request,
} from "node:https";

export interface Doveadm {
  who(): Promise<string[]>;
  kick(username: string): Promise<void>;
}

export function doveadmClient(options: {
  host: string;
  port: number;
  servername: string;
  key: string;
  ca?: string;
}): Doveadm {
  const authorization = "X-Dovecot-API " + Buffer.from(options.key).toString("base64");
  function call(command: string, parameters: object): Promise<unknown[]> {
    const body = JSON.stringify([[command, parameters, "reaper"]]);
    return new Promise((resolve, reject) => {
      const req = request(
        {
          host: options.host,
          port: options.port,
          servername: options.servername,
          ca: options.ca,
          method: "POST",
          path: "/doveadm/v1",
          headers: {
            Authorization: authorization,
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(body),
          },
          signal: AbortSignal.timeout(5000),
        },
        (res) => {
          let text = "";
          res.setEncoding("utf8");
          res.on("data", (chunk: string) => (text += chunk));
          res.on("error", reject);
          res.on("end", () => {
            try {
              const reply = res.statusCode === 200 ? JSON.parse(text)[0] : undefined;
              if (reply?.[0] !== "doveadmResponse") throw new Error("doveadm " + command + " failed");
              resolve(reply[1]);
            } catch (error) {
              reject(error);
            }
          });
        },
      );
      req.on("error", reject);
      req.end(body);
    });
  }
  return {
    async who() {
      const rows = (await call("who", {})) as { username: string }[];
      return [...new Set(rows.map((row) => row.username))];
    },
    async kick(username) {
      await call("kick", { mask: [username] });
    },
  };
}

export async function reapOnce(
  doveadm: Doveadm,
  allowed: (ids: string[]) => Promise<string[]>,
): Promise<number> {
  const connected = await doveadm.who();
  if (!connected.length) return 0;
  const keep = new Set(await allowed(connected));
  const revoked = connected.filter((id) => !keep.has(id));
  for (const id of revoked) await doveadm.kick(id);
  return revoked.length;
}

export function startSessionReaper(
  doveadm: Doveadm,
  allowed: (ids: string[]) => Promise<string[]>,
  intervalMs = 15_000,
) {
  // Start-up grace: Dovecot starts after this service reports healthy.
  let lastSuccess = Date.now() + 60_000;
  let timer: NodeJS.Timeout | undefined;
  let stopped = false;
  async function run() {
    try {
      const ended = await reapOnce(doveadm, allowed);
      lastSuccess = Date.now();
      if (ended) console.log(JSON.stringify({ event: "imap_sessions_ended", mailboxes: ended }));
    } catch {
      console.error(JSON.stringify({ event: "imap_session_check_failed" }));
    }
    if (!stopped) timer = setTimeout(run, intervalMs);
  }
  void run();
  return {
    healthy: () => Date.now() - lastSuccess < 60_000,
    stop() {
      stopped = true;
      clearTimeout(timer);
    },
  };
}
