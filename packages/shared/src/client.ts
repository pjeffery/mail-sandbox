/**
 * Node-side integration helpers for development applications such as Sample-App.
 * These call this service over HTTP; they do not change Nodemailer's built-in helpers.
 * Treat returned passwords and preview URLs as secrets when logging application output.
 */
/** Provisioning response with the one-time SMTP/web password and advertised SMTP settings. */
export interface Account {
  firstName: string;
  lastName: string;
  user: string;
  pass: string;
  domain: string;
  smtp: {
    host: string;
    port: number;
    secure: boolean;
    starttls: boolean;
    requireTLS: boolean;
  };
  web: string;
  expiresAt: string | null;
}
/** Provision a fresh mailbox without signup. Persist credentials in your app's private config. */
export async function createTestAccount({
  baseUrl,
  requestor,
  version,
}: {
  baseUrl: string;
  requestor?: string;
  version?: string;
}): Promise<Account> {
  const res = await fetch(new URL("/api/v1/accounts", baseUrl), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ requestor, version }),
  });
  if (!res.ok) throw new Error(`Account creation failed (${res.status})`);
  return res.json() as Promise<Account>;
}
/**
 * Log in temporarily and find the newest captured message with this Message-ID.
 * Pass the Message-ID returned by your SMTP client, including its angle brackets.
 * Returns null when no match exists; HTTP/authentication failures throw.
 */
export async function getTestMessageUrl({
  baseUrl,
  account,
  messageId,
}: {
  baseUrl: string;
  account: Pick<Account, "user" | "pass">;
  messageId: string;
}): Promise<string | null> {
  const login = await fetch(new URL("/api/v1/session", baseUrl), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user: account.user, pass: account.pass }),
  });
  if (!login.ok) throw new Error(`Login failed (${login.status})`);
  // Node fetch has no automatic browser cookie jar. Forward only cookie name/value
  // pairs; attributes such as HttpOnly and Path are instructions, not request cookies.
  const cookie = login.headers
      .getSetCookie()
      .map((c) => c.split(";")[0])
      .join("; "),
    { csrf } = (await login.json()) as { csrf: string };
  try {
    const res = await fetch(
      new URL(
        `/api/v1/messages/by-message-id/${encodeURIComponent(messageId)}`,
        baseUrl,
      ),
      { headers: { cookie } },
    );
    if (!res.ok) throw new Error(`Message lookup failed (${res.status})`);
    const data = (await res.json()) as { messages: { previewUrl: string }[] };
    return data.messages[0]?.previewUrl ?? null;
  // Revoke the temporary session even when lookup fails; the preview token remains valid.
  } finally {
    await fetch(new URL("/api/v1/session", baseUrl), {
      method: "DELETE",
      headers: { cookie, "x-csrf-token": csrf },
    });
  }
}
