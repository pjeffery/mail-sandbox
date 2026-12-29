import { CopyButton } from "./CopyButton";

export type Account = {
  firstName: string;
  lastName: string;
  user: string;
  pass: string;
  smtp: { host: string; port: number; starttls: boolean; requireTLS: boolean };
  web: string;
  csrf: string;
};

export function Credentials({
  account,
  onOpen,
}: {
  account: Account;
  onOpen: () => void;
}) {
  const example = JSON.stringify(
    {
      host: account.smtp.host,
      port: account.smtp.port,
      secure: false,
      requireTLS: account.smtp.requireTLS,
      auth: { user: account.user, pass: account.pass },
    },
    null,
    2,
  );
  return (
    <section className="panel credentials">
      <span className="eyebrow">READY TO CAPTURE</span>
      <h1>Your test account</h1>
      <p className="notice">
        Your password is displayed only now. Copy it before opening your mailbox.
      </p>
      <dl>
        {Object.entries({
          "First name": account.firstName,
          "Last name": account.lastName,
          "Email / username": account.user,
          Password: account.pass,
          "SMTP host": account.smtp.host,
          "SMTP port": String(account.smtp.port),
          STARTTLS: account.smtp.starttls
            ? account.smtp.requireTLS
              ? "Required"
              : "Available"
            : "Off · local development",
        }).map(([k, v]) => (
          <div key={k}>
            <dt>{k}</dt>
            <dd>
              <code>{v}</code>
              <CopyButton value={v} />
            </dd>
          </div>
        ))}
      </dl>
      <h2>SMTP configuration</h2>
      <pre>{example}</pre>
      <CopyButton value={example} label="Copy configuration" />
      <button onClick={onOpen}>Open mailbox</button>
    </section>
  );
}