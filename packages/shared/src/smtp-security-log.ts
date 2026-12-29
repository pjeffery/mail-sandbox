import { appendFile } from "node:fs/promises";
import { config } from "../../config/src/index.js";

export type SmtpSecurityFields = {
  sourceIp?: string;
  sessionId?: string;
  code?: number;
  tls?: boolean;
  mailboxId?: string;
  applicationId?: string;
  namespaceId?: string;
  captureId?: string;
  internalDeliveries?: number;
  reason?: string;
};

function normalizeIp(value?: string) {
  if (!value) return undefined;
  return value.startsWith("::ffff:") ? value.slice(7) : value;
}

export function smtpSecurityEvent(
  event: string,
  fields: SmtpSecurityFields = {},
) {
  const record = {
    event,
    timestamp: new Date().toISOString(),
    ...fields,
    sourceIp: normalizeIp(fields.sourceIp),
  };
  const line = JSON.stringify(record);
  console.log(line);
  if (config.SMTP_SECURITY_LOG_FILE)
    void appendFile(config.SMTP_SECURITY_LOG_FILE, `${line}\n`, {
      encoding: "utf8",
      mode: 0o600,
    }).catch(() => {
      console.error(
        JSON.stringify({ event: "smtp_security_log_write_failed" }),
      );
    });
}
