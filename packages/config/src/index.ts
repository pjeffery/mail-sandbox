/**
 * Load .env and validate process environment before a listener starts.
 * Both service entry points import this module. An invalid security setting must fail
 * startup rather than quietly choose a weaker mode. Exported values are parsed once.
 */
import "dotenv/config";
import { z } from "zod";
// Environment variables are strings: Boolean("false") would incorrectly be true.
const bool = z
  .enum(["true", "false"])
  .default("false")
  .transform((v) => v === "true");
const mailDomain = z
  .string()
  .trim()
  .min(1)
  .max(253)
  .regex(/^[a-zA-Z0-9.-]+$/)
  .refine(
    (value) =>
      !value.startsWith(".") && !value.endsWith(".") && !value.includes(".."),
    { message: "Mail domains must use dot-separated DNS-style labels" },
  )
  .transform((value) => value.toLowerCase());
export const configSchema = z
  .object({
    DATABASE_URL: z.string().min(1),
    EMAIL_POLICY_LEGACY_COMPATIBILITY: z.enum(["true", "false"]).default("true").transform(v => v === "true"),
    // Bind addresses choose local interfaces. Port zero is allowed for ephemeral test listeners.
    HTTP_HOST: z.string().default("127.0.0.1"),
    HTTP_PORT: z.coerce.number().int().min(0).max(65535).default(8080),
    SMTP_HOST: z.string().default("127.0.0.1"),
    SMTP_PORT: z.coerce.number().int().min(0).max(65535).default(2525),
    // Advertised hostname returned to clients, not the local network binding.
    SMTP_PUBLIC_HOST: z.string().default("127.0.0.1"),
    SMTP_REQUIRE_TLS: bool,
    SMTP_TLS_CERT: z.string().optional(),
    SMTP_TLS_KEY: z.string().optional(),
    PUBLIC_BASE_URL: z.url().default("http://localhost:8080"),
    HTTP_TRUSTED_ORIGINS: z
      .string()
      .default("")
      .transform((value, ctx) => {
        const origins: string[] = [];
        for (const raw of value.split(",")) {
          const candidate = raw.trim();
          if (!candidate) continue;
          try {
            const parsed = new URL(candidate);
            if (
              !["http:", "https:"].includes(parsed.protocol) ||
              parsed.origin !== candidate
            ) {
              ctx.addIssue({
                code: "custom",
                message:
                  "HTTP_TRUSTED_ORIGINS entries must be exact HTTP(S) origins",
              });
              return z.NEVER;
            }
            origins.push(parsed.origin);
          } catch {
            ctx.addIssue({
              code: "custom",
              message:
                "HTTP_TRUSTED_ORIGINS entries must be valid HTTP(S) origins",
            });
            return z.NEVER;
          }
        }
        return origins;
      }),
    // Local development keeps self-service provisioning; controlled shared deployments
    // can disable it while retaining CLI/admin-managed accounts and normal sign-in.
    PUBLIC_SIGNUP_ENABLED: z
      .enum(["true", "false"])
      .default("true")
      .transform((value) => value === "true"),
    NODE_ENV: z
      .enum(["development", "test", "production"])
      .default("development"),
    // Backward-compatible fallback when no internal-domain pool is configured.
    MAIL_DOMAIN: mailDomain.default("mailtest.local"),
    // Comma-separated account identity domains. These are local sandbox identities;
    // Mail Sandbox never performs outbound DNS/MX delivery for them or any other domain.
    INTERNAL_MAIL_DOMAINS: z
      .string()
      .default("")
      .transform((value, ctx) => {
        const domains: string[] = [];
        for (const raw of value.split(",")) {
          const candidate = raw.trim();
          if (!candidate) continue;
          const parsed = mailDomain.safeParse(candidate);
          if (!parsed.success) {
            ctx.addIssue({
              code: "custom",
              message: `Invalid INTERNAL_MAIL_DOMAINS entry: ${candidate}`,
            });
            return z.NEVER;
          }
          if (!domains.includes(parsed.data)) domains.push(parsed.data);
        }
        return domains;
      }),
    DATA_DIR: z.string().default("./var/data"),
    // Zero retention/TTL disables that particular age limit. Session expiry is always positive.
    MESSAGE_RETENTION_DAYS: z.coerce.number().int().min(0).default(15),
    MAX_MESSAGE_SIZE_MB: z.coerce.number().positive().max(100).default(25),
    MAX_ATTACHMENTS: z.coerce.number().int().min(1).max(1000).default(100),
    SMTP_MAX_CLIENTS: z.coerce.number().int().min(1).default(20),
    SMTP_AUTH_BAN_FAILURES: z.coerce.number().int().min(2).max(100).default(5),
    SMTP_AUTH_BAN_WINDOW_SECONDS: z.coerce
      .number()
      .int()
      .min(60)
      .max(86_400)
      .default(600),
    SMTP_AUTH_BAN_SECONDS: z.coerce
      .number()
      .int()
      .min(60)
      .max(604_800)
      .default(3600),
    API_MAX_CAPTURES: z.coerce.number().int().min(1).max(100).default(4),
    SESSION_HOURS: z.coerce.number().positive().max(168).default(24),
    ACCOUNT_TTL_HOURS: z.coerce.number().min(0).default(0),
    // Optional server-owned log destinations. APP_LOG_FILE enables an additional
    // application log copy; ADMIN_LOG_FILE is the only path the admin viewer may read.
    APP_LOG_FILE: z.string().trim().min(1).optional(),
    ADMIN_LOG_FILE: z.string().trim().min(1).optional(),
    SMTP_SECURITY_LOG_FILE: z.string().trim().min(1).optional(),
  })
  // Cross-field validation expresses constraints a single setting cannot enforce.
  .superRefine((v, ctx) => {
    if (Boolean(v.SMTP_TLS_CERT) !== Boolean(v.SMTP_TLS_KEY))
      ctx.addIssue({
        code: "custom",
        message: "Provide both SMTP TLS certificate and key",
      });
    if (v.SMTP_REQUIRE_TLS && !v.SMTP_TLS_CERT)
      ctx.addIssue({
        code: "custom",
        message: "Required TLS needs a certificate and key",
      });
    if (
      !["127.0.0.1", "::1", "localhost"].includes(v.SMTP_HOST) &&
      !v.SMTP_REQUIRE_TLS
    )
      ctx.addIssue({
        code: "custom",
        message: "Network SMTP binding requires STARTTLS",
      });
    if (!["http:", "https:"].includes(new URL(v.PUBLIC_BASE_URL).protocol))
      ctx.addIssue({
        code: "custom",
        message: "PUBLIC_BASE_URL must be HTTP(S)",
      });
  });
export const config = configSchema.parse(process.env);
export const internalMailDomains = config.INTERNAL_MAIL_DOMAINS.length
  ? config.INTERNAL_MAIL_DOMAINS
  : [config.MAIL_DOMAIN];
export const maxBytes = Math.floor(config.MAX_MESSAGE_SIZE_MB * 1024 * 1024);
