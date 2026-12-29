import { randomUUID } from "node:crypto";
import type { PoolClient } from "pg";
import addressparser from "nodemailer/lib/addressparser/index.js";
import {
  pool,
  transaction,
} from "./index.js";
import { config } from "../../config/src/index.js";

export type PolicySnapshot = {
  source: "explicit" | "legacy";
  policyId?: string;
  revision?: number;
  address: string;
  namespaceId?: string | null;
  replyMode: "monitored" | "redirected" | "not_accepted";
  destination: string;
  fallback: boolean;
  alternativeContact: string;
  inboundAction: "capture";
};
export const policyAddress = (value: string) =>
  addressparser(value).flatMap((entry) =>
    "address" in entry && entry.address
      ? [entry.address.trim().toLowerCase()]
      : [],
  )[0] || "";
export const legacyNoReply = (address: string) =>
  /^(?:no[-_.]?reply|do[-_.]?not[-_.]?reply)$/i.test(
    address.split("@")[0] || "",
  );
const fail = (statusCode: number, message: string) =>
  Object.assign(new Error(message), { statusCode });

export async function listEmailPolicies() {
  return (
    await pool.query(
      "SELECT p.*,a.email_address AS submission_mailbox_address,n.name AS tenant_name FROM email_policies p LEFT JOIN accounts a ON a.id=p.submission_mailbox_id LEFT JOIN tenant_namespaces n ON n.id=p.namespace_id ORDER BY p.address",
    )
  ).rows;
}

export type PolicyInput = {
  address: string;
  submissionMailboxId: string;
  replyMode: PolicySnapshot["replyMode"];
  replyDestination: string | null;
  fallback: boolean;
  owner: string;
  alternativeContact: string;
  lifecycle: "active" | "retired";
  expectedRevision: number;
};
export async function saveEmailPolicy(input: PolicyInput, actorId: string) {
  return transaction(async (db) => {
    // Serialise creates and edits as well as recipient/domain ownership changes.
    await db.query("SELECT pg_advisory_xact_lock(160)");
    const existing = (
      await db.query(
        "SELECT * FROM email_policies WHERE address=$1 FOR UPDATE",
        [input.address],
      )
    ).rows[0];
    if ((existing?.revision || 0) !== input.expectedRevision)
      throw fail(409, "Email policy changed; reload before saving");
    const sender = (
      await db.query(
        "SELECT id,namespace_id FROM accounts WHERE id=$1 AND disabled_at IS NULL AND (expires_at IS NULL OR expires_at>now()) FOR SHARE",
        [input.submissionMailboxId],
      )
    ).rows[0];
    if (!sender) throw fail(400, "Submitting mailbox must be active");
    const domain = (
      await db.query(
        "SELECT d.namespace_id,d.disabled_at,n.disabled_at AS tenant_disabled FROM restricted_domains d JOIN tenant_namespaces n ON n.id=d.namespace_id WHERE d.domain=$1 FOR SHARE OF d,n",
        [input.address.split("@")[1]],
      )
    ).rows[0];
    if (domain && (domain.disabled_at || domain.tenant_disabled))
      throw fail(400, "Tenant mail domain is unavailable");
    const namespaceId = domain?.namespace_id || null;
    if (sender.namespace_id && sender.namespace_id !== namespaceId)
      throw fail(400, "Submitting mailbox belongs to another Tenant");
    if (
      input.replyMode === "not_accepted" &&
      (input.fallback || input.replyDestination)
    )
      throw fail(
        400,
        "No-reply policy cannot redirect or use submission-origin fallback",
      );
    if (input.replyMode === "not_accepted" && !input.alternativeContact)
      throw fail(
        400,
        "No-reply policy requires alternative contact information",
      );
    if (input.replyMode !== "not_accepted") {
      if (!input.replyDestination)
        throw fail(400, "A monitored sandbox reply destination is required");
      const target = (
        await db.query(
          "SELECT id,namespace_id FROM accounts WHERE lower(email_address)=$1 AND disabled_at IS NULL AND (expires_at IS NULL OR expires_at>now()) FOR SHARE",
          [input.replyDestination],
        )
      ).rows[0];
      if (!target || target.namespace_id !== namespaceId)
        throw fail(
          400,
          "Reply destination must be an active mailbox in the same Tenant scope",
        );
    }
    const id = existing?.id || randomUUID(),
      revision = (existing?.revision || 0) + 1;
    const row = (
      await db.query(
        `INSERT INTO email_policies(id,address,namespace_id,submission_mailbox_id,revision,lifecycle,reply_mode,reply_destination,submission_origin_fallback,owner_ref,alternative_contact)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
      ON CONFLICT(address) DO UPDATE SET namespace_id=EXCLUDED.namespace_id,submission_mailbox_id=EXCLUDED.submission_mailbox_id,revision=EXCLUDED.revision,lifecycle=EXCLUDED.lifecycle,reply_mode=EXCLUDED.reply_mode,reply_destination=EXCLUDED.reply_destination,submission_origin_fallback=EXCLUDED.submission_origin_fallback,owner_ref=EXCLUDED.owner_ref,alternative_contact=EXCLUDED.alternative_contact,updated_at=now()
      RETURNING *`,
        [
          id,
          input.address,
          namespaceId,
          input.submissionMailboxId,
          revision,
          input.lifecycle,
          input.replyMode,
          input.replyDestination,
          input.fallback,
          input.owner,
          input.alternativeContact,
        ],
      )
    ).rows[0];
    await db.query(
      "INSERT INTO email_policy_revisions(policy_id,revision,actor_id,configuration) VALUES($1,$2,$3,$4)",
      [id, revision, actorId, JSON.stringify(row)],
    );
    await db.query(
      "INSERT INTO namespace_admin_events(actor_id,namespace_id,action,object_type,object_ref,result,metadata) VALUES($1,$2,'email.policy.update','email_policy',$3,'success',$4)",
      [
        actorId,
        namespaceId,
        id,
        JSON.stringify({ address: input.address, revision, replyMode: input.replyMode }),
      ],
    );
    return row;
  });
}

export async function deleteEmailPolicy(
  id: string,
  expectedRevision: number,
  actorId: string,
) {
  return transaction(async (db) => {
    await db.query("SELECT pg_advisory_xact_lock(160)");
    const existing = (
      await db.query("SELECT * FROM email_policies WHERE id=$1 FOR UPDATE", [id])
    ).rows[0];
    if (!existing) throw fail(404, "Email policy not found");
    if (existing.revision !== expectedRevision)
      throw fail(409, "Email policy changed; reload before deleting");

    await db.query(
      "INSERT INTO namespace_admin_events(actor_id,namespace_id,action,object_type,object_ref,result,metadata) VALUES($1,$2,'email.policy.delete','email_policy',$3,'success',$4)",
      [
        actorId,
        existing.namespace_id,
        id,
        JSON.stringify({
          address: existing.address,
          revision: existing.revision,
          replyMode: existing.reply_mode,
          lifecycle: existing.lifecycle,
        }),
      ],
    );
    await db.query("DELETE FROM email_policy_revisions WHERE policy_id=$1", [id]);
    await db.query("DELETE FROM email_policies WHERE id=$1", [id]);
    return {
      id,
      address: existing.address,
      revision: existing.revision,
    };
  });
}

/** Headers select an identity, never authority. Explicit policy requires the
 * administrator-bound authenticated submitter (or that identity's own mailbox). */
export async function capturePolicy(
  db: PoolClient,
  from: string,
  replyTo: string,
  envelopeFrom: string,
  mailboxId: string,
): Promise<PolicySnapshot> {
  const fromAddress = policyAddress(from || envelopeFrom);
  const declared = policyAddress(replyTo) || fromAddress;
  const p = (
    await db.query(
      `SELECT p.* FROM email_policies p
    JOIN accounts a ON a.id=$2
    LEFT JOIN restricted_domains d ON d.domain=split_part(p.address,'@',2)
    LEFT JOIN tenant_namespaces n ON n.id=p.namespace_id
    WHERE p.address=$1 AND p.lifecycle='active'
      AND (p.submission_mailbox_id=a.id OR lower(a.email_address)=p.address)
      AND (a.namespace_id IS NULL OR a.namespace_id IS NOT DISTINCT FROM p.namespace_id)
      AND (p.namespace_id IS NULL OR (d.namespace_id=p.namespace_id AND d.disabled_at IS NULL AND n.disabled_at IS NULL))
    FOR SHARE OF p,a`,
      [fromAddress, mailboxId],
    )
  ).rows[0];
  if (p)
    return {
      source: "explicit",
      policyId: p.id,
      revision: p.revision,
      address: p.address,
      namespaceId: p.namespace_id,
      replyMode: p.reply_mode,
      destination:
        p.reply_mode === "redirected"
          ? p.reply_destination
          : declared || p.reply_destination || "",
      fallback: p.submission_origin_fallback,
      alternativeContact: p.alternative_contact,
      inboundAction: "capture",
    };
  const blocked = legacyNoReply(declared);
  return {
    source: "legacy",
    address: declared,
    replyMode: blocked ? "not_accepted" : "monitored",
    destination: declared,
    fallback: config.EMAIL_POLICY_LEGACY_COMPATIBILITY && !blocked,
    alternativeContact: "",
    inboundAction: "capture",
  };
}

/** Existing messages have no snapshot and retain the isolated compatibility path. */
export function messagePolicy(message: {
  email_policy_snapshot?: PolicySnapshot | null;
  reply_to_header?: string;
  from_header?: string;
  mail_from?: string;
}): PolicySnapshot {
  if (message.email_policy_snapshot) return message.email_policy_snapshot;
  const declared = policyAddress(
    message.reply_to_header || message.from_header || message.mail_from || "",
  );
  return {
    source: "legacy",
    address: declared,
    replyMode: legacyNoReply(declared) ? "not_accepted" : "monitored",
    destination: declared,
    fallback:
      config.EMAIL_POLICY_LEGACY_COMPATIBILITY && !legacyNoReply(declared),
    alternativeContact: "",
    inboundAction: "capture",
  };
}

export async function resolvePolicyReply(
  message: any,
  senderMailboxId: string,
) {
  const p = messagePolicy(message);
  if (p.replyMode === "not_accepted")
    throw fail(
      409,
      p.source === "legacy"
        ? "Message is marked as no-reply (legacy policy)"
        : "Replies are not accepted by this email policy",
    );
  if (p.source === "explicit") {
    const live = (
      await pool.query(
        `SELECT p.id FROM email_policies p LEFT JOIN tenant_namespaces n ON n.id=p.namespace_id
      LEFT JOIN restricted_domains d ON d.domain=split_part(p.address,'@',2)
      WHERE p.id=$1 AND p.namespace_id IS NOT DISTINCT FROM $2::uuid AND p.lifecycle='active' AND (p.namespace_id IS NULL OR (n.disabled_at IS NULL AND d.disabled_at IS NULL AND d.namespace_id=p.namespace_id))`,
        [p.policyId, p.namespaceId ?? null],
      )
    ).rows[0];
    if (!live) throw fail(409, "Email policy scope is no longer available");
  }
  const addresses =
    p.source === "explicit"
      ? [p.destination]
      : [
          ...new Set(
            [
              policyAddress(message.reply_to_header || ""),
              policyAddress(message.from_header || message.mail_from || ""),
            ].filter(Boolean),
          ),
        ];
  const rows = (
    await pool.query(
      "SELECT id,email_address,first_name,last_name,namespace_id FROM accounts WHERE lower(email_address)=ANY($1::text[]) AND id<>$2 AND disabled_at IS NULL AND (expires_at IS NULL OR expires_at>now())",
      [addresses, senderMailboxId],
    )
  ).rows;
  let recipient = addresses
    .map((a) => rows.find((r) => r.email_address.toLowerCase() === a))
    .find(Boolean);
  let resolution = p.source === "explicit" ? "policy" : "header";
  if (
    !recipient &&
    p.fallback &&
    !(p.source === "explicit" && message.reply_to_header)
  ) {
    recipient = (
      await pool.query(
        "SELECT a.id,a.email_address,a.first_name,a.last_name,a.namespace_id FROM message_submission_origins o JOIN accounts a ON a.id=o.mailbox_id WHERE o.message_id=$1 AND a.id<>$2 AND a.disabled_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>now())",
        [message.id, senderMailboxId],
      )
    ).rows[0];
    resolution = "submission-origin";
  }
  if (
    !recipient ||
    (p.source === "explicit" && recipient.namespace_id !== p.namespaceId)
  )
    throw fail(
      409,
      "Reply target is not an active sandbox account in the policy scope",
    );
  return { recipient, resolution, policy: p };
}
