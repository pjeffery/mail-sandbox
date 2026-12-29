/**
 * HLP-251 phase 2: OFFLINE ONLY, deterministic Dovecot -> API projection plan.
 *
 * This module makes NO network, SQL, Maildir, Dovecot or IMAP calls and is not
 * imported by a service. The caller MUST obtain authoritative, fully synced
 * native state, mailbox ownership and an exclusive per-mailbox observation
 * lease. A caller-supplied "dovecot" label is NOT a security attestation.
 *
 * Missing native records are NOT expunges unless independently confirmed by
 * a completed Dovecot expunge observation. A tombstone blocks resurrection by
 * any future legacy SQL -> Maildir projection. Nothing here activates writes.
 */
export type NativeInboxCopy = {
  messageId: string;
  uid: number;
  sha256: string;
  flags: readonly string[];
};
export type OwnedInboxCopy = { messageId: string; sha256: string };
export type InboxObservation = {
  mailboxId: string;
  folder: "INBOX";
  uidValidity: number;
  sequence: number;
  complete: boolean;
  source: "dovecot";
  copies: readonly NativeInboxCopy[];
  confirmedExpunges: readonly string[];
};
export type InboxTombstone = {
  messageId: string;
  uidValidity: number;
  uid: number;
  sequence: number;
};
export type InboxProjection = {
  mailboxId: string;
  folder: "INBOX";
  uidValidity: number;
  sequence: number;
  copies: readonly NativeInboxCopy[];
  tombstones: readonly InboxTombstone[];
};
export type InboxMutation =
  | { kind: "FLAGS_CHANGED"; mailboxId: string; messageId: string; uid: number;
      uidValidity: number; before: readonly string[]; after: readonly string[] }
  | { kind: "EXPUNGED"; mailboxId: string; messageId: string; uid: number;
      uidValidity: number; sequence: number };
export type InboxPlan =
  | { status: "held"; reason:
      "UNVERIFIED_SNAPSHOT" | "MAILBOX_MISMATCH" | "UIDVALIDITY_CHANGED" |
      "STALE_SEQUENCE" | "SEQUENCE_GAP" | "REPLAY_CONFLICT" |
      "SOURCE_OWNERSHIP_UNPROVEN" | "APPEND_IMPORT_NOT_READY" |
      "UID_REASSIGNED" | "MISSING_EXPUNGE_PROOF" |
      "INVALID_EXPUNGE_PROOF" | "TOMBSTONE_RESURRECTION" }
  | { status: "unchanged"; projection: InboxProjection; mutations: [] }
  | { status: "planned"; projection: InboxProjection; mutations: InboxMutation[] };

const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const sha = /^[a-f0-9]{64}$/i;
const allowedFlags = new Set(["\\Seen", "\\Flagged", "\\Answered", "\\Deleted", "\\Draft"]);
const maxUid = 4294967295;
function validUuid(id: string): boolean { return uuid.test(id) && id === id.toLowerCase(); }
function validPositive(value: number): boolean {
  return Number.isSafeInteger(value) && value >= 1 && value <= maxUid;
}
function normalizeCopy(copy: NativeInboxCopy): NativeInboxCopy {
  if (!validUuid(copy.messageId) || !validPositive(copy.uid) || !sha.test(copy.sha256) ||
      !Array.isArray(copy.flags) || copy.flags.some(f => !allowedFlags.has(f)) ||
      new Set(copy.flags).size !== copy.flags.length)
    throw new Error("Unsafe isolated native INBOX copy");
  return { messageId: copy.messageId, uid: copy.uid,
    sha256: copy.sha256.toLowerCase(), flags: [...copy.flags].sort() };
}
function normalizeCopies(copies: readonly NativeInboxCopy[]): NativeInboxCopy[] {
  if (copies.length > 10000) throw new Error("Unsafe native INBOX snapshot size");
  const sorted = copies.map(normalizeCopy).sort((a, b) => a.uid - b.uid);
  if (new Set(sorted.map(x => x.uid)).size !== sorted.length ||
      new Set(sorted.map(x => x.messageId)).size !== sorted.length)
    throw new Error("Duplicated native UID or server-owned message UUID");
  return sorted;
}
function normalizeTombstones(items: readonly InboxTombstone[]): InboxTombstone[] {
  if (items.length > 10000) throw new Error("Unsafe native tombstone count");
  const sorted = items.map(t => {
    if (!validUuid(t.messageId) || !validPositive(t.uid) ||
        !validPositive(t.uidValidity) || !validPositive(t.sequence))
      throw new Error("Unsafe native tombstone");
    return { ...t };
  }).sort((a, b) => a.uid - b.uid);
  if (new Set(sorted.map(x => x.uid)).size !== sorted.length ||
      new Set(sorted.map(x => x.messageId)).size !== sorted.length)
    throw new Error("Duplicated native tombstone");
  return sorted;
}
function validateObservation(obs: InboxObservation): NativeInboxCopy[] | null {
  if (obs.source !== "dovecot" || obs.complete !== true || obs.folder !== "INBOX" ||
      !validUuid(obs.mailboxId) || !validPositive(obs.uidValidity) ||
      !validPositive(obs.sequence) || !Array.isArray(obs.copies) ||
      !Array.isArray(obs.confirmedExpunges) ||
      obs.confirmedExpunges.length > 10000 ||
      obs.confirmedExpunges.some(id => !validUuid(id)) ||
      new Set(obs.confirmedExpunges).size !== obs.confirmedExpunges.length)
    return null;
  return normalizeCopies(obs.copies);
}
/** A manually approved baseline must come from a completed native sync AND
 * an independent exact mailbox SQL ownership check. Not used by a runtime. */
export function initialiseOfflineInboxProjection(
  observed: InboxObservation, ownedMailboxId: string, owned: readonly OwnedInboxCopy[],
): InboxPlan {
  const current = validateObservation(observed);
  if (!current || observed.confirmedExpunges.length || observed.sequence !== 1)
    return { status: "held", reason: "UNVERIFIED_SNAPSHOT" };
  if (observed.mailboxId !== ownedMailboxId || !validUuid(ownedMailboxId))
    return { status: "held", reason: "MAILBOX_MISMATCH" };
  const owners = new Map(owned.map(o => [o.messageId, o.sha256.toLowerCase()]));
  if (owners.size !== owned.length || current.some(c => owners.get(c.messageId) !== c.sha256))
    return { status: "held", reason: "SOURCE_OWNERSHIP_UNPROVEN" };
  return { status: "planned", mutations: [], projection: {
    mailboxId: observed.mailboxId, folder: "INBOX",
    uidValidity: observed.uidValidity, sequence: 1,
    copies: current, tombstones: [],
  } };
}
/** Pure offline journal planner: never accepts absent=expunged by inference.
 * A real caller must persist the cursor, mutations AND tombstones atomically,
 * under a per-mailbox lease, after separately proving native observations. */
export function planOfflineInboxMutations(
  previous: InboxProjection, observed: InboxObservation,
  ownedMailboxId: string, owned: readonly OwnedInboxCopy[],
): InboxPlan {
  const now = validateObservation(observed);
  if (!now) return { status: "held", reason: "UNVERIFIED_SNAPSHOT" };
  if (previous.mailboxId !== ownedMailboxId || observed.mailboxId !== ownedMailboxId ||
      !validUuid(ownedMailboxId) || previous.folder !== "INBOX")
    return { status: "held", reason: "MAILBOX_MISMATCH" };
  if (!validPositive(previous.uidValidity) || !validPositive(previous.sequence))
    return { status: "held", reason: "UNVERIFIED_SNAPSHOT" };
  if (observed.uidValidity !== previous.uidValidity)
    return { status: "held", reason: "UIDVALIDITY_CHANGED" };
  if (observed.sequence < previous.sequence)
    return { status: "held", reason: "STALE_SEQUENCE" };
  if (observed.sequence > previous.sequence + 1)
    return { status: "held", reason: "SEQUENCE_GAP" };

  const prior = normalizeCopies(previous.copies);
  const tombstones = normalizeTombstones(previous.tombstones);
  if (tombstones.some(t => t.uidValidity !== previous.uidValidity ||
      t.sequence > previous.sequence) ||
      tombstones.some(t => prior.some(c => c.uid === t.uid || c.messageId === t.messageId)))
    return { status: "held", reason: "UNVERIFIED_SNAPSHOT" };
  if (now.some(c => tombstones.some(t => t.uid === c.uid || t.messageId === c.messageId)))
    return { status: "held", reason: "TOMBSTONE_RESURRECTION" };

  const currentById = new Map(now.map(c => [c.messageId, c]));
  const priorById = new Map(prior.map(c => [c.messageId, c]));
  const ownerHashes = new Map(owned.map(o => [o.messageId, o.sha256.toLowerCase()]));
  if (ownerHashes.size !== owned.length ||
      [...prior, ...now].some(c => ownerHashes.get(c.messageId) !== c.sha256))
    return { status: "held", reason: "SOURCE_OWNERSHIP_UNPROVEN" };
  if (now.some(c => !priorById.has(c.messageId)))
    return { status: "held", reason: "APPEND_IMPORT_NOT_READY" };
  if (now.some(c => priorById.get(c.messageId)?.uid !== c.uid))
    return { status: "held", reason: "UID_REASSIGNED" };

  // A lost SQL COMMIT acknowledgement can replay the *same* already
  // committed Dovecot EXPUNGE observation. The disappeared copy is gone
  // from the durable snapshot, so its UUID must now be proven by the
  // sticky tombstone from this exact observation generation.
  // Never accept changed copies, unrecorded proofs or new mutations under
  // an unchanged sequence number.
  if (observed.sequence === previous.sequence) {
    const copiesMatch = now.length === prior.length &&
      now.every(copy =>
        JSON.stringify(copy) === JSON.stringify(priorById.get(copy.messageId)));
    const proofAlreadyPersisted = observed.confirmedExpunges.every(id =>
      tombstones.some(t => t.messageId === id &&
        t.uidValidity === observed.uidValidity &&
        t.sequence === observed.sequence));
    if (!copiesMatch || !proofAlreadyPersisted)
      return { status: "held", reason: "REPLAY_CONFLICT" };
    return { status: "unchanged", projection: previous, mutations: [] };
  }

  const disappeared = prior.filter(c => !currentById.has(c.messageId));
  const reported = new Set(observed.confirmedExpunges);
  if (disappeared.some(c => !reported.has(c.messageId)))
    return { status: "held", reason: "MISSING_EXPUNGE_PROOF" };
  if (observed.confirmedExpunges.some(id =>
      !disappeared.some(c => c.messageId === id)))
    return { status: "held", reason: "INVALID_EXPUNGE_PROOF" };

  const mutations: InboxMutation[] = [];
  for (const copy of now) {
    const old = priorById.get(copy.messageId)!;
    if (old.flags.join(",") !== copy.flags.join(","))
      mutations.push({kind:"FLAGS_CHANGED", mailboxId: ownedMailboxId,
        messageId: copy.messageId, uid: copy.uid,
        uidValidity: previous.uidValidity, before: old.flags, after: copy.flags});
  }
  const nextTombstones = [...tombstones];
  for (const copy of disappeared) {
    const tombstone = {messageId: copy.messageId, uid: copy.uid,
      uidValidity: previous.uidValidity, sequence: observed.sequence};
    nextTombstones.push(tombstone);
    mutations.push({kind:"EXPUNGED", mailboxId: ownedMailboxId, ...tombstone});
  }
  return {status:"planned", mutations, projection: {
    mailboxId: ownedMailboxId, folder:"INBOX", uidValidity: previous.uidValidity,
    sequence:observed.sequence, copies:now, tombstones:normalizeTombstones(nextTombstones),
  }};
}
/** A SQL->Maildir source projection must never reinstall an expunged UUID. */
export function allowOfflineReprojection(
  projection: InboxProjection, messageId: string,
): boolean {
  if (!validUuid(messageId)) throw new Error("Unsafe native source UUID");
  return !projection.tombstones.some(t => t.messageId === messageId);
}
