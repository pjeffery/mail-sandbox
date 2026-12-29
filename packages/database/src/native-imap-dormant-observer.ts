/**
 * HLP-251 dormant handover coordinator. No service imports this module.
 * It owns neither an IMAP credential nor a scheduler: operational adapters
 * must supply authenticated observations and a durable transactional store.
 * A production implementation MUST NOT be enabled from this prototype.
 */
import { assessInactiveNativeHandover } from "./native-imap-cutover-gate.js";
import type { NativeHandoverEvidence } from "./native-imap-cutover-gate.js";

export type NativeCheckpoint = Readonly<{
  mailboxId: string;
  uidValidity: number;
  highestModSeq: string;
  generation: number;
}>;
export type WitnessedNativeBatch = Readonly<{
  mailboxId: string;
  uidValidity: number;
  previousModSeq: string;
  nextModSeq: string;
  generation: number;
  witnessDigest: string;
  nativeDeletionProof: boolean;
  hasExpunges: boolean;
}>;
export interface DormantObserverStore {
  /** Must read under an ownership/lease lock, not from a cached snapshot. */
  readCheckpoint(mailboxId: string): Promise<NativeCheckpoint | null>;
  /**
   * One SQL transaction must atomically verify the mailbox fence, witness
   * receipt and checkpoint predecessor, then persist flags, events,
   * anti-resurrection tombstones, nonce receipt and next checkpoint.
   * Return 'duplicate' ONLY for the identical already-committed digest.
   */
  persistWitnessAndCheckpoint(batch: WitnessedNativeBatch): Promise<"committed" | "duplicate" | "held">;
}
export type DormantObserverResult =
  | { status: "disabled" | "held"; reason: string }
  | { status: "committed" | "duplicate" };

const digest = /^[a-f0-9]{64}$/;
const modseq = /^[1-9][0-9]*$/;
const validUid = (n: number) => Number.isSafeInteger(n) && n > 0 && n <= 4294967295;

/**
 * Caller-supplied evidence never confers authority to run. This remains a
 * CI/test-only contract; the live mirror/outbox must be fenced before any
 * adapter can be authorised. Missing QRESYNC provenance always holds.
 */
export async function runDormantObserverBatch(
  opts: {
    enabled?: boolean;
    evidence: NativeHandoverEvidence;
    batch: WitnessedNativeBatch;
    store: DormantObserverStore;
  },
): Promise<DormantObserverResult> {
  if (opts.enabled !== true || process.env.NODE_ENV !== "test" ||
      process.env.HLP251_NATIVE_SANDBOX_MODE !== "isolated")
    return { status: "disabled", reason: "RUNTIME_OBSERVER_NOT_ACTIVATED" };
  const gate = assessInactiveNativeHandover(opts.evidence);
  if (!gate.ready)
    return { status: "held", reason: gate.blockers.join(",") };
  const b = opts.batch;
  if (!b.mailboxId || !validUid(b.uidValidity) ||
      !Number.isSafeInteger(b.generation) || b.generation < 1 ||
      !modseq.test(b.previousModSeq) || !modseq.test(b.nextModSeq) ||
      BigInt(b.nextModSeq) < BigInt(b.previousModSeq) ||
      !digest.test(b.witnessDigest) ||
      (b.hasExpunges && !b.nativeDeletionProof))
    return { status: "held", reason: "INVALID_OR_UNPROVEN_NATIVE_BATCH" };
  const previous = await opts.store.readCheckpoint(b.mailboxId);
  if (previous && (previous.mailboxId !== b.mailboxId ||
      previous.uidValidity !== b.uidValidity ||
      !((previous.generation + 1 === b.generation &&
          previous.highestModSeq === b.previousModSeq) ||
        (previous.generation === b.generation &&
          previous.highestModSeq === b.nextModSeq))))
    return { status: "held", reason: "CHECKPOINT_DISCONTINUITY" };
  if (!previous && b.generation !== 1)
    return { status: "held", reason: "MISSING_DURABLE_CHECKPOINT" };
  // Store must independently re-check the lease and predecessor INSIDE its
  // transaction. An in-memory precheck is never a write authority.
  const result = await opts.store.persistWitnessAndCheckpoint(b);
  return result === "held"
    ? { status: "held", reason: "TRANSACTION_OR_FENCE_HELD" }
    : { status: result };
}
