/**
 * Turn an authenticated, certificate-pinned native MailKit QRESYNC capture
 * into a *proposal* for the separately signed, SQL-fenced projection.
 *
 * A MIME digest is an identity only when one unique owned original has that
 * digest. Never invent source UUIDs from Message-ID, display names or UIDs.
 * An external signer must still authenticate the exact capture and batch.
 */
import {
  randomBytes,
  createHash,
} from "node:crypto";
import { canonicalCrossFolderEvidence } from "./native-imap-cross-folder-witness.js";
import type { NativeCopy } from "./native-imap-cross-folder-observer.js";
import type { CrossFolderBatch } from "./native-imap-cross-folder-store.js";
import type { NativeMailKitCapture } from "./native-imap-qresync-transport-proof.js";
import {
  planCrossFolderObservation,
  type FolderState,
  type FolderObservation,
  type ProvenTransfer,
  type ProvenAppend,
} from "./native-imap-cross-folder-observer.js";

type Owned = Readonly<{ messageId: string; mimeSha256: string }>;
type SourceFolder = Readonly<{
  folder: string;
  uidValidity: number;
  highestModSeq: number;
  observedSequence: number;
  copies: readonly NativeCopy[];
  tombstones: FolderState["tombstones"];
  receiptNonce: string;
  receiptDigest: string;
}>;
type Input = Readonly<{
  mailboxId: string;
  tenantId: string;
  observerId: string;
  epoch: number;
  owned: readonly Owned[];
  /** Actual native ACK/import receipts must already be independently
   * established in PostgreSQL. Arbitrary user input is NOT authority. */
  acknowledgedArrivals?: readonly Readonly<{
    messageId: string;
    folder: string;
    uid: number;
    uidValidity: number;
    mimeSha256: string;
  }>[];
  previous: readonly SourceFolder[];
  capture: NativeMailKitCapture;
}>;
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const hex = /^[a-f0-9]{64}$/;
const hold = (reason: string): never => {
  throw Error("HLP274_LIVE_OBSERVATION_PLAN_" + reason + "_HOLD");
};
const copyKey = (folder: string, id: string) => folder + "\x00" + id;

/**
 * No network, SQL or filesystem activity. Returned batch is NOT a witnessed
 * batch and cannot be supplied directly to the production projector.
 */
export function planSignedNativeObservation(input: Input): CrossFolderBatch {
  const { mailboxId, tenantId, observerId, epoch, owned, previous, capture } =
    input;
  const acknowledged = input.acknowledgedArrivals ?? [];
  if (
    !uuid.test(mailboxId) ||
    !uuid.test(tenantId) ||
    !uuid.test(observerId) ||
    !Number.isSafeInteger(epoch) ||
    epoch < 1 ||
    capture?.Marker !== "HLP274_UNATTESTED_READONLY_NATIVE_BASELINE_V1" ||
    capture.MailboxId !== mailboxId ||
    !Array.isArray(capture.Folders) ||
    !Array.isArray(owned) ||
    !Array.isArray(previous) ||
    !Array.isArray(acknowledged) ||
    acknowledged.length > 10000 ||
    owned.length > 10000 ||
    capture.Folders.length < 1 ||
    capture.Folders.length > 128
  )
    hold("SCOPE");
  const byDigest = new Map<string, string>(),
    ids = new Set<string>();
  for (const o of owned) {
    if (
      !uuid.test(o.messageId) ||
      !hex.test(o.mimeSha256) ||
      ids.has(o.messageId) ||
      byDigest.has(o.mimeSha256)
    )
      hold("AMBIGUOUS_OWNED_ORIGINAL");
    ids.add(o.messageId);
    byDigest.set(o.mimeSha256, o.messageId);
  }
  const old = new Map<string, SourceFolder>(
    previous.map((f) => [f.folder, f] as const),
  );
  if (
    old.size !== previous.length ||
    previous.some(
      (f) =>
        !Number.isSafeInteger(f.observedSequence) ||
        f.observedSequence < 1 ||
        !Array.isArray(f.copies) ||
        !Array.isArray(f.tombstones),
    )
  )
    hold("PREVIOUS");
  const newKeys = new Set<string>();
  const arrived = new Map<
    string,
    { folder: string; uid: number; sha: string }
  >();
  const gone = new Map<string, { folder: string; uid: number; sha: string }>();
  const observations: FolderObservation[] = [];
  const witnesses: CrossFolderBatch["witnesses"][number][] = [];
  for (const f of capture.Folders) {
    if (
      !f ||
      typeof f.Name !== "string" ||
      newKeys.has(f.Name) ||
      !Array.isArray(f.Copies) ||
      !Array.isArray(f.VanishedEarlierUids) ||
      !Number.isSafeInteger(f.HighestModSeq) ||
      f.HighestModSeq < 1
    )
      hold("NATIVE_FOLDER");
    newKeys.add(f.Name);
    const prev = old.get(f.Name);
    if (
      f.QresyncResumeObserved !== Boolean(prev) ||
      (prev &&
        (prev.uidValidity !== f.UidValidity ||
          f.HighestModSeq < prev.highestModSeq))
    )
      hold("QRESYNC_GENERATION");
    const copies: NativeCopy[] = [];
    const nativeUids = new Set<number>();
    for (const c of f.Copies) {
      const matched = byDigest.get(c.MimeSha256);
      if (
        !matched ||
        nativeUids.has(c.Uid) ||
        !Number.isSafeInteger(c.Uid) ||
        c.Uid < 1 ||
        !Array.isArray(c.Flags)
      )
        hold("UNOWNED_OR_DUPLICATE_NATIVE_COPY");
      const id = matched!;
      nativeUids.add(c.Uid);
      copies.push({
        messageId: id,
        uid: c.Uid,
        mimeSha256: c.MimeSha256,
        flags: [...c.Flags],
      });
      const prior = prev?.copies.find((x) => x.messageId === id);
      if (!prior)
        arrived.set(copyKey(f.Name, id), {
          folder: f.Name,
          uid: c.Uid,
          sha: c.MimeSha256,
        });
      else if (prior.uid !== c.Uid || prior.mimeSha256 !== c.MimeSha256)
        hold("UID_OR_MIME_REASSIGNMENT");
    }
    const vanished = new Set(f.VanishedEarlierUids);
    if (vanished.size !== f.VanishedEarlierUids.length)
      hold("DUPLICATE_VANISHED");
    for (const c of prev?.copies ?? []) {
      const present = copies.some((x) => x.messageId === c.messageId);
      if (!present) {
        if (!vanished.has(c.uid)) hold("UNPROVEN_VANISHED");
        gone.set(copyKey(f.Name, c.messageId), {
          folder: f.Name,
          uid: c.uid,
          sha: c.mimeSha256,
        });
      } else if (vanished.has(c.uid)) hold("VANISHED_PRESENT");
    }
    if ([...vanished].some((uid) => !prev?.copies.some((c) => c.uid === uid)))
      hold("UNRECOGNISED_VANISHED");
    const unchanged =
      Boolean(prev) &&
      prev!.copies.length === copies.length &&
      prev!.copies.every((c) => {
        const fresh = copies.find((x) => x.messageId === c.messageId);
        return (
          fresh !== undefined &&
          fresh.uid === c.uid &&
          fresh.mimeSha256 === c.mimeSha256 &&
          JSON.stringify([...fresh.flags].sort()) ===
            JSON.stringify([...c.flags].sort())
        );
      });
    const identicalGeneration =
      unchanged && prev?.highestModSeq === f.HighestModSeq;
    const sequence =
      prev?.observedSequence === undefined
        ? 1
        : prev.observedSequence + (identicalGeneration ? 0 : 1);
    observations.push({
      folder: f.Name,
      uidValidity: f.UidValidity,
      sequence,
      complete: true,
      copies,
      confirmedExpunges: [],
    });
    witnesses.push({
      folder: f.Name,
      nonce: identicalGeneration
        ? prev!.receiptNonce
        : randomBytes(24).toString("hex"),
      digest: identicalGeneration
        ? prev!.receiptDigest
        : createHash("sha256")
            .update(canonicalCrossFolderEvidence(f))
            .digest("hex"),
      previousModseq: String(prev?.highestModSeq ?? f.HighestModSeq),
      highestModseq: String(f.HighestModSeq),
    });
  }
  if ([...old.keys()].some((folder) => !newKeys.has(folder)))
    hold("MISSING_NATIVE_FOLDER");
  const transfers: ProvenTransfer[] = [];
  const appends: ProvenAppend[] = [];
  const outstanding = new Map<string, (typeof acknowledged)[number]>();
  for (const a of acknowledged) {
    const key = copyKey(a.folder, a.messageId);
    if (
      !uuid.test(a.messageId) ||
      !hex.test(a.mimeSha256) ||
      !Number.isSafeInteger(a.uid) ||
      a.uid < 1 ||
      !Number.isSafeInteger(a.uidValidity) ||
      a.uidValidity < 1 ||
      outstanding.has(key) ||
      byDigest.get(a.mimeSha256) !== a.messageId
    )
      hold("UNTRUSTED_NATIVE_ACK");
    outstanding.set(key, a);
  }
  const moved = new Set<string>();
  for (const [key, dest] of arrived) {
    if (!previous.length) continue;
    const id = key.split("\x00")[1];
    const sources = [...gone.entries()].filter(
      ([from]) => from.endsWith("\x00" + id) && from !== key,
    );
    if (sources.length > 1) hold("AMBIGUOUS_MOVE_SOURCE");
    if (sources.length === 1) {
      const [from, src] = sources[0];
      transfers.push({
        kind: "MOVE",
        messageId: id,
        sourceFolder: src.folder,
        destinationFolder: dest.folder,
        sourceUid: src.uid,
        destinationUid: dest.uid,
        mimeSha256: dest.sha,
      });
      moved.add(from);
      continue;
    }
    const present = previous
      .flatMap((f) =>
        f.copies.map((c: NativeCopy) => ({ folder: f.folder, ...c })),
      )
      .filter(
        (c) =>
          c.messageId === id &&
          c.folder !== dest.folder &&
          !gone.has(copyKey(c.folder, id)),
      );
    if (present.length > 1) hold("AMBIGUOUS_COPY_SOURCE");
    if (present.length === 1) {
      const src = present[0];
      transfers.push({
        kind: "COPY",
        messageId: id,
        sourceFolder: src.folder,
        destinationFolder: dest.folder,
        sourceUid: src.uid,
        destinationUid: dest.uid,
        mimeSha256: dest.sha,
      });
      continue;
    }
    const ack = outstanding.get(key);
    const observed = observations.find((f) => f.folder === dest.folder);
    if (
      !ack ||
      !observed ||
      ack.uid !== dest.uid ||
      ack.uidValidity !== observed.uidValidity ||
      ack.mimeSha256 !== dest.sha
    )
      hold("UNWITNESSED_NATIVE_APPEND");
    appends.push({
      messageId: id,
      folder: dest.folder,
      uid: dest.uid,
      mimeSha256: dest.sha,
      committedOwnedImport: true,
    });
    outstanding.delete(key);
  }
  if (outstanding.size) hold("ACK_WITHOUT_NATIVE_ARRIVAL");
  const finalObservations = observations.map((obs) => ({
    ...obs,
    confirmedExpunges: [...gone.entries()]
      .filter(([key]) => key.startsWith(obs.folder + "\x00") && !moved.has(key))
      .map(([key]) => key.split("\x00")[1]!),
  }));
  const previousPlan: FolderState[] = previous.map((f) => ({
    folder: f.folder,
    uidValidity: f.uidValidity,
    sequence: f.observedSequence,
    copies: f.copies,
    tombstones: f.tombstones,
  }));
  const projected = planCrossFolderObservation(
    mailboxId,
    owned,
    previousPlan,
    finalObservations,
    transfers,
    appends,
  );
  if (projected.status === "held") hold("PLANNER_" + projected.reason);
  // The digest covers the exact captured native folder and is then included
  // in the separately signed batch. A proposal alone is never SQL authority.
  return {
    mailboxId,
    tenantId,
    observerId,
    epoch,
    owned,
    observations: finalObservations,
    witnesses,
    transfers,
    appends,
  };
}
