/**
 * HLP-274 native writer cohort scheduler. No credentials, SQL grants or
 * filesystem permissions are created here. The caller must first establish
 * a single exclusive, still-live PostgreSQL owner and per-mailbox epochs.
 *
 * Serialized execution is deliberate: a mailbox with an uncertain external
 * APPEND blocks the cohort rather than being replayed or silently skipped.
 */
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
export type DeliveryOutcome = "empty" | "acknowledged" | "held" | "uncertain";
export type CohortResult = Readonly<{
  reason: "stopped" | "expired";
  acknowledged: number;
  scans: number;
  mailboxes: number;
}>;
export type NativeCohort = Readonly<{
  list: () => Promise<readonly string[]>;
  process: (mailboxId: string) => Promise<DeliveryOutcome>;
  owned: () => Promise<boolean>;
  stopRequested: () => boolean;
  deadlineMs: number;
  intervalMs: number;
  pause?: (ms: number) => Promise<void>;
  now?: () => number;
}>;

export async function runNativeCohort(
  opts: NativeCohort,
): Promise<CohortResult> {
  const now = opts.now ?? Date.now;
  const pause =
    opts.pause ??
    ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  if (
    !Number.isSafeInteger(opts.deadlineMs) ||
    opts.deadlineMs <= now() ||
    !Number.isSafeInteger(opts.intervalMs) ||
    opts.intervalMs < 100 ||
    opts.intervalMs > 30000
  )
    throw Error("HLP274_NATIVE_COHORT_INVALID_BOUNDS");

  let acknowledged = 0,
    scans = 0,
    mailboxes = 0;
  while (now() < opts.deadlineMs && !opts.stopRequested()) {
    if (!(await opts.owned()))
      throw Error("HLP274_NATIVE_COHORT_OWNER_LOST_HOLD");
    const candidates = await opts.list();
    if (
      !Array.isArray(candidates) ||
      candidates.length > 10000 ||
      candidates.some((id) => typeof id !== "string" || !uuid.test(id)) ||
      new Set(candidates).size !== candidates.length
    ) {
      throw Error("HLP274_NATIVE_COHORT_UNSAFE_MAILBOX_LIST_HOLD");
    }
    mailboxes = candidates.length;
    scans++;
    const sorted = [...candidates].sort();
    let work = 0;
    for (const mailboxId of sorted) {
      if (opts.stopRequested()) break;
      if (now() >= opts.deadlineMs)
        throw Error("HLP274_NATIVE_COHORT_AUTHORITY_EXPIRED_HOLD");
      if (!(await opts.owned()))
        throw Error("HLP274_NATIVE_COHORT_OWNER_LOST_HOLD");
      // No new external operation may begin after a stop or owner loss.
      const result = await opts.process(mailboxId);
      if (result === "held" || result === "uncertain") {
        throw Error("HLP274_NATIVE_COHORT_UNCERTAIN_DELIVERY_HOLD");
      }
      if (result !== "empty" && result !== "acknowledged")
        throw Error("HLP274_NATIVE_COHORT_UNKNOWN_OUTCOME_HOLD");
      if (result === "acknowledged") {
        acknowledged++;
        work++;
      }
      if (!(await opts.owned()))
        throw Error("HLP274_NATIVE_COHORT_OWNER_LOST_AFTER_DELIVERY_HOLD");
    }
    if (!opts.stopRequested() && now() < opts.deadlineMs && work === 0) {
      await pause(Math.min(opts.intervalMs, opts.deadlineMs - now()));
    }
  }
  return {
    reason: opts.stopRequested() ? "stopped" : "expired",
    acknowledged,
    scans,
    mailboxes,
  };
}
