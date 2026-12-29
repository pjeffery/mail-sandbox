/**
 * Small security primitives used by accounts, sessions, previews and rate limiting.
 * Random credentials/tokens must come from node:crypto, never Faker or Math.random.
 */
import {
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual,
  createHash,
} from "node:crypto";
import { promisify } from "node:util";
const scrypt = promisify(scryptCallback);
/** 32 random bytes = 256 bits; base64url makes the secret safe to place in a URL or cookie. */
export const token = () => randomBytes(32).toString("base64url");
/** Hash a high-entropy session secret for lookup at rest; not a password-hashing function. */
export const digest = (value: string) =>
  createHash("sha256").update(value).digest("hex");
/** Store algorithm, salt and derived key together so verification can recreate the hash.
 * Scrypt intentionally costs CPU/memory, making guesses more expensive than plain SHA-256.
 */
export async function hashPassword(password: string) {
  const salt = randomBytes(16).toString("hex");
  const key = (await scrypt(password, salt, 64)) as Buffer;
  return `scrypt:${salt}:${key.toString("hex")}`;
}
/** Re-derive the stored key and compare equal-length buffers without an early byte mismatch. */
export async function verifyPassword(password: string, hash: string) {
  const [kind, salt, key] = hash.split(":");
  if (kind !== "scrypt" || !salt || !key || password.length > 512) return false;
  const actual = (await scrypt(password, salt, 64)) as Buffer;
  const expected = Buffer.from(key, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
// Bounded per-process limiter; expire inactive keys and reject new keys when full.
export class Limiter {
  private entries = new Map<string, { count: number; until: number }>();
  constructor(
    private limit = 15,
    private interval = 60_000,
  ) {}
  /** Consume one attempt in a fixed window (usually keyed by IP); false means reject. */
  allow(key: string) {
    const now = Date.now();
    for (const [k, v] of this.entries)
      if (v.until <= now) this.entries.delete(k);
    let e = this.entries.get(key);
    if (!e) {
      if (this.entries.size >= 10000) return false;
      e = { count: 0, until: now + this.interval };
      this.entries.set(key, e);
    }
    return ++e.count <= this.limit;
  }
}

export class BanLimiter {
  private entries = new Map<
    string,
    { failures: number; windowUntil: number; bannedUntil: number }
  >();

  constructor(
    private limit = 5,
    private windowMs = 10 * 60_000,
    private banMs = 60 * 60_000,
  ) {}

  private prune(now: number) {
    for (const [key, entry] of this.entries)
      if (entry.windowUntil <= now && entry.bannedUntil <= now)
        this.entries.delete(key);
  }

  isBanned(key: string, now = Date.now()) {
    this.prune(now);
    const entry = this.entries.get(key);
    if (!entry) return false;
    if (entry.bannedUntil > now) return true;
    if (entry.bannedUntil) {
      this.entries.delete(key);
      return false;
    }
    return false;
  }

  recordFailure(key: string, now = Date.now()) {
    this.prune(now);
    let entry = this.entries.get(key);
    if (!entry || entry.windowUntil <= now) {
      if (!entry && this.entries.size >= 10_000)
        return { banned: false, newlyBanned: false };
      entry = { failures: 0, windowUntil: now + this.windowMs, bannedUntil: 0 };
      this.entries.set(key, entry);
    }
    if (entry.bannedUntil > now)
      return { banned: true, newlyBanned: false };
    entry.failures += 1;
    if (entry.failures < this.limit)
      return { banned: false, newlyBanned: false };
    entry.bannedUntil = now + this.banMs;
    return { banned: true, newlyBanned: true };
  }

  clear(key: string) {
    this.entries.delete(key);
  }
}
/** Return an elapsed-day cutoff; null explicitly means age-based expiration is disabled. */
export function retentionCutoff(days: number, now = new Date()) {
  if (!Number.isInteger(days) || days < 0) throw new Error("Invalid retention");
  return days === 0 ? null : new Date(now.getTime() - days * 86400000);
}
