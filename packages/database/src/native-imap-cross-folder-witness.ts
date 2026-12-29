/**
 * HLP-251: candidate native multi-folder witness *verification* boundary.
 *
 * Verification proves these bytes were signed by the supplied trusted
 * Ed25519 public key and match the complete SQL-write proposal. It does NOT
 * independently authenticate Dovecot or certify a key's operational custody.
 * The separate read-only, certificate-pinned MailKit collector must establish
 * that provenance, and real acceptance must prove its isolation. No service
 * imports this candidate module.
 */
import {
  createHash,
  createPublicKey,
  verify,
} from "node:crypto";
import type {KeyObject} from "node:crypto";
import type {CrossFolderBatch} from "./native-imap-cross-folder-store.js";

export type SignedCrossFolderWitness=Readonly<{
  marker:"HLP251_NATIVE_CROSS_FOLDER_WITNESS_V1";
  keyId:string;
  certificateSha256:string;
  observedAtMs:number;
  batch:CrossFolderBatch;
  signature:string;
}>;
export type VerifiedCrossFolderBatch=Readonly<{
  batch:CrossFolderBatch;
  digest:string;
}>;
const trusted=new WeakSet<object>();
const trustedDigest=new WeakMap<object,string>();
const uuid=/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;
const sha=/^[a-f0-9]{64}$/;
const nonce=/^[A-Za-z0-9_-]{80,100}$/;
export function canonicalCrossFolderEvidence(value:unknown):string {
  if(value===null||typeof value==="string"||typeof value==="boolean"||
     (typeof value==="number"&&Number.isSafeInteger(value)))
    return JSON.stringify(value);
  if(Array.isArray(value))
    return "["+value.map(canonicalCrossFolderEvidence).join(",")+"]";
  if(value && typeof value==="object"&&
     Object.getPrototypeOf(value)===Object.prototype){
    const record=value as Record<string,unknown>;
    return "{"+Object.keys(record).sort().map(key=>
      JSON.stringify(key)+":"+canonicalCrossFolderEvidence(record[key])).join(",")+"}";
  }
  throw Error("HLP251_NATIVE_CROSS_FOLDER_NONCANONICAL_EVIDENCE");
}
function hash(data:unknown):string {
  return createHash("sha256").update(canonicalCrossFolderEvidence(data)).digest("hex");
}
function deepFreeze<T>(value:T):T {
  if(value!==null && typeof value==="object"){
    for(const child of Object.values(value))deepFreeze(child);
    Object.freeze(value);
  }
  return value;
}
export function verifyCrossFolderNativeWitness(
  signed:SignedCrossFolderWitness,
  trust:Readonly<{
    keyId:string;publicKey:KeyObject;tlsCertificateSha256:string;
    nowMs:number;mailboxId:string;tenantId:string;epoch:number;
  }>,
):VerifiedCrossFolderBatch{
  if(signed?.marker!=="HLP251_NATIVE_CROSS_FOLDER_WITNESS_V1"||
     !uuid.test(signed.keyId)||signed.keyId!==trust.keyId||
     !uuid.test(trust.mailboxId)||!uuid.test(trust.tenantId)||
     !Number.isSafeInteger(trust.epoch)||trust.epoch<1||
     !sha.test(signed.certificateSha256)||
     signed.certificateSha256!==trust.tlsCertificateSha256||
     !Number.isSafeInteger(signed.observedAtMs)||
     !Number.isSafeInteger(trust.nowMs)||
     signed.observedAtMs>trust.nowMs+30000||
     trust.nowMs-signed.observedAtMs>60000||
     !signed.batch||signed.batch.mailboxId!==trust.mailboxId||
     signed.batch.tenantId!==trust.tenantId||
     signed.batch.epoch!==trust.epoch ||
     !nonce.test(signed.signature))
    throw Error("HLP251_NATIVE_CROSS_FOLDER_WITNESS_SCOPE_OR_FRESHNESS_HOLD");
  const data={
    marker:signed.marker,keyId:signed.keyId,
    certificateSha256:signed.certificateSha256,
    observedAtMs:signed.observedAtMs,batch:signed.batch,
  };
  const valid=verify(null,Buffer.from(canonicalCrossFolderEvidence(data)),
    trust.publicKey,Buffer.from(signed.signature,"base64url"));
  if(!valid)throw Error("HLP251_NATIVE_CROSS_FOLDER_WITNESS_SIGNATURE_HOLD");
  // Deep-copy the verified payload, freeze it and retain a digest in the
  // module-private WeakMap. A forged shape cannot be passed to the store.
  const copy=deepFreeze(JSON.parse(JSON.stringify(signed.batch)) as CrossFolderBatch);
  const proof=Object.freeze({batch:copy,digest:hash(copy)});
  trusted.add(proof);
  trustedDigest.set(proof,proof.digest);
  return proof;
}
export function assertVerifiedCrossFolderBatch(
  proof:VerifiedCrossFolderBatch,
):CrossFolderBatch {
  if(!proof||!trusted.has(proof)||!Object.isFrozen(proof)||
     !Object.isFrozen(proof.batch)||
     trustedDigest.get(proof)!==proof.digest||
     hash(proof.batch)!==proof.digest)
    throw Error("HLP251_NATIVE_CROSS_FOLDER_UNVERIFIED_PROOF_HOLD");
  return proof.batch;
}
