/**
 * HLP-251 inactive runtime handover guard.
 * No service imports this module, no flag/env can turn native writes on.
 * The handover is a deliberate two-sided quiescence barrier:
 * legacy SQL->Maildir and native outbound cannot run concurrently with
 * Dovecot->SQL observation, nor can a browser/API SQL flag writer remain live.
 */
export type NativeHandoverEvidence = Readonly<{
  tenantUnfenced:boolean;
  mailboxEnabled:boolean;
  observerAuthenticated:boolean;
  observerGenerationContiguous:boolean;
  observerFenceCurrent:boolean;
  legacyMirrorStopped:boolean;
  legacyMirrorInflight:number;
  outboundOutboxInflight:number;
  outboundFenceCurrent:boolean;
  outstandingUncertainNativeAcks:number;
  sqlReadWriterDisabled:boolean;
  apiReadsNativeProjection:boolean;
  browserUsesApiProjection:boolean;
  tenantDeletionReviewed:boolean;
  sourceBlobHashesVerified:boolean;
}>;
export type NativeHandoverState =
  | {ready:false;blockers:readonly string[]}
  | {ready:true;mode:"shadow_read_only";writableImap:false};

export function assessInactiveNativeHandover(
  evidence:NativeHandoverEvidence,
):NativeHandoverState{
  const blocked:string[]=[];
  const checks=[
    ["TENANT_FENCED",evidence.tenantUnfenced],
    ["MAILBOX_DISABLED",evidence.mailboxEnabled],
    ["OBSERVER_UNAUTHENTICATED",evidence.observerAuthenticated],
    ["NATIVE_CURSOR_UNPROVEN",evidence.observerGenerationContiguous],
    ["OBSERVER_LEASE_STALE",evidence.observerFenceCurrent],
    ["LEGACY_MIRROR_STILL_RUNNING",evidence.legacyMirrorStopped],
    ["OUTBOUND_LEASE_STALE",evidence.outboundFenceCurrent],
    ["SQL_READ_WRITER_ACTIVE",evidence.sqlReadWriterDisabled],
    ["API_NOT_NATIVE",evidence.apiReadsNativeProjection],
    ["BROWSER_NOT_API_NATIVE",evidence.browserUsesApiProjection],
    ["TENANT_LIFECYCLE_UNREVIEWED",evidence.tenantDeletionReviewed],
    ["SOURCE_BLOB_NOT_VERIFIED",evidence.sourceBlobHashesVerified],
  ] as const;
  for(const [reason,satisfied] of checks)
    if(satisfied!==true)blocked.push(reason);
  for(const [key,count] of [
    ["LEGACY_MIRROR_INFLIGHT",evidence.legacyMirrorInflight],
    ["OUTBOUND_INFLIGHT",evidence.outboundOutboxInflight],
    ["NATIVE_ACK_UNKNOWN",evidence.outstandingUncertainNativeAcks],
  ] as const)
    if(!Number.isSafeInteger(count) || count!==0)blocked.push(key);
  // Even a completely proven shadow read can NEVER authorise live writes.
  return blocked.length?{ready:false,blockers:blocked}:
    {ready:true,mode:"shadow_read_only",writableImap:false};
}
