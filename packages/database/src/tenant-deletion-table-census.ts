/**
 * HLP-243: full database-wide census of the exact reviewed Tenant dependency
 * closure. This is a READ-ONLY RELEASE EVIDENCE PRIMITIVE, not a deletion plan.
 *
 * Exact counts for every direct/cascade/retained table are taken from the
 * caller's same REPEATABLE READ transaction. No approximate pg_class.reltuples
 * values, sampling, pagination caps, table rows or storage keys are exported.
 *
 * A complete table census does NOT establish Tenant row ownership or
 * historical physical file ownership. Those require independent checks.
 */
import { createHash } from "node:crypto";
import type { PoolClient } from "pg";
import {
  assertTenantDeletionPlanCoverage,
  deletionTableDisposition,
  type SchemaClosure,
} from "./tenant-deletion-plan-coverage.js";

type Disposition=(typeof deletionTableDisposition)[keyof typeof deletionTableDisposition];

// No Tenant FK by design: these append-only, privileged evidence records must
// outlive deletion. Counting only the FK-reachable 43 tables silently omits them.
const detachedEvidenceTables = [
  ["tenant_deletion_legacy_blob_holds","retain_unattributed"],
  ["tenant_deletion_release_acceptances","retain_audit"],
  ["tenant_deletion_execution_intents","retain_audit"],
  ["tenant_deletion_execution_claims","retain_audit"],
] as const;

export async function attestFullTenantDeletionTableCensus(
  db:PoolClient,
  graph:SchemaClosure,
  reviewedDeleteSql:readonly string[],
) {
  const plan=assertTenantDeletionPlanCoverage(graph,reviewedDeleteSql);
  const names=Object.keys(deletionTableDisposition).sort();
  const detachedNames=detachedEvidenceTables.map(([name])=>name);
  const allNames=[...names,...detachedNames].sort();
  const meta=await db.query(
    "SELECT c.relname AS name,c.relkind AS kind FROM pg_class c"+
    " JOIN pg_namespace n ON n.oid=c.relnamespace"+
    " WHERE n.nspname='public' AND c.relname=ANY($1::text[])"+
    " AND c.relkind IN ('r','p') ORDER BY c.relname",
    [allNames],
  );
  const actual=meta.rows.map(row=>String(row.name));
  if(actual.length!==allNames.length || actual.some((name,i)=>name!==allNames[i]))
    throw Object.assign(
      new Error("HLP243: deletion census missing or unreviewed relation"),
      {statusCode:409},
    );
  // These protected evidence tables must remain FK-detached; otherwise the
  // reviewed relational deletion closure itself has changed.
  const detachedFk=await db.query(
    "SELECT count(*)::int AS total FROM pg_constraint fk"+
    " JOIN pg_class src ON src.oid=fk.conrelid"+
    " JOIN pg_namespace sn ON sn.oid=src.relnamespace"+
    " JOIN pg_class dst ON dst.oid=fk.confrelid"+
    " JOIN pg_namespace dn ON dn.oid=dst.relnamespace"+
    " WHERE fk.contype='f' AND ("+
    " (sn.nspname='public' AND src.relname=ANY($1::text[])) OR"+
    " (dn.nspname='public' AND dst.relname=ANY($1::text[])))",
    [detachedNames],
  );
  if(Number(detachedFk.rows[0]?.total)!==0)
    throw Object.assign(new Error("HLP243: protected evidence table gained an FK"),{
      statusCode:409,
    });
  // All identifiers originate from the immutable, version-controlled map.
  // Never concatenate a Tenant/user-provided identifier into SQL.
  const hash=createHash("sha256").update("hlp243-all-table-census-v1");
  const census:{table:string;disposition:Disposition;rows:string}[]=[];
  for(const name of names) {
    if(!/^[a-z_]+$/.test(name))
      throw new Error("HLP243: unsafe reviewed relation identifier");
    const rows=await db.query('SELECT count(*)::text AS total FROM public."'+name+'"');
    const exact=String(rows.rows[0]?.total??"");
    if(!/^(0|[1-9][0-9]*)$/.test(exact))
      throw new Error("HLP243: invalid full relation count");
    const disposition=deletionTableDisposition[name as keyof typeof deletionTableDisposition];
    const line={table:name,disposition,rows:exact};
    census.push(line);
    hash.update(JSON.stringify([name,disposition,exact]));
  }
  const detachedHash=createHash("sha256").update("hlp243-detached-evidence-census-v1");
  const detachedRows:{table:string;disposition:string;rows:string}[]=[];
  for(const [name,disposition] of detachedEvidenceTables) {
    if(!/^[a-z_]+$/.test(name))
      throw new Error("HLP243: unsafe protected evidence table identifier");
    const rows=await db.query('SELECT count(*)::text AS total FROM public."'+name+'"');
    const exact=String(rows.rows[0]?.total??"");
    if(!/^(0|[1-9][0-9]*)$/.test(exact))
      throw new Error("HLP243: invalid protected evidence count");
    detachedHash.update(JSON.stringify([name,disposition,exact]));
    detachedRows.push({table:name,disposition,rows:exact});
  }
  return {
    version:1,
    census_sha256:hash.digest("hex"),
    relational_policy_sha256:plan.relational_policy_sha256,
    table_count:census.length,
    direct_tables:plan.direct_tables,
    cascading_tables:plan.cascading_tables,
    retained_audit_tables:plan.retained_audit_tables,
    retained_shared_tables:plan.retained_shared_tables,
    rows_by_table:census,
    protected_detached_evidence_count:detachedRows.length,
    protected_detached_evidence_sha256:detachedHash.digest("hex"),
    protected_detached_evidence_rows:detachedRows,
    complete_protected_evidence_census:true,
    complete_global_table_census:true,
    complete_tenant_ownership_proven:false,
    historical_blob_ownership_proven:false,
    production_deletion_authorised:false,
  } as const;
}

/**
 * Transactional before/after census gate. Every direct and cascade table
 * must lose exactly the independently observed candidate count. Retained
 * shared and immutable audit tables may never lose rows. This is global
 * COUNT(*) reconciliation, not a substitute for per-row ownership proofs.
 *
 * Call only inside the SAME deletion transaction as both census snapshots.
 * Any mismatch must throw BEFORE commit, rolling back SQL/outbox/audit.
 */
export function assertTenantDeletionCensusDelta(
  before:Awaited<ReturnType<typeof attestFullTenantDeletionTableCensus>>,
  after:Awaited<ReturnType<typeof attestFullTenantDeletionTableCensus>>,
  expectedLoss:Readonly<Record<string,number>>,
) {
  if(before.table_count!==43 || after.table_count!==43 ||
     before.protected_detached_evidence_count!==4 ||
     after.protected_detached_evidence_count!==4 ||
     before.relational_policy_sha256!==after.relational_policy_sha256)
    throw new Error("HLP243: census policy or table coverage changed during execution");
  const expectedTables=before.rows_by_table
    .filter(row=>row.disposition==="direct" || row.disposition==="cascade")
    .map(row=>row.table).sort();
  if(Object.keys(expectedLoss).sort().join(",")!==expectedTables.join(","))
    throw new Error("HLP243: expected deletion counts do not cover every destructive family");
  const afterMap=new Map(after.rows_by_table.map(row=>[row.table,row]));
  const deltas:{table:string;disposition:string;before:string;after:string;net_change:string}[]=[];
  for(const pre of before.rows_by_table) {
    const post=afterMap.get(pre.table);
    if(!post || pre.disposition!==post.disposition)
      throw new Error("HLP243: census table missing or changed disposition");
    const oldCount=BigInt(pre.rows),newCount=BigInt(post.rows);
    const change=newCount-oldCount;
    if(pre.disposition==="direct" || pre.disposition==="cascade") {
      const count=expectedLoss[pre.table];
      if(!Number.isSafeInteger(count) || count<0 || change!==-BigInt(count))
        throw new Error("HLP243: unexpected deletion delta in "+pre.table);
    } else if(pre.disposition==="retain_shared" && change!==0n) {
      throw new Error("HLP243: retained shared resource row count changed: "+pre.table);
    } else if(change<0n) {
      throw new Error("HLP243: protected audit resource lost rows: "+pre.table);
    }
    deltas.push({table:pre.table,disposition:pre.disposition,
      before:pre.rows,after:post.rows,net_change:change.toString()});
  }
  if(afterMap.size!==deltas.length)
    throw new Error("HLP243: unreviewed post-deletion census relation");
  const detachedAfter=new Map(after.protected_detached_evidence_rows.map(row=>[row.table,row]));
  for(const pre of before.protected_detached_evidence_rows) {
    const post=detachedAfter.get(pre.table);
    if(!post || post.disposition!==pre.disposition ||
       BigInt(post.rows)<BigInt(pre.rows))
      throw new Error("HLP243: protected detached release evidence lost rows: "+pre.table);
    deltas.push({table:pre.table,disposition:pre.disposition,before:pre.rows,
      after:post.rows,net_change:(BigInt(post.rows)-BigInt(pre.rows)).toString()});
  }
  if(detachedAfter.size!==before.protected_detached_evidence_rows.length ||
     deltas.length!==47)
    throw new Error("HLP243: incomplete before/after protected census");
  const digest=createHash("sha256").update("hlp243-transactional-census-delta-v1");
  for(const row of deltas)digest.update(JSON.stringify(row));
  return {version:1,reviewed_fk_table_count:43,protected_detached_table_count:4,
    reconciled_table_count:deltas.length,expected_destructive_table_count:27,
    before_census_sha256:before.census_sha256,
    after_census_sha256:after.census_sha256,
    before_detached_sha256:before.protected_detached_evidence_sha256,
    after_detached_sha256:after.protected_detached_evidence_sha256,
    delta_sha256:digest.digest("hex"),
    table_deltas:deltas,
    all_reviewed_deltas_verified:true,
    tenant_row_identity_proven:false,
    production_deletion_authorised:false} as const;
}
