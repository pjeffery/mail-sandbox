/**
 * HLP-243: complete, read-only per-Tenant referenced-blob reconciliation.
 *
 * A stable REPEATABLE READ snapshot and keyset pages avoid the original
 * 100,000-key truncation. Memory remains O(page size) and every referenced
 * key is inspected, including the final short page. This is NOT the full
 * filesystem orphan/hold disposition or authority to delete in production.
 */
import { createHash } from "node:crypto";
import type { PoolClient } from "pg";
import { lstat } from "node:fs/promises";
import { blobPath } from "../../mail/src/storage.js";
import { pool } from "./index.js";

const DEFAULT_PAGE_SIZE = 512;

/** pageSize is restricted to support small-page regression tests. */
export async function verifyTenantPhysicalManifest(
  namespaceId:string,
  options:{pageSize?:number;client?:PoolClient}={},
) {
  const pageSize=options.pageSize??DEFAULT_PAGE_SIZE;
  if(!Number.isSafeInteger(pageSize) || pageSize<1 || pageSize>4096)
    throw new Error("HLP243: invalid physical manifest page size");
  // A caller-supplied client keeps the physical witness under the exact same
  // Tenant row lock and MVCC snapshot as the candidate DELETE. Never commit
  // or roll back a transaction owned by the caller.
  const ownsClient=!options.client;
  const db=options.client??await pool.connect();
  let begun=false;
  try {
    if(ownsClient) {
      await db.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
      begun=true;
    }
    let present=0,missing=0,unsafe=0,errors=0,shared=0,referenced=0;
    let after:string|null=null;
    const digest=createHash("sha256").update("hlp-243-physical-manifest-v1");
    do {
      const keys=(await db.query(
        "SELECT DISTINCT storage_key FROM ("+
        " SELECT m.raw_message AS storage_key FROM messages m"+
        " JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1"+
        " UNION ALL SELECT x.storage_key FROM attachments x"+
        " JOIN messages m ON m.id=x.message_id"+
        " JOIN accounts a ON a.id=m.mailbox_id WHERE a.namespace_id=$1"+
        ") refs WHERE ($2::text IS NULL OR storage_key>$2::text)"+
        " ORDER BY storage_key LIMIT $3",
        [namespaceId,after,pageSize],
      )).rows as {storage_key:string}[];
      if(keys.length===0)break;
      // One indexed cross-Tenant check per page, not one query per blob.
      const outside=(await db.query(
        "SELECT DISTINCT storage_key FROM ("+
        " SELECT m.raw_message AS storage_key,a.namespace_id FROM messages m"+
        " JOIN accounts a ON a.id=m.mailbox_id"+
        " UNION ALL SELECT x.storage_key,a.namespace_id FROM attachments x"+
        " JOIN messages m ON m.id=x.message_id"+
        " JOIN accounts a ON a.id=m.mailbox_id"+
        ") refs WHERE storage_key=ANY($1::text[])"+
        " AND namespace_id IS DISTINCT FROM $2::uuid",
        [keys.map(row=>row.storage_key),namespaceId],
      )).rows as {storage_key:string}[];
      const outsideKeys=new Set(outside.map(row=>row.storage_key));
      for(const {storage_key:key} of keys) {
        let state="present";
        try {
          const entry=await lstat(blobPath(key));
          if(!entry.isFile() || entry.isSymbolicLink() || entry.nlink!==1) {
            unsafe++;state="unsafe";
          } else present++;
        }catch(e){
          if((e as NodeJS.ErrnoException).code==="ENOENT"){
            missing++;state="missing";
          } else {errors++;state="error";}
        }
        const isShared=outsideKeys.has(key);
        if(isShared)shared++;
        digest.update(JSON.stringify([key,state,isShared]));
        referenced++;
      }
      const finalKey=keys[keys.length-1].storage_key;
      if(after!==null && finalKey<=after)
        throw new Error("HLP243: non-advancing physical manifest keyset");
      after=finalKey;
      if(keys.length<pageSize)break;
    }while(true);
    if(begun)await db.query("COMMIT");
    return {
      version:1,algorithm:"sha256" as const,digest:digest.digest("hex"),
      referenced_blob_keys:referenced,
      bounded_complete:true,
      complete_keyset_scan:true,
      present_files:present,missing_files:missing,unsafe_files:unsafe,
      filesystem_errors:errors,cross_tenant_shared_files:shared,
      historical_orphans_attributed:false,
      verified_for_test_execution:missing===0 && unsafe===0 &&
        errors===0 && shared===0,
      complete_production_manifest:false,
      deletion_authorised:false,
    };
  } catch(error) {
    if(begun)await db.query("ROLLBACK");
    throw error;
  }finally{if(ownsClient)db.release();}
}
