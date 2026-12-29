/**
 * HLP-243: read every Tenant-owned SQL identity under the caller's existing
 * REPEATABLE READ snapshot without fixed-size sample truncation.
 *
 * Only static, explicitly reviewed queries from the deletion preflight and
 * ownership-ledger modules may be passed. A non-advancing or duplicate
 * resource_id fails closed. The generator holds only one page in memory.
 */
import type { PoolClient } from "pg";

const PAGE_SIZE=512;
export async function* pageTenantResourceRows(
  db:PoolClient,
  baseQuery:string,
  namespaceId:string,
):AsyncGenerator<Record<string,unknown>[]> {
  // Legacy statements all end in an ordering + hard 10,001-row cutoff.
  // Strip the cutoff and re-order by their explicit stable resource_id.
  const source=baseQuery.replace(/\s+ORDER BY [^\n]* LIMIT 10001\s*$/i,"");
  if(source===baseQuery || !/\bAS resource_id\b/i.test(source))
    throw new Error("HLP243: unreviewed or unpageable SQL identity query");
  let after:string|null=null;
  while(true) {
    const result=await db.query(
      "SELECT * FROM ("+source+") AS scoped"+
      " WHERE ($2::text IS NULL OR resource_id>$2::text)"+
      " ORDER BY resource_id LIMIT $3",
      [namespaceId,after,PAGE_SIZE],
    );
    const rows=result.rows as Record<string,unknown>[];
    if(rows.length===0)return;
    for(const row of rows) {
      const key=row.resource_id;
      if(typeof key!=="string" || !key ||
         (after!==null && key<=after))
        throw new Error("HLP243: invalid or duplicate SQL ownership identity");
      after=key;
    }
    yield rows;
    if(rows.length<PAGE_SIZE)return;
  }
}
