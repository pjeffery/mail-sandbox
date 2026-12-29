import {
  test,
} from "node:test";
import assert from "node:assert/strict";
import { knownTenantForeignKeys } from "../packages/database/src/tenant-deletion-schema-contract.js";
import { classifyTenantForeignKeys } from "../packages/database/src/tenant-deletion-schema-graph.js";
import {
  assertTenantDeletionPlanCoverage,
  deletionTableDisposition,
} from "../packages/database/src/tenant-deletion-plan-coverage.js";

function input() {
  const graph = classifyTenantForeignKeys(knownTenantForeignKeys.map(fk => ({
    child:fk.child,parent:fk.parent,constraint:fk.constraint,
    deleteAction:fk.deleteAction,columns:fk.definition,
  })));
  const sql = Object.entries(deletionTableDisposition)
    .filter(([, disposition]) => disposition === "direct")
    .map(([table]) => "DELETE FROM " + table + " WHERE namespace_id=$1");
  return {graph,sql};
}

test("execution plan explicitly disposes every live Tenant-related FK table",() => {
  const {graph,sql}=input();
  assert.equal(graph.schema_contract_matched,true);
  const policy=assertTenantDeletionPlanCoverage(graph,sql);
  assert.equal(policy.relation_count,43);
  assert.equal(policy.direct_tables,13);
  assert.equal(policy.cascading_tables,14);
  assert.equal(policy.retained_audit_tables,9);
  assert.equal(policy.retained_shared_tables,7);
  assert.equal(policy.relational_disposition_complete,true);
  assert.match(policy.relational_policy_sha256,/^[0-9a-f]{64}$/);
  assert.equal(policy.historical_blob_ownership_proven,false);
  assert.equal(policy.production_deletion_authorised,false);
});

test("new, missing, duplicate and drifted relation classification all reject execution",() => {
  const {graph,sql}=input();
  assert.throws(() => assertTenantDeletionPlanCoverage({
    ...graph,reachable_tables:[...graph.reachable_tables,"unreviewed_outbound_delivery"],
  },sql),/unreviewed/);
  assert.throws(() => assertTenantDeletionPlanCoverage({
    ...graph,reachable_tables:graph.reachable_tables.filter(x=>x!=="messages"),
  },sql),/unreviewed/);
  assert.throws(() => assertTenantDeletionPlanCoverage({
    ...graph,reachable_tables:[...graph.reachable_tables,"accounts"],
  },sql),/duplicate reachable table/);
  assert.throws(() => assertTenantDeletionPlanCoverage({
    ...graph,schema_contract_matched:false,
  },sql),/schema dependency graph drift/);
  assert.throws(() => assertTenantDeletionPlanCoverage({
    ...graph,unknown_constraints:[{constraint:"unreviewed_fk"}],
  },sql),/schema dependency graph drift/);
});

test("deletion SQL cannot omit, duplicate or target retained platform/audit tables",() => {
  const {graph,sql}=input();
  assert.throws(() => assertTenantDeletionPlanCoverage(graph,sql.slice(1)),
    /direct SQL actions differ/);
  assert.throws(() => assertTenantDeletionPlanCoverage(graph,[...sql,sql[0]]),
    /direct SQL actions differ/);
  assert.throws(() => assertTenantDeletionPlanCoverage(graph,[
    ...sql.slice(0,-1),"DELETE FROM domain_registration_audit WHERE namespace_id=$1",
  ]),/direct SQL actions differ/);
  assert.throws(() => assertTenantDeletionPlanCoverage(graph,[
    ...sql.slice(0,-1),"TRUNCATE tenant_namespaces",
  ]),/unrecognised direct SQL/);
});
