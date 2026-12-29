import { knownTenantForeignKeys } from "./tenant-deletion-schema-contract.js";

export type ForeignKeyEdge = {
  child: string;
  parent: string;
  constraint: string;
  deleteAction: string;
  columns: string;
};

function edgeKey(edge: Pick<ForeignKeyEdge, "child" | "parent" | "constraint">) {
  return [edge.parent, edge.child, edge.constraint].join("|");
}

/** Explicitly review the complete descendant closure, not just direct FKs. */
export function classifyTenantForeignKeys(edges: readonly ForeignKeyEdge[]) {
  const reachable = new Set(["tenant_namespaces"]);
  let changed = true;
  while (changed) {
    changed = false;
    for (const edge of edges) {
      if (reachable.has(edge.parent) && !reachable.has(edge.child)) {
        reachable.add(edge.child);
        changed = true;
      }
    }
  }
  const scoped = edges.filter((edge) => reachable.has(edge.parent));
  const catalog = new Map(knownTenantForeignKeys.map((e) => [edgeKey(e),e]));
  const observed = new Set(scoped.map(edgeKey));
  const unknown = scoped.filter((edge) => {
    const known = catalog.get(edgeKey(edge));
    return !known || known.deleteAction !== edge.deleteAction || known.definition !== edge.columns;
  }).map(({child,parent,constraint,deleteAction})=>({
    child,parent,constraint,delete_action:deleteAction,
  }));
  const missing = knownTenantForeignKeys
    .filter((edge)=>!edge.optionalReviewAudit && !observed.has(edgeKey(edge)))
    .map(({child,parent,constraint})=>({child,parent,constraint}));
  return {
    schema_contract_version: 1,
    observed_constraints: scoped.length,
    reachable_tables: Array.from(reachable).sort(),
    unknown_constraints: unknown,
    missing_expected_constraints: missing,
    schema_contract_matched: unknown.length === 0 && missing.length === 0,
    // The database action is mechanical, *not* proof of row ownership.
    delete_actions: {
      cascades: scoped.filter((edge)=>edge.deleteAction === "c").length,
      restricts: scoped.filter((edge)=>edge.deleteAction === "r" || edge.deleteAction === "a").length,
      retained_references: scoped.filter((edge)=>edge.deleteAction === "n").length,
    },
    // All cascades, restrictions and shared identities still need an
    // explicit row-level, audited deletion policy.
    destructive_plan_approved: false,
  };
}
