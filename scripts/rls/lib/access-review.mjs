import { workflowIdFor } from "./program-inventory.mjs";
import { namedFunctionContractFor } from "./named-sql-function-contracts.mjs";
import { resolveWorkflowDelegation } from "./workflow-delegation-registry.mjs";

// Diagnostic only. Neither an old line nor a named SQL projection grants authority.
export function reviewAccesses(accesses, workflows, delegations) {
  const live = new Set(accesses.map(a => a.id));
  const owners = new Map(workflows.map(w => [w.id, w]));
  const evidence = workflows.flatMap(w => w.supportingEvidence.map(e => ({ ...e, workflow: w.id })));
  const mapped = new Set(evidence.map(e => e.accessId));
  const missing = accesses.filter(a => !mapped.has(a.id)).map(a => {
    const workflow = workflowIdFor(resolveWorkflowDelegation(a, delegations)?.canonical ?? a);
    const owner = owners.get(workflow);
    const contract = a.method.startsWith("$function:") ? namedFunctionContractFor(a.method.slice(10)) : null;
    // Mirror program-inventory's private expandCommands for diagnostics only.
    const required = a.command === "COUNT" ? ["SELECT"] : a.command === "UPSERT" ? ["INSERT", "UPDATE"] : [a.command];
    const covered = required.every(command => owner?.commandsPerTable.some(t =>
      t.tableId === a.tableId && t.commands.includes(command)));
    const declared = contract?.repositoryCallers?.includes(a.sourceFile + ":" + a.function)
      && contract.tableCommands.some(([model, command]) => model === a.prismaModel && command === a.command);
    const reason = contract && !declared ? "unverified-contract"
      : !owner ? (declared ? "missing-workflow-binding" : "unknown-owner")
      : !covered ? "command-conflict" : "review-evidence";
    return { id: a.id, source: a.sourceFile + ":" + a.line, function: a.function,
      table: a.tableId, method: a.method, command: a.command, workflow, reason,
      identities: owner?.runtimeIdentities, context: owner?.contextRequirements,
      tenantScope: owner?.tenantScopeRule, namedOwners: contract?.canonicalWorkflowIds,
      inputAuthority: contract?.inputAuthority, compatibility: owner?.currentCompatibilityStatus };
  });
  return { missing, stale: evidence.filter(e => !live.has(e.accessId)) };
}
