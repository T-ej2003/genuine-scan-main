import assert from "node:assert/strict";
import { namedFunctionContractFor, executeOnlyOwners as operations } from "./named-sql-function-contracts.mjs";

// These B01 OTP ceremonies are proof-bound app_auth operations, distinct
// from both the historical bootstrap registry and the B02 customer routes.
const activationRoutes = {
  "app_auth.lookup_invite_activation_challenge": ["verifyInviteActivationController", "resendInviteActivationController"],
  "app_auth.verify_invite_activation": ["verifyInviteActivationController"],
  "app_auth.resend_invite_activation": ["resendInviteActivationController"],
};
const workers = Object.keys(operations).filter(n => operations[n][0] === "worker");
export const executorFor = (name, caller) => {
  const activation = Object.hasOwn(activationRoutes, name);
  if (!activation && !Object.hasOwn(operations, name)) return null;
  const c = namedFunctionContractFor(name);
  const [executor, fn, scope, owner] = activation
    ? ["preauth", c.repositoryCallers[0].split(":").at(-1), c.inputAuthority, c.canonicalWorkflowIds[0]]
    : operations[name];
  assert.deepEqual(c.canonicalWorkflowIds, [owner]);
  assert.equal(c.definitionStatus, "production-reviewed");
  assert.equal(fn, caller.split(":").at(-1));
  assert(c.repositoryCallers.includes(caller), caller);
  const security = c.security;
  assert.deepEqual(security.runtimeExecuteGrantees, [executor]);
  assert.equal(security.publicExecute, "revoked");
  assert.equal(security.ownerIdentity, "identity-auth-function-owner");
  assert.equal(security.mode, "SECURITY DEFINER");
  assert.equal(security.searchPath, "pg_catalog,public");
  for (const [model, command] of c.tableCommands) {
    assert(security.ownerPrivileges.some(([m, cmd]) => m === model && cmd === command), name);
  }
  if (fn === "persistPublicCspReport") assert.deepEqual(c.tableCommands, [["SecurityEventOutbox", "INSERT"]]);
  const [identity, actor, assurance, boundary] = {
    worker: ["identity-worker", "worker", "system-verified", "restricted-worker"],
    preauth: ["identity-pre-auth-app", "pre-auth-runtime", "none", "public-proof-boundary"],
    app: ["identity-authenticated-app", "manufacturer", "system-verified", "authenticated-context"],
  }[executor];
  return { name, routes: publicRoutes[name] ?? activationRoutes[name] ?? [], signature: name + "(" + c.signature + ")", caller, identity, actor, assurance, boundary,
    scope, inputAuthority: c.inputAuthority, tableCommands: c.tableCommands, definition: c.definitionLocation };
};

export function validateExecutors(workflows, rules) {
  const remaining = new Set([...Object.keys(operations), ...Object.keys(activationRoutes)]);
  const workerIds = new Set();
  for (const w of workflows.filter(row => row.executeOnly)) {
    const { name, caller } = w.executeOnly;
    assert(remaining.delete(name), name);
    const contract = executorFor(name, caller);
    assert.deepEqual(namedFunctionContractFor(name).canonicalWorkflowIds, [w.id]);
    assert.deepEqual(w.executeOnly, contract);
    assert.equal(w.authorizationBoundaryType, contract.boundary);
    assert.deepEqual(w.runtimeIdentities, [contract.identity]);
    assert.deepEqual(w.actorClasses, [contract.actor]);
    assert.deepEqual(w.requiredAssurance, [contract.assurance]);
    assert.equal(w.tenantScopeRule, contract.scope);
    const worker = workers.includes(name);
    if (worker) {
      assert.equal(w.workerBoundaryId, "worker-execute-" + name, w.id + " lacks worker-boundary ID");
      workerIds.add(w.workerBoundaryId);
    }
    assert.equal(w.supportingEvidence.length, contract.tableCommands.length);
    assert(w.supportingEvidence.every(e => e.method === "$function:" + name));
    const bound = rules.filter(r => r.supportingWorkflowIds.includes(w.id));
    assert.equal(bound.length, contract.tableCommands.length);
    assert.deepEqual(bound.map(r => [r.tableId.slice(6).replaceAll("-", ""), r.command]).sort(),
      contract.tableCommands.map(([model, command]) => [model.toLowerCase(), command]).sort(), name);
    for (const rule of bound) {
      assert.equal(rule.scopeRule, contract.scope);
      assert.deepEqual(rule.supportingWorkflowIds, [w.id]);
      assert.deepEqual(rule.runtimeIdentities, [contract.identity]);
      assert.deepEqual(rule.actorClasses, [contract.actor]);
      assert.equal(rule.minimumAssurance, contract.assurance);
      assert.equal(rule.authorizationBoundary, worker ? "restricted-worker" : "named-function");
      assert.equal(rule.requiresNamedFunction, true);
      assert.equal(rule.requiresRestrictedWorkerBoundary, worker);
      if (worker) assert.equal(rule.workerBoundaryId, w.workerBoundaryId, rule.id + " lacks worker-boundary ID");
      assert.deepEqual(rule.namedFunctionSignatures, [contract.signature]);
      assert.deepEqual(rule.allowedColumns, []);
    }
  }
  assert.equal(remaining.size, 0, "missing reviewed function owners: " + [...remaining]);
  return workerIds;
}

// app_public is a separate capability surface from the earlier app_auth
// bootstrap functions. No customer or device proof confers application DML.
export const publicRoutes = {
  "app_public.begin_customer_passkey": ["beginCustomerPasskeyRegistration", "beginCustomerPasskeyAssertion"],
  "app_public.finish_customer_passkey": ["finishCustomerPasskeyRegistration", "finishCustomerPasskeyAssertion"],
  "app_public.delete_customer_passkey": ["deleteCustomerPasskeyCredential"],
  "app_public.claim_customer_ownership": ["claimProductOwnership"],
  "app_public.write_verification_session": ["submitCustomerVerificationIntake", "revealCustomerVerificationResult"],
  "app_public.capture_csp_report": ["captureCspViolationReport"],
};

export function publicExecutionOwners(workflows, rules) {
  validateExecutors(workflows, rules);
  return Object.entries({ ...publicRoutes, ...activationRoutes }).map(([name, handlers]) => {
    const owner = workflows.find(w => w.executeOnly?.name === name);
    assert.equal(owner.executeOnly.identity, "identity-pre-auth-app");
    assert.equal(owner.authenticationStage, "pre-authentication");
    assert.deepEqual(owner.executeOnly.routes, handlers);
    return owner.id;
  });
}
