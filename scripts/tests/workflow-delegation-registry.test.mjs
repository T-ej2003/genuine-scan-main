import assert from "node:assert/strict";
import test from "node:test";
import { missingWorkflowDiagnostic, repoRoot, scanProductionAccess, workflowIdFor } from "../rls/lib/program-inventory.mjs";
import { delegationKey, resolveWorkflowDelegation, validateWorkflowDelegations, WORKFLOW_DELEGATIONS } from "../rls/lib/workflow-delegation-registry.mjs";

test("incident repository access resolves to the canonical controller workflow", () => {
  const access = scanProductionAccess().accesses.find((item) => item.sourceFile.endsWith("c03IncidentRepository.ts") && item.function === "loadIncidentEvidenceFileInTransaction");
  const delegation = resolveWorkflowDelegation(access);
  assert.equal(workflowIdFor(delegation.canonical), "workflow-http-backend-src-controllers-incident-controller-ts-serve-incident-evidence-file");
  assert.equal(access.method, "$function:app_rls.c03_get_incident_evidence_file_by_storage_key");
});

test("C03 job-scope revalidation stays with the scheduled compliance workflow", () => {
  const entry = WORKFLOW_DELEGATIONS.find(({ delegated }) =>
    delegated.sourceFile.endsWith("c03ActorBoundary.ts") && delegated.function === "withC03ResourceTransaction"
  );
  assert(entry);
  assert.deepEqual(entry.canonical, {
    executionSurface: "scheduled",
    sourceFile: "backend/src/services/compliancePackService.ts",
    function: "startCompliancePackScheduler",
  });
});

test("registry rejects duplicate keys, invalid surfaces, missing functions, and sorts deterministically", () => {
  const entry = structuredClone(WORKFLOW_DELEGATIONS[0]);
  assert.throws(() => validateWorkflowDelegations({ entries: [entry, structuredClone(entry)], repoRoot }), /duplicate delegated source key/);
  entry.delegated.executionSurface = "database";
  assert.throws(() => validateWorkflowDelegations({ entries: [entry], repoRoot }), /invalid execution surface/);
  entry.delegated.executionSurface = "internal";
  entry.canonical.function = "missingFunction";
  assert.throws(() => validateWorkflowDelegations({ entries: [entry], repoRoot }), /function is missing/);
  const validated = validateWorkflowDelegations({ repoRoot });
  assert.deepEqual(validated.map((item) => delegationKey(item.delegated)), [...validated].map((item) => delegationKey(item.delegated)).sort((a, b) => a.localeCompare(b)));
});

test("existing delegations retain their canonical identities and missing-workflow diagnostics stay actionable", () => {
  const scan = scanProductionAccess();
  for (const [sourceFile, functionName, expected] of [
    ["auditCsvExportService.ts", "readAuditCsvExport", "workflow-http-backend-src-controllers-audit-controller-ts-export-logs-csv"],
    ["auditLogQueryService.ts", "queryAuditLogs", "workflow-http-backend-src-controllers-audit-controller-ts-get-logs"],
    ["fraudReportQueryService.ts", "queryFraudReports", "workflow-http-backend-src-controllers-audit-controller-ts-get-fraud-reports"],
    ["riskAnalyticsRepository.ts", "readRiskAnalyticsSnapshot", "workflow-internal-backend-src-services-analytics-service-ts-get-risk-analytics"],
  ]) {
    const access = scan.accesses.find((item) => item.sourceFile.endsWith(sourceFile) && item.function === functionName);
    assert(access, `Missing scanned access for ${sourceFile}:${functionName}`);
    if (functionName === "readRiskAnalyticsSnapshot") {
      assert.equal(access.method, "$function:app_rls.risk_analytics_snapshot");
      assert.equal(resolveWorkflowDelegation(access).delegated.sourceFile, "backend/src/rls-waves/session-c/c02/riskAnalyticsRepository.ts");
    }
    assert.equal(workflowIdFor(resolveWorkflowDelegation(access).canonical), expected);
  }
  const refresh = WORKFLOW_DELEGATIONS.find((entry) => entry.delegated.sourceFile.endsWith("refreshTokenService.ts") && entry.delegated.function === "revoke");
  assert.equal(workflowIdFor(refresh.canonical), "workflow-internal-backend-src-services-auth-refresh-token-service-ts-rotate-refresh-token");
  const output = missingWorkflowDiagnostic({ scope: "platform read scope", workflowId: "workflow-http-backend-src-controllers-incident-controller-ts-serve-incident-evidence-file", classification: { tableProjections: [{ tableId: "table-incident-evidence" }] }, workflowManifest: { workflows: [] }, scan });
  assert.match(output, /Canonical source: backend\/src\/controllers\/incidentController\.ts:serveIncidentEvidenceFile/);
  assert.match(output, /Related accesses: .*c03IncidentRepository/);
  assert.match(output, /do not edit generated workflow JSON/);
});


test("Startex QR scoped repositories retain their exact registered HTTP owner", () => {
  for (const [functionName, sourceFile, canonicalFunction] of [
    ["createAllocationRequest", "backend/src/controllers/qrRequestController.ts", "createQrAllocationRequest"],
    ["listAllocationRequests", "backend/src/controllers/qrRequestController.ts", "getQrAllocationRequests"],
    ["rejectAllocationRequest", "backend/src/controllers/qrRequestController.ts", "rejectQrAllocationRequest"],
    ["readScanAnalytics", "backend/src/controllers/qrLogController.ts", "getQrTrackingAnalyticsController"],
  ]) {
    const entry = resolveWorkflowDelegation({ executionSurface: "internal", sourceFile: "backend/src/rls-waves/session-c/c01/qrSystemRepository.ts", function: functionName });
    assert.deepEqual(entry.canonical, { executionSurface: "http", sourceFile, function: canonicalFunction });
  }
  const telemetry = scanProductionAccess().accesses.filter(access => access.sourceFile === "backend/src/controllers/telemetryController.ts");
  assert(!telemetry.some(access => ["captureRouteTransitionMetric", "getRouteTransitionSummary"].includes(access.function)), "retired telemetry must not retain database access");
});

test("review reports moved, changed and unowned access without inferring permission", async () => {
  const { reviewAccesses } = await import("../rls/lib/access-review.mjs");
  const access = { id: "new", sourceFile: "backend/src/example.ts", line: 8, function: "read",
    executionSurface: "internal", method: "findMany", tableId: "table-user", command: "SELECT" };
  const owner = { id: workflowIdFor(access), commandsPerTable: [{ tableId: access.tableId, commands: ["SELECT"] }],
    supportingEvidence: [{ accessId: "old", source: access.sourceFile + ":7", method: access.method }] };
  const review = reviewAccesses([access, { ...access, id: "write", command: "UPDATE", method: "update" },
    { ...access, id: "orphan", function: "unregistered" }], [owner], []);
  assert.deepEqual(review.missing.map(a => a.reason), ["review-evidence", "command-conflict", "unknown-owner"]);
  assert.deepEqual(review.stale.map(a => a.accessId), ["old"]);
  assert.equal(owner.supportingEvidence[0].accessId, "old");
  const incident = { ...access, sourceFile: "backend/src/rls-waves/session-c/c03/c03IncidentRepository.ts",
    function: "applyIrIncidentActionInTransaction", method: "$function:app_rls.c03_apply_ir_incident_action",
    prismaModel: "User", command: "UPDATE" };
  assert.equal(reviewAccesses([incident], [], []).missing[0].reason, "missing-workflow-binding");
  assert.equal(reviewAccesses([{ ...incident, command: "DELETE" }], [], []).missing[0].reason, "unverified-contract");
});

test("review treats counts as reads and requires both upsert operations", async () => {
  const { reviewAccesses } = await import("../rls/lib/access-review.mjs");
  const site = { id: "unmapped", sourceFile: "backend/src/example.ts", function: "write",
    executionSurface: "internal", tableId: "table-user", line: 4 };
  const commands = ["SELECT", "INSERT"];
  const owner = { id: workflowIdFor(site), supportingEvidence: [], commandsPerTable: [{ tableId: site.tableId, commands }] };
  const reason = command => reviewAccesses([{ ...site, method: command.toLowerCase(), command }], [owner], []).missing[0].reason;
  assert.equal(reason("COUNT"), "review-evidence");
  assert.equal(reason("UPSERT"), "command-conflict");
  commands.push("UPDATE");
  assert.equal(reason("UPSERT"), "review-evidence");
});

test("authenticated repository operations keep distinct owners and shared IR actions are not delegated to a single caller", () => {
  const owner = (file, name) => resolveWorkflowDelegation({
    executionSurface: "internal", sourceFile: "backend/src/rls-waves/" + file, function: name,
  })?.canonical.function;
  const b03 = "session-b/b03/repositoryFunctions.ts";
  const incident = "session-c/c03/c03IncidentRepository.ts";
  assert.equal(owner(b03, "listPolicyAlerts"), "getPolicyAlertsController");
  assert.equal(owner(b03, "acknowledgePolicyAlert"), "acknowledgePolicyAlertController");
  assert.equal(owner(b03, "respondToAuthenticatedSupportIssueReport"), "respondToSupportIssueReport");
  assert.equal(owner(b03, "claimSupportResponseEmails"), undefined);
  assert.equal(owner(incident, "planIrAutoContainmentInTransaction"), "runIncidentAutoContainment");
  assert.equal(owner(incident, "applyIrIncidentActionInTransaction"), undefined);
});

test("relocated access stays bound to its exact reviewed routine, identity and command", async () => {
  const { manifests } = await import("../rls/lib/program-inventory.mjs");
  const { namedFunctionContractFor } = await import("../rls/lib/named-sql-function-contracts.mjs");
  const { workflows, commandSemantics } = manifests();
  const accesses = scanProductionAccess().accesses;
  const covered = new Set();
  const internal = commandSemantics.rules.filter(rule => rule.scopeRule.startsWith("Internal to "));
  assert.equal(internal.length, 115);
  for (const rule of internal) {
    const [id] = rule.supportingWorkflowIds;
    const owner = workflows.workflows.find(w => w.id === id);
    assert(owner.commandRuleIds.includes(rule.id));
    assert.equal(rule.authorizationBoundary, "named-function");
    assert.equal(rule.requiresNamedFunction, true);
    assert.deepEqual(rule.allowedColumns, []);
    for (const signature of rule.namedFunctionSignatures) {
      const name = signature.split("(")[0];
      const contract = namedFunctionContractFor(name);
      assert.equal(signature, name + "(" + contract.signature + ")");
      assert.equal(contract.definitionStatus, "production-reviewed");
      assert.equal(contract.security.publicExecute, "revoked");
      assert.deepEqual(contract.security.runtimeExecuteGrantees, name.startsWith("app_public.") ? ["preauth"] : ["app"]);
      assert.deepEqual(rule.runtimeIdentities, name.startsWith("app_public.") ? ["identity-pre-auth-app"] : ["identity-authenticated-app"]);
      const access = accesses.find(a => a.method === "$function:" + name && a.tableId === rule.tableId &&
        a.command === rule.command && owner.currentDirectPrismaUsage.includes(a.id));
      assert(access, signature + " " + rule.id);
      assert(contract.repositoryCallers.includes(access.sourceFile + ":" + access.function));
      const exact = ([model, command]) => model === access.prismaModel && command === access.command;
      assert(contract.tableCommands.some(exact) && contract.security.ownerPrivileges.some(exact));
      assert.equal(workflowIdFor(resolveWorkflowDelegation(access)?.canonical ?? access), id);
      if (name === "app_rls.c03_apply_ir_incident_action") {
        assert.deepEqual(rule.actorClasses, ["platform-admin"]);
        assert.equal(rule.minimumAssurance, "mfa-verified");
      }
      if (name === "app_rls.c03_approve_sensitive_action_approval") {
        assert.deepEqual(rule.actorClasses, ["checker"]);
        assert.equal(rule.minimumAssurance, "mfa-verified");
        assert.equal(rule.approvalClass, "maker-checker-separation");
        assert.equal(rule.requiresApproval, true);
      }
      if (name === "app_rls.b03_create_support_issue_report") {
        assert.equal(owner.entryPoint, "http:createSupportIssueReport");
        assert.deepEqual(rule.minimumAssuranceByActorClass, {
          operator: "password-verified", "licensee-admin": "password-verified", "platform-admin": "mfa-verified",
        });
      }
      if (name === "app_rls.b03_respond_support_issue_report") {
        assert.equal(rule.minimumAssurance, "mfa-verified");
        assert.deepEqual(rule.actorClasses, ["platform-admin"]);
      }
      covered.add(name);
    }
  }
  assert.equal(covered.size, 22);
  assert(covered.has("app_rls.b03_create_support_issue_report"));
  for (const name of ["app_rls.c03_apply_ir_incident_action", "app_rls.b03_list_scan_logs", "app_public.verify_raw_qr", "app_public.verify_signed_qr"]) {
    assert(covered.has(name), name);
  }
});

test("the shared request review routine keeps GET read-only and PATCH MFA-bound to one record", async () => {
  const { readFileSync } = await import("node:fs");
  const { manifests } = await import("../rls/lib/program-inventory.mjs");
  const { namedFunctionContractFor } = await import("../rls/lib/named-sql-function-contracts.mjs");
  const { workflows, commandSemantics } = manifests();
  const name = "app_rls.b03_request_access_review";
  const contract = namedFunctionContractFor(name);
  const sql = readFileSync(contract.definitionLocation, "utf8");
  const grants = readFileSync("scripts/rls/sql/generated/21-runtime-grants.sql", "utf8");
  const calls = scanProductionAccess().accesses.filter(a => a.method === "$function:" + name);
  assert.equal(calls.length, 4);
  assert.deepEqual(contract.security.runtimeExecuteGrantees, ["app"]);
  assert.equal(contract.security.publicExecute, "revoked");
  assert.match(sql, /actor.role NOT IN \('SUPER_ADMIN','PLATFORM_SUPER_ADMIN'\)/);
  assert.match(sql, /require_recent_mfa_session\(.*changed_at,30\)/);
  assert.match(sql, /p_id IS NULL AND \(purpose IS DISTINCT FROM 'request-access-read'/);
  assert.match(sql, /p_id IS NOT NULL AND \(purpose IS DISTINCT FROM 'request-access-update'/);
  // The owner already inherits these two column grants in the full package.
  for (const [table, command, columns] of [
    ["User", "SELECT", ["id", "name"]],
    ["AuditLog", "INSERT", ["id","userId","orgId","action","entityType","entityId","details","createdAt"]],
  ]) {
    assert(grants.split("\n").some(line => line.startsWith("GRANT " + command + " (") &&
      line.endsWith(' ON TABLE public."' + table + '" TO "mscqr_rls_cert_auth_owner";') &&
      columns.every(column => line.includes('"' + column + '"'))));
  }
  assert.equal(contract.canonicalWorkflowIds.length, 2);
  for (const [index, id] of contract.canonicalWorkflowIds.entries()) {
    const owner = workflows.workflows.find(w => w.id === id);
    assert(id.endsWith(index ? "update-request-access-row" : "list-request-access-rows"));
    const expected = calls.filter(a => index || a.command === "SELECT");
    assert.deepEqual(owner.supportingEvidence.map(e => e.accessId).sort(), expected.map(a => a.id).sort());
    const rules = commandSemantics.rules.filter(r => r.supportingWorkflowIds.includes(id));
    assert.equal(rules.length, expected.length);
    for (const a of expected) {
      const rule = rules.find(r => r.command === a.command && r.tableId === a.tableId);
      assert.deepEqual(rule.actorClasses, ["platform-admin"]);
      assert.deepEqual(rule.runtimeIdentities, ["identity-authenticated-app"]);
      assert.equal(rule.minimumAssurance, "mfa-verified");
      assert.equal(rule.authorizationBoundary, "named-function");
      assert.deepEqual(rule.namedFunctionSignatures, [name + "(" + contract.signature + ")"]);
      assert.deepEqual(rule.allowedColumns, []);
      assert(contract.security.ownerPolicies.some(([model, cmd]) => model === a.prismaModel && cmd === a.command));
    }
  }
});

test("B02 customer proof operations stay confined to their exact preauth routines", async () => {
  const { manifests } = await import("../rls/lib/program-inventory.mjs");
  const { namedFunctionContractFor } = await import("../rls/lib/named-sql-function-contracts.mjs");
  const { workflows, commandSemantics } = manifests();
  const live = scanProductionAccess().accesses;
  for (const [fn, sql] of Object.entries({
    beginCustomerPasskey: "begin_customer_passkey",
    finishCustomerPasskey: "finish_customer_passkey",
    deleteCustomerPasskey: "delete_customer_passkey",
    claimCustomerOwnership: "claim_customer_ownership",
    writeVerificationSession: "write_verification_session",
  })) {
    const name = "app_public." + sql;
    const contract = namedFunctionContractFor(name);
    const calls = live.filter(a => a.function === fn);
    const owner = workflows.workflows.find(w => w.entryPoint === "internal:" + fn);
    assert.equal(owner.authorizationBoundaryType, "public-proof-boundary");
    assert.deepEqual(owner.runtimeIdentities, ["identity-pre-auth-app"]);
    assert.deepEqual(owner.actorClasses, ["pre-auth-runtime"]);
    assert.deepEqual(contract.security.runtimeExecuteGrantees, ["preauth"]);
    assert.equal(contract.security.publicExecute, "revoked");
    assert.equal(contract.definitionStatus, "production-reviewed");
    assert.equal(calls.length, contract.tableCommands.length);
    assert.deepEqual(owner.supportingEvidence.map(e => e.accessId).sort(), calls.map(a => a.id).sort());
    const rules = commandSemantics.rules.filter(r => r.supportingWorkflowIds.includes(owner.id));
    assert.equal(rules.length, calls.length);
    for (const a of calls) {
      assert.equal(a.method, "$function:" + name);
      assert(contract.repositoryCallers.includes(a.sourceFile + ":" + fn));
      const exact = ([model, command]) => model === a.prismaModel && command === a.command;
      assert(contract.tableCommands.some(exact) && contract.security.ownerPrivileges.some(exact));
      const r = rules.find(r => r.tableId === a.tableId && r.command === a.command);
      assert.equal(r.authorizationBoundary, "named-function");
      assert.deepEqual(r.runtimeIdentities, owner.runtimeIdentities);
      assert.deepEqual(r.actorClasses, owner.actorClasses);
      assert.deepEqual(r.allowedColumns, []);
      assert.deepEqual(r.namedFunctionSignatures, [name + "(" + contract.signature + ")"]);
      if (r.command === "DELETE") {
        assert.equal(sql, "delete_customer_passkey");
        assert.equal(r.hardDeleteSemantics, "actor self-delete");
      }
    }
  }
});
