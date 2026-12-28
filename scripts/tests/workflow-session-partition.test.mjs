import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  applicationPathCertificationFamilies,
  buildRegisteredCallPathEvidence,
} from "../rls/lib/application-path-certifications.mjs";
import { EXPECTED_WORKFLOW_COUNT } from "../rls/lib/workflow-inventory-baseline.mjs";

const repoRoot = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
const programRoot = path.join(repoRoot, "documents/security/rls-program");
const read = (name) => JSON.parse(fs.readFileSync(path.join(programRoot, name), "utf8"));
const workflowManifest = read("workflows.json");
const workflows = workflowManifest.workflows;
const partition = read("workflow-three-session-partition.json");
const sessionA = read("workflow-ownership-session-a.json");
const sessionB = read("workflow-ownership-session-b.json");
const sessionC = read("workflow-ownership-session-c.json");

test("three-session partition assigns every reviewed workflow exactly once without a catch-all", () => {
  const sourceIds = workflows.map((workflow) => workflow.id).sort();
  const assignedIds = partition.assignments.map((assignment) => assignment.workflowId).sort();
  assert.equal(sourceIds.length, EXPECTED_WORKFLOW_COUNT);
  assert.equal(new Set(sourceIds).size, EXPECTED_WORKFLOW_COUNT);
  assert.equal(assignedIds.length, EXPECTED_WORKFLOW_COUNT);
  assert.equal(new Set(assignedIds).size, EXPECTED_WORKFLOW_COUNT);
  assert.deepEqual(assignedIds, sourceIds);
  assert.deepEqual(partition.validationSummary.missingWorkflowIds, []);
  assert.deepEqual(partition.validationSummary.duplicateWorkflowIds, []);
  assert.deepEqual(partition.validationSummary.unknownWorkflowIds, []);
  assert.deepEqual(partition.validationSummary.genericCatchAllAssignments, []);
  for (const assignment of partition.assignments) {
    assert.ok(assignment.contract.trim());
    assert.doesNotMatch(`${assignment.waveId}:${assignment.assignmentRuleId}`, /fallback|catch.?all|remaining|misc/i);
  }
});

test("registered call paths generate all workflow dispositions from executable family evidence", () => {
  const evidence = buildRegisteredCallPathEvidence({ workflowsManifest: workflowManifest, partition, repoRoot });
  assert.equal(evidence.workflowCount, EXPECTED_WORKFLOW_COUNT);
  assert.equal(evidence.workflows.length, 261);
  assert.equal(evidence.historicalWorkflows.length, 70);
  assert.equal(evidence.historicalWorkflows.flatMap(w => w.historicalEvidence).length, 104);
  assert.deepEqual([...evidence.workflows, ...evidence.historicalWorkflows].map(w => w.workflowId).sort(),
    workflows.map(w => w.id).sort());
  assert.equal(evidence.summary.applicationPathCertified, applicationPathCertificationFamilies.flatMap((family) => family.workflowIds).length);
  assert.equal(evidence.workflows.filter((row) => row.productionAccessPath.length === 0).length, 0);
  assert.equal(evidence.workflows.flatMap((row) => row.productionAccessPath).filter((row) => row.registration === "unregistered").length, 0);
  assert.deepEqual(
    evidence.workflows.filter((row) => row.disposition === "application-path-certified").map((row) => row.workflowId).sort(),
    applicationPathCertificationFamilies.flatMap((family) => family.workflowIds).sort()
  );
});

test("session ownership is exhaustive and editable production and test files never overlap", () => {
  assert.equal(sessionA.coordinationBaseCommit, partition.coordinationBaseCommit);
  assert.equal(sessionB.coordinationBaseCommit, partition.coordinationBaseCommit);
  assert.equal(sessionC.coordinationBaseCommit, partition.coordinationBaseCommit);
  assert.equal(sessionA.workflowIds.length, 85);
  assert.equal(sessionB.workflowIds.length, 169 + 3);
  assert.equal(sessionC.workflowIds.length, 73 + 1);
  assert.equal(sessionA.productionFileCount, 40);
  assert.equal(sessionB.productionFileCount, 81);
  assert.equal(sessionC.productionFileCount, 30);
  assert.equal(sessionB.existingTestFileCount, 46);
  assert.equal(sessionC.existingTestFileCount, 21);
  assert.equal(new Set([...sessionA.workflowIds, ...sessionB.workflowIds, ...sessionC.workflowIds]).size, EXPECTED_WORKFLOW_COUNT);
  assert.deepEqual(sessionA.productionFiles.filter((file) => sessionB.productionFiles.includes(file)), []);
  assert.deepEqual(sessionA.productionFiles.filter((file) => sessionC.productionFiles.includes(file)), []);
  assert.deepEqual(sessionB.productionFiles.filter((file) => sessionC.productionFiles.includes(file)), []);
  assert.deepEqual(sessionB.existingTestFiles.filter((file) => sessionC.existingTestFiles.includes(file)), []);
  assert.deepEqual(partition.fileOwnership.sessionAOwnedSharedFiles, [
    "backend/src/controllers/licenseeController.ts",
    "backend/src/routes/index.ts",
  ]);
  assert.deepEqual(partition.fileOwnership.sessionAAdditionalProductionFiles, ["backend/src/lib/canonicalDbContext.ts", "backend/src/services/scanLogReportingService.ts"]);
  assert.deepEqual(partition.fileOwnership.sessionBOwnedSharedFiles, ["backend/src/middleware/auth.ts", "backend/src/rls-waves/session-b/b03/repositoryFunctions.ts"]);
  assert.deepEqual(partition.fileOwnership.sessionCOwnedSharedFiles, [
    "backend/src/rls-waves/session-c/c01/qrSystemRepository.ts",
    "backend/src/controllers/incidentController.ts",
    "backend/src/controllers/tracePolicyController.ts",
    "backend/src/rls-waves/session-c/c03/c03ActorBoundary.ts",
    "backend/src/rls-waves/session-c/c03/c03CompliancePackRepository.ts",
    "backend/src/rls-waves/session-c/c03/c03IncidentRepository.ts",
    "backend/src/services/compliancePackService.ts",
    "backend/src/services/governanceService.ts",
    "backend/src/services/manufacturerScopeService.ts",
  ]);
});

test("Session B is isolated from global generation, certification and staging state", () => {
  assert.equal(sessionB.waveLocalResultManifest, "documents/security/rls-program/waves/session-b-auth-public-workers-result.json");
  assert.ok(sessionB.allowedNewPathRules.includes(sessionB.waveLocalResultManifest));
  for (const requiredBoundary of [
    "documents/security/rls-program/generated/**",
    "scripts/rls/generate-*.mjs",
    "scripts/rls/certify-*.mjs",
    "scripts/rls/sql/**",
    "backend/prisma/migrations/**",
    "infra/terraform/staging-api/**",
  ]) assert.ok(sessionB.forbiddenGlobalPathRules.includes(requiredBoundary));
  for (const file of sessionB.integrationOwnerOnlyFiles) assert.ok(sessionA.productionFiles.includes(file) || sessionC.productionFiles.includes(file));
  for (const file of sessionB.existingTestFiles) assert.ok(fs.existsSync(path.join(repoRoot, file)), file);
  assert.equal(partition.validationSummary.sessionBWorkflowOwnershipPreserved, true);
  assert.equal(partition.validationSummary.sessionBWorkflowSetSha256, "3a1b3dda61d233f74d956dd20279bc44c7804e9a2222e1c6a69786c842e92655");
  assert.equal(partition.validationSummary.originalSessionBWorkflowSetSha256, "d492dfd7bf33676e158e91330528358554457d11ca3646f72b7a98f3c132a240");
});

test("Session C owns exact administration, governance and operator families and remains isolated", () => {
  assert.equal(sessionC.waveLocalResultManifest, "documents/security/rls-program/waves/session-c-admin-governance-operator-result.json");
  assert.ok(sessionC.allowedNewPathRules.includes(sessionC.waveLocalResultManifest));
  assert.deepEqual(sessionC.workflowFamilies.map((family) => family.waveId), [
    "c-01-administration-general-mutations",
    "c-02-audit-fraud-trace-alerts",
    "c-03-governance-policies-incidents-compliance",
    "c-04-operator-recovery-startup-migration-cli",
  ]);
  assert.deepEqual(sessionC.workflowFamilies.map((family) => family.workflowIds.length), [12, 15 + 1, 45, 1]);
  for (const requiredBoundary of [
    "documents/security/rls-program/generated/**",
    "scripts/rls/generate-*.mjs",
    "scripts/rls/certify-*.mjs",
    "scripts/rls/sql/**",
    "backend/prisma/migrations/**",
    "infra/terraform/staging-api/**",
  ]) assert.ok(sessionC.forbiddenGlobalPathRules.includes(requiredBoundary));
  for (const file of sessionC.prohibitedSharedFiles) assert.ok(!sessionC.productionFiles.includes(file));
  for (const file of sessionC.existingTestFiles) assert.ok(fs.existsSync(path.join(repoRoot, file)), file);
  const integrationRunner = partition.assignments.find((assignment) => assignment.workflowId === "workflow-cli-scripts-run-system-integration-mjs-main");
  assert.equal(integrationRunner.sessionId, "session-a");
  assert.equal(integrationRunner.waveId, "a-09-system-integration-owner");
});
