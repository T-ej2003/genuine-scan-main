import crypto from "node:crypto";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { EXPECTED_WORKFLOW_COUNT } from "./workflow-inventory-baseline.mjs";

const registryRepoRoot = path.resolve(fileURLToPath(new URL("../../..", import.meta.url)));

export const RISK_ANALYTICS_WORKFLOW_ID = "workflow-internal-backend-src-services-analytics-service-ts-get-risk-analytics";
export const MANUFACTURER_SCOPE_WORKFLOW_ID = "workflow-internal-backend-src-rls-waves-session-b-b01-authenticated-security-repository-ts-load-authenticated-manufacturer-scope";
export const DASHBOARD_SNAPSHOT_WORKFLOW_IDS = [
  "workflow-internal-backend-src-services-dashboard-snapshot-service-ts-compute-dashboard-snapshot",
  "workflow-internal-backend-src-services-dashboard-snapshot-service-ts-load-inventory-aggregate",
];
export const BATCH_OPERATIONAL_READ_WORKFLOW_IDS = [
  "workflow-internal-backend-src-services-batch-allocation-service-ts-build-count-maps",
  "workflow-internal-backend-src-services-batch-allocation-service-ts-get-batch-allocation-map",
  "workflow-internal-backend-src-services-batch-allocation-service-ts-read-batches",
  "workflow-internal-backend-src-services-batch-allocation-service-ts-read-rollups",
  "workflow-internal-backend-src-services-batch-allocation-service-ts-read-total",
  "workflow-internal-backend-src-services-batch-allocation-service-ts-read-unassigned-ranges",
  "workflow-internal-backend-src-services-print-reservation-service-ts-list-reservable-qr-code-summaries",
];

export const applicationPathCertificationFamilies = [
  {
    id: "manufacturer-scope",
    workflowIds: [MANUFACTURER_SCOPE_WORKFLOW_ID],
    registeredRoots: ["POST /auth/login", "POST /auth/refresh", "GET /auth/me"],
    testFile: "backend/tests/rls-wave-b/b01/authenticationClosurePostgres18.test.js",
    runtimeRole: "identity-authenticated-app",
    positiveActors: ["manufacturer", "manufacturer-admin", "manufacturer-user"],
    deniedCases: ["non-manufacturer-role", "non-admin-scope-switch", "missing-membership", "inactive-membership", "stale-membership", "foreign-scope", "foreign-manufacturer"],
    enable: ["MSCQR_B01_AUTH_CLOSURE_POSTGRES18_TEST", "true"],
    confirm: ["MSCQR_B01_AUTH_CLOSURE_POSTGRES18_CONFIRM", "MSCQR_RUN_LOCAL_B01_AUTH_CLOSURE_POSTGRES18_TEST"],
    connections: {
      MSCQR_B01_AUTH_CLOSURE_BOOTSTRAP_URL: "bootstrap",
      MSCQR_B01_AUTH_CLOSURE_PREAUTH_URL: "preauth",
      MSCQR_B01_AUTH_CLOSURE_APP_URL: "app",
      MSCQR_B01_AUTH_CLOSURE_WORKER_URL: "worker",
    },
  },
  {
    id: "risk-analytics",
    workflowIds: [RISK_ANALYTICS_WORKFLOW_ID],
    registeredRoots: ["GET /api/analytics/risk-scores"],
    testFile: "backend/tests/riskAnalyticsApplicationPathPostgres18.test.js",
    runtimeRole: "identity-authenticated-app",
    positiveActors: ["licensee-admin", "platform-admin"],
    deniedCases: ["blank-context", "foreign-scope", "forged-role", "stale-membership"],
    enable: ["MSCQR_RISK_ANALYTICS_POSTGRES18_TEST", "true"],
    confirm: ["MSCQR_RISK_ANALYTICS_POSTGRES18_CONFIRM", "MSCQR_RUN_LOCAL_RISK_ANALYTICS_POSTGRES18_TEST"],
    connections: { DATABASE_URL: "app" },
  },
  {
    id: "dashboard-snapshot",
    workflowIds: DASHBOARD_SNAPSHOT_WORKFLOW_IDS,
    registeredRoots: ["GET /api/dashboard/stats", "GET /api/events/dashboard"],
    testFile: "backend/tests/dashboardSnapshotApplicationPathPostgres18.test.js",
    runtimeRole: "identity-authenticated-app",
    positiveActors: ["licensee-admin", "manufacturer", "platform-admin"],
    deniedCases: ["blank-context", "foreign-scope", "forged-role", "stale-membership", "wrong-assurance", "wrong-purpose"],
    enable: ["MSCQR_DASHBOARD_POSTGRES18_TEST", "true"],
    confirm: ["MSCQR_DASHBOARD_POSTGRES18_CONFIRM", "MSCQR_RUN_LOCAL_DASHBOARD_POSTGRES18_TEST"],
    connections: { DATABASE_URL: "app", MSCQR_DASHBOARD_BOOTSTRAP_URL: "bootstrap" },
  },
  {
    id: "batch-operational-read",
    workflowIds: BATCH_OPERATIONAL_READ_WORKFLOW_IDS,
    registeredRoots: ["GET /api/qr/batches", "GET /api/qr/batches/:id/allocation-map"],
    testFile: "backend/tests/batchOperationalReadApplicationPathPostgres18.test.js",
    runtimeRole: "identity-authenticated-app",
    positiveActors: ["licensee-admin", "manufacturer", "platform-admin"],
    deniedCases: ["blank-context", "malformed-context", "foreign-scope", "foreign-focus", "forged-role", "stale-membership", "wrong-assurance", "wrong-purpose", "missing-platform-selector"],
    enable: ["MSCQR_BATCH_OPERATIONAL_POSTGRES18_TEST", "true"],
    confirm: ["MSCQR_BATCH_OPERATIONAL_POSTGRES18_CONFIRM", "MSCQR_RUN_LOCAL_BATCH_OPERATIONAL_POSTGRES18_TEST"],
    connections: { DATABASE_URL: "app", MSCQR_BATCH_OPERATIONAL_BOOTSTRAP_URL: "bootstrap" },
  },
].map((family) => Object.freeze({
  ...family,
  workflowIds: Object.freeze([...family.workflowIds]),
  registeredRoots: Object.freeze([...family.registeredRoots]),
  positiveActors: Object.freeze([...family.positiveActors]),
  deniedCases: Object.freeze([...family.deniedCases]),
  connections: Object.freeze({ ...family.connections }),
}));

const familyByWorkflowId = new Map();
for (const family of applicationPathCertificationFamilies) {
  for (const workflowId of family.workflowIds) {
    assert(!familyByWorkflowId.has(workflowId), `${workflowId} has duplicate application-path certification families`);
    familyByWorkflowId.set(workflowId, family);
  }
}

export const applicationPathCertificationFamilyFor = (workflowId) => familyByWorkflowId.get(workflowId) || null;

export const applicationPathCertificationEvidenceFor = (workflowId) => {
  const family = applicationPathCertificationFamilyFor(workflowId);
  return family && {
    status: "application-path-certified",
    postgresqlMajor: 18,
    testFile: family.testFile,
    harnessFile: "scripts/rls/certify-clean-room-database.mjs",
    runtimeRole: family.runtimeRole,
    positiveActors: [...family.positiveActors],
    deniedCases: [...family.deniedCases],
    atomicAttributionVerified: true,
    exactColumnPrivilegesVerified: true,
  };
};

export const applyApplicationPathCertificationEvidence = (workflowManifest) => {
  const workflows = new Map(workflowManifest.workflows.map((workflow) => [workflow.id, workflow]));
  for (const family of applicationPathCertificationFamilies) {
    assert(fs.existsSync(path.join(registryRepoRoot, family.testFile)), `${family.id} application-path test is missing`);
    for (const workflowId of family.workflowIds) {
      const workflow = workflows.get(workflowId);
      assert(workflow, `${workflowId} application-path workflow is missing`);
      assert.equal(workflow.contextBoundaryStatus, "implemented", `${workflowId} is certified before its canonical boundary is implemented`);
      workflow.postgresqlCertificationStatus = "certified";
      workflow.implementationStatus = "complete";
      workflow.applicationPathCertificationEvidence = applicationPathCertificationEvidenceFor(workflowId);
    }
  }
};

export const buildRegisteredCallPathEvidence = ({ workflowsManifest, partition, repoRoot }) => {
  assert.equal(workflowsManifest.workflows.length, EXPECTED_WORKFLOW_COUNT, `registered workflow inventory must contain ${EXPECTED_WORKFLOW_COUNT} workflows`);
  const registeredRoutes = new Set((workflowsManifest.generatedEvidence?.registrations?.routes || [])
    .map((route) => `${route.method} ${route.path}`));
  const assignments = new Map();
  for (const assignment of partition.assignments) {
    assert(!assignments.has(assignment.workflowId), `${assignment.workflowId} has duplicate session assignments`);
    assignments.set(assignment.workflowId, assignment);
  }
  const archived = workflowsManifest.workflows.filter(w => w.historicalEvidence);
  const provenance = archived.map(w => [w.id, w.historicalEvidence]).sort();
  assert.equal(crypto.createHash("sha256").update(JSON.stringify(provenance)).digest("hex"),
    "ee79f6f7ff3dee6715cf54e3e66578a77eb1293c8a2deaf6ca7bfa14abe50ce7", "unknown archived workflow or altered historical evidence");
  const rows = workflowsManifest.workflows.map((workflow) => {
    const assignment = assignments.get(workflow.id);
    assert(assignment, `${workflow.id} has no session assignment`);
    if (workflow.historicalEvidence) {
      assert.deepEqual(workflow.supportingEvidence, []);
      assert.deepEqual(workflow.currentDirectPrismaUsage, []);
      assert(!workflow.applicationPathCertificationEvidence && !applicationPathCertificationFamilyFor(workflow.id));
      assert.notEqual(workflow.contextBoundaryStatus, "implemented");
      return { workflowId: workflow.id, sessionId: assignment.sessionId, waveId: assignment.waveId,
        disposition: "historical-only", historicalEvidence: workflow.historicalEvidence };
    }
    assert(workflow.supportingEvidence?.length, `${workflow.id} has no production access evidence`);
    assert(workflow.supportingEvidence.every((item) => ["registered-entrypoint", "reachable-from-registered-entrypoint"].includes(item.registration)), `${workflow.id} is not registered or reachable from a registered production entrypoint`);
    const family = applicationPathCertificationFamilyFor(workflow.id);
    const certification = workflow.applicationPathCertificationEvidence || null;
    if (family) {
      for (const root of family.registeredRoots) assert(registeredRoutes.has(root.replace(" /api/", " /")), `${workflow.id} root is not present in the production route registry: ${root}`);
      assert.deepEqual(certification, applicationPathCertificationEvidenceFor(workflow.id), `${workflow.id} certification evidence drifted from its executable family`);
      assert(fs.existsSync(path.join(repoRoot, family.testFile)), `${workflow.id} certification test is missing`);
    } else {
      assert(!certification, `${workflow.id} has certification evidence without an executable registered family`);
    }
    const prohibited = workflow.operatorBoundaryId?.startsWith("operator-boundary-prohibited-");
    const disposition = family
      ? "application-path-certified"
      : prohibited
        ? "frozen-product-prohibited"
        : workflow.contextBoundaryStatus === "implemented"
          ? "postgresql-application-path-pending"
          : "implementation-pending";
    return {
      workflowId: workflow.id,
      sessionId: assignment.sessionId,
      waveId: assignment.waveId,
      entryPoint: workflow.entryPoint,
      executionSurface: workflow.executionSurface,
      canonicalSourceFiles: workflow.canonicalSourceFiles,
      registeredRoots: family?.registeredRoots || [workflow.entryPoint],
      productionAccessPath: workflow.supportingEvidence.map(({ accessId, source, registration, method }) => ({ accessId, source, registration, method })),
      implementationFamilyId: workflow.implementationFamilyId || null,
      canonicalContextInstalled: workflow.sameTransactionGuarantee === true,
      protectedQueryClient: workflow.protectedQueryClient || null,
      disposition,
      certification,
    };
  }).sort((left, right) => left.workflowId.localeCompare(right.workflowId));
  assert.equal(rows.length, assignments.size, "partition contains unknown workflow assignments");
  const count = (disposition) => rows.filter((row) => row.disposition === disposition).length;
  return {
    schemaVersion: 1,
    generatedFrom: [
      "documents/security/rls-program/workflows.json",
      "documents/security/rls-program/workflow-three-session-partition.json",
      "scripts/rls/lib/application-path-certifications.mjs",
    ],
    workflowCount: rows.length,
    summary: {
      historicalOnly: archived.length,
      applicationPathCertified: count("application-path-certified"),
      postgresqlApplicationPathPending: count("postgresql-application-path-pending"),
      frozenProductProhibited: count("frozen-product-prohibited"),
      implementationPending: count("implementation-pending"),
    },
    historicalWorkflows: rows.filter(row => row.disposition === "historical-only"),
    workflows: rows.filter(row => row.disposition !== "historical-only"),
  };
};
