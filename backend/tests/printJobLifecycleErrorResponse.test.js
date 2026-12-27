const assert = require("assert");
const test = require("node:test");
const { BatchStateTransitionError } = require("../dist/services/batchStateMachineService");
const { describePrintJobCreateFailure, isPhysicalOutcomeUnconfirmed } = require("../dist/controllers/print-job/errorResponses");

assert.strictEqual(isPhysicalOutcomeUnconfirmed({ code: "P2010", meta: { code: "P0001", message: "ERROR: PHYSICAL_OUTCOME_UNCONFIRMED" } }), true);
assert.strictEqual(isPhysicalOutcomeUnconfirmed({ code: "P2010", meta: { code: "42501", message: "ERROR: PHYSICAL_OUTCOME_UNCONFIRMED" } }), false);
assert.strictEqual(isPhysicalOutcomeUnconfirmed({ code: "P2010", meta: { code: "P0001", message: "ERROR: OTHER_FAILURE\nPHYSICAL_OUTCOME_UNCONFIRMED" } }), false);

test("print creation returns a non-disclosing 404 for the exact governed denial", () => {
  const failure = { code: "P2010", meta: { code: "42501", message: "ERROR: PRINTING_BOUNDARY_DENIED\nCONTEXT: private SQL" } };
  const result = describePrintJobCreateFailure(failure);
  assert.equal(result.status, 404);
  assert.equal(result.payload.errorCode, "batch_not_found");
  assert.doesNotMatch(JSON.stringify(result), /private SQL/);
  failure.meta.message = "ERROR: OTHER_DENIAL\nCONTEXT: PRINTING_BOUNDARY_DENIED";
  assert.equal(describePrintJobCreateFailure(failure).status, 500);
});

test("resume returns a typed conflict only for the reviewed physical-outcome exception", async (t) => {
  const control = require("../dist/services/printOperationControlService");
  const { resumeManufacturerPrintJob } = require("../dist/controllers/print-job/queryHandlers");
  const req = {
    user: { role: "MANUFACTURER_ADMIN", userId: "manufacturer" },
    params: { id: "50000000-0000-4000-8000-000000000592" },
  };
  const dbFailure = Object.assign(new Error("private Prisma details"), {
    code: "P2010",
    meta: { code: "P0001", message: "ERROR: PHYSICAL_OUTCOME_UNCONFIRMED\nCONTEXT: private SQL" },
  });
  const resume = t.mock.method(control, "resumePrintJob", async () => { throw dbFailure; });
  t.mock.method(console, "error", () => undefined);
  const res = {
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
  };
  await resumeManufacturerPrintJob(req, res);
  assert.equal(res.statusCode, 409);
  assert.equal(res.body.errorCode, "PHYSICAL_OUTCOME_UNCONFIRMED");
  assert.doesNotMatch(JSON.stringify(res.body), /private|Prisma|P2010/);
  dbFailure.meta.message = "ERROR: UNRELATED_EXPLICIT_EXCEPTION\nCONTEXT: PHYSICAL_OUTCOME_UNCONFIRMED";
  await resumeManufacturerPrintJob(req, res);
  assert.equal(res.statusCode, 500);
  assert.deepEqual(res.body, {
    success: false, error: "Print run could not be resumed.", message: "Print run could not be resumed.",
  });
  assert.equal(resume.mock.callCount(), 2);
});

const error = new BatchStateTransitionError(
  "INVALID_STATE_TRANSITION",
  "Complete the previous batch step first.",
  {
    batchId: "batch-1",
    currentLifecycleState: "DRAFT",
    requiredPreviousStep: "Allocate QR labels to this manufacturer before printing.",
    userMessage: "This batch needs to be allocated before printing.",
    recoveryAction: "complete_previous_batch_step",
    canRetry: false,
    canRepairAutomatically: false,
  }
);

const failure = describePrintJobCreateFailure(error, {
  requestId: "req-1",
  failureStage: "transaction_started",
});

assert.strictEqual(failure.status, 409);
assert.strictEqual(failure.payload.code, "INVALID_STATE_TRANSITION");
assert.strictEqual(failure.payload.batchId, "batch-1");
assert.strictEqual(failure.payload.currentLifecycleState, "DRAFT");
assert.strictEqual(failure.payload.requiredPreviousStep, "Allocate QR labels to this manufacturer before printing.");
assert.strictEqual(failure.payload.userMessage, "This batch needs to be allocated before printing.");
assert.strictEqual(failure.payload.recoveryAction, "complete_previous_batch_step");
assert.strictEqual(failure.payload.canRetry, false);
assert.strictEqual(failure.payload.canRepairAutomatically, false);
assert.strictEqual(failure.payload.failureStage, "transaction_started");

const wrappedQrMembershipFailure = describePrintJobCreateFailure(
  Object.assign(new Error("Prisma raw query failed"), {
    code: "P2010",
    meta: { code: "P0001", message: "ERROR: QR_NOT_IN_PRINT_JOB" },
  })
);
assert.strictEqual(wrappedQrMembershipFailure.status, 409);
assert.strictEqual(wrappedQrMembershipFailure.payload.code, "QR_NOT_IN_PRINT_JOB");
assert.strictEqual(
  wrappedQrMembershipFailure.payload.message,
  "This sample QR does not belong to this print job."
);
assert.doesNotMatch(JSON.stringify(wrappedQrMembershipFailure.payload), /P2010|P0001|Prisma|queryRaw/i);

const invalidLifecycleFailure = describePrintJobCreateFailure(
  Object.assign(new Error("Prisma raw query failed"), {
    code: "P2010",
    meta: { code: "P0001", message: "ERROR: INVALID_STATE_TRANSITION" },
  }),
  { requestId: "req-lifecycle", failureStage: "transaction_started" }
);
assert.strictEqual(invalidLifecycleFailure.status, 409);
assert.strictEqual(invalidLifecycleFailure.payload.code, "INVALID_STATE_TRANSITION");
assert.strictEqual(invalidLifecycleFailure.payload.requestId, "req-lifecycle");
assert.doesNotMatch(JSON.stringify(invalidLifecycleFailure.payload), /P2010|P0001|Prisma|queryRaw/i);

const staleAttestationFailure = describePrintJobCreateFailure(
  Object.assign(new Error("Prisma raw query failed"), {
    code: "P2010",
    meta: { code: "P0001", message: "ERROR: PRINTER_ATTESTATION_STALE" },
  }),
  { requestId: "req-stale", failureStage: "transaction_started" }
);
assert.strictEqual(staleAttestationFailure.status, 409);
assert.strictEqual(staleAttestationFailure.payload.code, "PRINTER_ATTESTATION_STALE");
assert.strictEqual(staleAttestationFailure.payload.requestId, "req-stale");
assert.doesNotMatch(JSON.stringify(staleAttestationFailure.payload), /P2010|P0001|Prisma|queryRaw/i);

const recoveryPending = describePrintJobCreateFailure({
  code: "P2010",
  meta: { code: "P0001", message: "ERROR: RECOVERY_REQUIRED_BEFORE_NEW_PRINT" },
});
assert.strictEqual(recoveryPending.status, 409);
assert.strictEqual(recoveryPending.payload.code, "RECOVERY_REQUIRED_BEFORE_NEW_PRINT");
assert.match(recoveryPending.payload.message, /verify printer recovery/i);
const readinessRecoveryPending = describePrintJobCreateFailure({
  message: "PRINTER_NOT_TRUSTED",
  printerStatus: { priorJobRecoveryRequired: true },
});
assert.strictEqual(readinessRecoveryPending.status, 409);
assert.strictEqual(readinessRecoveryPending.payload.code, recoveryPending.payload.code);
assert.strictEqual(readinessRecoveryPending.payload.message, recoveryPending.payload.message);

const activeJobFailure = describePrintJobCreateFailure(
  Object.assign(new Error("Prisma raw query failed"), {
    code: "P2010",
    meta: { code: "P0001", message: "ERROR: ACTIVE_PRINT_JOB_EXISTS" },
  }),
  { requestId: "req-active", failureStage: "transaction_started" }
);
assert.strictEqual(activeJobFailure.status, 409);
assert.strictEqual(activeJobFailure.payload.code, "active_print_job_exists");
assert.strictEqual(activeJobFailure.payload.requestId, "req-active");
assert.doesNotMatch(JSON.stringify(activeJobFailure.payload), /P2010|P0001|Prisma|queryRaw|printJobId|printSessionId/i);

for (const error of [
  Object.assign(new Error("unknown raw query failure"), {
    code: "P2010",
    meta: { code: "P0001", message: "ERROR: UNREVIEWED_DATABASE_ERROR" },
  }),
  Object.assign(new Error("permission denied"), {
    code: "P2010",
    meta: { code: "42501", message: "ERROR: permission denied for table QRCode" },
  }),
  Object.assign(new Error("authorization denied"), {
    code: "P2010",
    meta: { code: "42501", message: "ERROR: ACTIVE_PRINT_JOB_EXISTS" },
  }),
  Object.assign(new Error("unrelated SQL failure"), {
    code: "P2010",
    meta: { code: "22000", message: "ERROR: unrelated SQL failure" },
  }),
]) {
  const unknown = describePrintJobCreateFailure(error);
  assert.strictEqual(unknown.status, 500);
  assert.strictEqual(unknown.payload.code, "internal_print_job_create_failed");
  assert.notStrictEqual(unknown.payload.code, "QR_NOT_IN_PRINT_JOB");
  assert.doesNotMatch(JSON.stringify(unknown.payload), /permission denied|QRCode|P2010|P0001|22000|Prisma|queryRaw/i);
}

console.log("print job lifecycle error response tests passed");
