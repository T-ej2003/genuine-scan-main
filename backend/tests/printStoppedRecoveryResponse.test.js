const assert = require("node:assert/strict");

const workflow = require("../dist/services/printReissueRequestWorkflowService");
const repository = require("../dist/rls-waves/session-c/c02/printingLifecycleRepository");
const { authenticate } = require("../dist/middleware/auth");
const { localAgentErrorResponse } = require("../dist/controllers/printerAgentJobController");
const { createManufacturerPrintReissueRequest, getManufacturerPrintJobStatus, listManufacturerPrintJobs } = require("../dist/controllers/print-job/queryHandlers");

const originalCreate = workflow.createScopedPrintReissueRequest;
const originalRead = repository.readPrintingProjection;
const originalError = console.error;
const response = {
  statusCode: 200,
  status(code) { this.statusCode = code; return this; },
  json(body) { this.body = body; return this; },
};

async function main() {
  workflow.createScopedPrintReissueRequest = async () => {
    const error = new Error("Raw query failed");
    error.code = "P2010";
    error.meta = { code: "P0001", message: "ERROR: PHYSICAL_OUTCOME_UNCONFIRMED\n" };
    throw error;
  };
  console.error = () => undefined;
  try {
    await createManufacturerPrintReissueRequest({
      user: { role: "MANUFACTURER_ADMIN", userId: "50000000-0000-4000-8000-000000000301" },
      params: { id: "50000000-0000-4000-8000-000000000501" },
      body: { reason: "Stopped before dispatch" },
      databaseSessionCapability: "test-capability",
      requestId: "test-request",
    }, response);
    assert.equal(response.statusCode, 409);
    assert.equal(response.body.code, "PHYSICAL_OUTCOME_UNCONFIRMED");
    assert.match(response.body.error, /Physical output is uncertain/);

    repository.readPrintingProjection = async () => { throw new Error("SENSITIVE_SQL_DETAIL"); };
    const req = {
      user: { role: "MANUFACTURER_ADMIN", userId: "50000000-0000-4000-8000-000000000301" },
      params: { id: "50000000-0000-4000-8000-000000000501" },
      query: {},
      databaseSessionCapability: "test-capability",
      requestId: "test-request",
    };
    await listManufacturerPrintJobs(req, response);
    assert.equal(response.statusCode, 500);
    assert.equal(response.body.error, "Print jobs could not be loaded.");
    await getManufacturerPrintJobStatus(req, response);
    assert.equal(response.statusCode, 500);
    assert.equal(response.body.error, "Print job status could not be loaded.");
    const job = { id: req.params.id };
    const denial = Object.assign(new Error("SENSITIVE_SQL_DETAIL"), {
      code: "P2010",
      meta: { code: "42501", message: "ERROR: PRINTING_BOUNDARY_DENIED\n" },
    });
    let reads = 0;
    repository.readPrintingProjection = async ({ capability, operation }) => {
      assert.equal(operation, "JOB");
      reads += 1;
      if (capability === "other-tenant") throw denial;
      if (capability === "missing-job") {
        throw Object.assign(new Error("SENSITIVE_SQL_DETAIL"), {
          code: "P2010", meta: { code: "P0002", message: "ERROR: query returned no rows" },
        });
      }
      return { job };
    };
    await getManufacturerPrintJobStatus({ ...req, databaseSessionCapability: "missing-job" }, response);
    assert.equal(response.statusCode, 404);
    assert.deepEqual(response.body, { success: false, error: "Print job not found" });
    const missing = response.body;
    await getManufacturerPrintJobStatus({ ...req, user: { ...req.user, userId: "50000000-0000-4000-8000-000000000302" },
      databaseSessionCapability: "other-tenant" }, response);
    assert.equal(response.statusCode, 404);
    assert.deepEqual(response.body, missing);
    await authenticate({ headers: {}, cookies: {} }, response, () => assert.fail("anonymous request reached the controller"));
    assert.equal(response.statusCode, 401);
    assert.equal(reads, 2, "anonymous request never reaches the projection");
    response.statusCode = 200;
    await getManufacturerPrintJobStatus(req, response);
    assert.equal(response.statusCode, 200);
    assert.deepEqual(response.body, { success: true, data: { job } });
    for (const [code, sqlstate, message] of [
      ["P2010", "42501", "ERROR: permission denied for table SENSITIVE_SQL_DETAIL"],
      ["P2010", "42501", "ERROR: PRINTING_BOUNDARY_DENIED_EXTRA"],
      ["P2010", "55000", denial.meta.message],
      ["P2028", "42501", denial.meta.message],
      ["P2010", "P0002", "ERROR: unrelated projection failure"],
    ]) {
      repository.readPrintingProjection = async () => {
        throw Object.assign(new Error("SENSITIVE_SQL_DETAIL"), { code, meta: { code: sqlstate, message } });
      };
      await getManufacturerPrintJobStatus({ ...req, query: { licenseeId: `${code}-${sqlstate}-${message}` } }, response);
      assert.equal(response.statusCode, 500);
      assert.deepEqual(response.body, { success: false, error: "Print job status could not be loaded.", message: "Print job status could not be loaded." });
    }

    localAgentErrorResponse(response, { message: "SENSITIVE_SQL_DETAIL", errorCode: "P2010" });
    assert.equal(response.statusCode, 500);
    assert.equal(response.body.error, "Internal server error");
    assert.equal(response.body.code, undefined);
    localAgentErrorResponse(response, { statusCode: 409, message: "Connector update required", errorCode: "CONNECTOR_UPDATE_REQUIRED" });
    assert.equal(response.body.error, "Connector update required");
    assert.equal(response.body.code, "CONNECTOR_UPDATE_REQUIRED");
  } finally {
    workflow.createScopedPrintReissueRequest = originalCreate;
    repository.readPrintingProjection = originalRead;
    console.error = originalError;
  }
}

main().catch((error) => { console.error(error); process.exitCode = 1; });
