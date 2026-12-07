const assert = require("node:assert/strict");
const path = require("node:path");
const { PrinterConnectionType, PrinterDeliveryMode, PrinterCommandLanguage } = require("@prisma/client");

const distRoot = path.resolve(__dirname, "../dist");

const mockModule = (relativePath, exportsValue) => {
  const resolved = require.resolve(path.join(distRoot, relativePath));
  require.cache[resolved] = {
    id: resolved,
    filename: resolved,
    loaded: true,
    exports: exportsValue,
  };
};

let printer;
let queueMode = "normal";

const resetPrinter = () => {
  printer = {
    id: "printer-local-test-1",
    name: "ZDesigner ZT410-300dpi ZPL",
    vendor: "Zebra",
    model: "ZT410",
    connectionType: PrinterConnectionType.LOCAL_AGENT,
    commandLanguage: PrinterCommandLanguage.ZPL,
    deliveryMode: PrinterDeliveryMode.DIRECT,
    nativePrinterId: "ZDesigner-ZT410-300dpi-ZPL",
    printerRegistrationId: "registration-local-test-1",
    agentId: "agent-local-test-1",
    deviceFingerprint: "device-local-test-1",
    licenseeId: "licensee-local-test-1",
    orgId: "org-local-test-1",
    isActive: true,
    metadata: {},
    calibrationProfile: null,
    capabilitySummary: { languages: ["ZPL"], dpi: 300 },
    profile: { activeLanguage: "ZPL", statusConfig: null },
  };
};

resetPrinter();

mockModule("config/database.js", {
  __esModule: true,
  default: {
    printer: {
      findMany: async ({ where }) => {
        const ids = where?.id?.in || [];
        return ids.includes(printer.id) && printer.isActive ? [printer] : [];
      },
      findUnique: async ({ where }) => (where?.id === printer.id ? printer : null),
      update: async ({ where, data }) => {
        assert.equal(where.id, printer.id, "test should update the target printer");
        printer = {
          ...printer,
          ...data,
          metadata: data.metadata === undefined ? printer.metadata : data.metadata,
        };
        return printer;
      },
    },
  },
});

mockModule("rls-waves/session-c/c02/printingLifecycleRepository.js", {
  mutatePrintingTestLabelJob: async ({ operation, job }) => {
    const current = printer.metadata.pendingLocalAgentTestLabel;
    if (operation === "QUEUE") {
      if (queueMode === "reject") throw Object.assign(new Error("SQL rejected queue before commit"), {
        code: "P2010", meta: { code: "42501", message: "ERROR: PRINTING_TEST_LABEL_DENIED" },
      });
      if (current?.status === "PENDING") return { ...current, idempotent: true };
      printer.metadata.pendingLocalAgentTestLabel = job;
      if (queueMode === "commit-lost") throw new Error("Queue response lost after commit");
      return job;
    }
    if (!current) return operation === "CLAIM" ? { available: false } : { matched: false };
    if (operation === "CLAIM") {
      printer.metadata.pendingLocalAgentTestLabel = { ...current, status: "CLAIMED" };
      return { ...current, available: true };
    }
    if (job.testJobId !== current.testJobId) return { matched: false };
    if (operation === "CONFIRM" && current.verificationMode === "OPERATOR_CHALLENGE") return { matched: false };
    const status = operation === "ACK" ? "ACKED" : operation === "CONFIRM" ? "CONFIRMED" : "FAILED";
    printer.metadata.pendingLocalAgentTestLabel = { ...current, status };
    if (operation === "CONFIRM") {
      printer.metadata.lastTestLabelConfirmedAt = new Date().toISOString();
      printer.metadata.lastTestLabelFingerprint = {
        connectionType: printer.connectionType,
        deliveryMode: printer.deliveryMode,
        nativePrinterId: printer.nativePrinterId,
        ipAddress: null,
        host: null,
        port: null,
        printerUri: null,
        commandLanguage: printer.commandLanguage,
      };
    }
    return { matched: true };
  },
});

const {
  acknowledgeLocalAgentPrinterTestJob,
  claimLocalAgentPrinterTestJob,
  confirmLocalAgentPrinterTestJob,
  printTestLabelForRegisteredPrinter,
} = require("../dist/services/printerTestLabelService");
const { assertPrinterTestLabelConfirmed } = require("../dist/services/printerTestLabelGateService");
const boundary = { capability: "test-capability", requestId: "50000000-0000-4000-8000-000000000001" };
const connectorBoundary = {
  registrationId: "50000000-0000-4000-8000-000000000002",
  agentId: "agent-local-test-1",
  deviceFingerprint: "device-local-test-1",
  nonce: "connector-test-nonce-1",
  issuedAt: new Date().toISOString(),
  requestId: "50000000-0000-4000-8000-000000000003",
};

(async () => {
  await assert.rejects(
    async () => assertPrinterTestLabelConfirmed(printer),
    /PRINTER_TEST_LABEL_REQUIRED/,
    "production gate should block before connector-confirmed setup test"
  );

  const dispatchStates = [];
  queueMode = "reject";
  await assert.rejects(
    () => printTestLabelForRegisteredPrinter({
      printer, actorUserId: "manufacturer-local-test-1", operatorChallenge: true, boundary,
      onDispatchStateChange: (state) => dispatchStates.push(state),
    }),
    /SQL rejected queue before commit/,
  );
  assert.deepEqual(dispatchStates, ["queue_uncertain", "not_dispatched"], "a rejected SQL statement must restore pre-dispatch state");
  assert.equal(printer.metadata.pendingLocalAgentTestLabel, undefined);

  queueMode = "commit-lost";
  await assert.rejects(
    () => printTestLabelForRegisteredPrinter({
      printer, actorUserId: "manufacturer-local-test-1", operatorChallenge: true, boundary,
      onDispatchStateChange: (state) => dispatchStates.push(state),
    }),
    /Queue response lost after commit/,
  );
  assert.deepEqual(dispatchStates, ["queue_uncertain", "not_dispatched", "queue_uncertain"],
    "an unacknowledged queue result must remain fenced");
  const committedJob = printer.metadata.pendingLocalAgentTestLabel;
  assert(committedJob, "the durable queue must retain an ambiguously committed job");
  queueMode = "normal";
  const recovered = await printTestLabelForRegisteredPrinter({
    printer, actorUserId: "manufacturer-local-test-1", operatorChallenge: true, boundary,
    onDispatchStateChange: (state) => dispatchStates.push(state),
  });
  assert.equal(printer.metadata.pendingLocalAgentTestLabel.testJobId, committedJob.testJobId,
    "retry must recover the same durable job instead of creating another label");
  assert.match(recovered.message, /already queued/);
  assert.deepEqual(dispatchStates, ["queue_uncertain", "not_dispatched", "queue_uncertain", "queue_uncertain", "dispatch_started"]);

  resetPrinter();
  dispatchStates.length = 0;
  const queued = await printTestLabelForRegisteredPrinter({
    printer,
    actorUserId: "manufacturer-local-test-1",
    operatorChallenge: true,
    boundary,
    onDispatchStateChange: (state) => dispatchStates.push(state),
  });
  assert.equal(queued.outcome, "queued", "local-agent setup test endpoint should report queued");
  assert.deepEqual(dispatchStates, ["queue_uncertain", "dispatch_started"], "durable queue acceptance starts dispatch");
  assert(printer.metadata.pendingLocalAgentTestLabel, "queued setup test job should be persisted on printer metadata");
  assert(!printer.metadata.lastTestLabelConfirmedAt, "queued setup test must not mark the printer confirmed");
  assert.equal(queued.verificationMode, "OPERATOR_CHALLENGE");
  assert.equal(queued.confirmationMode, null);
  assert(!("sealedPayload" in queued));
  assert(!("payloadHash" in queued));
  const { openDiagnosticPayload, diagnosticAttempt } = require("../dist/services/printerDiagnosticChallenge");
  const stored = printer.metadata.pendingLocalAgentTestLabel;
  const digits = /Verification code: ([0-9]{6})/.exec(openDiagnosticPayload(stored))[1];
  const secrets = { current: process.env.JWT_SECRET_CURRENT, previous: process.env.JWT_SECRET_PREVIOUS };
  try {
    process.env.JWT_SECRET_PREVIOUS = secrets.current || process.env.JWT_SECRET;
    process.env.JWT_SECRET_CURRENT = "synthetic-next-diagnostic-test-key-only";
    const rotatedPayload = openDiagnosticPayload(stored);
    assert.match(rotatedPayload, /Verification code: [0-9]{6}/);
    assert.equal(diagnosticAttempt({
      keyId: stored.verificationKeyId, binding: stored.verificationBinding, code: digits,
      actorId: "operator", idempotencyKey: "synthetic-attempt",
    }).candidate, stored.verifier);
    delete process.env.JWT_SECRET_PREVIOUS;
    assert.throws(() => openDiagnosticPayload(stored), /DIAGNOSTIC_KEY_UNAVAILABLE/);
  } finally {
    if (secrets.current === undefined) delete process.env.JWT_SECRET_CURRENT;
    else process.env.JWT_SECRET_CURRENT = secrets.current;
    if (secrets.previous === undefined) delete process.env.JWT_SECRET_PREVIOUS;
    else process.env.JWT_SECRET_PREVIOUS = secrets.previous;
  }

  const claim = await claimLocalAgentPrinterTestJob({ printerIds: [printer.id], connectorBoundary });
  assert(claim, "persisted setup test job should be claimable by any backend task");
  assert.equal(claim.printer.id, printer.id, "claim should carry the backend printer profile id for connector test ack");
  assert.equal(claim.printer.nativePrinterId, printer.nativePrinterId, "claim should bind the selected native printer");
  assert.equal(printer.metadata.pendingLocalAgentTestLabel.status, "CLAIMED", "claim should advance persistent job state");

  const acknowledged = await acknowledgeLocalAgentPrinterTestJob({
    printerId: printer.id,
    testJobId: claim.testJobId,
    metadata: { payloadHash: claim.payloadHash, deviceJobRef: "winspool:79" },
    connectorBoundary,
  });
  assert.equal(acknowledged, true, "connector ack should update the persistent setup test job");
  assert.equal(printer.metadata.pendingLocalAgentTestLabel.status, "ACKED", "ack should be persisted");

  const confirm = () => confirmLocalAgentPrinterTestJob({
    printerId: printer.id,
    testJobId: claim.testJobId,
    payloadType: claim.payloadType,
    deviceJobRef: "winspool:79",
    confirmationMode: "LOCAL_QUEUE",
    metadata: { payloadHash: claim.payloadHash },
    connectorBoundary,
  });
  assert.equal(await confirm(), false, "a connector frame must never settle an operator challenge");
  assert(!printer.metadata.lastTestLabelConfirmedAt);
  // A retained diagnostic without operator challenge fields keeps its original flow.
  delete printer.metadata.pendingLocalAgentTestLabel.verificationMode;
  assert.equal(await confirm(), true, "legacy diagnostic retains its connector confirmation contract");
  assert(printer.metadata.lastTestLabelConfirmedAt, "connector confirm should record setup test proof");
  assert.doesNotThrow(
    () => assertPrinterTestLabelConfirmed(printer),
    "production gate should pass only after connector-confirmed setup test"
  );

  resetPrinter();
  const other = await printTestLabelForRegisteredPrinter({
    printer,
    actorUserId: "manufacturer-local-test-1",
    operatorChallenge: true,
    boundary,
  });
  const otherClaim = await claimLocalAgentPrinterTestJob({ printerIds: [printer.id], connectorBoundary });
  assert(otherClaim, "second queued setup test should be claimable");
  const wrongConfirm = await confirmLocalAgentPrinterTestJob({
    printerId: printer.id,
    testJobId: `${otherClaim.testJobId}-wrong`,
    payloadType: otherClaim.payloadType,
    deviceJobRef: "winspool:80",
    confirmationMode: "LOCAL_QUEUE",
    connectorBoundary,
  });
  assert.equal(wrongConfirm, false, "wrong setup-test id must not satisfy production gate");
  assert(!printer.metadata.lastTestLabelConfirmedAt, "wrong confirm must not mark setup test proof");
  assert.equal(other.outcome, "queued");

  console.log("printer persistent test label lifecycle tests passed");
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
