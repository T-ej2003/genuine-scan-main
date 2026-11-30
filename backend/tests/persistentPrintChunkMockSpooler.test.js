const assert = require("node:assert/strict");
const { createHash } = require("node:crypto");
// These existing tests isolate the chunk protocol; durable reservation has
// separate real-filesystem, multi-process coverage in connectorDispatchJournal.
require("../dist/local-print-agent/dispatchJournal").reserveAutomaticDispatch = async () => true;
const { runPersistentPrintChunk } = require("../dist/local-print-agent/directPrintWorker");

const { buildKnownGoodDiagnosticZplPayload } = require("../dist/printing/printPayloadSafety");
const zpl = buildKnownGoodDiagnosticZplPayload();
const payloadHash = createHash("sha256").update(zpl).digest("hex");
const payload = {
  type: "print_chunk",
  chunkId: "isolated-chunk",
  printJobId: "isolated-job",
  printer: { name: "isolated-queue", languages: ["ZPL"], dpi: 300 },
  labels: [{ attemptId: "isolated-attempt", printItemId: "isolated-item", code: "isolated-code", scanUrl: "https://example.test/scan",
    payloadType: "ZPL", payloadContent: zpl, payloadHash, commandLanguage: "ZPL" }],
};
const session = { sessionId: "isolated-session", registrationId: "isolated-registration",
  selectedPrinterId: "isolated-printer", connectorVersion: "test", messageSeq: 0 };

const runChunk = (currentSession, chunk, adapters) => runPersistentPrintChunk(
  { close: () => undefined }, currentSession, chunk, session.selectedPrinterId, {
    evidence: async (entry) => {
      assert.equal(entry.attemptId, "isolated-attempt");
      assert.equal(entry.registrationId, session.registrationId);
      assert.equal(entry.payloadHash, payloadHash);
    },
    ...adapters,
  }
);

const run = async ({ print, wait } = {}) => {
  const events = [];
  const writes = [];
  await runChunk({ ...session }, payload, {
    send: async (_socket, _session, printerId, event) => {
      assert.equal(printerId, session.selectedPrinterId);
      events.push(event.type);
    },
    print: print || (async (request) => {
      assert.equal(request.printerId, session.selectedPrinterId);
      assert.equal(request.request.payloadContent, zpl);
      assert.equal(request.request.payloadHash, payloadHash);
      writes.push(request.request.payloadContent);
      return { printPath: "USB_RAW", labelLanguage: "ZPL", jobRef: "mock-queue-job", bytesWritten: Buffer.byteLength(zpl) };
    }),
    wait: wait || (async ({ jobRef }) => {
      assert.equal(jobRef, "mock-queue-job");
      return { confirmed: true };
    }),
  });
  return { events, writes };
};

(async () => {
  const success = await run();
  assert.deepEqual(success.writes, [zpl]);
  assert.deepEqual(success.events, ["chunk_ack", "label_spooled", "label_confirmed", "chunk_confirmed"]);

  const duplicateSession = { ...session };
  let duplicateWrites = 0;
  const duplicateAdapters = {
    send: async () => undefined,
    print: async () => {
      duplicateWrites += 1;
      return { printPath: "USB_RAW", labelLanguage: "ZPL", jobRef: "duplicate-check", bytesWritten: Buffer.byteLength(zpl) };
    },
    wait: async () => ({ confirmed: true }),
  };
  await runChunk(duplicateSession, payload, duplicateAdapters);
  await runChunk(duplicateSession, payload, duplicateAdapters);
  assert.equal(duplicateWrites, 1, "A duplicate chunk on the same authenticated session must not spool twice");
  const concurrentSession = { ...session };
  duplicateWrites = 0;
  await Promise.all([
    runChunk(concurrentSession, payload, duplicateAdapters),
    runChunk(concurrentSession, payload, duplicateAdapters),
  ]);
  assert.equal(duplicateWrites, 1, "Concurrent duplicate delivery must not spool twice");

  let preSpoolWrites = 0;
  const evidenceOperations = [];
  await assert.rejects(runChunk({ ...session }, payload, {
    evidence: async (entry) => {
      evidenceOperations.push(entry.action);
      if (entry.action === "dispatch_intent") throw new Error("intent was not acknowledged");
    },
    send: async () => { throw new Error("no printer message without intent"); },
    print: async () => { preSpoolWrites += 1; throw new Error("must not spool"); },
  }), /intent was not acknowledged/);
  assert.equal(preSpoolWrites, 0);
  assert.deepEqual(evidenceOperations, ["dispatch_intent", "abort_unsubmitted"]);

  const unavailable = [];
  await assert.rejects(runChunk({ ...session }, payload, {
    send: async (_ws, _session, _printer, event) => unavailable.push(event.type),
    print: async () => { throw new Error("mock spooler unavailable"); },
    wait: async () => { throw new Error("must not wait after rejected submission"); },
  }), /mock spooler unavailable/);
  assert.deepEqual(unavailable, ["chunk_ack", "label_failed"]);

  const uncertain = [];
  await assert.rejects(runChunk({ ...session }, payload, {
    send: async (_ws, _session, _printer, event) => {
      uncertain.push(event.type);
      if (event.type === "label_failed") assert.equal(event.error, "physical_outcome_unconfirmed");
    },
    print: async () => ({ printPath: "USB_RAW", labelLanguage: "ZPL", jobRef: "uncertain-job", bytesWritten: Buffer.byteLength(zpl) }),
    wait: async () => ({ confirmed: false, confirmationUnavailable: true }),
  }), { errorCode: "queue_confirmation_unavailable" });
  assert.deepEqual(uncertain, ["chunk_ack", "label_spooled", "label_failed"]);

  const receiptFailureSession = { ...session };
  let receiptFailureWrites = 0;
  const receiptFailureAdapters = {
    send: async (_ws, _session, _printer, event) => {
      if (event.type === "label_failed") throw new Error("receipt socket closed");
    },
    print: async () => {
      receiptFailureWrites += 1;
      return { printPath: "USB_RAW", labelLanguage: "ZPL", jobRef: "uncertain-receipt", bytesWritten: Buffer.byteLength(zpl) };
    },
    wait: async () => ({ confirmed: false, confirmationUnavailable: true }),
  };
  await assert.rejects(runChunk(receiptFailureSession, payload, receiptFailureAdapters),
    { errorCode: "queue_confirmation_unavailable" }, "transport failure must not hide the original physical uncertainty");
  await runChunk(receiptFailureSession, payload, receiptFailureAdapters);
  assert.equal(receiptFailureWrites, 1, "a lost uncertainty receipt must not trigger another physical print");

  let acceptedWrites = 0;
  const lostReceipt = [];
  const lostReceiptSession = { ...session };
  const lostReceiptAdapters = {
    send: async (_ws, _session, _printer, event) => {
      lostReceipt.push(event.type);
      if (event.type === "label_spooled") throw new Error("signed receipt transport lost");
    },
    print: async () => {
      acceptedWrites += 1;
      return { printPath: "USB_RAW", labelLanguage: "ZPL", jobRef: "accepted-but-unacknowledged", bytesWritten: Buffer.byteLength(zpl) };
    },
    wait: async () => { throw new Error("confirmation must not run before a spool receipt is accepted"); },
  };
  await assert.rejects(runChunk(lostReceiptSession, payload, lostReceiptAdapters),
    /signed receipt transport lost/);
  await runChunk(lostReceiptSession, payload, lostReceiptAdapters);
  assert.equal(acceptedWrites, 1, "An accepted spool submission must not be retried after a lost receipt");
  assert.deepEqual(lostReceipt, ["chunk_ack", "label_spooled", "label_failed"]);

  let attempted = false;
  await assert.rejects(runChunk({ ...session }, {
    ...payload, labels: [{ ...payload.labels[0], payloadHash: "invalid" }],
  }, {
    send: async () => undefined,
    print: async () => { attempted = true; throw new Error("unexpected spooler call"); },
    wait: async () => ({ confirmed: true }),
  }), { errorCode: "chunk_label_payload_hash_mismatch" });
  assert.equal(attempted, false);

  const zebraSteps = [];
  const observation = { binding: { attemptId: 'isolated-attempt', payloadHash }, deviceJobRef: 'zebra-hv:isolated' };
  await runChunk({ ...session }, payload, {
    send: async (_ws, _session, _printer, event) => { zebraSteps.push(event.type); },
    print: async ({ zebra }) => {
      zebraSteps.push('zebra-submit');
      assert.equal(zebra.binding.attemptId, observation.binding.attemptId);
      assert.equal(zebra.binding.payloadHash, payloadHash);
      return { zebraObservation: observation };
    },
    wait: async () => assert.fail('qualified Zebra path consulted Windows queue completion'),
    zebra: {
      exchange: async () => assert.fail('the mock print owns exchange'),
      persistCompletion: async (result) => {
        assert.equal(result.sessionId, session.sessionId);
        assert.equal(result.code, 'isolated-code');
        assert.deepEqual(result.observation, observation);
        zebraSteps.push('persist-original-receipt');
      },
    },
  });
  assert.deepEqual(zebraSteps, ['chunk_ack', 'zebra-submit', 'persist-original-receipt']);
  console.log("persistent print chunk mock spooler tests passed");
})().catch((error) => { console.error(error); process.exitCode = 1; });
