const assert = require("node:assert/strict");
const path = require("node:path");

const dist = path.join(__dirname, "../dist");
const repository = require(path.join(dist, "rls-waves/session-c/c02/printingLifecycleRepository"));
const tokens = require(path.join(dist, "services/qrTokenService"));
const originals = {
  readPrintingProjection: repository.readPrintingProjection,
  readPrintingIssuanceTime: repository.readPrintingIssuanceTime,
  createPrintingJob: repository.createPrintingJob,
  signQrPayload: tokens.signQrPayload,
  hashToken: tokens.hashToken,
  randomNonce: tokens.randomNonce,
  getQrTokenExpiryDate: tokens.getQrTokenExpiryDate,
};

const batchId = "40000000-0000-4000-8000-000000000001";
const printerId = "40000000-0000-4000-8000-000000000002";
const jobId = "40000000-0000-4000-8000-000000000003";
const sessionId = "40000000-0000-4000-8000-000000000004";
const events = [];
const issuedAt = new Date("2026-12-03T11:30:00.123Z");
let committedPayloadType = null;
let printerProfile = { id: printerId, connectionType: "LOCAL_AGENT", commandLanguage: "ZPL", capabilitySummary: { languages: ["ZPL"], dpi: 300 } };

const run = async () => {
  repository.readPrintingProjection = async ({ operation }) => operation === "PRINTABLE_ITEMS"
    ? { batch: { id: batchId, manufacturerId: "maker" }, printableItems: [{ id: "qr", batchId, licenseeId: "licensee" }] }
    : printerProfile;
  repository.readPrintingIssuanceTime = async () => issuedAt;
  tokens.signQrPayload = (payload) => {
    assert.equal(payload.iat, Math.floor(issuedAt.getTime() / 1000));
    return "signed-fixture";
  };
  tokens.hashToken = () => "token-hash";
  tokens.randomNonce = () => "nonce";
  tokens.getQrTokenExpiryDate = (start) => new Date(start.getTime() + 60_000);
  const { createPrintJobRecords } = require(path.join(dist, "services/printJobCreationTransactionService"));
  const params = {
    capability: "C".repeat(43), requestId: "40000000-0000-4000-8000-000000000005",
    batchId, printerId, quantity: 1,
    onEvent: (name) => events.push(name),
    onStage: (_stage, name, data) => events.push({ name, data }),
  };

  repository.createPrintingJob = async () => { throw new Error("ACTIVE_PRINT_JOB_EXISTS"); };
  await assert.rejects(createPrintJobRecords(params), /ACTIVE_PRINT_JOB_EXISTS/);
  assert.equal(events.some((event) => event.name === "print_job_created"), false,
    "a rejected create must never emit a committed-job stage");
  assert.equal(events.find((event) => event.name === "print_job_creation_started")?.data.itemCount, 1);

  events.length = 0;
  repository.createPrintingJob = async (input) => {
    committedPayloadType = input.payloadType;
    assert.equal(input.items[0].tokenIssuedAt, issuedAt.toISOString());
    assert.equal(input.items[0].tokenExpiresAt, new Date(issuedAt.getTime() + 60_000).toISOString());
    events.push("database_commit");
    return { job: { id: jobId }, session: { id: sessionId }, preparedCount: 1 };
  };
  printerProfile = { ...printerProfile, capabilitySummary: { languages: ["ZPL"], dpi: 203 } };
  await assert.rejects(createPrintJobRecords(params), /PRINTER_ZPL_PROFILE_UNVERIFIED:unsupported_printer_dpi/);
  assert.equal(events.includes("database_commit"), false, "Unsupported printer must fail before QR reservation commits");
  printerProfile = { ...printerProfile, name: "Microsoft Print to PDF", capabilitySummary: { languages: ["ZPL"], dpi: 300 } };
  await assert.rejects(createPrintJobRecords(params), /PRINTER_ZPL_PROFILE_UNVERIFIED:unsupported_virtual_printer/);
  assert.equal(events.includes("database_commit"), false, "Virtual queue must fail before QR reservation commits");
  printerProfile = { ...printerProfile, name: "Factory ZPL printer", capabilitySummary: { languages: ["ZPL"], dpi: 300 } };
  await createPrintJobRecords(params);
  const committed = events.findIndex((event) => event === "database_commit");
  const started = events.findIndex((event) => event.name === "print_job_creation_started");
  const created = events.findIndex((event) => event === "print_items_created");
  assert(started >= 0 && committed > started && created > committed);
  assert.equal(committedPayloadType, "ZPL");
  printerProfile = { ...printerProfile, commandLanguage: "AUTO", capabilitySummary: { languages: [], dpi: null } };
  const { describePrintJobCreateFailure } = require("../dist/controllers/print-job/errorResponses");
  const validClock = repository.readPrintingIssuanceTime;
  repository.readPrintingIssuanceTime = async () => assert.fail("issued credentials before preflight");
  for (const overrides of [{}, { capabilitySummary: null }, { capabilitySummary: { languages: ["EPL"], dpi: 300 } },
    { activeLanguage: "EPL" }, { capabilitySummary: { languages: ["ZPL"], dpi: 203 } }]) {
    printerProfile = { ...printerProfile, activeLanguage: null, capabilitySummary: {}, ...overrides };
    await assert.rejects(createPrintJobRecords(params), error =>
      /PRINTER_ZPL_PROFILE_UNVERIFIED/.test(error.message) && describePrintJobCreateFailure(error).status === 409);
  }
  assert.equal(describePrintJobCreateFailure(new Error("PRINTER_PAYLOAD_MISMATCH")).status, 500);
  repository.readPrintingIssuanceTime = validClock;
  printerProfile = { ...printerProfile, name: "ZDesigner ZT410-300dpi ZPL", capabilitySummary: { languages: ["ZPL"], dpi: 300 } };
  await createPrintJobRecords(params);
  assert.equal(committedPayloadType, "ZPL");
  printerProfile = { ...printerProfile, capabilitySummary: { languages: ["ZSIM"], dpi: 300 } };
  await createPrintJobRecords(params);
  assert.equal(committedPayloadType, "ZPL", "AUTO with a compatible ZSIM profile must store ZPL for dispatch");
};

run().then(() => console.log("Print job creation stage follows committed SQL"))
  .catch((error) => { console.error(error); process.exitCode = 1; })
  .finally(() => {
    for (const [name, value] of Object.entries(originals)) {
      (name in repository ? repository : tokens)[name] = value;
    }
  });
