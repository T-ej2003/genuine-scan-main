const assert = require("node:assert/strict");
const { test } = require("node:test");
const path = require("node:path");
const { generateKeyPairSync } = require("node:crypto");
const dist = path.resolve(__dirname, "../dist");
const mock = (name, exports) => {
  const filename = require.resolve(path.join(dist, name));
  require.cache[filename] = { id: filename, filename, loaded: true, exports };
};
const pair = generateKeyPairSync("ed25519");
const publicKeyPem = pair.publicKey.export({ type: "spki", format: "pem" }).toString().trim();
const privateKeyPem = pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const order = [];
const status = { connected: false, trusted: true, eligibleForPrinting: false };
let storageFails = false;
let projectionFails = false;
let connectionListener;
let pendingRead;
let projectionReads = 0;
mock("services/manufacturerScopeService", {});
mock("services/printerConnectionService", {
  emitConnectionEvent: (event) => { order.push("event"); assert.equal(event.userId, "maker-fixture"); assert.deepEqual(event.status, status); },
  onPrinterConnectionEvent: (listener) => { connectionListener = listener; return () => { connectionListener = null; }; },
});
mock("services/printerRegistryService", { localPrinterInventoryWithCapabilities: (rows) => rows });
mock("services/auditService", {});
mock("services/notificationService", {});
mock("services/versionedCacheService", { bumpCacheNamespaceVersion: async () => { order.push("invalidate"); } });
mock("utils/secretConfig", { getPrinterSseSignSecret: () => "unused-test-only" });
mock("rls-waves/session-c/c02/printingLifecycleRepository", {
  registerPrintingConnector: async ({ operation, payload }) => {
    if (operation === "LOOKUP") return { publicKeyPem };
    assert.equal(payload.signatureValid, true);
    if (storageFails) throw new Error("fixture commit rejected");
    order.push("commit");
    return {};
  },
  readPrintingProjection: async ({ operation, subjectId }) => {
    assert.equal(operation, "PRINTER_STATUS");
    assert.equal(subjectId, "maker-fixture");
    if (projectionFails) throw new Error("fixture status unavailable");
    projectionReads++;
    order.push("readback");
    return pendingRead ? pendingRead() : status;
  },
});
const signing = require(path.join(dist, "services/printerAgentSigningService"));
const { reportPrinterHeartbeat, printerConnectionEvents } = require(path.join(dist, "controllers/printerAgentController"));
test("heartbeat publishes only committed canonical status, never supplied connectivity", async () => {
  const body = { connected: true, agentId: "agent-fixture", deviceFingerprint: "device-fixture",
    printerId: "printer-fixture", heartbeatNonce: "nonce-fixture", heartbeatIssuedAt: new Date().toISOString() };
  body.heartbeatSignature = signing.signPrinterAgentPayload(privateKeyPem, signing.buildPrinterAgentHeartbeatPayload({ ...body, userId: "maker-fixture" }));
  const req = { user: { userId: "maker-fixture", role: "MANUFACTURER_ADMIN" }, body,
    databaseSessionCapability: "fixture-capability", requestId: "fixture-request", get: () => "" };
  const response = () => ({ statusCode: 200, status(code) { this.statusCode = code; return this; }, json(value) { this.body = value; return this; } });
  const res = response();
  await reportPrinterHeartbeat(req, res);
  assert.equal(res.statusCode, 200);
  assert.deepEqual(order, ["commit", "readback", "event", "invalidate"]);
  assert.deepEqual(res.body.data, status);
  order.length = 0; storageFails = true;
  const failed = response();
  await reportPrinterHeartbeat(req, failed);
  assert.equal(failed.statusCode, 500);
  assert.deepEqual(order, []);
});

test("event stream revalidates persisted readiness periodically and after a local change", async () => {
  const originalSetInterval = global.setInterval;
  const originalClearInterval = global.clearInterval;
  let tick;
  global.setInterval = (callback) => { tick = callback; return 123; };
  global.clearInterval = () => {};
  const writes = [];
  const req = { user: { userId: "maker-fixture", role: "MANUFACTURER_ADMIN" },
    databaseSessionCapability: "fixture-capability", requestId: "fixture-request", on: () => {},
    destroyed: false, destroy() { this.destroyed = true; } };
  const res = { writableEnded: false, setHeader: () => {}, flushHeaders: () => {},
    write: (chunk) => { writes.push(chunk); }, end() { this.writableEnded = true; } };
  const snapshots = () => writes.filter(chunk => chunk.startsWith("data: "))
    .map(chunk => JSON.parse(chunk.slice(6))).filter(envelope => envelope.type === "snapshot");
  try {
    await printerConnectionEvents(req, res);
    assert.equal(snapshots().length, 1);
    status.eligibleForPrinting = true;
    tick();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(snapshots().at(-1).payload.reason, "periodic");
    assert.equal(snapshots().at(-1).payload.status.eligibleForPrinting, true);
    status.eligibleForPrinting = false;
    connectionListener({ userId: "maker-fixture", changedAt: new Date().toISOString() });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(snapshots().at(-1).payload.reason, "changed");
    assert.equal(snapshots().at(-1).payload.status.eligibleForPrinting, false);
    projectionFails = true;
    tick();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(req.destroyed, true, "failed verification closes the event stream rather than leaving stale readiness live");
  } finally {
    projectionFails = false;
    global.setInterval = originalSetInterval;
    global.clearInterval = originalClearInterval;
  }
});


test("event stream queues one fresh read when several changes arrive during a read", async () => {
  let close;
  const writes = [];
  const req = { user: { userId: "maker-fixture", role: "MANUFACTURER_ADMIN" },
    databaseSessionCapability: "fixture-capability", requestId: "fixture-request",
    on(name, handler) { if (name === "close") close = handler; },
    destroy() { close(); } };
  const res = { writableEnded: false, setHeader() {}, flushHeaders() {},
    write(chunk) { writes.push(chunk); }, end() { this.writableEnded = true; } };
  const snapshots = () => writes.filter(chunk => chunk.startsWith("data: "))
    .map(chunk => JSON.parse(chunk.slice(6))).filter(envelope => envelope.type === "snapshot");
  let release;
  const olderRead = new Promise(resolve => { release = resolve; });
  const changed = () => connectionListener({ userId: "maker-fixture" });
  try {
    await printerConnectionEvents(req, res);
    const initialReads = projectionReads;
    pendingRead = () => olderRead;
    changed();
    changed();
    changed();
    assert.equal(projectionReads - initialReads, 1, "only one read starts during the change burst");
    pendingRead = () => ({ ...status, eligibleForPrinting: false });
    release({ ...status, eligibleForPrinting: true });
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(projectionReads - initialReads, 2, "one trailing read uses the latest state");
    assert.equal(snapshots().length, 2, "the superseded read never publishes");
    assert.equal(snapshots().at(-1).payload.status.eligibleForPrinting, false);
  } finally {
    release(status);
    pendingRead = undefined;
    close?.();
  }
});
