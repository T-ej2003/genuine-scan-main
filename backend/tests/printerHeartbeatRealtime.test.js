const assert = require("node:assert/strict");
const { after, mock: testMock, test } = require("node:test");
const path = require("node:path");
const { generateKeyPairSync } = require("node:crypto");
const { once } = require("node:events");
const http = require("node:http");
const express = require("express");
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
let connectionListener;
let subscriptions = 0;
let unsubscriptions = 0;
let pendingRead;
let projectionReads = 0;
mock("services/manufacturerScopeService", {});
mock("services/printerConnectionService", {
  emitConnectionEvent: (event) => { order.push("event"); assert.equal(event.userId, "maker-fixture"); assert.deepEqual(event.status, status); },
  onPrinterConnectionEvent: (listener) => {
    subscriptions++;
    connectionListener = listener;
    return () => { unsubscriptions++; connectionListener = undefined; };
  },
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

const deferred = () => {
  let resolve;
  let reject;
  const promise = new Promise((accept, fail) => { resolve = accept; reject = fail; });
  return { promise, resolve, reject };
};
const settle = () => new Promise(resolve => setImmediate(resolve));
const changed = (userId = "maker-fixture") => connectionListener?.({ userId });
const unavailable = { ...status, eligibleForPrinting: false };
const eligible = { ...status, eligibleForPrinting: true };

const clock = testMock.timers;
clock.enable({ apis: ["setInterval", "setTimeout"] });
const scheduledIntervals = testMock.method(globalThis, "setInterval");
after(() => {
  scheduledIntervals.mock.restore();
  clock.reset();
});

async function openStream(t) {
  const finished = deferred();
  const closed = deferred();
  const opened = deferred();
  const writes = [];
  const connection = { writes, finished: finished.promise, closed: closed.promise };
  const app = express();
  app.get("/", (req, res, next) => {
    Object.assign(req, { user: { userId: "maker-fixture", role: "MANUFACTURER_ADMIN" },
      databaseSessionCapability: "fixture-capability", requestId: "fixture-request" });
    connection.response = res;
    res.once("close", closed.resolve);
    const write = res.write.bind(res);
    res.write = (chunk, ...args) => { writes.push(chunk); return write(chunk, ...args); };
    void Promise.resolve(printerConnectionEvents(req, res)).then(finished.resolve, next);
  });
  const server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  const client = http.get({ host: "127.0.0.1", port: server.address().port, agent: false }, response => {
    response.on("error", () => {});
    response.resume();
    opened.resolve(response);
  });
  client.on("error", opened.reject);
  t.after(async () => {
    pendingRead = undefined;
    client.destroy();
    await new Promise(resolve => server.close(resolve));
    connectionListener = undefined;
  });
  connection.client = client;
  const response = await opened.promise;
  assert.equal(response.statusCode, 200);
  return connection;
}

const frames = (stream, type) => stream.writes.filter(chunk => chunk.startsWith("data: "))
  .map(chunk => JSON.parse(chunk.slice(6))).filter(envelope => envelope.type === type);

test("initial read disconnect does not write or install stream resources after termination", { timeout: 4000 }, async t => {
  const first = deferred();
  pendingRead = () => first.promise;
  const start = projectionReads;
  const stream = await openStream(t);
  const registered = subscriptions;
  const installed = scheduledIntervals.mock.callCount();
  const removed = unsubscriptions;
  changed();
  assert.equal(projectionReads - start, 1);
  stream.client.destroy();
  await stream.closed;
  first.resolve(eligible);
  await stream.finished;
  assert.equal(subscriptions, registered);
  assert.equal(scheduledIntervals.mock.callCount(), installed);
  assert.equal(unsubscriptions, removed + 1);
  assert.equal(connectionListener, undefined);
  assert.equal(frames(stream, "snapshot").length, 0);
  clock.tick(60_000);
  assert.equal(projectionReads - start, 1);
  assert.equal(stream.writes.length, 0);
});

test("disconnect during refresh removes resources once and never starts the queued read", { timeout: 4000 }, async t => {
  const stream = await openStream(t);
  await stream.finished;
  const removed = unsubscriptions;
  const start = projectionReads;
  const read = deferred();
  pendingRead = () => read.promise;
  const lateNotification = connectionListener;
  changed();
  changed();
  stream.client.destroy();
  await stream.closed;
  stream.client.destroy();
  stream.response.destroy();
  lateNotification({ userId: "maker-fixture" });
  read.resolve(eligible);
  await settle();
  clock.tick(60_000);
  assert.equal(unsubscriptions - removed, 1);
  assert.equal(projectionReads - start, 1);
  assert.equal(frames(stream, "snapshot").length, 1);
  assert.equal(frames(stream, "keepalive").length, 0);
});

test("three changes use two reads and only the fresh trailing result publishes", { timeout: 4000 }, async t => {
  const stream = await openStream(t);
  await stream.finished;
  const start = projectionReads;
  const first = deferred();
  pendingRead = () => first.promise;
  changed();
  changed();
  changed();
  assert.equal(projectionReads - start, 1);
  pendingRead = () => unavailable;
  first.resolve(eligible);
  await settle();
  assert.equal(projectionReads - start, 2);
  assert.equal(frames(stream, "snapshot").length, 2);
  assert.equal(frames(stream, "snapshot").at(-1).payload.status.eligibleForPrinting, false);
});

test("periodic and same-actor events coalesce while a foreign event never queues a read", { timeout: 4000 }, async t => {
  const stream = await openStream(t);
  await stream.finished;
  const start = projectionReads;
  changed("other-fixture");
  assert.equal(projectionReads, start);
  const first = deferred();
  pendingRead = () => first.promise;
  clock.tick(20_000);
  changed();
  const second = deferred();
  pendingRead = () => second.promise;
  first.resolve(eligible);
  await settle();
  assert.equal(projectionReads - start, 2);
  changed("other-fixture");
  second.resolve(unavailable);
  await settle();
  assert.equal(frames(stream, "keepalive").length, 1);
  assert.equal(frames(stream, "snapshot").length, 2);
  assert.equal(frames(stream, "snapshot").at(-1).payload.reason, "changed");
  assert.equal(frames(stream, "snapshot").at(-1).payload.status.eligibleForPrinting, false);
  assert.equal(projectionReads - start, 2);
  clock.tick(10_000);
  assert.equal(stream.response.destroyed, false, "a fresh snapshot renews the stream deadline");
  clock.tick(10_000);
  await settle();
  assert.equal(projectionReads - start, 3);
  assert.equal(frames(stream, "snapshot").at(-1).payload.reason, "periodic");
});

test("sustained mixed triggers discard superseded eligibility and close at the freshness deadline", { timeout: 4000 }, async t => {
  const stream = await openStream(t);
  await stream.finished;
  const start = projectionReads;
  const removed = unsubscriptions;
  let read = deferred();
  pendingRead = () => read.promise;
  changed();
  for (let cycle = 1; cycle <= 5; cycle++) {
    clock.tick(5000);
    changed();
    assert.equal(projectionReads - start, cycle);
    const superseded = read;
    read = deferred();
    superseded.resolve(eligible);
    await settle();
    assert.equal(projectionReads - start, cycle + 1);
    assert.equal(frames(stream, "snapshot").length, 1);
  }
  assert.equal(frames(stream, "keepalive").length, 1);
  clock.tick(4999);
  assert.equal(stream.response.destroyed, false);
  clock.tick(1);
  assert.equal(stream.response.destroyed, true);
  await stream.closed;
  read.resolve(eligible);
  await settle();
  assert.equal(projectionReads - start, 6);
  assert.equal(frames(stream, "snapshot").length, 1);
  assert.equal(unsubscriptions - removed, 1);
});

test("a rejected trailing read closes the stream without publishing the superseded result", { timeout: 4000 }, async t => {
  const stream = await openStream(t);
  await stream.finished;
  const start = projectionReads;
  const first = deferred();
  const second = deferred();
  pendingRead = () => first.promise;
  changed();
  changed();
  pendingRead = () => second.promise;
  first.resolve(eligible);
  await settle();
  assert.equal(projectionReads - start, 2);
  changed();
  second.reject(new Error("fixture status unavailable"));
  await stream.closed;
  assert.equal(projectionReads - start, 2);
  assert.equal(frames(stream, "snapshot").length, 1);
  assert.equal(connectionListener, undefined);
});
