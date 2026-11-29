const assert = require("node:assert/strict");
const { test } = require("node:test");
const { once } = require("node:events");
const { createServer } = require("node:http");
const { createHash, generateKeyPairSync, randomUUID } = require("node:crypto");
const path = require("node:path");
const WebSocket = require("ws");
const dist = path.resolve(__dirname, "../dist");
const mock = (name, exports) => {
  const id = require.resolve(path.join(dist, name));
  require.cache[id] = { id, filename: id, loaded: true, exports };
};
const entered = [], finished = [];
let releaseFirst;
const firstCommit = new Promise((resolve) => { releaseFirst = resolve; });
let releaseRecovery;
const recoveryCommit = new Promise(resolve => { releaseRecovery = resolve; });
let startedRecovery;
const recoveryStarted = new Promise(resolve => { startedRecovery = resolve; });
const recovered = [];
mock("services/printReceiptRecoveryService", {
  issuePrintReceiptChallenge: async () => ({ type: "receipt_recovery_challenge", challengeId: "recovery-challenge" }),
  recoverPrintReceipt: async () => {
    startedRecovery();
    await recoveryCommit;
    return { printJobId: "original-job", printItemId: "original-item", challengeId: "recovery-challenge", committedReceiptDigest: "a".repeat(64) };
  },
});
mock("utils/mtlsFingerprintHeader", { getTrustedMtlsFingerprintHeader: () => null });
mock("services/printerAgentSessionBoundaryService", {
  sessionHelloSchema: { safeParse: (data) => ({ success: true, data }) },
  sessionClientMessageSchema: { safeParse: (data) => ({ success: true, data }) },
  openTrustedPrinterAgentSession: async () => ({ id: "session", registrationId: "registration", connectionId: "connection" }),
  closeTrustedPrinterAgentSession: async () => {},
  closeRecoveredPrintChunk: (...args) => recovered.push(args),
  buildNextPrintChunkForSession: async () => null,
  logPrinterSessionResolverOutcome: () => {},
  handleTrustedSessionProgressMessage: async (_session, message) => {
    entered.push(message.messageSeq);
    if (message.messageSeq === 1) await firstCommit;
    finished.push(message.messageSeq);
  },
});
const { attachPrinterAgentSessionWebSocket } = require(path.join(dist, "services/printerAgentSessionSocket"));
const {
  generationRelease, matchGenerationRelease, recoveryWireBytes, verifyCompletionEnvelope, verifyQuiescenceEnvelope, verifyReceiptDelivery,
} = require(path.join(dist, "services/printRecoveryWire"));
const { signPrinterAgentPayload } = require(path.join(dist, "services/printerAgentSigningService"));

test("recovery envelopes require matching structured device evidence and canonical signed bytes", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const privatePem = privateKey.export({ type: "pkcs8", format: "pem" });
  const publicPem = publicKey.export({ type: "spki", format: "pem" });
  const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
  const hashDocument = (document) => sha(recoveryWireBytes(document));
  const encode = (statement, evidence) => recoveryWireBytes([
    statement, evidence, signPrinterAgentPayload(privatePem, recoveryWireBytes(statement).toString("utf8")),
  ]);
  const device = { serial: "serial", firmware: "V75.20.21Z", driverVersion: "8.6.4.23832" };
  const binding = [randomUUID(), "agent", "fingerprint", randomUUID()];
  const now = "2026-11-29T12:00:00.000Z";
  const hardware = [device.serial, "USB001", device.firmware, device.driverVersion];
  const token = "a".repeat(64);
  const hv = ["zt410.linkos.hv.v1", ...hardware, "spool-1", token, now];
  const receipt = ["mscqr.print.completion-receipt.v1", ...binding,
    randomUUID(), randomUUID(), randomUUID(), randomUUID(), randomUUID(), "b".repeat(64),
    "spool-1", hv[0], hashDocument(hv), now];
  const envelope = encode(receipt, hv);
  const original = receipt.slice(1, 12);
  assert.equal(verifyCompletionEnvelope(envelope, publicPem, device, original, token).receiptEnvelopeDigest, sha(envelope));
  assert.throws(() => verifyCompletionEnvelope(envelope, publicPem, device, original, "c".repeat(64)));
  assert.throws(() => verifyCompletionEnvelope(envelope, publicPem, { ...device, serial: "other" }, original, token));
  assert.throws(() => verifyCompletionEnvelope(Buffer.concat([envelope, Buffer.from("\n")]), publicPem, device, original, token));
  const forged = JSON.parse(envelope);
  forged[0][9] = randomUUID();
  assert.throws(() => verifyCompletionEnvelope(recoveryWireBytes(forged), publicPem, device, original, token));
  assert.throws(() => verifyCompletionEnvelope(encode(forged[0], hv), publicPem, device, original, token));

  const cleared = ["zt410.linkos.stop.v1", ...hardware, now, [["1", "cancelled"]],
    [true, 1, 0, 2], [true, 0, 0, 0], [false, 0, 0, 0]];
  const challengeId = randomUUID();
  const proof = ["mscqr.print.quiescence.v1", ...binding, "7", challengeId, "a".repeat(43),
    "2026-11-29T12:00:30.000Z", now, cleared[0], hashDocument(cleared)];
  const challenge = proof.slice(1, 9);
  const issuedAt = new Date("2026-11-29T11:59:55.000Z");
  const receivedAt = new Date("2026-11-29T12:00:05.000Z");
  const quiescence = encode(proof, cleared);
  assert.deepEqual(verifyQuiescenceEnvelope(quiescence, publicPem, device, challenge, issuedAt, receivedAt).statement, proof);
  assert.throws(() => verifyQuiescenceEnvelope(quiescence, publicPem, device, challenge, issuedAt, new Date(proof[8])));
  const buffered = [...cleared.slice(0, -1), [false, 0, 1, 0]];
  const signedWithBufferedWork = encode([...proof.slice(0, -1), hashDocument(buffered)], buffered);
  assert.throws(() => verifyQuiescenceEnvelope(signedWithBufferedWork, publicPem, device, challenge, issuedAt, receivedAt));
  const delivery = ["mscqr.print.receipt-delivery.v1", ...binding, randomUUID(), challengeId, proof[7], proof[8], sha(envelope)];
  const signedDelivery = signPrinterAgentPayload(privatePem, recoveryWireBytes(delivery).toString("utf8"));
  assert.deepEqual(verifyReceiptDelivery(delivery, signedDelivery, publicPem, delivery, receivedAt), delivery);
  assert.throws(() => verifyReceiptDelivery(delivery, signedDelivery, publicPem, [...delivery.slice(0, 5), randomUUID(), ...delivery.slice(6)], receivedAt));
  const release = ["mscqr.print.generation-release.v1", ...binding, "7", challengeId, hashDocument(cleared), "8"];
  assert.equal(generationRelease.safeParse(release).success, true);
  assert.equal(generationRelease.safeParse([...release.slice(0, -1), "9"]).success, false);
  assert.deepEqual(matchGenerationRelease(release, proof, "7"), release);
  assert.throws(() => matchGenerationRelease(release, proof, "8"));
  assert.throws(() => matchGenerationRelease([...release.slice(0, 6), randomUUID(), ...release.slice(7)], proof, "7"));
});

test("socket serializes receipts until the preceding commit completes", { timeout: 5_000 }, async () => {
  const server = createServer();
  const wss = attachPrinterAgentSessionWebSocket(server);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const ws = new WebSocket(`ws://127.0.0.1:${server.address().port}/api/printer-agent/session`);
  try {
    await once(ws, "open");
    const ready = once(ws, "message");
    ws.send(JSON.stringify({ type: "hello" }));
    assert.equal(JSON.parse(String((await ready)[0])).type, "session_ready");
    const acknowledgements = [];
    const done = new Promise((resolve) => ws.on("message", (raw) => {
      const message = JSON.parse(String(raw));
      if (message.type === "message_ack") acknowledgements.push(message.messageSeq);
      if (acknowledgements.length === 3) resolve();
    }));
    for (const [index, type] of ["chunk_ack", "label_confirmed", "chunk_confirmed"].entries()) {
      ws.send(JSON.stringify({ type, messageSeq: index + 1 }));
    }
    // A loopback round-trip barrier ensures all three frames arrived while commit #1 is held.
    const pong = once(ws, "pong"); ws.ping(); await pong;
    assert.deepEqual(entered, [1]);
    assert.deepEqual(finished, []);
    releaseFirst(); await done;
    assert.deepEqual(entered, [1, 2, 3]);
    assert.deepEqual(finished, [1, 2, 3]);
    assert.deepEqual(acknowledgements, [1, 2, 3]);
  } finally {
    releaseFirst(); ws.terminate();
    for (const socket of wss.clients) socket.terminate();
    await new Promise((resolve) => wss.close(resolve));
    await new Promise((resolve) => server.close(resolve));
  }
});

test("socket acknowledges recovered receipt only after the durable backend commit", { timeout: 5_000 }, async () => {
  const server = createServer();
  const wss = attachPrinterAgentSessionWebSocket(server);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const ws = new WebSocket(`ws://127.0.0.1:${server.address().port}/api/printer-agent/session`);
  try {
    await once(ws, "open");
    const ready = once(ws, "message");
    ws.send(JSON.stringify({ type: "hello" }));
    assert.equal(JSON.parse(String((await ready)[0])).type, "session_ready");
    const challenge = once(ws, "message");
    ws.send(JSON.stringify({ type: "request_receipt_recovery" }));
    assert.equal(JSON.parse(String((await challenge)[0])).type, "receipt_recovery_challenge");
    const messages = [];
    ws.on("message", raw => messages.push(JSON.parse(String(raw))));
    const acknowledgment = once(ws, "message");
    ws.send(JSON.stringify({ type: "recover_print_receipt" }));
    await recoveryStarted;
    const pong = once(ws, "pong"); ws.ping(); await pong;
    assert.deepEqual(messages, []);
    assert.deepEqual(recovered, []);
    releaseRecovery();
    assert.deepEqual(JSON.parse(String((await acknowledgment)[0])), {
      type: "print_receipt_committed", challengeId: "recovery-challenge", committedReceiptDigest: "a".repeat(64),
    });
    assert.deepEqual(recovered, [["session", "original-job", "original-item"]]);
  } finally {
    releaseRecovery(); ws.terminate();
    for (const socket of wss.clients) socket.terminate();
    await new Promise((resolve) => wss.close(resolve));
    await new Promise((resolve) => server.close(resolve));
  }
});
