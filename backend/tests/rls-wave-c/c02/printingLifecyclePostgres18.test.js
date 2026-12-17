const assert = require("node:assert/strict");
const { spawn, spawnSync } = require("node:child_process");
const { generateKeyPairSync, randomUUID } = require("node:crypto");
const { readFileSync, writeFileSync } = require("node:fs");
const path = require("node:path");

const enabled = process.env.MSCQR_PRINTING_POSTGRES18_TEST === "true";
const confirmed = process.env.MSCQR_PRINTING_POSTGRES18_CONFIRM === "MSCQR_RUN_LOCAL_PRINTING_POSTGRES18_TEST";
const ids = {
  orgA: "50000000-0000-4000-8000-000000000101",
  orgB: "50000000-0000-4000-8000-000000000102",
  licenseeA: "50000000-0000-4000-8000-000000000201",
  licenseeB: "50000000-0000-4000-8000-000000000202",
  maker: "50000000-0000-4000-8000-000000000301",
  checker: "50000000-0000-4000-8000-000000000302",
  outsider: "50000000-0000-4000-8000-000000000303",
  makerRefresh: "50000000-0000-4000-8000-000000000401",
  checkerRefresh: "50000000-0000-4000-8000-000000000402",
  outsiderRefresh: "50000000-0000-4000-8000-000000000403",
  batch: "50000000-0000-4000-8000-000000000501",
  raceBatch: "50000000-0000-4000-8000-000000000502",
  qr: "50000000-0000-4000-8000-000000000601",
  raceQr: "50000000-0000-4000-8000-000000000602",
  printer: "50000000-0000-4000-8000-000000000701",
  foreignPrinter: "50000000-0000-4000-8000-000000000702",
  discoveredPrinter: "50000000-0000-4000-8000-000000000703",
  registration: "50000000-0000-4000-8000-000000000801",
  staleRegistration: "50000000-0000-4000-8000-000000000803",
  retirementRegistration: "50000000-0000-4000-8000-000000000804",
  retirementPrinter: "50000000-0000-4000-8000-000000000704",
  retirementSiblingPrinter: "50000000-0000-4000-8000-000000000705",
};
const caps = { maker: "M".repeat(43), checker: "C".repeat(43), outsider: "O".repeat(43) };
const quorumCases = [
  { key: "job", policy: { type: "ONE_PER_PRINT_JOB" }, required: 1, batch: "50000000-0000-4000-8000-000000000511", job: "50000000-0000-4000-8000-000000000551" },
  { key: "roll", policy: { type: "ONE_PER_ROLL" }, required: 1, batch: "50000000-0000-4000-8000-000000000512", job: "50000000-0000-4000-8000-000000000552" },
  { key: "labels", policy: { type: "ONE_PER_N_LABELS", n: 4 }, required: 3, batch: "50000000-0000-4000-8000-000000000513", job: "50000000-0000-4000-8000-000000000553" },
  { key: "percentage", policy: { type: "PERCENTAGE", percentage: 20, min: 3 }, required: 3, batch: "50000000-0000-4000-8000-000000000514", job: "50000000-0000-4000-8000-000000000554" },
].map((entry, caseIndex) => ({
  ...entry,
  qrs: Array.from({ length: entry.required }, (_, index) => ({
    id: `50000000-0000-4000-8000-${String(700 + caseIndex * 10 + index).padStart(12, "0")}`,
    code: `printing-quorum-${entry.key}-${index + 1}`,
    displayCode: `QUORUM-${entry.key.toUpperCase()}-${index + 1}`,
  })),
}));
const hash = (value) => require("node:crypto").createHash("sha256").update(value).digest("hex");
const signingPair = generateKeyPairSync("ed25519");
const signingPrivateKey = signingPair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
const signingPublicKey = signingPair.publicKey.export({ type: "spki", format: "pem" }).toString();
const requestId = (() => {
  let sequence = 0;
  return () => `50000000-0000-4000-8000-${String(++sequence).padStart(12, "0")}`;
})();

const connection = (raw) => {
  const parsed = new URL(String(raw || ""));
  assert(["127.0.0.1", "localhost", "::1"].includes(parsed.hostname));
  assert(!/(staging|prod|amazonaws|rds|shared)/i.test(raw));
  const password = decodeURIComponent(parsed.password || "");
  parsed.password = "";
  return { url: parsed.toString(), password };
};
const psql = (raw, sql, expectFailure = false, verbose = false) => {
  const target = connection(raw);
  const useStdin = sql.startsWith("\\set ") || Buffer.byteLength(sql) > 100_000;
  const result = spawnSync("psql", [target.url, "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1",
    ...(verbose ? ["-v", "VERBOSITY=verbose"] : []), ...(useStdin ? [] : ["-c", sql])], {
    encoding: "utf8",
    ...(useStdin ? { input: sql } : {}),
    env: { ...process.env, PGPASSWORD: target.password },
  });
  const output = `${result.stdout || ""}${result.stderr || ""}`.trim();
  if (expectFailure) {
    assert.notEqual(result.status, 0, `denial probe unexpectedly succeeded: ${sql}`);
    return output;
  }
  if (result.status !== 0) throw new Error(output || "psql failed");
  return String(result.stdout || "").trim().split("\n").filter(Boolean).at(-1) || "";
};
const denied = (url, sql, pattern = /permission denied|PRINTING_BOUNDARY_DENIED|CONNECTOR_SESSION_DENIED|CONNECTOR_SESSION_NOT_ACTIVE|CONNECTOR_SESSION_REPLAY|AUTH_SESSION_CAPABILITY_DENIED|INVALID_STATE_TRANSITION|PRINT_ACK_REQUIRED|SAMPLE_SCAN_REQUIRED/i) =>
  assert.match(psql(url, sql, true), pattern);
const boundaryDenied = (url, sql) =>
  assert.match(psql(url, sql, true, true), /ERROR:\s+42501:\s+PRINTING_BOUNDARY_DENIED/);
const json = (url, sql) => JSON.parse(psql(url, sql));
const psqlAsync = (raw, sql) => new Promise((resolve) => {
  const target = connection(raw);
  const child = spawn("psql", [target.url, "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-c", sql], {
    env: { ...process.env, PGPASSWORD: target.password },
  });
  let output = "";
  child.stdout.on("data", (chunk) => { output += chunk; });
  child.stderr.on("data", (chunk) => { output += chunk; });
  child.on("close", (status) => resolve({ status, output: output.trim() }));
});

async function verifyDrainHeartbeat(admin, app) {
  const { createServer } = require("node:http");
  const { once } = require("node:events");
  const { WebSocket } = require("ws");
  const { attachPrinterAgentSessionWebSocket } = require("../../../dist/services/printerAgentSessionSocket");
  const { buildPrinterAgentSessionPayload, signPrinterAgentPayload } = require("../../../dist/services/printerAgentSigningService");
  const connectorVersion = require("../../../dist/local-print-agent/version").LOCAL_PRINT_AGENT_SOURCE_VERSION;
  const [registrationId, printerId, batchId, jobId, printSessionId, diagnosticId] = Array.from({ length: 6 }, () => randomUUID());
  const agentId = registrationId, deviceFingerprint = randomUUID(), selectedPrinterId = "drain-queue";
  const { signQrPayload, hashToken } = require("../../../dist/services/qrTokenService");
  const iat = Math.floor(Date.now() / 1000), exp = iat + 3600;
  const codes = [1, 2].map(n => {
    const id = randomUUID(), nonce = hash(id);
    const tokenHash = hashToken(signQrPayload({
      qr_id: id, batch_id: batchId, licensee_id: ids.licenseeA, manufacturer_id: ids.maker, iat, exp, nonce, epoch: 1,
    }));
    return `('${id}','synthetic-drain-${id}','DRAIN-${batchId.slice(0, 8)}-${n}','${ids.licenseeA}','${batchId}','${jobId}','ACTIVATED',
      '${nonce}',to_timestamp(${iat}),to_timestamp(${exp}),'${tokenHash}','GOVERNED_PRINT',now())`;
  });
  psql(admin, `
    INSERT INTO public."PrinterRegistration"(id,"userId","orgId","licenseeId","deviceFingerprint","agentId","publicKeyPem","trustStatus","approvedAt","updatedAt")
      VALUES('${registrationId}','${ids.maker}','${ids.orgA}','${ids.licenseeA}','${deviceFingerprint}','${agentId}','${signingPublicKey}','TRUSTED',now(),now());
    INSERT INTO public."Printer"(id,name,"connectionType","commandLanguage","nativePrinterId","agentId","deviceFingerprint","printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive","capabilitySummary","updatedAt")
      VALUES('${printerId}','ZDesigner ZT410-300dpi ZPL','LOCAL_AGENT','ZPL','${selectedPrinterId}','${agentId}','${deviceFingerprint}','${registrationId}','${ids.orgA}','${ids.licenseeA}','${ids.maker}','${ids.maker}',true,'{"languages":["ZPL"],"dpi":300}'::jsonb,now());
    INSERT INTO public."Batch"(id,name,"licenseeId","manufacturerId","startCode","endCode","totalCodes","lifecycleState","sampleScanPolicy","updatedAt")
      VALUES('${batchId}','Synthetic drain','${ids.licenseeA}','${ids.maker}','DRAIN-${batchId.slice(0, 8)}-1','DRAIN-${batchId.slice(0, 8)}-2',2,'CODES_GENERATED','{"mode":"ONE_PER_PRINT_JOB"}',now());
    INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"itemCount","updatedAt")
      VALUES('${jobId}','${batchId}','${ids.maker}','${printerId}','PENDING','LOCAL_AGENT','QUEUED',2,2,now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","updatedAt")
      VALUES('${printSessionId}','${jobId}','${batchId}','${ids.maker}','${registrationId}','${printerId}','ACTIVE',2,now());
    WITH codes AS (
      INSERT INTO public."QRCode"(id,code,"displayCode","licenseeId","batchId","printJobId",status,"tokenNonce","tokenIssuedAt","tokenExpiresAt","tokenHash","issuanceMode","updatedAt")
      VALUES ${codes.join(",")} RETURNING id,code)
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","updatedAt")
      SELECT gen_random_uuid()::text,'${printSessionId}',id,code,'RESERVED','QUEUED',now() FROM codes;
    INSERT INTO public."AuditLog"(id,"userId","orgId","licenseeId",action,"entityType","entityId",details)
      VALUES(gen_random_uuid()::text,'${ids.maker}','${ids.orgA}','${ids.licenseeA}','PRINT_JOB_CREATED','PrintJob','${jobId}',
        jsonb_build_object('batchId','${batchId}','printerId','${printerId}','quantity',2,'printSessionId','${printSessionId}'));`);
  const server = createServer().listen(0, "127.0.0.1");
  const wss = attachPrinterAgentSessionWebSocket(server);
  await once(server, "listening");
  const ws = new WebSocket(`ws://127.0.0.1:${server.address().port}/api/printer-agent/session`);
  const messages = [];
  ws.on("message", raw => messages.push(JSON.parse(raw)));
  const waitForFrame = async predicate => {
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      const frame = messages.find(predicate);
      if (frame) return frame;
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    assert.fail(`Missing socket frame. Received ${JSON.stringify(messages.map(({ type, errorCode, error, messageSeq }) => ({ type, errorCode, error, messageSeq })))}`);
  };
  let sessionId;
  let seq = 0;
  const send = (type, fields = {}) => {
    const msg = { type, nonce: randomUUID(), issuedAt: new Date().toISOString(), ...fields };
    if (type === "hello") Object.assign(msg, { registrationId, agentId, deviceFingerprint, selectedPrinterId, connectorVersion });
    else Object.assign(msg, { sessionId, messageSeq: ++seq });
    msg.signature = signPrinterAgentPayload(signingPrivateKey, buildPrinterAgentSessionPayload({
      ...msg, messageType: type, registrationId, agentId, deviceFingerprint, selectedPrinterId, connectorVersion,
    }));
    ws.send(JSON.stringify(msg));
    return seq;
  };
  const ack = messageSeq => waitForFrame(frame => frame.type === "message_ack" && frame.messageSeq === messageSeq);
  const health = () => ({ healthVersion: 1, selectedPrinterId, observedAt: new Date().toISOString(), discovered: true, queueAvailable: true, online: true });
  const ageHeartbeat = (seconds) => psql(admin, `UPDATE public."PrinterAgentSession"
    SET "lastSignedHeartbeatAt"=now()-interval '${seconds} seconds' WHERE id='${sessionId}'`);
  try {
    await once(ws, "open");
    send("hello", { printerHealth: { capabilities: { supportsPersistentPrintSession: true } } });
    const ready = await waitForFrame(frame => frame.type === "session_ready");
    sessionId = ready.sessionId;
    assert.equal(ready.heartbeatAdmission, 1);
    await ack(send("heartbeat", { workAdmission: "ready", printerHealth: health() }));
    const chunk = await waitForFrame(frame => frame.type === "print_chunk");
    assert.equal(chunk.printJobId, jobId);
    const printItemId = chunk.labels[0].printItemId;
    const progress = { chunkId: chunk.chunkId, printJobId: jobId, printItemId, deviceJobRef: "synthetic-drain-spool" };
    await ack(send("label_spooled", progress));
    psql(admin, `UPDATE public."Printer" SET metadata=jsonb_build_object('pendingLocalAgentTestLabel',
      jsonb_build_object('testJobId','${diagnosticId}','status','PENDING','expiresAt',now()+interval '90 seconds',
        'payloadContent','^XA^FDMSCQR TEST^FS^XZ','payloadHash','${hash("^XA^FDMSCQR TEST^FS^XZ")}'))
      WHERE id='${printerId}'`);
    // Simulate a 40-second drain without altering application clocks or the production threshold.
    for (let step = 0; step < 2; step++) {
      ageHeartbeat(20);
      await ack(send("heartbeat", { workAdmission: "draining", printerHealth: health() }));
    }
    await ack(send("label_confirmed", progress));
    await ack(send("chunk_confirmed", { chunkId: chunk.chunkId, printJobId: jobId }));
    // Even a later, valid ready message cannot reopen a draining socket.
    await ack(send("heartbeat", { workAdmission: "ready", printerHealth: health() }));
    await ack(send("heartbeat", { workAdmission: "busy", printerHealth: health() }));
    assert.equal(psql(admin, `SELECT state FROM public."PrintItem" WHERE id='${printItemId}'`), "PRINT_CONFIRMED");
    assert.equal(psql(admin, `SELECT state FROM public."PrintItem" WHERE "printSessionId"='${printSessionId}' AND id<>'${printItemId}'`), "RESERVED");
    assert.equal(psql(admin, `SELECT metadata->'pendingLocalAgentTestLabel'->>'status' FROM public."Printer" WHERE id='${printerId}'`), "PENDING");
    assert.deepEqual(messages.filter(frame => ["print_chunk", "test_label", "error"].includes(frame.type)).map(frame => frame.type), ["print_chunk"]);
    assert.equal(ws.readyState, WebSocket.OPEN, "accept completion before the connector closes");
    console.log("PASS PostgreSQL signed drain heartbeat, completion beyond 35s, and no successor or diagnostic acquisition");
  } finally {
    if (ws.readyState !== WebSocket.CLOSED) {
      const closed = once(ws, "close");
      ws.close();
      await closed;
    }
    wss.close();
    await new Promise(resolve => server.close(resolve));
    if (sessionId) {
      // Socket close schedules an asynchronous database transition. Leave the
      // successor installed until the real session row reflects that transition.
      const connectionState = () => psql(admin,
        `SELECT "connectionState" FROM public."PrinterAgentSession" WHERE id='${sessionId}'`);
      const deadline = Date.now() + 5000;
      while (connectionState() === "CONNECTED" && Date.now() < deadline) {
        await new Promise(resolve => setTimeout(resolve, 25));
      }
      assert.equal(connectionState(), "DISCONNECTED", "persist socket close before catalogue rollback");
    }
  }
}

async function main() {
  if (!enabled) return console.log("Release Fix 5 PostgreSQL 18 proof skipped");
  assert(confirmed, "Release Fix 5 PostgreSQL 18 proof confirmation is required");
  const admin = process.env.MSCQR_PRINTING_ADMIN_URL;
  const preauth = process.env.MSCQR_PRINTING_PREAUTH_URL;
  const app = process.env.MSCQR_PRINTING_APP_URL;
  const worker = process.env.MSCQR_PRINTING_WORKER_URL;
  for (const url of [admin, preauth, app, worker]) connection(url);
  const redisUrl = new URL(process.env.REDIS_URL || "");
  assert(["127.0.0.1", "localhost", "redis"].includes(redisUrl.hostname), "Printing worker certification requires disposable Redis");
  assert.equal(Number(psql(admin, "select current_setting('server_version_num')::int / 10000")), 18);
  const bindingSource = readFileSync(path.join(__dirname,
    "../../../src/rls-waves/session-c/c02/connectorUpgradeDeviceBinding.sql"), "utf8");
  assert.equal(bindingSource, readFileSync(path.join(__dirname,
    "../../../src/rls-waves/session-c/c02/connectorOfflineUpgradeDeviceBindingIncremental.sql"), "utf8"),
    "the incremental production function must match the PostgreSQL-certified definition");
  assert.equal(psql(admin, `SELECT count(*) FROM pg_proc
    WHERE oid = 'app_rls.printing_upgrade_device_binding(text,text,text)'::regprocedure
      AND prosecdef AND proconfig = ARRAY['search_path=pg_catalog, public']
      AND proowner = 'mscqr_rls_cert_auth_owner'::regrole
      AND has_function_privilege('mscqr_rls_cert_app', oid, 'EXECUTE')
      AND NOT has_function_privilege('mscqr_rls_cert_preauth', oid, 'EXECUTE')`), "1",
  "the canonical package must install the callable binding with its reviewed security contract");
  const retirementArtifact = readFileSync(path.join(__dirname,
    "../../../src/rls-waves/session-c/c02/connectorRetirementIncremental.sql"), "utf8");
  assert.equal(hash(retirementArtifact), "6023f485326635065f6a6cc7a0f5e1eafb28460ea353af5646565a6426470e97",
    "the deployed retirement installer must retain its exact historical bytes");
  const definition = (file, name) => {
    const sql = readFileSync(path.join(__dirname, "../../../src/rls-waves/session-c/c02", file), "utf8");
    const start = sql.indexOf(`CREATE OR REPLACE FUNCTION app_rls.${name}(`);
    const end = sql.indexOf("\n$fn$;", start);
    assert(start >= 0 && end > start, name);
    return sql.slice(start, end + "\n$fn$;".length)
      .replaceAll("{{APP_ROLE}}", "'mscqr_rls_cert_app'")
      .replaceAll("{{WORKER_ROLE}}", "'mscqr_rls_cert_worker'");
  };
  const currentMaintenance = [
    definition("printingUpgradeNoReplayDefinitions.sql", "printing_maintenance_gate"),
    definition("printingUpgradeNoReplayDefinitions.sql", "printing_printer_administration"),
  ].join("\n");
  const retirementBody = retirementArtifact.replace(/^\\set ON_ERROR_STOP on\s*/m, "")
    .replace(/^BEGIN;\s*/, "").replace(/\s*COMMIT;\s*$/, "")
    .replaceAll("mscqr_prd_rls_phase2_auth_owner", "mscqr_rls_cert_auth_owner")
    .replaceAll("mscqr_prd_rls_phase2_owner", "mscqr_rls_cert_owner")
    .replaceAll("mscqr_prd_rls_phase2_app", "mscqr_rls_cert_app")
    .replaceAll("mscqr_prd_rls_phase2_worker", "mscqr_rls_cert_worker");
  psql(admin, `BEGIN;
    SET ROLE "mscqr_rls_cert_owner";
    GRANT CREATE ON SCHEMA app_rls TO "mscqr_rls_cert_auth_owner";
    RESET ROLE;
    SET ROLE "mscqr_rls_cert_auth_owner";
    ${retirementBody}
    ${currentMaintenance}
    RESET ROLE;
    SET ROLE "mscqr_rls_cert_owner";
    REVOKE CREATE ON SCHEMA app_rls FROM "mscqr_rls_cert_auth_owner";
    COMMIT;`);
  assert.equal(psql(admin, `SELECT has_function_privilege('mscqr_rls_cert_app',
    'app_rls.printing_upgrade_protect_unknown(text,text,text,text,text,jsonb)', 'EXECUTE')`), 't');
  assert.equal(psql(admin, `SELECT has_column_privilege('mscqr_rls_cert_auth_owner',
    'public."PrintItemEvent"', 'eventType', 'SELECT')`), 't');
  assert.equal(psql(admin, `SELECT has_table_privilege('mscqr_rls_cert_app',
    'public."PrintItemEvent"', 'SELECT')`), 'f');
  denied(app, `SELECT "printItemId", "eventType" FROM public."PrintItemEvent" LIMIT 1`, /permission denied/);
  assert.equal(psql(admin, `SELECT has_function_privilege('mscqr_rls_cert_app',
    'app_rls.printing_upgrade_handoff(text,text,jsonb)', 'EXECUTE')`), 't');
  const bridgeTransition = require("./maintenanceBridgeTransitionFixture")({ admin, psql, json, denied });
  const idempotencyKeyHash = hash("printing-idempotency-key");
  const idempotencyRequestHash = hash("printing-idempotency-request");
  const abortedKeyHash = hash("printing-idempotency-aborted-key");
  const abortedRequestHash = hash("printing-idempotency-aborted-request");

  psql(admin, `
    DELETE FROM public."SystemCheckpoint" WHERE value->>'scope'=jsonb_build_array('local','${ids.retirementRegistration}')::text;
    DELETE FROM public."ActionIdempotencyKey" WHERE "keyHash" IN ('${idempotencyKeyHash}','${abortedKeyHash}');
    DELETE FROM public."PrintItemEvent" WHERE "actorUserId" IN ('${ids.maker}','${ids.checker}','${ids.outsider}');
    DELETE FROM public."PrintAuditEvent" WHERE "batchId" IN ('${ids.batch}','${ids.raceBatch}');
    DELETE FROM public."PrintItem" WHERE "qrCodeId" IN ('${ids.qr}','${ids.raceQr}');
    DELETE FROM public."PrintSession" WHERE "batchId" IN ('${ids.batch}','${ids.raceBatch}');
    DELETE FROM public."PrintReissueRequest" WHERE "batchId" IN ('${ids.batch}','${ids.raceBatch}');
    DELETE FROM public."PrintJob" WHERE "batchId" IN ('${ids.batch}','${ids.raceBatch}');
    DELETE FROM public."SensitiveActionApproval" WHERE "entityType"='Batch' AND "entityId" IN ('${ids.batch}','${ids.raceBatch}');
    DELETE FROM public."AuditLog" WHERE "entityId"='${ids.batch}' OR "licenseeId"='${ids.licenseeA}';
    DELETE FROM public."SecurityEventOutbox" WHERE "licenseeId"='${ids.licenseeA}';
    DELETE FROM public."PrinterAttestation" WHERE "printerRegistrationId" IN ('${ids.registration}','${ids.staleRegistration}','${ids.retirementRegistration}');
    DELETE FROM public."PrinterAgentSession" WHERE "registrationId" IN ('${ids.registration}','${ids.staleRegistration}','${ids.retirementRegistration}');
    DELETE FROM public."RefreshToken" WHERE id IN ('${ids.makerRefresh}','${ids.checkerRefresh}','${ids.outsiderRefresh}');
    DELETE FROM public."Printer" WHERE id IN ('${ids.printer}','${ids.foreignPrinter}','${ids.discoveredPrinter}','${ids.retirementPrinter}','${ids.retirementSiblingPrinter}');
    DELETE FROM public."PrinterRegistration" WHERE id IN ('${ids.registration}','${ids.staleRegistration}','${ids.retirementRegistration}');
    DELETE FROM public."QRCode" WHERE id IN ('${ids.qr}','${ids.raceQr}');
    DELETE FROM public."Batch" WHERE id IN ('${ids.batch}','${ids.raceBatch}');
    DELETE FROM public."ManufacturerLicenseeLink" WHERE "manufacturerId"='${ids.maker}';
    DELETE FROM public."User" WHERE id IN ('${ids.maker}','${ids.checker}','${ids.outsider}');
    DELETE FROM public."Licensee" WHERE id IN ('${ids.licenseeA}','${ids.licenseeB}');
    DELETE FROM public."Organization" WHERE id IN ('${ids.orgA}','${ids.orgB}');
    INSERT INTO public."Organization"(id,name,"updatedAt") VALUES
      ('${ids.orgA}','Printing Org A',now()),('${ids.orgB}','Printing Org B',now());
    INSERT INTO public."Licensee"(id,"orgId",name,prefix,"updatedAt") VALUES
      ('${ids.licenseeA}','${ids.orgA}','Printing Licensee A','PRA',now()),
      ('${ids.licenseeB}','${ids.orgB}','Printing Licensee B','PRB',now());
    INSERT INTO public."User"(id,email,name,role,"orgId","licenseeId",status,"isActive","updatedAt") VALUES
      ('${ids.maker}','printing-maker@example.invalid','Printing Maker','MANUFACTURER_ADMIN','${ids.orgA}',NULL,'ACTIVE',true,now()),
      ('${ids.checker}','printing-checker@example.invalid','Printing Checker','LICENSEE_ADMIN','${ids.orgA}','${ids.licenseeA}','ACTIVE',true,now()),
      ('${ids.outsider}','printing-outsider@example.invalid','Printing Outsider','LICENSEE_ADMIN','${ids.orgB}','${ids.licenseeB}','ACTIVE',true,now());
    INSERT INTO public."ManufacturerLicenseeLink"("manufacturerId","licenseeId","isPrimary","updatedAt")
      VALUES('${ids.maker}','${ids.licenseeA}',true,now());
    INSERT INTO public."Batch"(id,name,"licenseeId","manufacturerId","startCode","endCode","totalCodes","lifecycleState","sampleScanPolicy","updatedAt")
      VALUES
      ('${ids.batch}','Printing Batch','${ids.licenseeA}','${ids.maker}','LBL-0001','LBL-0001',1,'CODES_GENERATED','{"mode":"ONE_PER_PRINT_JOB"}',now()),
      ('${ids.raceBatch}','Printing Race Batch','${ids.licenseeA}','${ids.maker}','LBL-0002','LBL-0002',1,'CODES_GENERATED','{"mode":"ONE_PER_PRINT_JOB"}',now());
    INSERT INTO public."QRCode"(id,code,"displayCode","licenseeId","batchId",status,"updatedAt")
      VALUES
      ('${ids.qr}','immutable-printing-code','LBL-0001','${ids.licenseeA}','${ids.batch}','ALLOCATED',now()),
      ('${ids.raceQr}','immutable-printing-race-code','LBL-0002','${ids.licenseeA}','${ids.raceBatch}','ALLOCATED',now());
    INSERT INTO public."PrinterRegistration"(id,"userId","orgId","licenseeId","deviceFingerprint","agentId","publicKeyPem","trustStatus","approvedAt","lastSeenAt","updatedAt")
      VALUES
      ('${ids.registration}','${ids.maker}','${ids.orgA}','${ids.licenseeA}','printing-device','printing-agent','${signingPublicKey.replace(/'/g, "''")}','TRUSTED',now(),now(),now()),
      ('${ids.staleRegistration}','${ids.maker}','${ids.orgA}','${ids.licenseeA}','printing-device-stale','printing-agent-stale','-----BEGIN PUBLIC KEY----- fixture','TRUSTED',now(),now(),now());
    INSERT INTO public."Printer"(id,name,"connectionType","commandLanguage","nativePrinterId","agentId","deviceFingerprint","printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","isActive","isDefault","updatedAt")
      VALUES
      ('${ids.printer}','Printing Local Agent','LOCAL_AGENT','ZPL','printing-native','printing-agent-stale','printing-device-stale','${ids.staleRegistration}','${ids.orgA}','${ids.licenseeA}','${ids.maker}','${ids.maker}',true,true,now()),
      ('${ids.discoveredPrinter}','Printing Local Agent','LOCAL_AGENT','ZPL','printing-native','printing-agent','printing-device','${ids.registration}','${ids.orgA}','${ids.licenseeA}','${ids.maker}','${ids.maker}',true,false,now());
    INSERT INTO public."Printer"(id,name,"connectionType","commandLanguage","ipAddress",port,"orgId","licenseeId","assignedUserId","createdByUserId","isActive","isDefault","updatedAt")
      VALUES('${ids.foreignPrinter}','Other Manufacturer Printer','NETWORK_DIRECT','ZPL','127.0.0.2',9100,'${ids.orgA}','${ids.licenseeA}','${ids.outsider}','${ids.outsider}',true,false,now());
    INSERT INTO public."PrinterAttestation"(id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt","signatureValid","trustValid",metadata)
      VALUES('50000000-0000-4000-8000-000000000802','${ids.registration}','${hash("fixture-attestation")}','fixture_attestation_nonce',now(),now()+interval '10 minutes',true,true,
        '{"connected":true,"selectedPrinterId":"printing-native","printers":[{"printerId":"printing-native","printerName":"Printing Local Agent"}]}');
    INSERT INTO public."RefreshToken"(id,"orgId","userId","tokenHash","expiresAt","authenticatedAt","mfaVerifiedAt") VALUES
      ('${ids.makerRefresh}','${ids.orgA}','${ids.maker}','${hash("maker-refresh")}',now()+interval '1 day',now(),now()),
      ('${ids.checkerRefresh}','${ids.orgA}','${ids.checker}','${hash("checker-refresh")}',now()+interval '1 day',now(),now()),
      ('${ids.outsiderRefresh}','${ids.orgB}','${ids.outsider}','${hash("outsider-refresh")}',now()+interval '1 day',now(),now());
  `);
  for (const [name, refresh] of [["maker", ids.makerRefresh], ["checker", ids.checkerRefresh], ["outsider", ids.outsiderRefresh]]) {
    psql(preauth, `SELECT id FROM app_auth.issue_authenticated_session_capability(
      '${refresh}','${hash(`${name}-refresh`)}','${caps[name]}','ADMIN_MFA',(now()+interval '1 hour')::timestamp
    )`);
  }

  for (const table of ["Batch", "QRCode", "PrintJob", "PrintSession", "PrintItem", "PrintItemEvent", "PrintJobChunk", "Printer", "PrinterRegistration", "PrinterAgentSession", "ActionIdempotencyKey"]) {
    denied(app, `SELECT * FROM public."${table}" LIMIT 1`);
  }
  const historyJobId = randomUUID();
  psql(admin, `INSERT INTO public."PrintJob"(id,"batchId","manufacturerId",status,quantity,"updatedAt")
    VALUES('${historyJobId}','${ids.batch}','${ids.maker}','STOPPED',1,now());
    INSERT INTO public."AuditLog"(id,"userId","orgId","licenseeId",action,"entityType","entityId","createdAt")
    VALUES(gen_random_uuid()::text,'${ids.maker}','${ids.orgA}','${ids.licenseeA}',
      'PRINT_JOB_CREATED','PrintJob','${historyJobId}',now() - interval '1 minute')`);
  const batchHistory = (capability, batchId, licenseeId, options = {}) =>
    `SELECT app_rls.manufacturer_batch_history('${capability}','${requestId()}','${batchId}','${licenseeId}','${JSON.stringify(options)}'::jsonb)`;
  const initialHistory = json(app, batchHistory(caps.maker, ids.batch, ids.licenseeA));
  assert.equal(initialHistory.incomplete, true, "missing historical allocation evidence is explicit");
  assert.deepEqual(initialHistory.events.map(event => event.action), ["PRINT_JOB_CREATED"]);
  boundaryDenied(app, batchHistory(caps.checker, ids.batch, ids.licenseeA));
  boundaryDenied(app, batchHistory(caps.outsider, ids.batch, ids.licenseeA));
  boundaryDenied(app, batchHistory(caps.maker, ids.batch, ids.licenseeB));
  psql(admin, `INSERT INTO public."AuditLog"(id,"userId","orgId","licenseeId",action,"entityType","entityId",details,"createdAt")
    VALUES(gen_random_uuid()::text,'${ids.checker}','${ids.orgA}','${ids.licenseeA}','ALLOCATED','Batch','${ids.batch}',
        '{"quantity":1,"privateEvidence":"restricted"}'::jsonb,now()),
      (gen_random_uuid()::text,'${ids.checker}','${ids.orgA}','${ids.licenseeA}','USER_LOGIN','Batch','${ids.batch}',
        '{}'::jsonb,now()),
      (gen_random_uuid()::text,'${ids.checker}','${ids.orgA}','${ids.licenseeA}','ALLOCATED','Batch','${ids.raceBatch}',
        '{"quantity":987,"batchId":"${ids.batch}"}'::jsonb,now());
    INSERT INTO public."TraceEvent"(id,"eventType","licenseeId","batchId","manufacturerId","sourceAction","createdAt")
    VALUES(gen_random_uuid()::text,'ASSIGNED','${ids.licenseeA}','${ids.batch}','${ids.maker}','ALLOCATED',now())`);
  const filledHistory = json(app, batchHistory(caps.maker, ids.batch, ids.licenseeA, { limit: 1 }));
  assert.equal(filledHistory.incomplete, false);
  assert.deepEqual(filledHistory.events.map(event => event.action), ["ALLOCATED", "PRINT_JOB_CREATED"]);
  assert.equal(filledHistory.events[0].actorLabel, "Licensee");
  assert.deepEqual(filledHistory.events[0].details, { quantity: 1 });
  const boundaryEvent = filledHistory.events[0];
  assert.deepEqual(json(app, batchHistory(caps.maker, ids.batch, ids.licenseeA, {
    beforeAt: boundaryEvent.createdAt, beforeId: boundaryEvent.id,
  })).events.map(event => event.action), ["PRINT_JOB_CREATED"]);
  const historyRootId = randomUUID(), historySiblingId = randomUUID();
  psql(admin, `INSERT INTO public."Batch"(id,name,"licenseeId","manufacturerId","startCode","endCode","totalCodes","updatedAt")
    VALUES('${historyRootId}','History source','${ids.licenseeA}','${ids.maker}','LBL-0001','LBL-0002',2,now());
    UPDATE public."Batch" SET "rootBatchId"='${historyRootId}' WHERE id='${ids.batch}'`);
  assert.equal(json(app, batchHistory(caps.maker, ids.batch, ids.licenseeA)).incomplete, false,
    "allocation evidence on the owned child is sufficient when its source has no allocation event");
  psql(admin, `INSERT INTO public."Batch"(id,name,"licenseeId","manufacturerId","rootBatchId","startCode","endCode","totalCodes","updatedAt")
    VALUES('${historySiblingId}','Second history allocation','${ids.licenseeA}','${ids.maker}','${historyRootId}','LBL-0002','LBL-0002',1,now())`);
  assert.equal(json(app, batchHistory(caps.maker, ids.batch, ids.licenseeA)).incomplete, true,
    "missing evidence on a sibling allocation still makes the history incomplete");
  psql(admin, `UPDATE public."Batch" SET "rootBatchId"=NULL WHERE id='${ids.batch}';
    DELETE FROM public."Batch" WHERE id IN ('${historySiblingId}','${historyRootId}')`);
  psql(admin, `DELETE FROM public."AuditLog" WHERE "entityId" IN ('${historyJobId}','${ids.batch}','${ids.raceBatch}');
    DELETE FROM public."TraceEvent" WHERE "batchId"='${ids.batch}';
    DELETE FROM public."PrintJob" WHERE id='${historyJobId}'`);

  const retirementJob = randomUUID();
  const retirementSession = randomUUID();
  const retirementSuperAdmin = randomUUID();
  const retirementItems = Array.from({ length: 3 }, () => ({ item: randomUUID(), qr: randomUUID(), attempt: randomUUID() }));
  psql(admin, `INSERT INTO public."User"(id,email,name,role,status,"isActive","updatedAt")
    VALUES('${retirementSuperAdmin}','retirement-super@example.invalid','Retirement observer','SUPER_ADMIN','ACTIVE',true,now());
    INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"pipelineState","printMode",quantity,"updatedAt")
    VALUES('${retirementJob}','${ids.batch}','${ids.maker}','${ids.discoveredPrinter}','STOPPED','NEEDS_OPERATOR_ACTION','LOCAL_AGENT',3,now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerId","printerRegistrationId",status,"totalItems","updatedAt")
    VALUES('${retirementSession}','${retirementJob}','${ids.batch}','${ids.maker}','${ids.discoveredPrinter}','${ids.registration}','STOPPED',3,now());
    ${retirementItems.map(({ item, qr, attempt }, index) => `INSERT INTO public."QRCode"(id,code,"displayCode","batchId","licenseeId","printJobId",status,"updatedAt")
      VALUES('${qr}','synthetic-retirement-${qr}','RET-${index}','${ids.batch}','${ids.licenseeA}','${retirementJob}','ACTIVATED',now());
      INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","issuedAt","dispatchedAt","dispatchMetadata","updatedAt")
      VALUES('${item}','${retirementSession}','${qr}','synthetic-retirement-${qr}','ISSUED','NEEDS_OPERATOR_ACTION',now(),now(),
        jsonb_build_object('attemptId','${attempt}','payloadHash','${hash(qr)}','dispatchEvidenceVersion',1),now());`).join("\n")}`);
  const mutateRetirement = (cap, op, item = null) => `SELECT app_rls.printing_retirement('${cap}','${requestId()}','${op}',
    '${retirementJob}',${item ? "'"+item+"'" : "NULL"},'Verify the original label retirement')`;
  assert.equal(json(app, mutateRetirement(caps.maker, "LIST")).filter(row => row.canRequest).length, 3);
  assert.deepEqual(json(app, mutateRetirement(caps.checker, "LIST")), []);
  boundaryDenied(app, mutateRetirement(caps.outsider, "LIST"));
  boundaryDenied(app, mutateRetirement(caps.checker, "REQUEST", retirementItems[0].item));
  const inspected = retirementItems[0];
  const scanHash = hash("synthetic-original-signed-scan");
  psql(admin, `UPDATE public."QRCode" SET "tokenHash"='${scanHash}' WHERE id='${inspected.qr}'`);
  const inspectionId = randomUUID();
  const observe = (cap, item, input = {}) => `SELECT app_rls.printing_retirement('${cap}','${requestId()}','OBSERVE',
    '${retirementJob}','${item}','${JSON.stringify({ observationId: inspectionId, attemptId: inspected.attempt,
      outcome: "PRINTED_READABLE", tokenHash: scanHash, evidence: "Original label inspected on the bench", ...input })}')`;
  boundaryDenied(app, observe(caps.checker, inspected.item));
  boundaryDenied(app, observe(caps.outsider, inspected.item));
  denied(app, observe(caps.maker, inspected.item, { tokenHash: hash("wrong-original-label") }), /PRINT_OBSERVATION_QR_MISMATCH/);
  denied(app, observe(caps.maker, inspected.item, { attemptId: randomUUID() }), /PHYSICAL_OUTCOME_UNCONFIRMED/);
  denied(app, observe(caps.maker, retirementItems[1].item), /PHYSICAL_OUTCOME_UNCONFIRMED/);
  const repeatedInspection = await Promise.all([psqlAsync(app, observe(caps.maker, inspected.item)),
    psqlAsync(app, observe(caps.maker, inspected.item))]);
  assert.deepEqual(repeatedInspection.map(row => row.status), [0, 0]);
  const observations = repeatedInspection.map(row => JSON.parse(row.output));
  assert.equal(observations[0].id, observations[1].id);
  assert.equal(observations.filter(row => row.idempotent).length, 1);
  assert.equal(json(app, mutateRetirement(caps.maker, "LIST")).find(row => row.itemId===inspected.item).observation.outcome, "PRINTED_READABLE");
  denied(app, observe(caps.maker, inspected.item, { evidence: "Different inspection details" }), /INVALID_STATE_TRANSITION/);
  for (const outcome of ["PARTIAL_OR_DAMAGED","NOT_PRINTED","UNKNOWN"]) {
    assert.equal(json(app, observe(caps.maker, inspected.item, { observationId: randomUUID(), outcome, tokenHash: null })).status, "OBSERVED");
  }
  assert.equal(psql(admin, `SELECT q.status||':'||(q."customerVerifiableAt" IS NULL)||':'||(i."printConfirmedAt" IS NULL)
    FROM public."QRCode" q JOIN public."PrintItem" i ON i."qrCodeId"=q.id WHERE i.id='${inspected.item}'`), "ACTIVATED:true:true");
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintAuditEvent" WHERE "printJobId"='${retirementJob}'
    AND "actorId"='${ids.maker}' AND "eventType"='PRINT_OUTCOME_OBSERVED' AND NOT (metadata ? 'tokenHash')`), "4");
  console.log("PASS PostgreSQL scoped print observations, exact QR binding, replay and activation separation");
  const duplicated = await Promise.all(retirementItems.slice(0, 1).flatMap(({ item }) =>
    [psqlAsync(app, mutateRetirement(caps.maker, "REQUEST", item)), psqlAsync(app, mutateRetirement(caps.maker, "REQUEST", item))]));
  assert.deepEqual(duplicated.map(row => row.status), [0, 0]);
  const [firstRequest, duplicateRequest] = duplicated.map(row => JSON.parse(row.output));
  assert.equal(firstRequest.id, duplicateRequest.id);
  assert.equal(duplicated.map(row => JSON.parse(row.output)).filter(row => row.idempotent).length, 1);
  assert.equal(psql(admin, `SELECT status FROM public."QRCode" WHERE id='${retirementItems[0].qr}'`), "ACTIVATED");
  assert.equal(json(app, mutateRetirement(caps.checker, "LIST"))[0].canApprove, true);
  boundaryDenied(app, mutateRetirement(caps.maker, "APPROVE", retirementItems[0].item));
  assert.equal(json(app, mutateRetirement(caps.checker, "APPROVE", retirementItems[0].item)).status, "EXECUTED");
  assert.equal(json(app, mutateRetirement(caps.checker, "APPROVE", retirementItems[0].item)).idempotent, true);
  assert.equal(psql(admin, `SELECT status FROM public."QRCode" WHERE id='${retirementItems[0].qr}'`), "BLOCKED");
  denied(app, observe(caps.maker, inspected.item, { observationId: randomUUID(), outcome: "NOT_PRINTED", tokenHash: null }),
    /PHYSICAL_OUTCOME_UNCONFIRMED/);
  assert.equal(psql(admin, `SELECT "pipelineState" FROM public."PrintJob" WHERE id='${retirementJob}'`), "NEEDS_OPERATOR_ACTION");
  assert.equal(psql(admin, `SELECT count(*) FROM public."Notification" WHERE "userId"='${retirementSuperAdmin}'
    AND type='print_qr_retired' AND data->>'approvalId'='${firstRequest.id}'`), "1");
  json(app, mutateRetirement(caps.maker, "REQUEST", retirementItems[1].item));
  assert.equal(json(app, mutateRetirement(caps.checker, "REJECT", retirementItems[1].item)).status, "REJECTED");
  assert.equal(psql(admin, `SELECT status FROM public."QRCode" WHERE id='${retirementItems[1].qr}'`), "ACTIVATED");
  const competing = retirementItems[2];
  psql(admin, `UPDATE public."PrintItem" SET state='AGENT_ACKED',"agentAckedAt"=now() WHERE id='${competing.item}'`);
  const competingRequest = json(app, mutateRetirement(caps.maker, "REQUEST", competing.item));
  const confirmOriginal = `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','retirement_race_${requestId()}',now()::timestamp,
    '${requestId()}','CONFIRM','${retirementJob}','${competing.item}','${ids.discoveredPrinter}','${hash(competing.qr)}',
    'retirement-race-spool','{"attemptId":"${competing.attempt}"}'::jsonb)`;
  const [confirmedFirst, retiredFirst, observedBeforeDecision] = await Promise.all([
    psqlAsync(app, confirmOriginal),
    psqlAsync(app, mutateRetirement(caps.checker, "APPROVE", competing.item)),
    psqlAsync(app, observe(caps.maker, competing.item, {
      attemptId: competing.attempt, observationId: randomUUID(), outcome: "UNKNOWN", tokenHash: null,
    })),
  ]);
  if (observedBeforeDecision.status === 0) assert.equal(JSON.parse(observedBeforeDecision.output).status, "OBSERVED");
  else assert.match(observedBeforeDecision.output, /PHYSICAL_OUTCOME_UNCONFIRMED/);
  assert.equal(Number(confirmedFirst.status === 0) + Number(retiredFirst.status === 0), 1,
    JSON.stringify([confirmedFirst, retiredFirst]));
  if (confirmedFirst.status === 0) assert.match(retiredFirst.output, /PHYSICAL_OUTCOME_UNCONFIRMED/);
  else assert.match(confirmedFirst.output, /PRINT_ACK_REQUIRED/);
  assert.equal(psql(admin, `SELECT q.status||':'||a.status||':'||(pi."printConfirmedAt" IS NOT NULL)
    FROM public."QRCode" q JOIN public."PrintItem" pi ON pi."qrCodeId"=q.id
    JOIN public."SensitiveActionApproval" a ON a."entityId"=pi.id
    WHERE q.id='${competing.qr}' AND a.id='${competingRequest.id}'`),
  confirmedFirst.status === 0 ? "PRINTED:PENDING:true" : "BLOCKED:EXECUTED:false");
  psql(admin, `DELETE FROM public."PrintAuditEvent" WHERE "printJobId"='${retirementJob}';
    DELETE FROM public."AuditLog" WHERE "entityId"='${retirementJob}';
    DELETE FROM public."Notification" WHERE "userId"='${retirementSuperAdmin}';
    DELETE FROM public."SensitiveActionApproval" WHERE "actionKey"='PRINT_QR_RETIREMENT';
    DELETE FROM public."PrintItem" WHERE "printSessionId"='${retirementSession}';
    DELETE FROM public."PrintSession" WHERE id='${retirementSession}';
    DELETE FROM public."QRCode" WHERE "printJobId"='${retirementJob}';
    DELETE FROM public."PrintJob" WHERE id='${retirementJob}';
    DELETE FROM public."User" WHERE id='${retirementSuperAdmin}'`);

  const retainedLookup = () => `SELECT app_rls.printing_connector_registration(
    '${caps.maker}','printing-connector-registration','${requestId()}','LOOKUP',
    '{"deviceFingerprint":"printing-device"}'::jsonb)`;
  assert.equal(json(app, retainedLookup()).id, ids.registration);
  assert.equal(json(app, retainedLookup()).id, ids.registration);
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrinterRegistration"
    WHERE "userId"='${ids.maker}' AND "deviceFingerprint"='printing-device'`), '1');
  denied(app, `SELECT app_rls.printing_connector_registration(
    '${caps.outsider}','printing-connector-registration','${requestId()}','LOOKUP',
    '{"deviceFingerprint":"printing-device"}'::jsonb)`, /PRINTING_BOUNDARY_DENIED/);
  assert.equal(psql(admin, `SELECT bool_and(c.relrowsecurity AND c.relforcerowsecurity) FROM pg_class c
    JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public'
      AND c.relname IN ('PrintItemEvent','PrintJobChunk')`), "t");
  denied(app, `UPDATE public."PrinterRegistration" SET "trustStatus"='REVOKED' WHERE id='${ids.registration}'`);
  // Each psql call is a distinct backend process. The database, not a process map,
  // serializes replacement and signed-message sequence advancement.
  const sessionA = "50000000-0000-4000-8000-000000000901";
  const sessionB = "50000000-0000-4000-8000-000000000902";
  const sessionPayload = (extra = {}) => JSON.stringify({
    printerHealth: { healthVersion: 1, selectedPrinterId: "printing-native", observedAt: new Date().toISOString(),
      discovered: true, queueAvailable: true, online: true },
    printerId: ids.discoveredPrinter, selectedPrinterId: "printing-native",
    agentId: "printing-agent", deviceFingerprint: "printing-device",
    connectorVersion: "2026.11.19.1",
    publicKeyFingerprint: hash(signingPublicKey), ...extra,
  });
  const sessionSql = (operation, id, payload, reg = ids.registration) =>
    `SELECT app_rls.printing_connector_session('${operation}','${id}','${reg}','${sessionPayload(payload)}'::jsonb)`;
  assert.equal(psql(admin, `SELECT data_type FROM information_schema.columns
    WHERE table_schema='public' AND table_name='PrinterAgentSession' AND column_name='lastMessageSeq'`), "integer");
  const open = (id, connectionId) => sessionSql("OPEN", id, { connectionId, helloNonce: `signed_hello_${connectionId}`, expirySeconds: 3600 });
  const advance = (id, messageSeq) => sessionSql("ADVANCE", id, {
    messageSeq, messageType: "heartbeat", signatureVerified: true,
    signedPayloadHash: hash(`${id}:${messageSeq}:payload`),
    signatureHash: hash(`${id}:${messageSeq}:signature`),
    heartbeatNonce: `signed_nonce_${messageSeq}_fixture`,
    heartbeatIssuedAt: new Date().toISOString(),
  });
  denied(worker, open(sessionA, sessionA));
  denied(app, open(sessionA, sessionA).replace(`'${ids.registration}'`, `'${ids.staleRegistration}'`));
  denied(app, sessionSql("OPEN", sessionA, { connectionId: sessionA, expirySeconds: 3600,
    printerId: ids.foreignPrinter }));
  denied(app, sessionSql("OPEN", sessionA, { connectionId: sessionA, expirySeconds: 3600,
    selectedPrinterId: "another-queue" }));
  denied(app, sessionSql("OPEN", sessionA, { connectionId: sessionA, expirySeconds: 3600,
    publicKeyFingerprint: hash("forged-key") }));
  psql(admin, `UPDATE public."Printer" SET "licenseeId"='${ids.licenseeB}' WHERE id='${ids.discoveredPrinter}'`);
  denied(app, open(sessionA, sessionA));
  psql(admin, `UPDATE public."Printer" SET "licenseeId"='${ids.licenseeA}' WHERE id='${ids.discoveredPrinter}'`);
  assert.equal(json(app, open(sessionA, sessionA)).state, "CONNECTED");
  denied(app, sessionSql("OPEN", sessionB, { connectionId: sessionB,
    helloNonce: `signed_hello_${sessionA}`, expirySeconds: 3600 }), /CONNECTOR_SESSION_REPLAY/);
  assert.equal(psql(admin, `SELECT id FROM public."PrinterAgentSession" WHERE "registrationId"='${ids.registration}' AND "connectionState"='CONNECTED'`), sessionA);
  denied(app, sessionSql("CHECK", sessionA, {}), /PRINTER_HEALTH_NOT_READY/);
  denied(app, `UPDATE public."PrinterAgentSession" SET "lastMessageSeq"=100 WHERE id='${sessionA}'`);
  assert.equal(json(app, advance(sessionA, 1)).lastMessageSeq, 1);
  const recoveryBatch = randomUUID(), stoppedRun = randomUUID(), stoppedSession = randomUUID();
  const uncertainQr = randomUUID(), uncertainItem = randomUUID(), originalAttempt = randomUUID();
  const knownPrintedQr = randomUUID(), knownPrintedItem = randomUUID();
  const availableQrs = Array.from({ length: 18 }, () => randomUUID());
  const correlation = hash("original-attempt-correlation");
  const approvedHash = hash("original-immutable-payload");
  psql(admin, `INSERT INTO public."Batch"(id,name,"licenseeId","manufacturerId","startCode","endCode","totalCodes","lifecycleState","updatedAt")
    VALUES('${recoveryBatch}','Same printer recovery','${ids.licenseeA}','${ids.maker}','REC-01','REC-20',20,'PRINT_ACKNOWLEDGED',now());
    INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"pipelineState","printMode",quantity,"updatedAt")
    VALUES('${stoppedRun}','${recoveryBatch}','${ids.maker}','${ids.discoveredPrinter}','PAUSED','NEEDS_OPERATOR_ACTION','LOCAL_AGENT',2,now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerId","printerRegistrationId",status,"totalItems","issuedItems","confirmedItems","updatedAt")
    VALUES('${stoppedSession}','${stoppedRun}','${recoveryBatch}','${ids.maker}','${ids.discoveredPrinter}','${ids.registration}','PAUSED',2,2,1,now());
    INSERT INTO public."QRCode"(id,code,"displayCode","batchId","licenseeId","printJobId",status,"printedAt","updatedAt")
    VALUES('${uncertainQr}','${uncertainQr}','REC-01','${recoveryBatch}','${ids.licenseeA}','${stoppedRun}','ACTIVATED',NULL,now()),
      ('${knownPrintedQr}','${knownPrintedQr}','REC-02','${recoveryBatch}','${ids.licenseeA}','${stoppedRun}','PRINTED',now(),now());
    INSERT INTO public."QRCode"(id,code,"displayCode","batchId","licenseeId",status,"updatedAt")
    VALUES ${availableQrs.map((id,index) => `('${id}','${id}','REC-${String(index+3).padStart(2,"0")}','${recoveryBatch}','${ids.licenseeA}','ALLOCATED',now())`).join(",")};
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","issuedAt","dispatchedAt","dispatchMetadata","updatedAt")
    VALUES('${uncertainItem}','${stoppedSession}','${uncertainQr}','${uncertainQr}','ISSUED','NEEDS_OPERATOR_ACTION',now(),now(),
      jsonb_build_object('dispatchEvidenceVersion',1,'attemptId','${originalAttempt}','intentAt',now(),'completionCorrelation','${correlation}',
        'payloadHash','${approvedHash}','approvedRecoveryPayloadHash','${approvedHash}','sessionId','${sessionA}'),now());
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","printConfirmedAt","updatedAt")
    VALUES('${knownPrintedItem}','${stoppedSession}','${knownPrintedQr}','${knownPrintedQr}','PRINT_CONFIRMED','PRINT_CONFIRMED',now(),now())`);
  const recoveryCall = (operation, params = {}) => {
    const jobId = params.jobId || stoppedRun;
    const fields = { sessionId: sessionA, ...params.details };
    const nonce = 'proof_' + randomUUID().replaceAll("-", "");
    return `SELECT app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device','${nonce}',
      now()::timestamp,'${requestId()}','${operation}','${jobId}',${params.itemId ? "'"+params.itemId+"'" : "NULL"},
      '${ids.discoveredPrinter}',${params.payloadHash ? "'"+params.payloadHash+"'" : "NULL"},${params.deviceRef ? "'"+params.deviceRef+"'" : "NULL"},
      '${JSON.stringify(fields)}'::jsonb)`;
  };
  process.env.DATABASE_URL = app;
  const { issuePrintQuiescenceChallenge, releaseQuiescentPrintGeneration, issuePrintReceiptChallenge, recoverPrintReceipt } =
    require("../../../dist/services/printReceiptRecoveryService");
  const { signWindowsQuiescence } = require("../../../dist/local-print-agent/printRecoveryClient");
  const { signPrinterAgentPayload } = require("../../../dist/services/printerAgentSigningService");
  const { recoveryWireBytes } = require("../../../dist/services/printRecoveryWire");
  const governedDevice = { serial: "simulated-ZT410", port: "USB001", firmware: "fixture-firmware", driverVersion: "fixture-driver" };
  const socketBinding = [ids.registration, "printing-agent", "printing-device", ids.discoveredPrinter];
  const recoverySocket = { id: sessionA, registrationId: ids.registration, agentId: "printing-agent",
    deviceFingerprint: "printing-device", printerId: ids.discoveredPrinter, publicKeyPem: signingPublicKey,
    receiptRecoveryVersion: 1, dispatchEvidenceVersion: 1 };
  const previousRecoveryProfiles = process.env.PRINT_RECOVERY_QUALIFIED_ZEBRA_DEVICES;
  delete process.env.PRINT_RECOVERY_QUALIFIED_ZEBRA_DEVICES;
  assert.equal(await issuePrintReceiptChallenge(recoverySocket), null);
  const { port: _port, ...deviceProfile } = governedDevice;
  process.env.PRINT_RECOVERY_QUALIFIED_ZEBRA_DEVICES = JSON.stringify([{
    ...deviceProfile, registrationId: ids.registration, printerId: ids.discoveredPrinter,
    receiptQualified: true, quiescenceQualified: true,
  }]);
  const spool = { jobRef: "winspool-id:fixture-queue:12", documentName: "MSCQR Label",
    submittedAt: new Date().toISOString() };
  const spoolAck = { itemId: uncertainItem, payloadHash: approvedHash, details: { attemptId: originalAttempt } };
  assert.equal(json(app, recoveryCall("ACK", spoolAck)).idempotent, false);
  denied(app, recoveryCall("QUIESCENCE_CHALLENGE"), /PHYSICAL_OUTCOME_UNCONFIRMED/);

  const queuedBatch = randomUUID(), queuedQr = randomUUID();
  psql(admin, `UPDATE public."PrintJob" SET status='SENT',"pipelineState"='SENT_TO_PRINTER' WHERE id='${stoppedRun}';
    INSERT INTO public."Batch"(id,name,"licenseeId","manufacturerId","startCode","endCode","totalCodes","lifecycleState","updatedAt")
    VALUES('${queuedBatch}','Queued before prior-job recovery','${ids.licenseeA}','${ids.maker}','QUE-01','QUE-01',1,'CODES_GENERATED',now());
    INSERT INTO public."QRCode"(id,code,"displayCode","batchId","licenseeId",status,"updatedAt")
    VALUES('${queuedQr}','${queuedQr}','QUE-01','${queuedBatch}','${ids.licenseeA}','ALLOCATED',now());`);
  const admitForRecovery = (batchId, qrCodeId) => `SELECT app_rls.printing_create_job(
    '${caps.maker}','printing-create-job','${requestId()}','${batchId}','${ids.discoveredPrinter}',1,
    NULL,NULL,'LOCAL_AGENT','ZPL',NULL,jsonb_build_array(jsonb_build_object('qrCodeId','${qrCodeId}',
      'tokenNonce','${hash(qrCodeId)}','tokenHash','${hash("fence:"+qrCodeId)}',
      'tokenIssuedAt',clock_timestamp()-interval '2 seconds','tokenExpiresAt',clock_timestamp()+interval '1 hour')))`;
  const queued = json(app, admitForRecovery(queuedBatch, queuedQr));
  const printerStatus = () => json(app, `SELECT app_rls.printing_readiness('${caps.maker}','printing-readiness','${requestId()}',
    'PRINTER_STATUS','${ids.maker}','{}'::jsonb)`);
  assert.equal(printerStatus().priorJobRecoveryRequired, false);
  denied(app, `SELECT app_rls.printing_prior_job_recovery_required('${ids.discoveredPrinter}',NULL,NULL)`, /permission denied/i);
  const stopWithPrinterLock = psqlAsync(app, `BEGIN; SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}',
    '${stoppedRun}','STOP','Stop uncertain device execution'); SELECT pg_sleep(1.5) /* prior_fence_lock */; COMMIT;`);
  let stopLockHeld = false;
  for (let attempt = 0; attempt < 50 && !stopLockHeld; attempt += 1) {
    stopLockHeld = Number(psql(admin, `SELECT count(*) FROM pg_stat_activity
      WHERE wait_event='PgSleep' AND query LIKE '%prior_fence_lock%'`)) > 0;
    if (!stopLockHeld) await new Promise(resolve => setTimeout(resolve, 25));
  }
  assert.equal(stopLockHeld, true);
  const blockedAdmission = await psqlAsync(app, admitForRecovery(ids.raceBatch, ids.raceQr));
  assert.notEqual(blockedAdmission.status, 0);
  assert.match(blockedAdmission.output, /RECOVERY_REQUIRED_BEFORE_NEW_PRINT/);
  assert.equal((await stopWithPrinterLock).status, 0);
  assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${stoppedRun}'`), "STOPPED");
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintJob" WHERE "batchId"='${ids.raceBatch}'`), "0");
  assert.equal(psql(admin, `SELECT status||':'||coalesce("printJobId",'none') FROM public."QRCode" WHERE id='${ids.raceQr}'`), "ALLOCATED:none");
  assert.equal(printerStatus().priorJobRecoveryRequired, true);
  assert.equal(printerStatus().eligibleForPrinting, false);
  const queuedView = (cap = caps.maker) => `SELECT app_rls.printing_run_projection('${cap}','printing-readiness',
    '${requestId()}','JOB','${queued.job.id}','{}'::jsonb)`;
  assert.equal(json(app, queuedView()).job.priorJobRecoveryRequired, true);
  denied(app, queuedView(caps.outsider), /PRINTING_BOUNDARY_DENIED/);
  const priorFenceClaim = json(app, recoveryCall("CLAIM", { details: { executionGeneration: "0" } }));
  assert.equal(priorFenceClaim.available, false);
  assert.equal(priorFenceClaim.reconciliationRequired, true);
  assert.equal(psql(admin, `SELECT state FROM public."PrintItem" WHERE "qrCodeId"='${queuedQr}'`), "RESERVED");
  // An in-flight spool lookup can finish after Stop freezes the original item.
  const { jobRef: deviceRef, ...spoolIdentity } = spool;
  assert.equal(json(app, recoveryCall("ACK", { ...spoolAck, deviceRef,
    details: { ...spoolAck.details, spoolIdentity } })).idempotent, false);
  assert.equal(json(app, recoveryCall("ACK", { ...spoolAck, deviceRef: "winspool-id:fixture-queue:13",
    details: { ...spoolAck.details, spoolIdentity } })).idempotent, true);
  const selection = json(app, `SELECT app_rls.printing_readiness('${caps.maker}','printing-readiness','${requestId()}',
    'PRINTABLE_ITEMS','${recoveryBatch}','{"limit":20}'::jsonb)`);
  assert.deepEqual(selection.printableItems.map(qr => qr.id).sort(), [...availableQrs].sort());
  denied(app, recoveryCall("QUIESCENCE_CHALLENGE"), /PHYSICAL_OUTCOME_UNCONFIRMED/);
  assert.equal(psql(admin, `SELECT state FROM public."PrintItem" WHERE "qrCodeId"='${queuedQr}'`), "RESERVED");
  // Explicitly abandon this synthetic unissued run before exercising signed quiescence.
  json(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}',
    '${queued.job.id}','ABANDON','Close this synthetic run before signed quiescence')`);
  assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${queued.job.id}'`), "CANCELLED");
  assert.equal(psql(admin, `SELECT state FROM public."PrintItem" WHERE "qrCodeId"='${queuedQr}' AND "issuedAt" IS NULL`), "CANCELLED");
  // Preserve the production incident shape: a terminal CANCELLED row still holds issued and ACK evidence.
  const checkpointKey = `connector-execution:${ids.registration}`;
  const exactCoverageRoutine = (packageId) => {
    const sql = readFileSync(path.join(__dirname,
      "../../../../scripts/rls/production-successor", packageId, "forward.sql"), "utf8");
    const start = sql.indexOf("CREATE OR REPLACE FUNCTION app_rls.printing_connector_event(");
    const end = sql.indexOf("\n$function$;", start);
    assert(start >= 0 && end > start);
    return sql.slice(start, end + "\n$function$;".length).replaceAll("mscqr_prd_rls_phase2_app", "mscqr_rls_cert_app");
  };
  const installCoverageRoutine = (packageId) => psql(admin, `BEGIN;
    SET LOCAL ROLE "mscqr_rls_cert_owner";
    GRANT CREATE ON SCHEMA app_rls TO "mscqr_rls_cert_auth_owner";
    RESET ROLE;
    SET LOCAL ROLE "mscqr_rls_cert_auth_owner";
    ${exactCoverageRoutine(packageId)}
    RESET ROLE;
    SET LOCAL ROLE "mscqr_rls_cert_owner";
    REVOKE CREATE ON SCHEMA app_rls FROM "mscqr_rls_cert_auth_owner";
    COMMIT;`);
  const markHistoricalCancelled = (item) => psql(admin, `UPDATE public."PrintItem"
    SET state='CANCELLED',"deviceJobRef"=NULL,"dispatchMetadata"="dispatchMetadata"-'completionCorrelation'-'spoolIdentity'
    WHERE id='${item}'`);
  const originalEvidence = psql(admin, `SELECT "dispatchMetadata"::text FROM public."PrintItem" WHERE id='${uncertainItem}'`);
  markHistoricalCancelled(uncertainItem);
  {
    const binding = { attemptId: requestId(), agentId: "printing-agent", deviceFingerprint: "printing-device",
      manufacturerId: ids.maker, tenantId: ids.orgA, printerId: ids.discoveredPrinter,
      registrationId: ids.registration, version: "2026.11.29.3",
      runtimeSha256: hash("terminal runtime"), tokenHash: hash("terminal hold") };
    const drain = { journalSha256: hash("terminal retained journal"), localWorkIdle: true, socketClosed: true, deviceIdle: true };
    const terminalReconciliation = { jobId: stoppedRun, maintenanceCompleted: true,
      earlierOutputSegregated: true, delayedOutputRiskAccepted: true };
    const hold = (operation, windowsDrain = drain, decision = terminalReconciliation) =>
      `app_rls.printing_printer_administration('${caps.maker}','printing-printer-admin','${requestId()}',
        'MAINTENANCE_HOLD_${operation}','${ids.discoveredPrinter}','${JSON.stringify({
          binding, windowsDrain, ...(operation === "REQUEST" ? {} : {
            terminalReconciliation: decision, observationChallengeId: requestId(),
          }),
        })}'::jsonb)`;
    const tokens = availableQrs.map(qrCodeId => ({qrCodeId, tokenNonce: hash(qrCodeId),
      tokenHash: hash("terminal continuation:"+qrCodeId), tokenIssuedAt: new Date(Date.now()-2000).toISOString(),
      tokenExpiresAt: new Date(Date.now()+3600000).toISOString()}));
    const admit = `app_rls.printing_create_job('${caps.maker}','printing-create-job','${requestId()}','${recoveryBatch}',
      '${ids.discoveredPrinter}',18,NULL,NULL,'LOCAL_AGENT','ZPL',NULL,'${JSON.stringify(tokens)}'::jsonb)`;
    const claim = recoveryCall("CLAIM").replace(/^SELECT /,"");
    const five = fiveContinuationFixture();
    const activeChunk = randomUUID();
    psql(admin, `BEGIN;
      ${five.seed}
      INSERT INTO public."PrintJobChunk"(id,"printJobId","printSessionId","registrationId","printerId","idempotencyKey",
        status,"startSequence","endSequence","itemCount","itemIds","updatedAt")
      VALUES('${activeChunk}','${stoppedRun}','${stoppedSession}','${ids.registration}','${ids.discoveredPrinter}',
        '${activeChunk}','SPOOLED',1,1,1,'["${uncertainItem}"]',now());
      SET LOCAL ROLE "mscqr_rls_cert_owner";
      GRANT CREATE ON SCHEMA app_rls TO "mscqr_rls_cert_auth_owner";
      RESET ROLE;
      SET LOCAL ROLE "mscqr_rls_cert_auth_owner";
      ${definition("printingUpgradeNoReplayDefinitions.sql", "printing_printer_administration")}
      RESET ROLE;
      CREATE TEMP TABLE original_terminal_item AS SELECT * FROM public."PrintItem" WHERE id='${uncertainItem}';
      SET SESSION AUTHORIZATION "mscqr_rls_cert_app";
      DO $pending$ BEGIN
        IF (${hold("REQUEST")})->>'dispatchFenced' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Missing hold'; END IF;
        BEGIN
          PERFORM ${hold("READY")};
          RAISE EXCEPTION 'Accepted known spooled work';
        EXCEPTION WHEN SQLSTATE '55000' THEN
          IF SQLERRM <> 'MAINTENANCE_HOLD_DRAIN_UNVERIFIED' THEN RAISE; END IF;
        END;
      END $pending$;
      RESET SESSION AUTHORIZATION;
      DELETE FROM public."PrintJobChunk" WHERE id='${activeChunk}';
      SET SESSION AUTHORIZATION "mscqr_rls_cert_app";
      DO $terminal$ DECLARE next_job jsonb; next_item jsonb;
      BEGIN
        BEGIN
          PERFORM ${hold("READY",{ ...drain, localWorkIdle: false })};
          RAISE EXCEPTION 'Accepted active helper';
        EXCEPTION WHEN SQLSTATE '55000' THEN
          IF SQLERRM <> 'MAINTENANCE_HOLD_DRAIN_UNVERIFIED' THEN RAISE; END IF;
        END;
        BEGIN
          PERFORM ${hold("READY",drain,{ ...terminalReconciliation, delayedOutputRiskAccepted: false })};
          RAISE EXCEPTION 'Accepted missing decision';
        EXCEPTION WHEN insufficient_privilege THEN
          IF SQLERRM <> 'PRINT_TERMINAL_RECONCILIATION_DENIED' THEN RAISE; END IF;
        END;
        IF (${hold("READY")})->>'ready' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Current drain rejected'; END IF;
        BEGIN
          PERFORM ${recoveryCall("CLAIM").replace(/^SELECT /,"")};
          RAISE EXCEPTION 'Claim passed while observation was held';
        EXCEPTION WHEN SQLSTATE '55000' THEN
          IF SQLERRM <> 'CONNECTOR_MAINTENANCE_FENCED' THEN RAISE; END IF;
        END;
        IF (${hold("RELEASE")})->>'released' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Terminal reconciliation rejected'; END IF;
        IF (${hold("RELEASE")})->>'idempotent' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Duplicate reconciliation'; END IF;
        IF app_rls.printing_run_projection('${caps.maker}','printing-readiness','${requestId()}','JOB_LIST',NULL,
            '{"recovery":true,"jobId":"${stoppedRun}"}'::jsonb)#>>'{0,runSummary,executionSafety}' IS DISTINCT FROM 'TERMINAL_RECONCILED'
        THEN RAISE EXCEPTION 'Recovery projection did not distinguish terminal reconciliation'; END IF;
        next_job:=${admit};
        IF next_job->>'preparedCount' IS DISTINCT FROM '18' THEN RAISE EXCEPTION 'Independent admission failed'; END IF;
        next_item:=${claim};
        IF next_item->>'available' IS DISTINCT FROM 'true'
          OR next_item->>'printJobId' IS DISTINCT FROM next_job#>>'{job,id}'
          OR next_item->>'qrCodeId' IN ('${uncertainQr}','${knownPrintedQr}')
        THEN RAISE EXCEPTION 'Independent claim failed'; END IF;
        IF (${five.admit})->>'preparedCount' IS DISTINCT FROM '5' THEN RAISE EXCEPTION 'Independent 5/10 admission failed'; END IF;
      END $terminal$;
      RESET SESSION AUTHORIZATION;
      DO $terminal$ BEGIN
        IF EXISTS (SELECT * FROM public."PrintItem" WHERE id='${uncertainItem}' EXCEPT SELECT * FROM original_terminal_item)
          OR NOT EXISTS (SELECT 1 FROM public."PrintItem" WHERE id='${uncertainItem}')
          OR NOT EXISTS (SELECT 1 FROM public."QRCode" WHERE id='${uncertainQr}' AND "printJobId"='${stoppedRun}'
            AND status='ACTIVATED' AND "printedAt" IS NULL AND "customerVerifiableAt" IS NULL)
          OR (SELECT count(*) FROM public."PrintAuditEvent" WHERE "printJobId"='${stoppedRun}' AND "eventType"='PRINT_TERMINAL_RECONCILED'
              AND metadata->>'historicalHostDisposition'='UNKNOWN' AND metadata->>'physicalOutcome'='UNKNOWN')<>1
          OR EXISTS (SELECT 1 FROM public."SystemCheckpoint" WHERE key='${checkpointKey}' AND value ? 'clearedJobs')
          OR (SELECT count(*) FROM public."QRCode" WHERE "batchId"='${five.stoppedFiveBatch}' AND "printJobId"='${five.stoppedFiveRun}')<>5
        THEN RAISE EXCEPTION 'Historical evidence or protections changed'; END IF;
      END $terminal$;
      ROLLBACK; `);
    console.log("PASS terminal reconciliation of acknowledged no-reference history, with no positive host evidence, and 18/20 and 5/10 continuation");
  }
  const safeRead = (capability, options) => json(app, `SELECT app_rls.printing_run_projection(
    '${capability}','printing-readiness','${requestId()}','JOB_LIST',NULL,'${JSON.stringify({ recovery: true, ...options })}'::jsonb)`);
  const [protectedRun] = safeRead(caps.maker, { jobId: stoppedRun });
  assert.equal(protectedRun.recoveryProjectionVersion, 1);
  assert.equal(protectedRun.protectedCount, 1);
  assert.equal(protectedRun.missingExecutionReferenceCount, 1);
  assert.equal(protectedRun.reissueReasonCode, "EXECUTION_UNRESOLVED");
  assert.equal(protectedRun.runSummary.allowedActions.includes("requestReissue"), false);
  assert.doesNotMatch(JSON.stringify(protectedRun), new RegExp([uncertainItem, uncertainQr, originalAttempt, approvedHash, '"dispatchMetadata"', '"deviceJobRef"'].join("|")));
  assert.throws(() => safeRead(caps.outsider, { jobId: stoppedRun }), /PRINTING_BOUNDARY_DENIED/);
  assert.deepEqual(safeRead(caps.maker, { printerId: ids.foreignPrinter }), []);
  const legacyRetirement = (cap, action) => `app_rls.printing_retirement('${cap}','${requestId()}','${action}',
    '${stoppedRun}','${uncertainItem}','Historical uncertainty')`;
  // Exercise the guarded decision against real RLS without retiring the shared
  // fixture before its independent clearance and late-evidence checks.
  psql(admin, `BEGIN;
    SAVEPOINT missing_ack;
    UPDATE public."PrintItem" SET "agentAckedAt"=NULL WHERE id='${uncertainItem}';
    SET SESSION AUTHORIZATION "mscqr_rls_cert_app";
    DO $proof$ BEGIN
      PERFORM ${legacyRetirement(caps.maker, "REQUEST")};
      RAISE EXCEPTION 'Legacy retirement accepted without original ACK';
    EXCEPTION WHEN OTHERS THEN
      IF SQLERRM <> 'PHYSICAL_OUTCOME_UNCONFIRMED' THEN RAISE; END IF;
    END $proof$;
    RESET SESSION AUTHORIZATION;
    ROLLBACK TO missing_ack;
    SET SESSION AUTHORIZATION "mscqr_rls_cert_app";
    DO $proof$ BEGIN
      IF (${legacyRetirement(caps.maker, "REQUEST")}->>'status') <> 'PENDING'
      THEN RAISE EXCEPTION 'Legacy retirement request was not recorded'; END IF;
    END $proof$;
    RESET SESSION AUTHORIZATION;
    SAVEPOINT changed_evidence;
    UPDATE public."PrintItem" SET "dispatchMetadata"="dispatchMetadata"||'{"evidenceChanged":true}'::jsonb
      WHERE id='${uncertainItem}';
    SET SESSION AUTHORIZATION "mscqr_rls_cert_app";
    DO $proof$ BEGIN
      PERFORM ${legacyRetirement(caps.checker, "APPROVE")};
      RAISE EXCEPTION 'Legacy retirement accepted modified evidence';
    EXCEPTION WHEN OTHERS THEN
      IF SQLERRM <> 'PHYSICAL_OUTCOME_UNCONFIRMED' THEN RAISE; END IF;
    END $proof$;
    RESET SESSION AUTHORIZATION;
    ROLLBACK TO changed_evidence;
    SET SESSION AUTHORIZATION "mscqr_rls_cert_app";
    DO $proof$ BEGIN
      IF (${legacyRetirement(caps.checker, "APPROVE")}->>'status') <> 'EXECUTED'
      THEN RAISE EXCEPTION 'Legacy retirement approval did not execute'; END IF;
    END $proof$;
    RESET SESSION AUTHORIZATION;
    DO $proof$ BEGIN
      IF (SELECT status FROM public."QRCode" WHERE id='${uncertainQr}') <> 'BLOCKED'
        OR (SELECT "pipelineState" FROM public."PrintJob" WHERE id='${stoppedRun}') <> 'NEEDS_OPERATOR_ACTION'
        OR EXISTS (SELECT 1 FROM public."SystemCheckpoint" WHERE key='${checkpointKey}' AND value ? 'activatedAt')
      THEN RAISE EXCEPTION 'Legacy retirement changed the device fence or failed to protect the identity'; END IF;
    END $proof$;
    ROLLBACK;`);
  console.log("PASS PostgreSQL evidence-bound legacy retirement, independent approval and retained printer fence");

  function fiveContinuationFixture() {
    const stoppedFiveBatch = randomUUID(), stoppedFiveRun = randomUUID(), stoppedFiveSession = randomUUID();
    const isolatedTen = Array.from({ length: 10 }, () => randomUUID());
    const seed = `INSERT INTO public."Batch"(id,name,"licenseeId","manufacturerId","startCode","endCode","totalCodes","lifecycleState","updatedAt")
      VALUES('${stoppedFiveBatch}','Five stopped and five available','${ids.licenseeA}','${ids.maker}','B-01','B-10',10,'CODES_GENERATED',now());
      INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"itemCount","completedAt","updatedAt")
      VALUES('${stoppedFiveRun}','${stoppedFiveBatch}','${ids.maker}','${ids.discoveredPrinter}','STOPPED','LOCAL_AGENT','STOPPED',5,5,now(),now());
      INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","completedAt","updatedAt")
      VALUES('${stoppedFiveSession}','${stoppedFiveRun}','${stoppedFiveBatch}','${ids.maker}','${ids.registration}','${ids.discoveredPrinter}','STOPPED',5,now(),now());
      ${isolatedTen.map((id, index) => `INSERT INTO public."QRCode"(id,code,"displayCode","batchId","licenseeId","printJobId",status,
        "tokenNonce","tokenIssuedAt","tokenExpiresAt","tokenHash","updatedAt")
      VALUES('${id}','${id}','B-${String(index + 1).padStart(2, "0")}','${stoppedFiveBatch}','${ids.licenseeA}',
        ${index < 5 ? "'"+stoppedFiveRun+"'" : "NULL"},'${index < 5 ? "ACTIVATED" : "ALLOCATED"}','${hash(id)}',now(),now()+interval '1 hour','${hash("stop:"+id)}',now());
      ${index < 5 ? `INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","updatedAt")
        VALUES('${randomUUID()}','${stoppedFiveSession}','${id}','${id}','CANCELLED','STOPPED',now());` : ""}`).join("\n")}`;
    const cleanup = `DELETE FROM public."PrintReissueRequest" WHERE "originalPrintJobId"='${stoppedFiveRun}';
      DELETE FROM public."PrintAuditEvent" WHERE "batchId"='${stoppedFiveBatch}';
      DELETE FROM public."PrintItem" WHERE "printSessionId" IN (SELECT id FROM public."PrintSession" WHERE "batchId"='${stoppedFiveBatch}');
      DELETE FROM public."QRCode" WHERE "batchId"='${stoppedFiveBatch}';
      DELETE FROM public."PrintSession" WHERE "batchId"='${stoppedFiveBatch}';
      DELETE FROM public."PrintJob" WHERE "batchId"='${stoppedFiveBatch}';
      DELETE FROM public."Batch" WHERE id='${stoppedFiveBatch}';`;
    const admit = `app_rls.printing_create_job('${caps.maker}','printing-create-job','${requestId()}',
      '${stoppedFiveBatch}','${ids.discoveredPrinter}',5,NULL,NULL,'LOCAL_AGENT','ZPL',NULL,
      '${JSON.stringify(isolatedTen.slice(5).map(qrCodeId => ({ qrCodeId, tokenNonce: hash(qrCodeId), tokenHash: hash("continuation:"+qrCodeId),
        tokenIssuedAt: new Date(Date.now()-2000).toISOString(), tokenExpiresAt: new Date(Date.now()+3_600_000).toISOString() })))}'::jsonb)`;
    return { stoppedFiveBatch, stoppedFiveRun, isolatedTen, seed, cleanup, admit };
  }

  function verifyFiveContinuation() {
    const { stoppedFiveBatch, stoppedFiveRun, isolatedTen, seed, cleanup, admit } = fiveContinuationFixture();
    psql(admin, seed);
    const stoppedFiveRequest = json(app, `SELECT app_rls.printing_reissue_request(
      '${caps.maker}','printing-reissue','${requestId()}','CREATE',NULL,'${stoppedFiveRun}',
      NULL,NULL,NULL,'Proven unissued fixture',NULL)`);
    assert.equal(stoppedFiveRequest.status, "PENDING");
    const independentFive = json(app, `SELECT app_rls.printing_readiness('${caps.maker}','printing-readiness',
      '${requestId()}','PRINTABLE_ITEMS','${stoppedFiveBatch}','{"limit":10}'::jsonb)`).printableItems;
    assert.deepEqual(independentFive.map(row => row.id).sort(), isolatedTen.slice(5).sort());
    const continuation = json(app, `SELECT ${admit}`);
    assert.equal(continuation.preparedCount, 5);
    assert.equal(psql(admin, `SELECT count(*) FROM public."QRCode" WHERE "batchId"='${stoppedFiveBatch}' AND "printJobId"='${stoppedFiveRun}'`), "5");
    assert.equal(psql(admin, `SELECT count(*) FROM public."QRCode" WHERE "batchId"='${stoppedFiveBatch}'`), "10");
    psql(admin, cleanup);
  }

  const { actOnLegacyOperatorWindow, handleLegacyClearanceFrame, registerLegacyOperatorSocket, unregisterLegacyOperatorSocket } = require("../../../dist/services/legacyPrintClearanceService");
  const { legacyClearanceDigest } = require("../../../dist/services/legacyPrintClearanceWire");
  const legacyConnector = { ...recoverySocket, connectorVersion: "fixture-legacy-v1", selectedPrinterId: "printing-native" };
  const source = "e".repeat(40);
  const legacyProfile = ["mscqr.print.legacy-clearance-profile.v1", randomUUID(), ids.registration, ids.discoveredPrinter,
    "printing-native", [governedDevice.serial, "ZT410-300dpi", "USB001", governedDevice.firmware, governedDevice.driverVersion,
      "ZEBRA_LINK_OS_USB_DRIVER"], source, hash("disposable qualification"), new Date(Date.now()-1000).toISOString(),
    new Date(Date.now()+300000).toISOString()];
  const issuanceEvent = randomUUID();
  psql(admin, `UPDATE public."PrintItem" SET "attemptCount"=1, "dispatchMetadata"="dispatchMetadata"||
    jsonb_build_object('journalState','ATTEMPT_RESERVED','registrationId','${ids.registration}') WHERE id='${uncertainItem}';
    INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","nextState",details,"createdAt")
      SELECT '${issuanceEvent}',id,'ISSUED','ISSUED',jsonb_build_object('attemptId','${originalAttempt}'),"issuedAt"
      FROM public."PrintItem" WHERE id='${uncertainItem}';
    UPDATE public."PrinterAgentSession" SET "connectorVersion"='fixture-legacy-v1',"lastSignedHeartbeatAt"=now(),
      metadata=metadata||'{"dispatchEvidenceVersion":1}'::jsonb
    WHERE id='${sessionA}';`);
  const { mkdtempSync, mkdirSync, rmSync } = require("node:fs");
  const nativeFixtureRoot = mkdtempSync(path.join(require("node:os").tmpdir(),"mscqr-legacy-postgres-"));
  const previousBoundedPaths = Object.fromEntries(
    ["PRINT_AGENT_STATE_FILE", "PRINT_AGENT_DISPATCH_JOURNAL_DIR"].map(key => [key, process.env[key]]));
  try {
    const journalRoot = path.join(nativeFixtureRoot,"dispatch-journal");
    mkdirSync(journalRoot);
    const journalName = legacyClearanceDigest(["v3",stoppedRun,uncertainItem,originalAttempt])+".json";
    const reservedAt = psql(admin,`SELECT to_char("issuedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
      FROM public."PrintItem" WHERE id='${uncertainItem}'`);
    const journalBytes = JSON.stringify({journalVersion:3,state:"ATTEMPT_RESERVED",printJobId:stoppedRun,
      printItemId:uncertainItem,attemptId:originalAttempt,printerId:"printing-native",payloadHash:approvedHash,reservedAt});
    writeFileSync(path.join(journalRoot,journalName),journalBytes);
    const boundedMode = process.env.MSCQR_TEST_BOUNDED_PRINT_RECOVERY === "true";
    const boundedDomain = kind => `mscqr.print.bounded-recovery-${kind}.v1`;
    const profile = boundedMode ? [boundedDomain("profile"), legacyProfile] : legacyProfile;
    const environmentKey = boundedMode ? "PRINT_BOUNDED_EXECUTION_RECOVERY_TEST_PROFILES" : "PRINT_LEGACY_CLEARANCE_PROFILES";
    process.env[environmentKey] = JSON.stringify([{ connectorVersion:legacyConnector.connectorVersion,
      profile, preGenerationEvidence:[[uncertainItem,originalAttempt,approvedHash,hash(journalBytes)]] }]);
    const signedLegacy = (type, statement) => ({ type, statement,
      signature: signPrinterAgentPayload(signingPrivateKey, recoveryWireBytes(statement).toString("utf8")) });
    const capLegacy = () => signedLegacy("print_legacy_clearance_capability", [boundedMode ? boundedDomain("capability") : "mscqr.print.legacy-clearance-capability.v1",
      ids.registration, legacyConnector.agentId, legacyConnector.deviceFingerprint, ids.discoveredPrinter, sessionA,
      legacyClearanceDigest(profile),source,require("node:crypto").randomBytes(32).toString("base64url"),new Date().toISOString()]);
    const capFrame = capLegacy();
    assert.equal((await handleLegacyClearanceFrame(legacyConnector,capFrame)).type,"print_legacy_clearance_capability_accepted");
    await assert.rejects(handleLegacyClearanceFrame(legacyConnector,capFrame));
    const requestLegacy = {type:"request_print_legacy_clearance",printJobId:stoppedRun};
    const operatorFrames = [];
    legacyConnector.manufacturerId = ids.maker;
    registerLegacyOperatorSocket({session:legacyConnector, send:frame=>operatorFrames.push(frame), close:()=>undefined});
    const operatorTarget = { manufacturerId:ids.maker, licenseeId:ids.licenseeA, jobId:stoppedRun,
      registrationId:ids.registration, printerId:ids.discoveredPrinter };
    await assert.rejects(handleLegacyClearanceFrame(legacyConnector,requestLegacy), /LEGACY_CLEARANCE_DENIED/);
    await assert.rejects(actOnLegacyOperatorWindow({...operatorTarget, manufacturerId:ids.outsider}), /LEGACY_CLEARANCE_DENIED/);
    const [preparing, duplicatePreparing] = await Promise.all([
      actOnLegacyOperatorWindow(operatorTarget), actOnLegacyOperatorWindow(operatorTarget),
    ]);
    assert.deepEqual(duplicatePreparing,preparing);
    assert.equal(preparing.phase,"PREPARING");
    assert.equal(operatorFrames[0].type,"print_legacy_clearance_operator_prepare");
    assert.deepEqual(await actOnLegacyOperatorWindow(operatorTarget),preparing);
    const relayClient = require("node:util").promisify(require("node:child_process").execFile);
    const relayModule = require.resolve("../../../dist/services/legacyPrintClearanceService");
    const redisModule = require.resolve("../../../dist/services/redisService");
    const remotePrepare = await relayClient(process.execPath, ["-e", `
      const { actOnLegacyOperatorWindow } = require(process.argv[1]);
      const { closeRedisConnections } = require(process.argv[2]);
      actOnLegacyOperatorWindow(JSON.parse(process.argv[3]))
        .then(status => console.log(JSON.stringify(status)))
        .catch(error => { console.error(error.message); process.exitCode = 1; })
        .finally(closeRedisConnections);
    `, relayModule, redisModule, JSON.stringify(operatorTarget)], { timeout: 7500 });
    assert.deepEqual(JSON.parse(remotePrepare.stdout.trim().split("\n").at(-1)), preparing,
      "a different backend process must route to the current connector owner");
    await assert.rejects(actOnLegacyOperatorWindow(operatorTarget,preparing.requestId));
    await assert.rejects(handleLegacyClearanceFrame(legacyConnector,requestLegacy));
    const connectorFrames = [];
    let nativeObservations = 0;
    let connectorBounded;
    let activeBoundedChallenge;
    let writeSyntheticHostDisposition;
    let readyObservations = 0;
    if (boundedMode) {
      const { createBoundedClearanceSocket } = require("../../../dist/local-print-agent/boundedClearanceSocket");
      const { readBoundedHostDispositions } = require("../../../dist/local-print-agent/boundedHostDisposition");
      const { readWindowsExecutionState, windowsBoundedClearanceCheckpoints } =
        require("../../../dist/local-print-agent/executionGenerationFence");
      const retained = path.join(nativeFixtureRoot, "retained");
      mkdirSync(retained);
      process.env.PRINT_AGENT_STATE_FILE = path.join(nativeFixtureRoot, "connector-state.json");
      process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR = journalRoot;
      const collector = generateKeyPairSync("ed25519");
      const collectorPrivateKey = collector.privateKey.export({type:"pkcs8",format:"pem"}).toString();
      const collectorPublicKey = collector.publicKey.export({type:"spki",format:"pem"}).toString();
      const scope = operatorFrames[0].scope;
      const ackedAt = psql(admin,`SELECT to_char("agentAckedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
        FROM public."PrintItem" WHERE id='${uncertainItem}'`);
      const disposition = ["mscqr.local.windows-host-disposition.v1",scope,uncertainItem,originalAttempt,
        approvedHash,"HOST_TRANSFER_COMPLETED",hash("synthetic native host observation:"+originalAttempt),ackedAt];
      writeSyntheticHostDisposition = () => writeFileSync(path.join(retained,journalName),
        JSON.stringify([disposition,signPrinterAgentPayload(collectorPrivateKey,JSON.stringify(disposition))]));
      connectorBounded = createBoundedClearanceSocket({
        scope, profile, admittedSourceSha:source, sessionId:sessionA,
        privateKeyPem:signingPrivateKey, current:()=>true, send:frame=>connectorFrames.push(frame),
        hostDispositions: obligations=>readBoundedHostDispositions(retained,collectorPublicKey,obligations),
        drain:async()=>assert.equal(readWindowsExecutionState().fenced,true),
        observeCleared:async()=>{
          nativeObservations++;
          const pausedAt = new Date().toISOString();
          await new Promise(resolve=>setTimeout(resolve,5));
          return {pausedAt,readyAt:new Date().toISOString()};
        },
        observeReady:async()=>{
          readyObservations++;
          const ledger = windowsBoundedClearanceCheckpoints(legacyClearanceDigest(activeBoundedChallenge));
          assert.ok(ledger.verify().release,"fresh readback must follow durable release persistence");
          assert.equal(ledger.allows(ids.registration,ids.discoveredPrinter,"1"),false);
          return new Date().toISOString();
        },
      });
      connectorBounded.advertise();
      await connectorBounded.handle(await handleLegacyClearanceFrame(legacyConnector,connectorFrames.shift()));
      await connectorBounded.handle(operatorFrames[0]);
    }
    const preparedFrame = connectorBounded ? connectorFrames.shift() :
      {type:"print_legacy_clearance_operator_prepared", requestId:preparing.requestId};
    assert.equal(preparedFrame.requestId,preparing.requestId);
    await handleLegacyClearanceFrame(legacyConnector,preparedFrame);
    const acknowledgements = await Promise.all([
      actOnLegacyOperatorWindow(operatorTarget,preparing.requestId),
      actOnLegacyOperatorWindow(operatorTarget,preparing.requestId),
    ]);
    assert.ok(acknowledgements.every(result => result.phase === "VERIFYING"));
    const executionKey = "connector-execution:" + ids.registration;
    const operatorExpiry = psql(admin, `SELECT value#>>'{operatorWindow,expiresAt}'
      FROM public."SystemCheckpoint" WHERE key='${executionKey}'`);
    psql(admin, `UPDATE public."SystemCheckpoint" SET value=jsonb_set(value,'{operatorWindow,expiresAt}',
      to_jsonb(clock_timestamp()-interval '1 second')) WHERE key='${executionKey}'`);
    await assert.rejects(handleLegacyClearanceFrame(legacyConnector,requestLegacy));
    psql(admin, `UPDATE public."SystemCheckpoint" SET value=jsonb_set(value,'{operatorWindow,expiresAt}',
      to_jsonb('${operatorExpiry}'::text)) WHERE key='${executionKey}'`);
    assert.equal(operatorFrames.filter(frame=>frame.type==="print_legacy_clearance_operator_verify").length,1);
    denied(app, admitForRecovery(ids.raceBatch,ids.raceQr), /RECOVERY_REQUIRED_BEFORE_NEW_PRINT/);
    if (connectorBounded) await connectorBounded.handle(operatorFrames[1]);
    const initialLegacy = await handleLegacyClearanceFrame(legacyConnector,
      connectorBounded ? connectorFrames.shift() : requestLegacy);
    assert.equal(initialLegacy.obligations[3][0][1],originalAttempt);
    assert.equal(initialLegacy.obligations[3][0][4], null);
    assert.equal(initialLegacy.obligations[3][0][8], null);
    if (connectorBounded) {
      // The historical shape has an ACK and journal reservation, but neither a spool reference nor a host disposition.
      await assert.rejects(connectorBounded.handle(initialLegacy), {code:"ENOENT"});
      assert.deepEqual(connectorFrames, []);
      assert.equal(connectorBounded.activatedGeneration(), undefined);
      assert.equal(psql(admin, `SELECT value ? 'legacyRelease' FROM public."SystemCheckpoint"
        WHERE key='${executionKey}'`), "f");
      console.log("PASS PostgreSQL acknowledged missing-reference attempt remains fenced without retained host disposition");
      // Positive continuation checks below use separate, synthetic evidence.
      writeSyntheticHostDisposition();
    }
    denied(app, admitForRecovery(ids.raceBatch,ids.raceQr), /RECOVERY_REQUIRED_BEFORE_NEW_PRINT/);
    assert.equal(json(app, `SELECT ${legacyRetirement(caps.maker,"REQUEST")}`).status, "PENDING");
    // A change to attempt evidence invalidates the challenge without waiting for retirement.
    psql(admin, `UPDATE public."PrintItem" SET "failureReason"='fixture evidence changed' WHERE id='${uncertainItem}'`);
    const legacyProof = ({challenge, obligations}, incomplete = false) => {
      const attempts = obligations[3];
      const rows = attempts.map(([item, attempt, , , , issuedAt]) => [item,attempt,
        legacyClearanceDigest(["v3",stoppedRun,item,attempt])+".json",hash(journalBytes),issuedAt]);
      const challengeHash = legacyClearanceDigest(challenge), obligationHash=legacyClearanceDigest(obligations);
      const coverage = ["mscqr.print.legacy-clearance-journal.v1",obligationHash, incomplete ? [] : rows];
      const stamp = new Date().toISOString();
      const evidence = ["mscqr.print.legacy-clearance-native.v1",challengeHash,obligationHash,legacyClearanceDigest(coverage),
        legacyClearanceDigest(legacyProfile),legacyProfile[5],challenge[4],hash("fixture barrier"),stamp,stamp,
        hash("fixture device isolation"),stamp,stamp,stamp,[],[true,1,0,0],[true,0,0,0],[false,0,0,0]];
      const statement = ["mscqr.print.legacy-clearance-proof.v1",challengeHash,obligationHash,legacyClearanceDigest(coverage),
        legacyClearanceDigest(evidence),stamp];
      return { type:"print_legacy_clearance_proof", envelopeBase64url: recoveryWireBytes([statement,coverage,evidence,
        signPrinterAgentPayload(signingPrivateKey,recoveryWireBytes(statement).toString("utf8"))]).toString("base64url") };
    };
    await assert.rejects(handleLegacyClearanceFrame(legacyConnector,legacyProof(initialLegacy)));
    const currentLegacy = await handleLegacyClearanceFrame(legacyConnector,requestLegacy);
    assert.notEqual(currentLegacy.challenge[1],initialLegacy.challenge[1]);
    await assert.rejects(handleLegacyClearanceFrame(legacyConnector,legacyProof(currentLegacy,true)));
    psql(admin, `UPDATE public."QRCode" SET "printJobId"=NULL WHERE id='${uncertainQr}'`);
    await assert.rejects(handleLegacyClearanceFrame(legacyConnector,legacyProof(currentLegacy)));
    psql(admin, `UPDATE public."QRCode" SET "printJobId"='${stoppedRun}' WHERE id='${uncertainQr}'`);
    const { createLegacyClearanceSocket } = require("../../../dist/local-print-agent/legacyClearanceSocket");
    const { createLegacyClearanceCheckpoints, legacyBarrierBinding } = require("../../../dist/local-print-agent/legacyClearanceCheckpoints");
    const anchor = path.join(nativeFixtureRoot,"anchor");
    const checkpoints = createLegacyClearanceCheckpoints(path.join(nativeFixtureRoot,"records"),
      () => readFileSync(anchor,"utf8"), value => writeFileSync(anchor,legacyBarrierBinding(value),{flag:"wx"}));
    const fenceSha = hash("bounded fixture barrier");
    const boundedObservation = (timestamp, paused) => [timestamp, paused, [0,0,0], 0, legacyClearanceDigest(legacyProfile[5])];
    function boundedProof(delayedWork) {
      const { challenge, obligations } = currentLegacy;
      const challengeHash = legacyClearanceDigest(challenge);
      const obligationHash = legacyClearanceDigest(obligations);
      const rows = obligations[3].map(([item, attempt, , , , issuedAt]) => [item,attempt,hash(journalBytes),issuedAt]);
      const journal = [boundedDomain("journal"),obligationHash,rows];
      const journalHash = legacyClearanceDigest(journal);
      const stamp = new Date().toISOString();
      const ready = new Date(Date.now()+1).toISOString();
      const evidence = [boundedDomain("evidence"),challengeHash,obligationHash,journalHash,legacyClearanceDigest(profile),
        preparing.requestId,challenge[4],fenceSha,stamp,stamp,hash("complete fixture host accounting"),
        delayedWork ? [] : obligations[3].map(row => [row[0],row[1],row[3],"HOST_TRANSFER_COMPLETED",hash("positive fixture host evidence"),row[7]]),
        boundedObservation(stamp,true),boundedObservation(ready,false)];
      const statement = [boundedDomain("proof"),challengeHash,obligationHash,journalHash,legacyClearanceDigest(evidence),ready];
      return { type:"print_legacy_clearance_proof", envelopeBase64url: recoveryWireBytes([statement,journal,evidence,
        signPrinterAgentPayload(signingPrivateKey,recoveryWireBytes(statement).toString("utf8"))]).toString("base64url") };
    }
    const exclusiveSince = new Date().toISOString();
    const connectorLegacy = boundedMode ? undefined : createLegacyClearanceSocket({scope:currentLegacy.obligations[1],profile:legacyProfile,
      sessionId:sessionA,admittedSourceSha:source,privateKeyPem:signingPrivateKey,checkpoints,journalRoot,
      current:()=>true,send:frame=>connectorFrames.push(frame),
      operator:{protect:()=>undefined,acquire:async()=>({
        verify:async()=>({ evidenceSha256:hash("fixture isolation"),exclusiveFrom:exclusiveSince }),close:async()=>undefined })},
      native:async ({verifyJournal})=>{
        await verifyJournal();
        nativeObservations++;
        const stamp = new Date().toISOString();
        return {device:legacyProfile[5],drainedAt:stamp,isolationSha256:hash("fixture isolation"),
          exclusiveFrom:exclusiveSince,startedAt:stamp,observedAt:stamp,spool:[],
          before:[true,0,0,0],paused:[true,0,0,0],resumed:[false,0,0,0]};
      }});
    if (connectorLegacy) {
      connectorLegacy.advertise();
      await connectorLegacy.handle(await handleLegacyClearanceFrame(legacyConnector,connectorFrames.shift()));
      await connectorLegacy.handle(operatorFrames[0]);
      assert.equal(connectorFrames.shift().requestId,preparing.requestId);
      await connectorLegacy.handle(operatorFrames[1]);
      await connectorLegacy.handle(await handleLegacyClearanceFrame(legacyConnector,connectorFrames.shift()));
    } else {
      await assert.rejects(handleLegacyClearanceFrame(legacyConnector,boundedProof(true)));
      await assert.rejects(handleLegacyClearanceFrame(legacyConnector,legacyProof(currentLegacy)));
    }
    if (connectorBounded) {
      activeBoundedChallenge = currentLegacy.challenge;
      await connectorBounded.handle(currentLegacy);
    }
    const connector = connectorBounded ?? connectorLegacy;
    const proofFrame = connectorFrames.shift();
    const releasedLegacy = await handleLegacyClearanceFrame(legacyConnector,proofFrame);
    assert.equal(releasedLegacy.release[4],"1");
    assert.deepEqual(await handleLegacyClearanceFrame(legacyConnector,proofFrame),releasedLegacy);
    assert.deepEqual(await handleLegacyClearanceFrame(legacyConnector,requestLegacy),releasedLegacy);
    await connector.handle(releasedLegacy);
    const signedActivation = connectorFrames.shift();
    assert.equal(connector.activatedGeneration(),undefined);
    assert.equal(json(app,recoveryCall("CLAIM",{details:{executionGeneration:"1"}})).reconciliationRequired,true);
    denied(app, admitForRecovery(ids.raceBatch,ids.raceQr), /RECOVERY_REQUIRED_BEFORE_NEW_PRINT/);
    psql(admin,`UPDATE public."PrinterAgentSession" SET "connectionState"='DISCONNECTED' WHERE id='${sessionA}'`);
    await assert.rejects(handleLegacyClearanceFrame(legacyConnector,signedActivation));
    psql(admin,`UPDATE public."PrinterAgentSession" SET "connectionState"='CONNECTED', "lastSignedHeartbeatAt"=now() WHERE id='${sessionA}'`);
    const activateFrame = () => {
      const statement = [...signedActivation.statement];
      statement[7] = require("node:crypto").randomBytes(32).toString("base64url");
      statement[8] = new Date().toISOString();
      return signedLegacy("activate_print_legacy_clearance",statement);
    };
    const accepted = await handleLegacyClearanceFrame(legacyConnector,signedActivation);
    await connector.handle(accepted);
    assert.equal(connector.activatedGeneration(),"1");
    assert.equal(nativeObservations,1);
    if (boundedMode) {
      assert.equal(readyObservations,1);
      assert.equal(accepted.activation[0],boundedDomain("activated"));
      assert.equal(accepted.activation[3],"1");
      assert.equal(psql(admin,`SELECT value->'boundedRecoveredJobs'->>0 FROM public."SystemCheckpoint" WHERE key='${executionKey}'`),stoppedRun);
    }
    assert.equal(readFileSync(path.join(journalRoot,journalName),"utf8"),journalBytes);
    await assert.rejects(handleLegacyClearanceFrame(legacyConnector,signedActivation));
    assert.equal((await handleLegacyClearanceFrame(legacyConnector,activateFrame())).activation[3],"1");
    unregisterLegacyOperatorSocket(sessionA);
    assert.equal(printerStatus().priorJobRecoveryRequired,false);
    assert.equal(json(app,recoveryCall("CLAIM",{details:{executionGeneration:"0"}})).reconciliationRequired,true);
    await assert.rejects(handleLegacyClearanceFrame({ ...legacyConnector, connectorVersion: "obsolete" },activateFrame()));
    assert.equal(psql(admin,`SELECT count(*) FROM public."PrintAuditEvent" WHERE "printJobId"='${stoppedRun}'
      AND "eventType" IN ('CONNECTOR_${boundedMode ? "BOUNDED" : "LEGACY"}_EXECUTION_RELEASED',
        'CONNECTOR_${boundedMode ? "BOUNDED" : "LEGACY"}_EXECUTION_ACTIVATED')`),"2");
    assert.deepEqual(json(app,`SELECT app_rls.printing_readiness('${caps.maker}','printing-readiness','${requestId()}',
      'PRINTABLE_ITEMS','${recoveryBatch}','{"limit":20}'::jsonb)`).printableItems.map(qr=>qr.id).sort(),[...availableQrs].sort());
    assert.equal(psql(admin,`SELECT status FROM public."QRCode" WHERE id='${uncertainQr}'`),"ACTIVATED");
    const tokens = availableQrs.map(qrCodeId => ({ qrCodeId, tokenNonce: hash(qrCodeId),
      tokenHash: hash("legacy-continuation:"+qrCodeId), tokenIssuedAt: new Date(Date.now()-2000).toISOString(),
      tokenExpiresAt: new Date(Date.now()+3_600_000).toISOString() }));
    const admitted = `app_rls.printing_create_job('${caps.maker}','printing-create-job','${requestId()}','${recoveryBatch}',
      '${ids.discoveredPrinter}',18,NULL,NULL,'LOCAL_AGENT','ZPL',NULL,'${JSON.stringify(tokens)}'::jsonb)`;
    const legacyCall = (operation, job, item, payload, details) =>
      `app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device',
        '${randomUUID().replaceAll("-","")}',now()::timestamp,'${requestId()}','${operation}',
        ${job},${item},'${ids.discoveredPrinter}',${payload},NULL,${details})`;
    const claim = legacyCall("CLAIM",`'${stoppedRun}'`,"NULL","NULL",
      `'${JSON.stringify({sessionId:sessionA,executionGeneration:"1",dispatchEvidenceVersion:1,receiptRecoveryVersion:1})}'::jsonb`);
    const bind = legacyCall("BIND_RECOVERY_PAYLOAD","claimed->>'printJobId'","claimed->>'printItemId'",`'${approvedHash}'`,
      `jsonb_build_object('sessionId','${sessionA}','attemptId',claimed->>'attemptId')`);
    const intent = legacyCall("INTENT","claimed->>'printJobId'","claimed->>'printItemId'",`'${approvedHash}'`,
      `jsonb_build_object('dispatchEvidenceVersion',1,'attemptId',claimed->>'attemptId','journalState','ATTEMPT_RESERVED')`);
    psql(app,`BEGIN;
      DO $continuation$ DECLARE reservation jsonb; claimed jsonb;
      BEGIN
        reservation:=${admitted};
        IF reservation->>'preparedCount' IS DISTINCT FROM '18' THEN RAISE EXCEPTION 'Legacy reservation lost eligible inventory'; END IF;
        claimed:=${claim};
        IF claimed->>'available' IS DISTINCT FROM 'true' OR claimed->>'printJobId' IS DISTINCT FROM reservation#>>'{job,id}'
          OR claimed->>'qrCodeId' IN ('${uncertainQr}','${knownPrintedQr}')
        THEN RAISE EXCEPTION 'Legacy claim did not select independent inventory'; END IF;
        IF (${bind})->>'bound' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Successor payload did not bind'; END IF;
        IF (${intent})->>'authorized' IS DISTINCT FROM 'true' THEN RAISE EXCEPTION 'Successor intent denied'; END IF;
      END $continuation$;
      ROLLBACK;`);
    if (boundedMode) {
      verifyFiveContinuation();
      console.log("PASS PostgreSQL bounded recovery and 5/10 continuation on the activated printer");
    }
    assert.equal(json(app, `SELECT ${legacyRetirement(caps.checker,"APPROVE")}`).status, "EXECUTED");
    assert.equal(json(app, `SELECT ${legacyRetirement(caps.checker,"APPROVE")}`).idempotent, true);
    assert.equal(psql(admin,`SELECT status FROM public."QRCode" WHERE id='${uncertainQr}'`),"BLOCKED");
    console.log(`PASS PostgreSQL ${boundedMode ? "bounded recovery" : "legacy clearance"} and 18/20 continuation before retirement approval`);
  } finally {
    delete process.env.PRINT_LEGACY_CLEARANCE_PROFILES;
    delete process.env.PRINT_BOUNDED_EXECUTION_RECOVERY_TEST_PROFILES;
    for (const [key,value] of Object.entries(previousBoundedPaths)) {
      if (value === undefined) delete process.env[key]; else process.env[key] = value;
    }
    rmSync(nativeFixtureRoot,{recursive:true,force:true});
  }
  psql(admin,`DELETE FROM public."SystemCheckpoint" WHERE key='${checkpointKey}';
    DELETE FROM public."PrintItemEvent" WHERE id='${issuanceEvent}';
    UPDATE public."PrinterAgentSession" SET "connectorVersion"='2026.11.19.1',metadata=metadata-'dispatchEvidenceVersion'
      WHERE id='${sessionA}';
    DELETE FROM public."SensitiveActionApproval" WHERE "entityId"='${uncertainItem}' AND "actionKey"='PRINT_QR_RETIREMENT';
    UPDATE public."QRCode" SET status='ACTIVATED',"blockedAt"=NULL WHERE id='${uncertainQr}';
    UPDATE public."PrintItem" SET "dispatchMetadata"='${JSON.stringify(JSON.parse(originalEvidence))}'::jsonb-'completionCorrelation'-'spoolIdentity',
      "attemptCount"=0,"failureReason"=NULL WHERE id='${uncertainItem}';`);
  installCoverageRoutine("batch-accounting-printing-recovery");
  try {
    const oldChallenge = json(app, recoveryCall("QUIESCENCE_CHALLENGE"));
    assert.deepEqual(oldChallenge.windowsJobs, [], "deployed predicate omits the CANCELLED obligation");
    const oldRelease = json(app, recoveryCall("QUIESCENCE_COMMIT", { details: {
      generation: "0", challengeId: oldChallenge.challengeId, nonce: oldChallenge.nonce,
      windowsJobs: [], evidenceDigest: hash("synthetic incomplete work-set proof"),
    } }));
    assert.ok(oldRelease.release, "deployed routine can release an incomplete work set");
  } finally {
    installCoverageRoutine("printing-recovery-centre");
  }
  denied(app, recoveryCall("QUIESCENCE_CHALLENGE"), /PHYSICAL_OUTCOME_UNCONFIRMED/);
  assert.equal(json(app, recoveryCall("CLAIM", { details: { executionGeneration: "1" } })).reconciliationRequired, true);
  assert.equal(psql(admin, `SELECT value ? 'activatedAt' FROM public."SystemCheckpoint" WHERE key='${checkpointKey}'`), "f");
  assert.equal(printerStatus().priorJobRecoveryRequired, true);
  psql(admin, `DELETE FROM public."SystemCheckpoint" WHERE key='${checkpointKey}';
    DELETE FROM public."PrintAuditEvent" WHERE "printJobId"='${stoppedRun}' AND "eventType"='CONNECTOR_EXECUTION_QUIESCENT';
    UPDATE public."PrintItem" SET "deviceJobRef"='${spool.jobRef}',"dispatchMetadata"='${originalEvidence}'::jsonb
      WHERE id='${uncertainItem}';`);
  const staleChallenge = json(app, recoveryCall("QUIESCENCE_CHALLENGE"));
  assert.deepEqual(staleChallenge.windowsJobs, [spool]);
  const extraItem = randomUUID(), extraQr = randomUUID();
  psql(admin, `INSERT INTO public."QRCode"(id,code,"batchId","licenseeId","printJobId",status,"updatedAt")
    VALUES('${extraQr}','${extraQr}','${recoveryBatch}','${ids.licenseeA}','${stoppedRun}','ACTIVATED',now());
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","updatedAt")
    VALUES('${extraItem}','${stoppedSession}','${extraQr}','${extraQr}','CANCELLED','STOPPED',now());
    UPDATE public."PrintSession" SET "totalItems"=3 WHERE id='${stoppedSession}';`);
  assert.equal(json(app, recoveryCall("QUIESCENCE_CHALLENGE")).challengeId, staleChallenge.challengeId,
    "a proven pre-dispatch cancellation should not add execution work");
  psql(admin, `UPDATE public."PrintItem" SET "agentAckedAt"=now() WHERE id='${extraItem}';`);
  denied(app, recoveryCall("QUIESCENCE_CONTEXT", { details: { challengeId: staleChallenge.challengeId } }), /PHYSICAL_OUTCOME_UNCONFIRMED/);
  denied(app, recoveryCall("QUIESCENCE_COMMIT", { details: {
    generation: "0", challengeId: staleChallenge.challengeId, nonce: staleChallenge.nonce,
    windowsJobs: [spool], evidenceDigest: hash("stale proof"),
  } }), /PHYSICAL_OUTCOME_UNCONFIRMED/);
  psql(admin, `DELETE FROM public."SystemCheckpoint" WHERE key='${checkpointKey}';
    DELETE FROM public."PrintItem" WHERE id='${extraItem}';
    DELETE FROM public."QRCode" WHERE id='${extraQr}';
    UPDATE public."PrintSession" SET "totalItems"=2 WHERE id='${stoppedSession}';
    UPDATE public."PrintItem" SET state='AGENT_ACKED' WHERE id='${uncertainItem}';`);
  const executionChallenge = await issuePrintQuiescenceChallenge(recoverySocket, {
    type: "request_print_quiescence", printJobId: stoppedRun,
  });
  assert.equal(executionChallenge.fencedGeneration, "0");
  assert.deepEqual(executionChallenge.windowsJobs, [spool.jobRef]);
  assert.deepEqual(executionChallenge.windowsSpoolWork, [spool]);
  const signedQuiescence = signWindowsQuiescence({
    binding: [...socketBinding, "0", executionChallenge.challengeId, executionChallenge.nonce, executionChallenge.expiresAt],
    device: governedDevice, observedAt: new Date().toISOString(), windowsJobs: [[spool.jobRef, "cancelled"]],
    beforeClear: [true, 1, 0, 1], pausedAfterClear: [true, 0, 0, 0], afterResume: [false, 0, 0, 0],
    privateKeyPem: signingPrivateKey,
  });
  const proof = { challengeId: executionChallenge.challengeId, nonce: executionChallenge.nonce,
    generation: executionChallenge.fencedGeneration, windowsJobs: [spool], evidenceDigest: signedQuiescence.statement[11] };
  denied(app, recoveryCall("QUIESCENCE_COMMIT", { details: { ...proof, generation: "1" } }), /PHYSICAL_OUTCOME_UNCONFIRMED/);
  denied(app, recoveryCall("QUIESCENCE_CONTEXT", { details: { ...proof, sessionId: sessionB } }), /CONNECTOR_SESSION_NOT_ACTIVE/);
  const release = (await releaseQuiescentPrintGeneration(recoverySocket, {
    type: "print_quiescence_proof", printJobId: stoppedRun, challengeId: proof.challengeId,
    envelopeBase64url: signedQuiescence.envelope.toString("base64url"),
  })).release;
  assert.deepEqual(release, ["mscqr.print.generation-release.v1", ids.registration, "printing-agent", "printing-device",
    ids.discoveredPrinter, "0", executionChallenge.challengeId, proof.evidenceDigest, "1"]);
  assert.deepEqual(json(app, recoveryCall("QUIESCENCE_CHALLENGE")).release, release);
  denied(app, recoveryCall("QUIESCENCE_COMMIT", { details: proof }), /CONNECTOR_SESSION_REPLAY/);
  assert.equal(psql(admin, `SELECT status FROM public."QRCode" WHERE id='${uncertainQr}'`), "ACTIVATED");
  const afterStopTokens = selection.printableItems.map(qr => ({
    qrCodeId: qr.id, tokenNonce: hash(`new-nonce-${qr.id}`), tokenHash: hash(`new-token-${qr.id}`),
    tokenIssuedAt: new Date(Date.now()-2000).toISOString(), tokenExpiresAt: new Date(Date.now()+3_600_000).toISOString(),
  }));
  const createSuccessor = () => `SELECT app_rls.printing_create_job(
    '${caps.maker}','printing-create-job','${requestId()}','${recoveryBatch}','${ids.discoveredPrinter}',18,
    NULL,NULL,'LOCAL_AGENT','ZPL',NULL,'${JSON.stringify(afterStopTokens)}'::jsonb)`;
  const stoppedRunSummary = () => json(app, `SELECT app_rls.printing_run_projection('${caps.maker}','printing-readiness',
    '${requestId()}','JOB','${stoppedRun}','{}'::jsonb)`).job.runSummary;
  assert.equal(stoppedRunSummary().executionSafety, "VERIFICATION_PENDING");
  denied(app, createSuccessor(), /RECOVERY_REQUIRED_BEFORE_NEW_PRINT/);
  assert.equal(json(app, recoveryCall("CLAIM", { details: { executionGeneration: "1" } })).executionActivatedJobId, stoppedRun);
  assert.equal(printerStatus().priorJobRecoveryRequired, false);
  psql(admin, `DELETE FROM public."PrintAuditEvent" WHERE "batchId"='${queuedBatch}';
    DELETE FROM public."AuditLog" WHERE "entityId"='${queued.job.id}';
    DELETE FROM public."PrintItem" WHERE "qrCodeId"='${queuedQr}';
    DELETE FROM public."QRCode" WHERE id='${queuedQr}';
    DELETE FROM public."PrintSession" WHERE "batchId"='${queuedBatch}';
    DELETE FROM public."PrintJob" WHERE "batchId"='${queuedBatch}';
    DELETE FROM public."Batch" WHERE id='${queuedBatch}'`);
  assert.equal(stoppedRunSummary().executionSafety, "VERIFIED");
  assert.equal(stoppedRunSummary().uncertainCount, 1);
  const successor = json(app, createSuccessor());
  assert.equal(successor.preparedCount, 18);
  assert.equal(json(app, recoveryCall("CLAIM", { details: { executionGeneration: "0" } })).available, false);
  const successorClaim = json(app, recoveryCall("CLAIM", { details: { executionGeneration: "1" } }));
  assert.equal(successorClaim.printJobId, successor.job.id);
  assert.ok(availableQrs.includes(successorClaim.qrCodeId));
  verifyFiveContinuation();
  const receiptArgs = { itemId: uncertainItem, payloadHash: approvedHash, deviceRef: `zebra-hv:${correlation}`,
    details: { attemptId: originalAttempt, originalSessionId: stoppedSession, qrIdentity: uncertainQr } };
  assert.equal(json(app, recoveryCall("RECEIPT_CONTEXT", receiptArgs)).expectedTokenHash,
    hash(`MSCQR[${correlation}:AUTHENTICITY CHECK]`));
  const signRecovery = (statement) => signPrinterAgentPayload(signingPrivateKey, recoveryWireBytes(statement).toString("utf8"));
  const buildReceipt = () => {
    const observedAt = new Date().toISOString();
    const evidence = ["zt410.linkos.hv.v1", governedDevice.serial, governedDevice.port, governedDevice.firmware,
      governedDevice.driverVersion, receiptArgs.deviceRef, hash(`MSCQR[${correlation}:AUTHENTICITY CHECK]`), observedAt];
    const original = ["mscqr.print.completion-receipt.v1", ...socketBinding, stoppedRun, stoppedSession,
      uncertainItem, uncertainQr, originalAttempt, approvedHash, receiptArgs.deviceRef, evidence[0],
      hash(recoveryWireBytes(evidence)), observedAt];
    return recoveryWireBytes([original, evidence, signRecovery(original)]);
  };
  const deliverReceipt = async (envelope) => {
    const challenge = await issuePrintReceiptChallenge(recoverySocket);
    const statement = ["mscqr.print.receipt-delivery.v1", ...socketBinding, sessionA, challenge.challengeId,
      challenge.nonce, challenge.expiresAt, hash(envelope)];
    return recoverPrintReceipt(recoverySocket, { type: "recover_print_receipt", statement,
      signature: signRecovery(statement), envelopeBase64url: envelope.toString("base64url") });
  };
  const originalReceipt = buildReceipt();
  assert.equal((await deliverReceipt(originalReceipt)).committedReceiptDigest, hash(originalReceipt));
  assert.equal((await deliverReceipt(originalReceipt)).committedReceiptDigest, hash(originalReceipt));
  await assert.rejects(deliverReceipt(buildReceipt()), { errorCode: "print_receipt_conflict" });
  assert.equal(psql(admin, `SELECT state FROM public."PrintItem" WHERE id='${successorClaim.printItemId}'`), "ISSUED");
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintAuditEvent" WHERE "batchId"='${recoveryBatch}' AND "eventType"='CONNECTOR_RECEIPT_CONFLICT'`), "1");
  if (previousRecoveryProfiles === undefined) delete process.env.PRINT_RECOVERY_QUALIFIED_ZEBRA_DEVICES;
  else process.env.PRINT_RECOVERY_QUALIFIED_ZEBRA_DEVICES = previousRecoveryProfiles;
  psql(admin, `DELETE FROM public."SystemCheckpoint" WHERE key='connector-execution:${ids.registration}';
    DELETE FROM public."AuditLog" WHERE "entityId" IN ('${stoppedRun}','${successor.job.id}');
    DELETE FROM public."PrintAuditEvent" WHERE "batchId"='${recoveryBatch}';
    DELETE FROM public."PrintItem" WHERE "printSessionId" IN (SELECT id FROM public."PrintSession" WHERE "batchId"='${recoveryBatch}');
    DELETE FROM public."QRCode" WHERE "batchId"='${recoveryBatch}';
    DELETE FROM public."PrintSession" WHERE "batchId"='${recoveryBatch}';
    DELETE FROM public."PrintJob" WHERE "batchId"='${recoveryBatch}';
    DELETE FROM public."Batch" WHERE id='${recoveryBatch}'`);
  const deviceBinding = (capability, printerId = ids.discoveredPrinter) => `SELECT app_rls.printing_upgrade_device_binding(
    '${capability}','${requestId()}','${printerId}')`;
  const trustedDevice = json(app, deviceBinding(caps.maker));
  assert.equal(trustedDevice.registrationId, ids.registration);
  assert.equal(trustedDevice.manufacturerId, ids.maker);
  assert.equal(trustedDevice.tenantId, ids.orgA);
  assert.equal(trustedDevice.historicalSession, false);
  assert.equal(trustedDevice.sessionId, sessionA);
  assert.equal(trustedDevice.publicKeyPem, signingPublicKey);
  assert.equal(trustedDevice.sourceVersion, "2026.11.19.1");
  denied(app, deviceBinding(caps.outsider), /PRINTING_BOUNDARY_DENIED|query returned no rows/);
  denied(app, deviceBinding(caps.checker), /PRINTING_BOUNDARY_DENIED/);
  denied(app, 'SELECT "agentId" FROM public."PrinterAgentSession" LIMIT 1', /permission denied/);
  denied(app, advance(sessionA, 1), /CONNECTOR_SESSION_REPLAY/);
  psql(admin, `UPDATE public."PrinterRegistration" SET "licenseeId"='${ids.licenseeB}' WHERE id='${ids.registration}';
    UPDATE public."Printer" SET "licenseeId"='${ids.licenseeB}' WHERE id='${ids.discoveredPrinter}'`);
  denied(app, advance(sessionA, 2), /CONNECTOR_SESSION_DENIED/);
  psql(admin, `UPDATE public."PrinterRegistration" SET "licenseeId"='${ids.licenseeA}' WHERE id='${ids.registration}';
    UPDATE public."Printer" SET "licenseeId"='${ids.licenseeA}' WHERE id='${ids.discoveredPrinter}'`);
  const parallel = await Promise.all([psqlAsync(app, advance(sessionA, 2)), psqlAsync(app, advance(sessionA, 2))]);
  assert.deepEqual(parallel.map(result => result.status === 0).sort(), [false, true]);
  psql(admin, `UPDATE public."PrinterAgentSession" SET "lastSignedHeartbeatAt"=now()-interval '36 seconds' WHERE id='${sessionA}'`);
  denied(app, deviceBinding(caps.maker), /PRINTING_BOUNDARY_DENIED|query returned no rows|NO_DATA_FOUND/);
  denied(app, sessionSql("CHECK", sessionA, {}), /PRINTER_HEALTH_NOT_READY/);
  assert.equal(json(app, advance(sessionA, 3)).lastMessageSeq, 3);
  assert.equal(json(app, sessionSql("CHECK", sessionA, {})).state, "CONNECTED");
  psql(admin, `UPDATE public."PrinterAgentSession" SET "expiresAt"=now()-interval '1 second' WHERE id='${sessionA}'`);
  denied(app, advance(sessionA, 4), /CONNECTOR_SESSION_NOT_ACTIVE/);
  psql(admin, `UPDATE public."PrinterAgentSession" SET "expiresAt"=now()+interval '1 hour' WHERE id='${sessionA}'`);
  psql(admin, `UPDATE public."PrinterAgentSession" SET "revokedAt"=now() WHERE id='${sessionA}'`);
  denied(app, advance(sessionA, 4), /CONNECTOR_SESSION_NOT_ACTIVE/);
  psql(admin, `UPDATE public."PrinterAgentSession" SET "revokedAt"=NULL WHERE id='${sessionA}'`);
  denied(app, sessionSql("ADVANCE", sessionA, { messageSeq: 4, messageType: "heartbeat",
    selectedPrinterId: "another-queue" }), /CONNECTOR_SESSION_DENIED/);
  psql(admin, `UPDATE public."PrinterRegistration" SET "revokedAt"=now() WHERE id='${ids.registration}'`);
  denied(app, advance(sessionA, 4));
  psql(admin, `UPDATE public."PrinterRegistration" SET "revokedAt"=NULL WHERE id='${ids.registration}'`);
  const revoking = psqlAsync(admin, `BEGIN;
    UPDATE public."PrinterRegistration" SET "revokedAt"=now() WHERE id='${ids.registration}';
    SELECT pg_sleep(1.5) /* stage1_registration_revocation_lock */;
    COMMIT;`);
  let revocationLockHeld = false;
  for (let attempt = 0; attempt < 40 && !revocationLockHeld; attempt += 1) {
    revocationLockHeld = Number(psql(admin, `SELECT count(*) FROM pg_stat_activity
      WHERE wait_event='PgSleep' AND query LIKE '%stage1_registration_revocation_lock%'`)) > 0;
    if (!revocationLockHeld) await new Promise(resolve => setTimeout(resolve, 25));
  }
  assert.equal(revocationLockHeld, true, "registration revocation transaction must hold its row lock");
  const [revoked, racedHeartbeat] = await Promise.all([revoking, psqlAsync(app, advance(sessionA, 4))]);
  assert.equal(revoked.status, 0);
  assert.notEqual(racedHeartbeat.status, 0, "heartbeat must not survive committed revocation");
  assert.match(racedHeartbeat.output, /CONNECTOR_SESSION_DENIED/);
  psql(admin, `UPDATE public."PrinterRegistration" SET "revokedAt"=NULL WHERE id='${ids.registration}'`);
  psql(admin, `UPDATE public."PrinterAgentSession" SET "expiresAt"=now()+interval '1 second' WHERE id='${sessionA}'`);
  const holdingRegistration = psqlAsync(admin, `BEGIN;
    UPDATE public."PrinterRegistration" SET "revokedAt"=NULL WHERE id='${ids.registration}';
    SELECT pg_sleep(2) /* stage1_session_expiry_lock */;
    COMMIT;`);
  let expiryLockHeld = false;
  for (let attempt = 0; attempt < 40 && !expiryLockHeld; attempt += 1) {
    expiryLockHeld = Number(psql(admin, `SELECT count(*) FROM pg_stat_activity
      WHERE wait_event='PgSleep' AND query LIKE '%stage1_session_expiry_lock%'`)) > 0;
    if (!expiryLockHeld) await new Promise(resolve => setTimeout(resolve, 25));
  }
  assert.equal(expiryLockHeld, true, "expiry probe must hold the registration row lock");
  const [expiryLockRelease, expiredHeartbeat] = await Promise.all([holdingRegistration, psqlAsync(app, advance(sessionA, 4))]);
  assert.equal(expiryLockRelease.status, 0);
  assert.match(expiredHeartbeat.output, /CONNECTOR_SESSION_NOT_ACTIVE/);
  psql(admin, `UPDATE public."PrinterAgentSession" SET "expiresAt"=now()+interval '1 hour' WHERE id='${sessionA}'`);
  assert.equal(json(app, open(sessionB, sessionB)).state, "CONNECTED");
  denied(app, advance(sessionA, 4), /CONNECTOR_SESSION_NOT_ACTIVE/);
  const socketClaim = (sessionId) => `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','session_claim_${requestId()}',now()::timestamp,
    '${requestId()}','CLAIM','${requestId()}',NULL,'${ids.discoveredPrinter}',NULL,NULL,
    '{"sessionId":"${sessionId}","deliveryMode":"PERSISTENT_SESSION"}'::jsonb)`;
  denied(app, socketClaim(sessionA), /CONNECTOR_SESSION_NOT_ACTIVE/);
  psql(admin, `UPDATE public."Printer" SET "licenseeId"='${ids.licenseeB}' WHERE id='${ids.discoveredPrinter}'`);
  denied(app, socketClaim(sessionB), /CONNECTOR_BOUNDARY_DENIED/);
  psql(admin, `UPDATE public."Printer" SET "licenseeId"='${ids.licenseeA}' WHERE id='${ids.discoveredPrinter}'`);
  denied(app, socketClaim(sessionB), /CONNECTOR_SESSION_NOT_ACTIVE/);
  const socketTestClaim = (sessionId) => `SELECT app_rls.printing_test_label_job(
    NULL,'${requestId()}','CLAIM','${ids.discoveredPrinter}',
    jsonb_build_object('registrationId','${ids.registration}','agentId','printing-agent',
      'deviceFingerprint','printing-device','nonce','test_session_claim_${sessionId.slice(-4)}',
      'issuedAt',now(),'sessionId','${sessionId}'), '{}'::jsonb)`;
  denied(app, socketTestClaim(sessionA), /CONNECTOR_SESSION_NOT_ACTIVE/);
  denied(app, socketTestClaim(sessionB), /CONNECTOR_SESSION_NOT_ACTIVE/);
  assert.equal(json(app, advance(sessionB, 1)).lastMessageSeq, 1);
  assert.equal(json(app, socketClaim(sessionB)).available, false);
  assert.equal(json(app, socketTestClaim(sessionB)).available, false);

  const holdTokenHash = "a".repeat(64);
  const holdBinding = { attemptId: requestId(), agentId: "printing-agent", deviceFingerprint: "printing-device",
    manufacturerId: ids.maker, tenantId: ids.orgA, printerId: ids.discoveredPrinter, registrationId: ids.registration,
    version: "2026.11.29.3", runtimeSha256: "b".repeat(64), tokenHash: holdTokenHash };
  const windowsDrain = { journalSha256: "c".repeat(64), localWorkIdle: true, socketClosed: true, deviceIdle: true };
  const hold = (operation, binding = holdBinding, capability = caps.maker, drain = windowsDrain) =>
    `SELECT app_rls.printing_printer_administration('${capability}','printing-printer-admin','${requestId()}',
      'MAINTENANCE_HOLD_${operation}','${ids.discoveredPrinter}','${JSON.stringify({ binding, windowsDrain: drain })}'::jsonb)`;
  const holdStatus = (hash = holdTokenHash) =>
    `SELECT app_rls.printing_upgrade_handoff('HOLD_STATUS','${hash}','${JSON.stringify(holdBinding)}'::jsonb)`;
  const holdDiagnosticId = requestId();
  const holdDiagnostic = (operation, id = holdDiagnosticId) =>
    `SELECT app_rls.printing_printer_administration('${caps.maker}','printing-printer-admin','${id}',
      'DIAGNOSTIC_${operation}','${ids.discoveredPrinter}',
      '${operation === "COMPLETE" ? '{"outcome":"confirmed","deviceJobRef":"synthetic-hold"}' : "{}"}'::jsonb)`;
  json(app, holdDiagnostic("LEASE"));
  denied(app, hold("REQUEST", holdBinding, caps.outsider), /PRINTING_BOUNDARY_DENIED|query returned no rows/);
  assert.equal(json(app, hold("REQUEST")).dispatchFenced, true);
  assert.equal(json(app, hold("REQUEST")).idempotent, true);
  denied(app, holdStatus("d".repeat(64)), /UPGRADE_HANDOFF_DENIED/);
  assert.equal(json(app, holdStatus()).ready, false);
  denied(app, socketClaim(sessionB), /CONNECTOR_MAINTENANCE_FENCED/);
  denied(app, socketTestClaim(sessionB), /CONNECTOR_MAINTENANCE_FENCED/);
  denied(app, hold("RELEASE"), /MAINTENANCE_HOLD_DRAIN_UNVERIFIED/);
  denied(app, hold("READY", holdBinding, caps.maker, { ...windowsDrain, deviceIdle: false }), /MAINTENANCE_HOLD_DRAIN_UNVERIFIED/);
  denied(app, holdDiagnostic("LEASE", requestId()), /CONNECTOR_MAINTENANCE_FENCED/);
  denied(app, hold("READY"), /MAINTENANCE_HOLD_DRAIN_UNVERIFIED/);
  json(app, holdDiagnostic("COMPLETE"));
  denied(app, hold("RELEASE"), /MAINTENANCE_HOLD_WORK_CHANGED/);
  assert.equal(json(app, hold("READY")).ready, true);
  assert.equal(json(app, holdStatus()).ready, true);
  bridgeTransition.rejectActiveRollback();
  denied(app, hold("RELEASE", { ...holdBinding, attemptId: requestId() }), /MAINTENANCE_HOLD_DENIED/);
  assert.equal(json(app, hold("RELEASE")).released, true);
  assert.equal(json(app, holdStatus()).released, true);
  denied(app, holdDiagnostic("LEASE"), /DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  assert.equal(json(app, hold("RELEASE")).idempotent, true);
  bridgeTransition.verifyReleasedRollback();
  const acceptanceRepairSql = readFileSync(path.join(__dirname,
    "../../../../scripts/rls/production-successor/acceptance-repair/forward.sql"), "utf8")
    .replaceAll("mscqr_prd_rls_phase2_", "mscqr_rls_cert_");
  psql(admin, `BEGIN;
${acceptanceRepairSql}
COMMIT;`);
  const operatorSql = direction => readFileSync(path.join(__dirname,
    "../../../../scripts/rls/production-successor/operator-diagnostic", direction + ".sql"), "utf8")
    .replaceAll("mscqr_prd_rls_phase2_", "mscqr_rls_cert_");
  const operatorFingerprint = () => psql(admin, `SELECT md5(jsonb_agg(jsonb_build_array(
    p.proname,pg_get_functiondef(p.oid),p.proowner,p.proacl) ORDER BY p.proname)::text)
    FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='app_rls'
    AND p.proname IN ('printing_readiness','printing_printer_administration','printing_test_label_job','printing_create_job','printing_connector_event')`);
  const predecessorOperatorFingerprint = operatorFingerprint();
  const operatorForward = operatorSql("forward");
  denied(admin, `BEGIN;
${operatorForward}
SELECT 1/0;
COMMIT;`, /division by zero/);
  assert.equal(operatorFingerprint(), predecessorOperatorFingerprint);
  psql(admin, `BEGIN;
${operatorForward}
COMMIT;`);
  const successorOperatorFingerprint = operatorFingerprint();
  assert.notEqual(successorOperatorFingerprint, predecessorOperatorFingerprint);
  psql(admin, `BEGIN;
${operatorSql("rollback")}
COMMIT;`);
  assert.equal(operatorFingerprint(), predecessorOperatorFingerprint);
  psql(admin, `BEGIN;
${operatorForward}
COMMIT;`);
  assert.equal(operatorFingerprint(), successorOperatorFingerprint);


  denied(app, hold("REQUEST"), /MAINTENANCE_HOLD_DENIED/);
  assert.equal(json(app, socketClaim(sessionB)).available, false);

  assert.equal(json(app, sessionSql("CLOSE", sessionB, { reason: "socket_closed" })).state, "DISCONNECTED");
  denied(app, advance(sessionB, 2), /CONNECTOR_SESSION_NOT_ACTIVE/);
  const sessionC = "50000000-0000-4000-8000-000000000903";
  const sessionD = "50000000-0000-4000-8000-000000000904";
  const replacementOpens = await Promise.all([
    psqlAsync(app, open(sessionC, sessionC)), psqlAsync(app, open(sessionD, sessionD)),
  ]);
  assert.deepEqual(replacementOpens.map(result => result.status), [0, 0]);
  const currentSession = psql(admin, `SELECT id FROM public."PrinterAgentSession"
    WHERE "registrationId"='${ids.registration}' AND "connectionState"='CONNECTED' AND "revokedAt" IS NULL`);
  assert([sessionC, sessionD].includes(currentSession));
  const replacedSession = currentSession === sessionC ? sessionD : sessionC;
  denied(app, advance(replacedSession, 1), /CONNECTOR_SESSION_NOT_ACTIVE/);
  assert.equal(json(app, advance(currentSession, 1)).lastMessageSeq, 1);
  assert.equal(json(app, sessionSql("CLOSE", currentSession, { reason: "replacement_test" })).state, "DISCONNECTED");
  process.env.DATABASE_URL = app;
  const signedSessionBoundary = require("../../../dist/services/printerAgentSessionBoundaryService");
  const sessionSigning = require("../../../dist/services/printerAgentSigningService");
  const connectorVersion = require("../../../dist/services/localAgentProtocol").LOCAL_AGENT_PERSISTENT_SESSION_MIN_BUILD_VERSION;
  const signedHello = {
    type: "hello", registrationId: ids.registration, agentId: "printing-agent",
    deviceFingerprint: "printing-device", selectedPrinterId: "printing-native",
    connectorVersion, nonce: randomUUID(), issuedAt: new Date().toISOString(),
    printerHealth: { capabilities: { supportsPersistentPrintSession: true } },
  };
  signedHello.signature = sessionSigning.signPrinterAgentPayload(signingPrivateKey,
    sessionSigning.buildPrinterAgentSessionPayload({ ...signedHello, messageType: "hello" }));
  const liveSession = await signedSessionBoundary.openTrustedPrinterAgentSession(signedHello);
  await assert.rejects(
    signedSessionBoundary.openTrustedPrinterAgentSession(signedHello),
    "An accepted signed hello must not replace its own live session on replay",
  );
  assert.equal(psql(admin, `SELECT id FROM public."PrinterAgentSession" WHERE "registrationId"='${ids.registration}' AND "connectionState"='CONNECTED'`), liveSession.id);
  assert.equal(await signedSessionBoundary.buildNextPrintChunkForSession(liveSession), null,
    "A signed hello alone must wait for health, without claiming or closing the session");
  const signedHeartbeat = (messageSeq, targetSession = liveSession, health = {}, rawHealth) => {
    const message = { type: "heartbeat", sessionId: targetSession.id, messageSeq,
      printerHealth: rawHealth === undefined
        ? { healthVersion: 1, selectedPrinterId: "printing-native", observedAt: new Date().toISOString(),
          discovered: true, queueAvailable: true, online: true, ...health }
        : rawHealth,
      nonce: randomUUID(), issuedAt: new Date().toISOString() };
    message.signature = sessionSigning.signPrinterAgentPayload(signingPrivateKey,
      sessionSigning.buildPrinterAgentSessionPayload({ ...message, messageType: "heartbeat",
        registrationId: ids.registration, agentId: "printing-agent",
        deviceFingerprint: "printing-device", selectedPrinterId: "printing-native", connectorVersion }));
    return message;
  };
  const renewalCount = () => Number(psql(admin, `SELECT count(*) FROM public."PrinterAttestation"
    WHERE "printerRegistrationId"='${ids.registration}' AND metadata->>'source'='PERSISTENT_SESSION'`));
  const baselineRenewals = renewalCount();
  denied(app, `INSERT INTO public."PrinterAttestation"(
    id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
    "signatureValid","trustValid",metadata) VALUES (
    gen_random_uuid()::text,'${ids.registration}','${hash("forged")}',
    'forged_browser_nonce',now(),now()+interval '35 seconds',true,true,
    '{"source":"PERSISTENT_SESSION","connected":true}')`, /permission denied|row-level security/i);
  await signedSessionBoundary.recordTrustedSessionHeartbeat(liveSession, signedHeartbeat(1));
  assert.equal(renewalCount(), baselineRenewals + 1, "first signed heartbeat must replace prior evidence with session-bound attestation");
  await signedSessionBoundary.recordTrustedSessionHeartbeat(liveSession, signedHeartbeat(2));
  assert.equal(renewalCount(), baselineRenewals + 1, "fresh session-bound attestation must not trigger another write");
  psql(admin, `UPDATE public."PrinterAttestation" SET "expiresAt"=now()-interval '1 second'
    WHERE "printerRegistrationId"='${ids.registration}' AND metadata->>'sessionId'='${liveSession.id}'`);
  await signedSessionBoundary.recordTrustedSessionHeartbeat(liveSession,
    signedHeartbeat(3, liveSession, { buildVersion: "0.0.0", capabilities: { supportsPersistentPrintSession: false } }));
  assert.equal(renewalCount(), baselineRenewals + 2, "expired attestation must renew from a signed socket heartbeat");
  const renewedAttestation = json(admin, `SELECT jsonb_build_object(
    'sessionId',metadata->>'sessionId','messageSeq',metadata->>'messageSeq',
    'selectedPrinterId',metadata->>'selectedPrinterId',
    'buildVersion',metadata->>'buildVersion',
    'unsignedHealthVersion',metadata->'printerHealth'->>'buildVersion',
    'capabilitiesPresent',metadata ? 'capabilities',
    'signatureValid',"signatureValid",
    'trustValid',"trustValid",'fresh',"expiresAt">now())
    FROM public."PrinterAttestation" WHERE "printerRegistrationId"='${ids.registration}'
      AND metadata->>'source'='PERSISTENT_SESSION' ORDER BY "createdAt" DESC LIMIT 1`);
  assert.deepEqual(renewedAttestation, { sessionId: liveSession.id, messageSeq: "3",
    selectedPrinterId: "printing-native", buildVersion: connectorVersion,
    unsignedHealthVersion: "0.0.0", capabilitiesPresent: false,
    signatureValid: true, trustValid: true, fresh: true });
  const activeReadiness = json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`);
  assert.equal(activeReadiness.eligibleForPrinting, true);
  const relayedAttestationId = requestId();
  psql(admin, `INSERT INTO public."PrinterAttestation"
    (id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt",
     "signatureValid","trustValid",metadata,"createdAt")
    VALUES ('${relayedAttestationId}','${ids.registration}','${hash("rest-relay")}',
      '${requestId()}',clock_timestamp(),clock_timestamp()+interval '35 seconds',true,true,
      '{"source":"REST_HEARTBEAT"}'::jsonb,clock_timestamp()+interval '1 millisecond')`);
  assert.equal(json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`)
    .eligibleForPrinting, true, "A browser-relayed heartbeat cannot displace active session attestation");
  psql(admin, `DELETE FROM public."PrinterAttestation" WHERE id='${relayedAttestationId}'`);
  assert.equal(json(app, `SELECT app_rls.printing_connector_identity(
    'LOCAL_AGENT','printing-agent','printing-device','${ids.discoveredPrinter}',NULL,NULL,'VERIFY')`).eligibleForPrinting, true);
  psql(admin, `UPDATE public."PrinterRegistration" SET "orgId"='${ids.orgB}' WHERE id='${ids.registration}'`);
  assert.equal(json(app, `SELECT app_rls.printing_connector_identity(
    'LOCAL_AGENT','printing-agent','printing-device','${ids.discoveredPrinter}',NULL,NULL,'VERIFY')`).eligibleForPrinting,
  false, "tenant reassignment invalidates the persisted session scope");
  psql(admin, `UPDATE public."PrinterRegistration" SET "orgId"='${ids.orgA}' WHERE id='${ids.registration}'`);
  const invalidHeartbeat = signedHeartbeat(4);
  invalidHeartbeat.nonce = randomUUID();
  await assert.rejects(signedSessionBoundary.recordTrustedSessionHeartbeat(liveSession, invalidHeartbeat), /signature/i);
  assert.equal(renewalCount(), baselineRenewals + 2, "invalid signature cannot issue an attestation");
  const acceptedHeartbeat = signedHeartbeat(4);
  await signedSessionBoundary.recordTrustedSessionHeartbeat(liveSession, acceptedHeartbeat);
  await assert.rejects(signedSessionBoundary.recordTrustedSessionHeartbeat(liveSession, acceptedHeartbeat), /replay/i);
  assert.equal(renewalCount(), baselineRenewals + 2, "duplicate signed message cannot issue another attestation");
  psql(admin, `UPDATE public."PrinterAttestation" SET "expiresAt"=now()+interval '20 seconds'
    WHERE "printerRegistrationId"='${ids.registration}' AND metadata->>'source'='PERSISTENT_SESSION'`);
  const simultaneousHeartbeat = signedHeartbeat(5);
  const simultaneousResults = await Promise.allSettled([
    signedSessionBoundary.recordTrustedSessionHeartbeat(liveSession, simultaneousHeartbeat),
    signedSessionBoundary.recordTrustedSessionHeartbeat(liveSession, simultaneousHeartbeat),
  ]);
  assert.deepEqual(simultaneousResults.map(result => result.status).sort(), ["fulfilled", "rejected"]);
  assert.equal(renewalCount(), baselineRenewals + 3, "concurrent duplicate heartbeat must produce one renewal");
  psql(admin, `UPDATE public."PrinterAttestation" SET "expiresAt"=now()-interval '1 second'
    WHERE "printerRegistrationId"='${ids.registration}' AND metadata->>'source'='PERSISTENT_SESSION'`);
  psql(admin, `UPDATE public."PrinterAgentSession" SET "expiresAt"=now()-interval '1 second' WHERE id='${liveSession.id}'`);
  await assert.rejects(signedSessionBoundary.recordTrustedSessionHeartbeat(liveSession, signedHeartbeat(6)), /authorized|active/i);
  assert.equal(renewalCount(), baselineRenewals + 3, "expired socket session cannot renew expired attestation");
  psql(admin, `UPDATE public."PrinterAgentSession" SET "expiresAt"=now()+interval '1 hour' WHERE id='${liveSession.id}'`);
  psql(admin, `UPDATE public."PrinterRegistration" SET "revokedAt"=now() WHERE id='${ids.registration}'`);
  await assert.rejects(signedSessionBoundary.recordTrustedSessionHeartbeat(liveSession, signedHeartbeat(6)), /authorized|active/i);
  assert.equal(renewalCount(), baselineRenewals + 3, "revoked registration cannot renew expired attestation");
  psql(admin, `UPDATE public."PrinterRegistration" SET "revokedAt"=NULL WHERE id='${ids.registration}'`);
  denied(app, sessionSql("ADVANCE", liveSession.id, { messageSeq: 6, messageType: "heartbeat",
    selectedPrinterId: "another-queue" }), /CONNECTOR_SESSION_DENIED/);
  assert.equal(renewalCount(), baselineRenewals + 3, "printer substitution cannot renew expired attestation");
  const reconnectHello = { ...signedHello, nonce: randomUUID(), issuedAt: new Date().toISOString() };
  reconnectHello.signature = sessionSigning.signPrinterAgentPayload(signingPrivateKey,
    sessionSigning.buildPrinterAgentSessionPayload({ ...reconnectHello, messageType: "hello" }));
  const reconnectedSession = await signedSessionBoundary.openTrustedPrinterAgentSession(reconnectHello);
  await assert.rejects(signedSessionBoundary.recordTrustedSessionHeartbeat(liveSession, signedHeartbeat(6)), /authorized|active/i);
  await signedSessionBoundary.recordTrustedSessionHeartbeat(reconnectedSession, signedHeartbeat(1, reconnectedSession));
  assert.equal(renewalCount(), baselineRenewals + 4, "replacement session must issue its own bound attestation");
  psql(admin, `UPDATE public."PrinterAttestation" SET "expiresAt"=now()+interval '1 second'
    WHERE "printerRegistrationId"='${ids.registration}' AND metadata->>'sessionId'='${reconnectedSession.id}'`);
  denied(app, `BEGIN; SELECT pg_sleep(2); SELECT app_rls.printing_create_job(
    '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.discoveredPrinter}',1,
    'LBL-0001','LBL-0001','LOCAL_AGENT','ZPL',NULL,
    '[{"qrCodeId":"${ids.qr}","tokenNonce":"${"a".repeat(64)}","tokenHash":"${hash("lock-wait-expiry")}","tokenIssuedAt":"${new Date().toISOString()}","tokenExpiresAt":"${new Date(Date.now() + 3_600_000).toISOString()}"}]'::jsonb
  ); ROLLBACK;`, /PRINTER_ATTESTATION_STALE/, "transaction start cannot extend expired print authorization");
  await signedSessionBoundary.recordTrustedSessionHeartbeat(reconnectedSession, signedHeartbeat(2, reconnectedSession));
  assert.equal(renewalCount(), baselineRenewals + 5, "fresh signed evidence restores authorization after expiry");
  await signedSessionBoundary.closeTrustedPrinterAgentSession(reconnectedSession.id, "test complete");
  await assert.rejects(signedSessionBoundary.recordTrustedSessionHeartbeat(reconnectedSession, signedHeartbeat(3, reconnectedSession)), /authorized|active/i);
  assert.equal(json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`).eligibleForPrinting, false);
  assert.equal(json(app, `SELECT app_rls.printing_connector_identity(
    'LOCAL_AGENT','printing-agent','printing-device','${ids.discoveredPrinter}',NULL,NULL,'VERIFY')`).eligibleForPrinting, false);
  denied(app, `SELECT app_rls.printing_create_job(
    '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.discoveredPrinter}',1,
    'LBL-0001','LBL-0001','LOCAL_AGENT','ZPL',NULL,
    '[{"qrCodeId":"${ids.qr}","tokenNonce":"${"a".repeat(64)}","tokenHash":"${hash("closed-session")}","tokenExpiresAt":"${new Date(Date.now() + 3_600_000).toISOString()}"}]'::jsonb
  )`, /PRINTER_ATTESTATION_STALE/, "closed persistent session cannot authorize job creation");
  const { PrismaClient, Prisma } = require("@prisma/client");
  const prismaAdmin = new PrismaClient({ datasources: { db: { url: admin } } });
  const prismaRelayId = requestId();
  psql(admin, `INSERT INTO public."PrinterAttestation"
    (id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt","expiresAt","signatureValid","trustValid",metadata,"createdAt")
    VALUES('${prismaRelayId}','${ids.registration}','${hash("prisma-rest")}', '${requestId()}',now(),now()+interval '35 seconds',true,true,
      '{"source":"REST_HEARTBEAT"}'::jsonb,now()+interval '1 second')`);
  try {
    const attestation = await prismaAdmin.printerAttestation.findFirst({
      where: { printerRegistrationId: ids.registration, expiresAt: { gt: new Date() },
        metadata: { path: ["operation"], equals: Prisma.DbNull }, OR: [
          { metadata: { path: ["source"], equals: "PERSISTENT_SESSION" } },
          { printerRegistration: { agentSessions: { none: {} } } },
        ] },
      orderBy: [{ createdAt: "desc" }],
    });
    assert.equal(attestation?.metadata?.source, "PERSISTENT_SESSION");
    assert.equal(attestation?.metadata?.sessionId, reconnectedSession.id);
    assert.equal(await prismaAdmin.printerAttestation.count({
      where: { printerRegistrationId: ids.staleRegistration,
        metadata: { path: ["source"], equals: "PERSISTENT_SESSION" } },
    }), 0, "Prisma renewal query remains registration scoped");
  } finally {
    psql(admin, `DELETE FROM public."PrinterAttestation" WHERE id='${prismaRelayId}'`);
    await prismaAdmin.$disconnect();
  }
  const prismaApp = new PrismaClient({ datasources: { db: { url: app } } });
  try {
    await assert.rejects(prismaApp.printerAttestation.findFirst({
      where: { printerRegistrationId: ids.registration,
        metadata: { path: ["operation"], equals: Prisma.DbNull } },
    }), /permission denied/i, "runtime app role cannot bypass the governed attestation projection");
  } finally { await prismaApp.$disconnect(); }
  // Resume the pre-existing legacy REST-attestation lifecycle fixtures after
  // the persistent-session denial checks above. These later assertions exercise
  // the compatibility path independently of the closed socket session.
  psql(admin, `INSERT INTO public."PrinterAttestation"(
    id,"printerRegistrationId","signedPayloadHash","heartbeatNonce","attestedAt",
    "expiresAt","signatureValid","trustValid",metadata,"createdAt") VALUES (
    '50000000-0000-4000-8000-000000000805','${ids.registration}','${hash("legacy-followup")}',
    'legacy_followup_nonce',now(),now()+interval '10 minutes',true,true,
    '{"connected":true,"selectedPrinterId":"printing-native","printers":[{"printerId":"printing-native","printerName":"Printing Local Agent"}]}',
    now()+interval '1 second')`);
  assert.equal(json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`).eligibleForPrinting,
  false, "legacy REST evidence cannot downgrade a registration with persisted session history");
  denied(app, `SELECT app_rls.printing_create_job(
    '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.discoveredPrinter}',1,
    'LBL-0001','LBL-0001','LOCAL_AGENT','ZPL',NULL,
    '[{"qrCodeId":"${ids.qr}","tokenNonce":"${"a".repeat(64)}","tokenHash":"${hash("legacy-downgrade")}","tokenExpiresAt":"${new Date(Date.now() + 3_600_000).toISOString()}"}]'::jsonb
  )`, /PRINTER_ATTESTATION_STALE/, "legacy attestation cannot authorize after persistent session revocation");
  // Advance persisted evidence ages rather than waiting an hour. The production
  // signature verifier, governed SQL and database clock remain unchanged.
  const continuousHello = { ...signedHello, nonce: randomUUID(), issuedAt: new Date().toISOString() };
  continuousHello.signature = sessionSigning.signPrinterAgentPayload(signingPrivateKey,
    sessionSigning.buildPrinterAgentSessionPayload({ ...continuousHello, messageType: "hello" }));
  const continuousSession = await signedSessionBoundary.openTrustedPrinterAgentSession(continuousHello);
  const continuousBaseline = renewalCount();
  let rejectedReplays = 0;
  for (let sequence = 1; sequence <= 240; sequence++) {
    psql(admin, `UPDATE public."PrinterAgentSession" SET "expiresAt"="expiresAt"-interval '15 seconds',
      "lastSignedHeartbeatAt"="lastSignedHeartbeatAt"-interval '15 seconds'
      WHERE id='${continuousSession.id}';
      UPDATE public."PrinterAttestation" SET "expiresAt"="expiresAt"-interval '15 seconds',
      "createdAt"="createdAt"-interval '15 seconds',"attestedAt"="attestedAt"-interval '15 seconds'
      WHERE "printerRegistrationId"='${ids.registration}'`);
    const message = signedHeartbeat(sequence, continuousSession);
    await signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession, message);
    await assert.rejects(signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession, message), /replayed/);
    rejectedReplays++;
    assert.equal(json(app, `SELECT app_rls.printing_readiness(
      '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`).eligibleForPrinting, true);
  }
  assert.equal(renewalCount() - continuousBaseline, 240, "at most one renewal per 15-second signed heartbeat");
  assert.equal(rejectedReplays, 240);
  console.log("CONTINUOUS_OPERATION simulatedSeconds=3600 heartbeats=240 renewals=240 replayRejections=240");
  let healthSequence = 240;
  const forgedHealth = signedHeartbeat(healthSequence+1, continuousSession);
  forgedHealth.printerHealth.online = false;
  await assert.rejects(signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession, forgedHealth), /signature/i);
  for (const health of [ { online: false }, { queueAvailable: false }, { discovered: false },
    { selectedPrinterId: "wrong-printer" } ]) {
    await signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession,
      signedHeartbeat(++healthSequence, continuousSession, health));
    denied(app, sessionSql("CHECK", continuousSession.id, {}), /PRINTER_HEALTH_NOT_READY/);
    assert.equal(await signedSessionBoundary.buildNextPrintChunkForSession(continuousSession), null,
      "An unavailable printer leaves the authenticated socket idle, not disconnected");
    denied(app, socketClaim(continuousSession.id), /PRINTER_ATTESTATION_STALE/);
    denied(app, socketTestClaim(continuousSession.id), /PRINTER_ATTESTATION_STALE/);
    assert.equal(json(app, `SELECT app_rls.printing_readiness(
      '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`)
      .eligibleForPrinting, false, "Unavailable or stale health must block despite a connected session");
    assert.equal(json(app, `SELECT app_rls.printing_readiness(
      '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`)
      .connected, true, "Printer failure must not falsely classify the authenticated connector as disconnected");
    denied(app, `SELECT app_rls.printing_create_job(
      '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.discoveredPrinter}',1,
      'LBL-0001','LBL-0001','LOCAL_AGENT','ZPL',NULL,
      '[{"qrCodeId":"${ids.qr}","tokenNonce":"${"a".repeat(64)}","tokenHash":"${hash("unhealthy")}","tokenExpiresAt":"${new Date(Date.now()+3_600_000).toISOString()}"}]'::jsonb
    )`, /PRINTER_ATTESTATION_STALE/, "A previous healthy observation cannot authorize a job after failure");
    await signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession,
      signedHeartbeat(++healthSequence, continuousSession));
    assert.equal(json(app, `SELECT app_rls.printing_readiness(
      '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`)
      .eligibleForPrinting, true, "Fresh signed health must restore readiness");
  }
  psql(admin, `UPDATE public."PrinterAttestation" SET "expiresAt"=now()-interval '1 second'
    WHERE metadata->>'sessionId'='${continuousSession.id}'`);
  const futureHealth = signedHeartbeat(++healthSequence, continuousSession,
    { observedAt: new Date(Date.now()+60_000).toISOString() });
  await signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession, futureHealth);
  denied(app, sessionSql("CHECK", continuousSession.id, {}), /PRINTER_HEALTH_NOT_READY/);
  assert.equal(json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`)
    .eligibleForPrinting, false, "Future health cannot authorize printing");
  const correctedHealthObservedAt = new Date(Date.now()+1_000).toISOString();
  await signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession,
    signedHeartbeat(++healthSequence, continuousSession,
      { observedAt: correctedHealthObservedAt }));
  assert.equal(json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`)
    .eligibleForPrinting, true, "Corrected workstation time must recover without waiting for the future timestamp");
  const beforeOlderHealthy = renewalCount();
  await signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession,
    signedHeartbeat(++healthSequence, continuousSession,
      { observedAt: new Date(Date.parse(correctedHealthObservedAt)-500).toISOString() }));
  assert.equal(renewalCount(), beforeOlderHealthy,
    "An older but still fresh healthy observation must not replace or extend newer evidence");
  assert.equal(json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`)
    .eligibleForPrinting, true, "An older healthy observation must not erase newer verified readiness");
  const staleHealth = signedHeartbeat(++healthSequence, continuousSession,
    { observedAt: new Date(Date.now()-60_000).toISOString() });
  await signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession, staleHealth);
  assert.equal(Number(psql(admin, `SELECT "lastMessageSeq" FROM public."PrinterAgentSession" WHERE id='${continuousSession.id}'`)),
    healthSequence, "A fresh signed message with stale health must be consumed exactly once");
  assert.equal(json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`)
    .eligibleForPrinting, false, "Stale health must immediately displace an unexpired healthy attestation");
  denied(app, sessionSql("CHECK", continuousSession.id, {}), /PRINTER_HEALTH_NOT_READY/);
  denied(app, socketClaim(continuousSession.id), /PRINTER_ATTESTATION_STALE/);
  await assert.rejects(signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession, staleHealth), /replay/i);
  assert.equal(json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`)
    .eligibleForPrinting, false, "A replay cannot replace the negative health attestation");
  await signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession,
    signedHeartbeat(++healthSequence, continuousSession,
      { observedAt: new Date(Date.now()+1_000).toISOString() }));
  assert.equal(json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`)
    .eligibleForPrinting, true, "Fresh signed health restores readiness after stale evidence");
  for (const [label, observedAt] of [
    ["missing", undefined], ["empty", ""], ["invalid date", "not-a-date"],
    ["invalid timezone", "2026-10-30T00:00:00+99:00"],
    ["impossible date", "2026-02-30T00:00:00Z"],
    ["out of range", "99999-01-01T00:00:00Z"],
    ["unexpected number", 42], ["unexpected object", { value: "old" }],
  ]) {
    const malformed = signedHeartbeat(++healthSequence, continuousSession, { observedAt });
    await signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession, malformed);
    assert.equal(json(app, `SELECT app_rls.printing_readiness(
      '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`)
      .eligibleForPrinting, false, `${label} must immediately displace an unexpired healthy attestation`);
    denied(app, sessionSql("CHECK", continuousSession.id, {}), /PRINTER_HEALTH_NOT_READY/);
    denied(app, socketClaim(continuousSession.id), /PRINTER_ATTESTATION_STALE/);
    denied(app, socketTestClaim(continuousSession.id), /PRINTER_ATTESTATION_STALE/);
    if (label === "missing") denied(app, `SELECT app_rls.printing_create_job(
      '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.discoveredPrinter}',1,
      'LBL-0001','LBL-0001','LOCAL_AGENT','ZPL',NULL,
      '[{"qrCodeId":"${ids.qr}","tokenNonce":"${"a".repeat(64)}","tokenHash":"${hash("malformed-health")}","tokenExpiresAt":"${new Date(Date.now()+3_600_000).toISOString()}"}]'::jsonb
    )`, /PRINTER_ATTESTATION_STALE/, "Malformed health must block print-job creation");
    await assert.rejects(signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession, malformed), /replay/i);
    await signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession,
      signedHeartbeat(++healthSequence, continuousSession,
        { observedAt: new Date(Date.now()+1_000).toISOString() }));
    assert.equal(json(app, `SELECT app_rls.printing_readiness(
      '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`)
      .eligibleForPrinting, true, `${label} recovery requires fresh signed health`);
  }
  const malformedObject = signedHeartbeat(++healthSequence, continuousSession, {}, "not-an-object");
  await signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession, malformedObject);
  denied(app, sessionSql("CHECK", continuousSession.id, {}), /PRINTER_HEALTH_NOT_READY/);
  assert.equal(json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`)
    .eligibleForPrinting, false, "A signed non-object health payload must fail closed");
  await signedSessionBoundary.recordTrustedSessionHeartbeat(continuousSession,
    signedHeartbeat(++healthSequence, continuousSession,
      { observedAt: new Date(Date.now()+1_000).toISOString() }));
  await signedSessionBoundary.closeTrustedPrinterAgentSession(continuousSession.id, "continuous_operation_complete");
  psql(admin, `DELETE FROM public."PrinterAttestation" WHERE metadata->>'sessionId'='${continuousSession.id}';
    UPDATE public."PrinterAttestation" SET "expiresAt"="expiresAt"+interval '3600 seconds',
      "createdAt"="createdAt"+interval '3600 seconds',"attestedAt"="attestedAt"+interval '3600 seconds'
    WHERE "printerRegistrationId"='${ids.registration}'`);
  // Isolate the older REST compatibility assertions below from the signed
  // persistent-session fixture. The disposable database has no live sockets.
  psql(admin, `DELETE FROM public."PrinterAgentSession" WHERE "registrationId"='${ids.registration}'`);
  denied(app, `SELECT "underInvestigationReason" FROM public."QRCode" WHERE id='${ids.qr}'`);
  denied(app, `UPDATE public."QRCode" SET code='forged' WHERE id='${ids.qr}'`);
  denied(app, `SELECT app_rls.install_actor_context('${ids.maker}','MANUFACTURER_ADMIN','${ids.orgA}','${ids.licenseeA}','${ids.maker}','mfa-verified','forged','printing-create-job')`);
  denied(app, `SELECT app_rls.printing_create_job(
    '', 'printing-create-job','${requestId()}','${ids.batch}','${ids.printer}',1,
    'LBL-0001','LBL-0001','LOCAL_AGENT','ZPL',NULL,
    '[{"qrCodeId":"${ids.qr}","tokenNonce":"${"a".repeat(64)}","tokenHash":"${hash("missing-cap")}","tokenExpiresAt":"${new Date(Date.now() + 3_600_000).toISOString()}"}]'::jsonb
  )`);
  denied(app, `SELECT app_rls.printing_readiness('${caps.outsider}','printing-readiness','${requestId()}','BATCH','${ids.batch}','{}'::jsonb)`);
  const readiness = json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','BATCH','${ids.batch}','{}'::jsonb
  )`);
  assert.equal(readiness.batch.id, ids.batch);
  assert.deepEqual(Object.keys(readiness.printableItems[0]).sort(), [
    "batchId", "code", "displayCode", "id", "licenseeId", "replayEpoch", "status",
  ]);
  const relinked = json(app, `SELECT app_rls.printing_printer_administration(
    '${caps.maker}','printing-printer-admin','${requestId()}','RELINK','${ids.printer}',
    '{"printerRegistrationId":"${ids.registration}","nativePrinterId":"printing-native","agentId":"printing-agent","deviceFingerprint":"printing-device"}'::jsonb
  )`);
  assert.equal(relinked.printerRegistrationId, ids.registration);
  assert.equal(relinked.nativePrinterId, "printing-native");
  const validationBefore = json(admin, `SELECT jsonb_build_object('status',"lastValidationStatus",'message',"lastValidationMessage")
    FROM public."Printer" WHERE id='${ids.printer}'`);
  denied(app, `SELECT app_rls.printing_printer_administration(
    '${caps.maker}','printing-printer-admin','${requestId()}','UPDATE','${ids.printer}',
    '{"lastValidationStatus":"READY","lastValidationMessage":"unapproved manufacturer update"}'::jsonb
  )`, /PRINTING_BOUNDARY_DENIED/);
  assert.deepEqual(json(admin, `SELECT jsonb_build_object('status',"lastValidationStatus",'message',"lastValidationMessage")
    FROM public."Printer" WHERE id='${ids.printer}'`), validationBefore,
    "manufacturer validation must not mutate printer registry through UPDATE");
  assert.deepEqual(json(admin, `SELECT jsonb_build_object(
    'active',"isActive",'default',"isDefault",'registration',"printerRegistrationId",
    'native',"nativePrinterId",'status',"lastValidationStatus"
  ) FROM public."Printer" WHERE id='${ids.discoveredPrinter}'`), {
    active: false,
    default: false,
    registration: null,
    native: null,
    status: "RELINKED",
  });
  const idempotencyStart = json(app, `SELECT app_rls.printing_idempotency(
    '${caps.maker}','printing-idempotency','${requestId()}','BEGIN','PRINT_JOB_CREATE',
    '${idempotencyKeyHash}','${idempotencyRequestHash}',NULL,'{}'::jsonb
  )`);
  assert.equal(idempotencyStart.replayed, false);
  assert.equal(json(app, `SELECT app_rls.printing_idempotency(
    '${caps.maker}','printing-idempotency','${requestId()}','COMPLETE','PRINT_JOB_CREATE',
    '${idempotencyKeyHash}','${idempotencyRequestHash}',201,'{"success":true}'::jsonb
  )`).idempotent, false);
  const idempotencyReplay = json(app, `SELECT app_rls.printing_idempotency(
    '${caps.maker}','printing-idempotency','${requestId()}','BEGIN','PRINT_JOB_CREATE',
    '${idempotencyKeyHash}','${idempotencyRequestHash}',NULL,'{}'::jsonb
  )`);
  assert.equal(idempotencyReplay.replayed, true);
  assert.equal(idempotencyReplay.statusCode, 201);
  denied(app, `SELECT app_rls.printing_idempotency(
    '${caps.outsider}','printing-idempotency','${requestId()}','BEGIN','PRINT_JOB_CREATE',
    '${idempotencyKeyHash}','${idempotencyRequestHash}',NULL,'{}'::jsonb
  )`, /IDEMPOTENCY_KEY_PAYLOAD_MISMATCH/);
  assert.equal(json(app, `SELECT app_rls.printing_idempotency(
    '${caps.maker}','printing-idempotency','${requestId()}','BEGIN','PRINT_JOB_CREATE',
    '${abortedKeyHash}','${abortedRequestHash}',NULL,'{}'::jsonb
  )`).replayed, false);
  assert.equal(json(app, `SELECT app_rls.printing_idempotency(
    '${caps.maker}','printing-idempotency','${requestId()}','ABORT','PRINT_JOB_CREATE',
    '${abortedKeyHash}','${abortedRequestHash}',NULL,'{}'::jsonb
  )`).aborted, true);
  assert.equal(json(app, `SELECT app_rls.printing_idempotency(
    '${caps.maker}','printing-idempotency','${requestId()}','BEGIN','PRINT_JOB_CREATE',
    '${abortedKeyHash}','${abortedRequestHash}',NULL,'{}'::jsonb
  )`).replayed, false);

  const expires = new Date(Date.now() + 3_600_000).toISOString();
  const signedAt = new Date(Date.now() - 2_100).toISOString();
  denied(app, `SELECT app_rls.printing_create_job(
    '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.printer}',1,
    'LBL-0001','LBL-0001','LOCAL_AGENT','PDF',NULL,
    '[{"qrCodeId":"${ids.qr}","tokenNonce":"${"a".repeat(64)}","tokenHash":"${hash("wrong-payload")}","tokenExpiresAt":"${expires}"}]'::jsonb
  )`, /PRINTER_PAYLOAD_MISMATCH/);
  denied(app, `SELECT app_rls.printing_create_job(
    '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.foreignPrinter}',1,
    'LBL-0001','LBL-0001','NETWORK_DIRECT','ZPL',NULL,
    '[{"qrCodeId":"${ids.qr}","tokenNonce":"${"a".repeat(64)}","tokenHash":"${hash("foreign-printer")}","tokenExpiresAt":"${expires}"}]'::jsonb
  )`, /PRINTING_BOUNDARY_DENIED/);
  assert.equal(json(app, `SELECT app_rls.printing_connector_identity(
    'LOCAL_AGENT','printing-agent','printing-device','${ids.printer}',NULL,NULL,'VERIFY'
  )`).eligibleForPrinting, true, "legacy compatibility attestation remains available after relink");
  const readLegacyPrinterStatus = () => json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`);
  const legacyNativeQueue = readLegacyPrinterStatus();
  assert.equal(legacyNativeQueue.registrationId, ids.registration);
  assert.equal(legacyNativeQueue.selectedPrinterId, "printing-native");
  assert.equal(legacyNativeQueue.eligibleForPrinting, true, "legacy signed queue identity resolves the saved printer");
  psql(admin, `UPDATE public."Printer" SET metadata=coalesce(metadata,'{}'::jsonb)||'{"operatorVerificationRequired":true}'::jsonb
    WHERE id='${ids.printer}'`);
  assert.equal(readLegacyPrinterStatus().eligibleForPrinting, false,
    "legacy queue identity must not bypass enrolled configuration verification");
  psql(admin, `UPDATE public."Printer" SET metadata=metadata-'operatorVerificationRequired' WHERE id='${ids.printer}'`);
  const testJobId = "50000000-0000-4000-8000-000000000901";
  const queuedTest = json(app, `SELECT app_rls.printing_test_label_job(
    '${caps.maker}','${requestId()}','QUEUE','${ids.printer}','{}'::jsonb,
    jsonb_build_object(
      'testJobId','${testJobId}','status','PENDING','createdAt',now(),
      'expiresAt',now()+interval '2 minutes','code','PRINTER-TEST',
      'payloadContent','^XA^FDMSCQR TEST^FS^XZ','payloadHash','${hash("^XA^FDMSCQR TEST^FS^XZ")}',
      'payloadType','ZPL','commandLanguage','ZPL',
      'printer',jsonb_build_object('id','${ids.printer}','nativePrinterId','printing-native')
    )
  )`);
  assert.equal(queuedTest.testJobId, testJobId);
  const testClaim = json(app, `SELECT app_rls.printing_test_label_job(
    NULL,'${requestId()}','CLAIM','${ids.printer}',
    jsonb_build_object('registrationId','${ids.registration}','agentId','printing-agent',
      'deviceFingerprint','printing-device','nonce','test_claim_nonce_001','issuedAt',now()),
    '{}'::jsonb
  )`);
  assert.equal(testClaim.available, true);
  assert.equal(testClaim.testJobId, testJobId);
  psql(admin, `UPDATE public."Printer" SET metadata=jsonb_set(metadata,
    '{pendingLocalAgentTestLabel,expiresAt}',to_jsonb(now()-interval '1 minute'),false)
    WHERE id='${ids.printer}'`);
  denied(app, `SELECT app_rls.printing_test_label_job(
    '${caps.maker}','${requestId()}','QUEUE','${ids.printer}','{}'::jsonb,'{}'::jsonb
  )`, /DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  const automaticDuringLocalDiagnostic = () => `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','local_diag_claim_${requestId()}',now()::timestamp,
    '${requestId()}','CLAIM','${requestId()}',NULL,'${ids.printer}',NULL,NULL,'{}'::jsonb)`;
  denied(app, automaticDuringLocalDiagnostic(), /DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  assert.equal(json(app, `SELECT app_rls.printing_test_label_job(
    NULL,'${requestId()}','ACK','${ids.printer}',
    jsonb_build_object('registrationId','${ids.registration}','agentId','printing-agent',
      'deviceFingerprint','printing-device','nonce','test_ack_nonce_00001','issuedAt',now()),
    '{"testJobId":"${testJobId}","metadata":{"deviceJobRef":"spool-test"}}'::jsonb
  )`).matched, true);
  denied(app, automaticDuringLocalDiagnostic(), /DIAGNOSTIC_RECONCILIATION_REQUIRED/,
    "a test ACK must not release production work before physical confirmation");
  assert.equal(json(app, `SELECT app_rls.printing_test_label_job(
    NULL,'${requestId()}','CONFIRM','${ids.printer}',
    jsonb_build_object('registrationId','${ids.registration}','agentId','printing-agent',
      'deviceFingerprint','printing-device','nonce','test_confirm_nonce1','issuedAt',now()),
    '{"testJobId":"${testJobId}","payloadType":"ZPL","deviceJobRef":"spool-test","confirmationMode":"LOCAL_QUEUE"}'::jsonb
  )`).matched, true);
  assert.equal(json(app, automaticDuringLocalDiagnostic()).available, false,
    "confirmed local diagnostic must release the automatic dispatch gate");
  assert.equal(psql(admin, `SELECT metadata->'pendingLocalAgentTestLabel'->>'status' FROM public."Printer" WHERE id='${ids.printer}'`), "CONFIRMED");
  assert(psql(admin, `SELECT metadata->>'lastTestLabelConfirmedAt' FROM public."Printer" WHERE id='${ids.printer}'`));
  assert.equal(Number(psql(admin, `SELECT count(*) FROM public."AuditLog"
    WHERE action IN ('PRINTER_TEST_LABEL_ACK','PRINTER_TEST_LABEL_CONFIRM')
      AND "entityId"='${ids.printer}'`)), 2);
  psql(admin, `UPDATE public."PrinterAttestation" SET "expiresAt"=now()-interval '1 second' WHERE "printerRegistrationId"='${ids.registration}'`);
  assert.equal(json(app, `SELECT app_rls.printing_connector_identity(
    'LOCAL_AGENT','printing-agent','printing-device','${ids.printer}',NULL,NULL,'VERIFY'
  )`).eligibleForPrinting, false);
  denied(app, `SELECT app_rls.printing_create_job(
    '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.printer}',1,
    'LBL-0001','LBL-0001','LOCAL_AGENT','ZPL',NULL,
    '[{"qrCodeId":"${ids.qr}","tokenNonce":"${"a".repeat(64)}","tokenHash":"${hash("stale-printer")}","tokenExpiresAt":"${expires}"}]'::jsonb
  )`, /PRINTER_ATTESTATION_STALE/);
  psql(admin, `UPDATE public."PrinterAttestation" SET "expiresAt"=now()+interval '10 minutes' WHERE "printerRegistrationId"='${ids.registration}'`);
  for (const issuedAt of [null, new Date(Date.now() + 3_600_000).toISOString()]) {
    const item = { qrCodeId: ids.qr, tokenNonce: "a".repeat(64), tokenHash: hash("invalid-issued-at"), tokenExpiresAt: expires };
    if (issuedAt) item.tokenIssuedAt = issuedAt;
    denied(app, `SELECT app_rls.printing_create_job(
      '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.printer}',1,
      'LBL-0001','LBL-0001','LOCAL_AGENT','ZPL',NULL,'${JSON.stringify([item])}'::jsonb
    )`, /PRINTING_INVALID_INPUT/);
    assert.equal(psql(admin, `SELECT count(*) FROM public."PrintJob" WHERE "batchId"='${ids.batch}'`), "0");
  }
  for (const expiresAt of [null, signedAt, "infinity"]) {
    const item = { qrCodeId: ids.qr, tokenNonce: "a".repeat(64), tokenHash: hash("invalid-expiry"), tokenIssuedAt: signedAt, tokenExpiresAt: expiresAt };
    denied(app, `SELECT app_rls.printing_create_job(
      '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.printer}',1,
      'LBL-0001','LBL-0001','LOCAL_AGENT','ZPL',NULL,'${JSON.stringify([item])}'::jsonb
    )`, /PRINTING_INVALID_INPUT/);
  }
  psql(app, `BEGIN;
    SELECT pg_sleep(0.02);
    DO $elapsed$ DECLARE
      issued_at timestamp := clock_timestamp() AT TIME ZONE 'UTC';
      prepared jsonb;
    BEGIN
      IF issued_at <= (transaction_timestamp() AT TIME ZONE 'UTC') THEN
        RAISE EXCEPTION 'fixture did not issue after transaction start';
      END IF;
      prepared := app_rls.printing_create_job(
        '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.printer}',1,
        'LBL-0001','LBL-0001','LOCAL_AGENT','ZPL',NULL,
        jsonb_build_array(jsonb_build_object('qrCodeId','${ids.qr}','tokenNonce','${"a".repeat(64)}',
          'tokenHash','${hash("issued-after-transaction-start")}',
          'tokenIssuedAt',issued_at,'tokenExpiresAt',issued_at + interval '1 hour')));
      IF prepared->>'preparedCount' IS DISTINCT FROM '1' THEN
        RAISE EXCEPTION 'valid issuance must reserve exactly one original item';
      END IF;
    END $elapsed$;
    ROLLBACK;`);
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintJob" WHERE "batchId"='${ids.batch}'`), "0");
  assert.equal(psql(admin, `SELECT "printJobId" IS NULL FROM public."QRCode" WHERE id='${ids.qr}'`), "t");
  psql(admin, `UPDATE public."PrinterRegistration" SET "revokedAt"=now() WHERE id='${ids.registration}'`);
  denied(app, `SELECT app_rls.printing_create_job(
    '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.printer}',1,
    'LBL-0001','LBL-0001','LOCAL_AGENT','ZPL','${hash("revoked-lock")}',
    '[{"qrCodeId":"${ids.qr}","tokenNonce":"${"a".repeat(64)}","tokenHash":"${hash("revoked-token")}","tokenIssuedAt":"${signedAt}","tokenExpiresAt":"${expires}"}]'::jsonb
  )`, /PRINTER_ATTESTATION_STALE/);
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintJob" WHERE "batchId"='${ids.batch}'`), "0");
  psql(admin, `UPDATE public."PrinterRegistration" SET "revokedAt"=NULL WHERE id='${ids.registration}'`);
  const registrationHolder = psqlAsync(admin, `BEGIN;
    UPDATE public."PrinterRegistration" SET "lastSeenAt"=clock_timestamp() WHERE id='${ids.registration}';
    SELECT pg_sleep(1.5) /* printing_registration_lock_held */;
    DO $lock_order$ BEGIN
      WHILE (SELECT count(*) FROM pg_stat_activity a
        WHERE a.pid<>pg_backend_pid()
          AND (a.query LIKE '%printing_create_lock_order_probe%'
            OR a.query LIKE '%printing_test_label_lock_order_probe%')
          AND a.wait_event_type='Lock' AND cardinality(pg_blocking_pids(a.pid))>0)<2 LOOP
        IF clock_timestamp()>transaction_timestamp()+interval '15 seconds' THEN
          RAISE EXCEPTION 'print create and diagnostic did not reach registration lock';
        END IF;
        PERFORM pg_sleep(0.05);
      END LOOP;
    END $lock_order$;
    SELECT id FROM public."Printer" WHERE id='${ids.printer}' FOR UPDATE;
    COMMIT;`);
  let registrationLockHeld = false;
  for (let attempt = 0; attempt < 40 && !registrationLockHeld; attempt += 1) {
    registrationLockHeld = Number(psql(admin, `SELECT count(*) FROM pg_stat_activity
      WHERE wait_event='PgSleep' AND query LIKE '%printing_registration_lock_held%'`)) > 0;
    if (!registrationLockHeld) await new Promise(resolve => setTimeout(resolve, 25));
  }
  assert.equal(registrationLockHeld, true, "registration transaction must hold its row lock");
  const createAttempt = psqlAsync(app, `SELECT app_rls.printing_create_job(
    '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.printer}',1,
    'LBL-0001','LBL-0001','LOCAL_AGENT','ZPL','${hash("print-lock")}',
    '[{"qrCodeId":"${ids.qr}","tokenNonce":"${"a".repeat(64)}","tokenHash":"${hash("print-token")}","tokenIssuedAt":"${signedAt}","tokenExpiresAt":"${expires}"}]'::jsonb
  ) /* printing_create_lock_order_probe */`);
  const diagnosticAttempt = psqlAsync(app, `SELECT app_rls.printing_test_label_job(
    NULL,'${requestId()}','CLAIM','${ids.printer}',
    jsonb_build_object('registrationId','${ids.registration}','agentId','printing-agent',
      'deviceFingerprint','printing-device','nonce','concurrent_test_claim_0001','issuedAt',now()),
    '{}'::jsonb
  ) /* printing_test_label_lock_order_probe */`);
  const [registrationResult, createResult, diagnosticResult] = await Promise.all([registrationHolder, createAttempt, diagnosticAttempt]);
  assert.equal(registrationResult.status, 0, registrationResult.output);
  assert.equal(createResult.status, 0, `Legacy device-confirmed setup must admit a production job: ${createResult.output}`);
  assert.equal(diagnosticResult.status, 0, diagnosticResult.output);
  assert.equal(JSON.parse(diagnosticResult.output).available, false);
  const created = JSON.parse(createResult.output);
  assert.equal(created.preparedCount, 1);
  assert.equal(psql(admin, `SELECT count(*) FROM public."AuditLog" WHERE action='PRINT_JOB_CREATED' AND "entityId"='${created.job.id}'`), "1");
  assert.equal(new Date(`${psql(admin, `SELECT to_char("tokenIssuedAt",'YYYY-MM-DD"T"HH24:MI:SS.MS') FROM public."QRCode" WHERE id='${ids.qr}'`)}Z`).toISOString(), signedAt);
  const immutableCode = psql(admin, `SELECT code FROM public."QRCode" WHERE id='${ids.qr}'`);
  psql(admin, `UPDATE public."Printer" SET metadata=jsonb_set(
    jsonb_set(metadata,'{pendingLocalAgentTestLabel,status}','"ACKED"'::jsonb,false),
    '{pendingLocalAgentTestLabel,claimedAt}',to_jsonb(now()-interval '2 minutes'),true)
    WHERE id='${ids.printer}'`);
  denied(app, automaticDuringLocalDiagnostic(), /DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintItem" pi JOIN public."PrintSession" ps
    ON ps.id=pi."printSessionId" WHERE ps."printJobId"='${created.job.id}' AND pi.state='RESERVED'`), "1",
    "diagnostic gate must reject the actual claim before RESERVED advances to ISSUED");
  psql(admin, `UPDATE public."Printer" SET metadata=jsonb_set(metadata,
    '{pendingLocalAgentTestLabel,status}','"CONFIRMED"'::jsonb,false) WHERE id='${ids.printer}'`);

  const claim = json(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','claim_nonce_00001',now()::timestamp,
    '${requestId()}','CLAIM','${requestId()}',NULL,'${ids.printer}','${hash("claim")}',NULL,'{}'::jsonb
  )`);
  assert.equal(claim.available, true);
  const duplicateDelivery = json(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','claim_nonce_00002',now()::timestamp,
    '${requestId()}','CLAIM','${requestId()}',NULL,'${ids.printer}','${hash("claim-again")}',NULL,'{}'::jsonb
  )`);
  assert.equal(duplicateDelivery.available, false, "A claimed item must not be delivered again after an uncertain spool submission");
  assert.equal(claim.qrCode.code, immutableCode);
  assert.equal(json(app, `SELECT app_rls.printing_connector_identity(
    'LOCAL_AGENT','printing-agent','printing-device','${ids.printer}',NULL,NULL,'VERIFY'
  )`).eligibleForPrinting, true, "action receipt cannot displace the latest readiness heartbeat");
  denied(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','confirm_too_early',now()::timestamp,
    '${requestId()}','CONFIRM','${created.job.id}','${claim.printItemId}','${ids.printer}','${hash("early")}','spool-1','{}'::jsonb
  )`, /PRINT_ACK_REQUIRED/);
  denied(app, `BEGIN; SELECT app_rls.printing_control_job(
    '${caps.maker}','printing-job-control','${requestId()}','${created.job.id}','ABANDON','Unsafe after connector claim'
  ); ROLLBACK`, /PHYSICAL_OUTCOME_UNCONFIRMED/);
  const ack = json(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','ack_nonce_0000001',now()::timestamp,
    '${requestId()}','ACK','${created.job.id}','${claim.printItemId}','${ids.printer}','${hash("ack")}','spool-1','{}'::jsonb
  )`);
  assert.equal(ack.operation, "ACK");
  assert.equal(psql(admin, `SELECT "customerVerifiableAt" IS NULL FROM public."QRCode" WHERE id='${ids.qr}'`), "t",
    "ACK alone cannot activate customer verification");
  denied(app, `SELECT app_rls.printing_control_job(
    '${caps.outsider}','printing-job-control','${requestId()}','${created.job.id}','ABANDON','Other tenant'
  )`, /PRINTING_BOUNDARY_DENIED/);
  denied(app, `BEGIN; SELECT app_rls.printing_control_job(
    '${caps.maker}','printing-job-control','${requestId()}','${created.job.id}','ABANDON','Unsafe after connector claim'
  ); ROLLBACK`, /PHYSICAL_OUTCOME_UNCONFIRMED/);
  assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${created.job.id}'`), "SENT");
  assert.equal(psql(admin, `SELECT "confirmationDeadlineAt" IS NOT NULL FROM public."PrintItem" WHERE id='${claim.printItemId}'`), "t",
    "a signed local ACK must have a deadline for bounded reconciliation");
  const replayAck = json(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','ack_nonce_0000002',now()::timestamp,
    '${requestId()}','ACK','${created.job.id}','${claim.printItemId}','${ids.printer}','${hash("ack-replay")}','spool-1','{}'::jsonb
  )`);
  assert.equal(replayAck.idempotent, true);
  psql(app, `BEGIN; SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','rollback_confirm_01',now()::timestamp,
    '${requestId()}','CONFIRM','${created.job.id}','${claim.printItemId}','${ids.printer}',
    '${hash('rollback-confirm')}','spool-1','{"physical":true}'::jsonb
  ); ROLLBACK;`);
  assert.equal(psql(admin, `SELECT state FROM public."PrintItem" WHERE id='${claim.printItemId}'`), 'AGENT_ACKED');
  assert.equal(psql(admin, `SELECT "customerVerifiableAt" IS NULL FROM public."QRCode" WHERE id='${ids.qr}'`), 't');
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintAuditEvent" WHERE "qrCodeId"='${ids.qr}' AND "eventType"='AUTOMATIC_ACTIVATION'`), '0');
  const confirmSql = (nonce) => `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','${nonce}',now()::timestamp,
    '${requestId()}','CONFIRM','${created.job.id}','${claim.printItemId}','${ids.printer}','${hash(nonce)}','spool-1','{"physical":true}'::jsonb
  )`;
  const concurrentConfirms = await Promise.all([
    psqlAsync(app, confirmSql('confirm_nonce_001')),
    psqlAsync(app, confirmSql('confirm_nonce_002')),
  ]);
  assert(concurrentConfirms.every((result) => result.status === 0),
    `concurrent confirmations must complete consistently: ${concurrentConfirms.map((result) => result.output).join(' | ')}`);
  const confirmationResults = concurrentConfirms.map((result) => JSON.parse(result.output));
  assert.deepEqual(confirmationResults.map((result) => result.idempotent === true).sort(), [false, true]);
  assert.equal(confirmationResults.find((result) => !result.idempotent).remainingToPrint, 0);
  assert.equal(psql(admin, `SELECT "customerVerifiableAt" IS NOT NULL FROM public."QRCode" WHERE id='${ids.qr}'`), "t",
    "the exact confirmed QR becomes eligible without a sample scan");
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintAuditEvent"
    WHERE "qrCodeId"='${ids.qr}' AND "printJobId"='${created.job.id}'
      AND "eventType"='AUTOMATIC_ACTIVATION' AND metadata->>'printItemId'='${claim.printItemId}'`), "1",
    "automatic activation is distinct from a human approval");
  assert.equal(psql(admin, `SELECT "lifecycleState" FROM public."Batch" WHERE id='${ids.batch}'`), "PRINT_CONFIRMED",
    "confirmation must not manufacture a whole-batch release");

  // A confirmed run advances the batch milestone, even when other allocated QR codes remain.
  const p0PartialBatch = randomUUID();
  const p0PartialQrs = Array.from({ length: 20 }, (_, index) => ({
    id: randomUUID(), code: `p0-partial-${index + 1}`, displayCode: `P0-${String(index + 1).padStart(4, "0")}`,
  }));
  psql(admin, `INSERT INTO public."Batch"(id,name,"licenseeId","manufacturerId","startCode","endCode","totalCodes","lifecycleState","sampleScanPolicy","updatedAt")
    VALUES('${p0PartialBatch}','P0 partial batch','${ids.licenseeA}','${ids.maker}','P0-0001','P0-0020',20,'CODES_GENERATED','{"mode":"ONE_PER_PRINT_JOB"}',now());
    ${p0PartialQrs.map((qr) => `INSERT INTO public."QRCode"(id,code,"displayCode","licenseeId","batchId",status,"updatedAt")
      VALUES('${qr.id}','${qr.code}','${qr.displayCode}','${ids.licenseeA}','${p0PartialBatch}','ALLOCATED',now());`).join("\n")}`);
  const p0PartialCreateSql = (selected, label, capability = caps.maker) => `SELECT app_rls.printing_create_job(
    '${capability}','printing-create-job','${requestId()}','${p0PartialBatch}','${ids.printer}',${selected.length},
    NULL,NULL,'LOCAL_AGENT','ZPL',NULL,
    '${JSON.stringify(selected.map((qr, index) => ({
      qrCodeId: qr.id, tokenNonce: hash(`${label}-nonce-${index}`), tokenHash: hash(`${label}-${index}`),
      tokenIssuedAt: signedAt, tokenExpiresAt: expires,
    })))}'::jsonb)`;
  const p0CompletePartialRun = (job, count, label) => {
    for (let index = 0; index < count; index += 1) {
      const claim = json(app, `SELECT app_rls.printing_connector_event(
        '${ids.registration}','printing-agent','printing-device','${label}_claim_${index}_nonce',now()::timestamp,
        '${requestId()}','CLAIM','${job.id}',NULL,'${ids.printer}','${hash(`${label}-claim-${index}`)}',NULL,'{}'::jsonb)`);
      assert.equal(claim.available, true);
      assert.equal(claim.printJobId, job.id);
      json(app, `SELECT app_rls.printing_connector_event(
        '${ids.registration}','printing-agent','printing-device','${label}_ack_${index}_nonce',now()::timestamp,
        '${requestId()}','ACK','${job.id}','${claim.printItemId}','${ids.printer}','${hash(`${label}-ack-${index}`)}',
        'spool-${label}-${index}','{}'::jsonb)`);
      json(app, `SELECT app_rls.printing_connector_event(
        '${ids.registration}','printing-agent','printing-device','${label}_confirm_${index}_nonce',now()::timestamp,
        '${requestId()}','CONFIRM','${job.id}','${claim.printItemId}','${ids.printer}','${hash(`${label}-confirm-${index}`)}',
        'spool-${label}-${index}','{"physical":true}'::jsonb)`);
    }
    assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${job.id}'`), "CONFIRMED");
  };
  const p0FirstPartial = json(app, p0PartialCreateSql(p0PartialQrs.slice(0, 1), "first-partial"));
  p0CompletePartialRun(p0FirstPartial.job, 1, "p0_first");
  json(app, `SELECT app_rls.printing_record_sample('${caps.maker}','printing-sample-scan','${requestId()}',
    '${p0FirstPartial.job.id}','${p0PartialQrs[0].code}','{}'::jsonb)`);
  assert.equal(psql(admin, `SELECT "lifecycleState" FROM public."Batch" WHERE id='${p0PartialBatch}'`), "PRINT_CONFIRMED");
  assert.equal(psql(admin, `SELECT count(*) FROM public."QRCode" WHERE "batchId"='${p0PartialBatch}' AND status='ALLOCATED'`), "19");
  assert.equal(json(app, `SELECT app_rls.printing_readiness('${caps.maker}','printing-readiness','${requestId()}',
    'PRINTABLE_ITEMS','${p0PartialBatch}','{"limit":20}'::jsonb)`).printableItems.length, 19);
  denied(app, p0PartialCreateSql(p0PartialQrs.slice(1, 2), "foreign-partial", caps.outsider), /PRINTING_BOUNDARY_DENIED/);
  psql(admin, `UPDATE public."Batch" SET "suspendedAt"=now() WHERE id='${p0PartialBatch}'`);
  denied(app, p0PartialCreateSql(p0PartialQrs.slice(1, 2), "suspended-partial"), /INVALID_STATE_TRANSITION/);
  psql(admin, `UPDATE public."Batch" SET "suspendedAt"=NULL WHERE id='${p0PartialBatch}'`);
  const p0CompetingPartials = await Promise.all([
    psqlAsync(app, p0PartialCreateSql(p0PartialQrs.slice(1, 2), "competing-a")),
    psqlAsync(app, p0PartialCreateSql(p0PartialQrs.slice(1, 2), "competing-b")),
  ]);
  assert.equal(p0CompetingPartials.filter((result) => result.status === 0).length, 1);
  assert.match(p0CompetingPartials.find((result) => result.status !== 0).output, /ACTIVE_PRINT_JOB_EXISTS|BATCH_BUSY/);
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintJob" WHERE "batchId"='${p0PartialBatch}'`), "2",
    "the losing transaction must leave no print job or reservation");
  const p0SecondPartial = JSON.parse(p0CompetingPartials.find((result) => result.status === 0).output);
  p0CompletePartialRun(p0SecondPartial.job, 1, "p0_second");
  const p0LastPartial = json(app, p0PartialCreateSql(p0PartialQrs.slice(2), "last-partial"));
  p0CompletePartialRun(p0LastPartial.job, 18, "p0_last");
  assert.equal(psql(admin, `SELECT "lifecycleState" FROM public."Batch" WHERE id='${p0PartialBatch}'`), "PRINT_CONFIRMED");
  assert.equal(psql(admin, `SELECT count(*) FROM public."QRCode" WHERE "batchId"='${p0PartialBatch}' AND status='PRINTED'`), "20");
  assert.equal(json(app, `SELECT app_rls.printing_readiness('${caps.maker}','printing-readiness','${requestId()}',
    'PRINTABLE_ITEMS','${p0PartialBatch}','{"limit":20}'::jsonb)`).printableItems.length, 0);
  denied(app, p0PartialCreateSql(p0PartialQrs.slice(0, 1), "duplicate-partial"), /BATCH_BUSY/);
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintJob" WHERE "batchId"='${p0PartialBatch}'`), "3");
  assert.equal(psql(admin, `SELECT "lifecycleState" FROM public."Batch" WHERE id='${p0PartialBatch}'`), "PRINT_CONFIRMED",
    "one sampled job cannot verify an unsampled partial batch");
  denied(app, `SELECT app_rls.printing_release_batch('${caps.checker}','printing-release','${requestId()}',
    '${p0PartialBatch}','APPROVE','missing partial samples')`, /SAMPLE_SCAN_REQUIRED/);
  psql(admin, `UPDATE public."Batch" SET "lifecycleState"='SAMPLE_VERIFIED' WHERE id='${p0PartialBatch}'`);
  denied(app, `SELECT app_rls.printing_release_batch('${caps.checker}','printing-release','${requestId()}',
    '${p0PartialBatch}','APPROVE','stale sample state')`, /SAMPLE_SCAN_REQUIRED/);
  psql(admin, `UPDATE public."Batch" SET "lifecycleState"='PRINT_CONFIRMED' WHERE id='${p0PartialBatch}'`);
  const remainingSamples = await Promise.all([
    psqlAsync(app, `SELECT app_rls.printing_record_sample('${caps.maker}','printing-sample-scan',
      '${requestId()}','${p0SecondPartial.job.id}','${p0PartialQrs[1].code}','{}'::jsonb)`),
    psqlAsync(app, `SELECT app_rls.printing_record_sample('${caps.maker}','printing-sample-scan',
      '${requestId()}','${p0LastPartial.job.id}','${p0PartialQrs[2].code}','{}'::jsonb)`),
  ]);
  assert(remainingSamples.every(({ status }) => status === 0), JSON.stringify(remainingSamples));
  assert.equal(psql(admin, `SELECT "lifecycleState" FROM public."Batch" WHERE id='${p0PartialBatch}'`), "SAMPLE_VERIFIED");
  const failedPrintBatch = randomUUID(), failedPrintJob = randomUUID(), failedPrintQr = randomUUID();
  psql(admin, `INSERT INTO public."Batch"(id,name,"licenseeId","manufacturerId","startCode","endCode","totalCodes","lifecycleState","updatedAt")
    VALUES('${failedPrintBatch}','Partially failed print','${ids.licenseeA}','${ids.maker}',
      'FAIL-0001','FAIL-0002',2,'SAMPLE_VERIFIED',now());
    INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"pipelineState",quantity,"updatedAt")
    VALUES('${failedPrintJob}','${failedPrintBatch}','${ids.maker}','${ids.printer}','FAILED','NEEDS_OPERATOR_ACTION',2,now());
    INSERT INTO public."QRCode"(id,code,"licenseeId","batchId","printJobId",status,"updatedAt")
    VALUES('${failedPrintQr}','failed-print-${failedPrintQr}','${ids.licenseeA}','${failedPrintBatch}','${failedPrintJob}','PRINTED',now());`);
  denied(app, `SELECT app_rls.printing_release_batch('${caps.checker}','printing-release','${requestId()}',
    '${failedPrintBatch}','APPROVE','unsafe partial failure')`, /PHYSICAL_CONFIRMATION_REQUIRED/);

  assert.equal(json(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','duplicate_confirm_1',now()::timestamp,
    '${requestId()}','CONFIRM','${created.job.id}','${claim.printItemId}','${ids.printer}',
    '${hash('duplicate-confirm')}','spool-1','{"physical":true}'::jsonb
  )`).idempotent, true);
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintAuditEvent" WHERE "qrCodeId"='${ids.qr}' AND "eventType"='AUTOMATIC_ACTIVATION'`), '1');
  const sample = json(app, `SELECT app_rls.printing_record_sample(
    '${caps.maker}','printing-sample-scan','${requestId()}','${created.job.id}','${immutableCode}','{"scanner":"focused-proof"}'::jsonb
  )`);
  assert.equal(sample.satisfied, true);
  const evidenceJobId = randomUUID(), evidenceSessionId = randomUUID();
  const evidenceQrId = randomUUID(), evidenceItemId = randomUUID();
  psql(admin, `INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"updatedAt")
    VALUES('${evidenceJobId}','${ids.raceBatch}','${ids.maker}','${ids.printer}','PENDING','LOCAL_AGENT','QUEUED',1,now());
    INSERT INTO public."QRCode"(id,code,"licenseeId","batchId","printJobId",status,"updatedAt")
    VALUES('${evidenceQrId}','synthetic-evidence-${evidenceQrId}','${ids.licenseeA}','${ids.raceBatch}','${evidenceJobId}','ALLOCATED',now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","issuedItems","updatedAt")
    VALUES('${evidenceSessionId}','${evidenceJobId}','${ids.raceBatch}','${ids.maker}','${ids.registration}','${ids.printer}','ACTIVE',1,0,now());
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","updatedAt")
    VALUES('${evidenceItemId}','${evidenceSessionId}','${evidenceQrId}','synthetic-evidence','RESERVED','QUEUED',now());`);
  const evidenceReceipt = (operation, attemptId, nonce, details = {}) => `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','${nonce}',now()::timestamp,
    '${requestId()}','${operation}','${evidenceJobId}','${evidenceItemId}','${ids.printer}',
    '${hash('evidence-payload')}',NULL,'${JSON.stringify({ dispatchEvidenceVersion: 1, attemptId,
      journalState: 'ATTEMPT_RESERVED', payloadHash: hash('evidence-payload'), ...details })}'::jsonb)`;
  const evidenceClaim = nonce => json(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','${nonce}',now()::timestamp,
    '${requestId()}','CLAIM',NULL,NULL,'${ids.printer}','${hash(nonce)}',NULL,
    '{"dispatchEvidenceVersion":1}'::jsonb)`);
  const firstEvidenceClaim = evidenceClaim('evidence_claim_nonce_0001');
  assert.equal(firstEvidenceClaim.printItemId, evidenceItemId);
  assert.match(firstEvidenceClaim.attemptId, /^[0-9a-f-]{36}$/);
  assert.equal(psql(admin, `SELECT state||':'||("dispatchedAt" IS NULL) FROM public."PrintItem" WHERE id='${evidenceItemId}'`), 'ISSUED:true');
  denied(app, evidenceReceipt('ACK', firstEvidenceClaim.attemptId, 'evidence_ack_early_001'), /CONNECTOR_DISPATCH_INTENT_REQUIRED/);
  denied(app, evidenceReceipt('INTENT', randomUUID(), 'evidence_wrong_attempt_1'), /CONNECTOR_DISPATCH_EVIDENCE_DENIED/);
  assert.equal(json(app, evidenceReceipt('ABORT', firstEvidenceClaim.attemptId, 'evidence_abort_nonce_1', { journalState: 'NOT_RESERVED' })).operation, 'ABORT');
  assert.equal(psql(admin, `SELECT state FROM public."PrintItem" WHERE id='${evidenceItemId}'`), 'RESERVED');
  assert.equal(psql(admin, `SELECT "issuedAt" IS NULL FROM public."PrintItem" WHERE id='${evidenceItemId}'`), 't',
    'proven pre-intent ABORT must not make a later Stop look physically uncertain');
  const secondEvidenceClaim = evidenceClaim('evidence_claim_nonce_0002');
  assert.notEqual(secondEvidenceClaim.attemptId, firstEvidenceClaim.attemptId);
  denied(app, evidenceReceipt('ABORT', firstEvidenceClaim.attemptId, 'evidence_stale_abort_001'), /CONNECTOR_DISPATCH_EVIDENCE_DENIED/);
  assert.equal(psql(admin, `SELECT "issuedItems" FROM public."PrintSession" WHERE id='${evidenceSessionId}'`), '1');
  psql(admin, `UPDATE public."PrintItem" SET "dispatchMetadata"=jsonb_set("dispatchMetadata",'{claimExpiresAt}',to_jsonb(now()-interval '1 minute')) WHERE id='${evidenceItemId}'`);
  const recovery = () => psqlAsync(worker, `SELECT app_rls.printing_worker_reconcile('RECOVER_UNSUBMITTED','${requestId()}',1)`);
  const recoveryResults = await Promise.all([recovery(), recovery()]);
  assert.deepEqual(recoveryResults.map(result => result.output).sort(), ['0','1']);
  assert.equal(psql(admin, `SELECT state||':'||("dispatchedAt" IS NULL) FROM public."PrintItem" WHERE id='${evidenceItemId}'`), 'RESERVED:true');
  assert.equal(psql(admin, `SELECT "issuedAt" IS NULL FROM public."PrintItem" WHERE id='${evidenceItemId}'`), 't',
    'worker recovery must clear the obsolete issuance marker');
  denied(app, evidenceReceipt('INTENT', secondEvidenceClaim.attemptId, 'evidence_stale_intent_1'), /CONNECTOR_DISPATCH_EVIDENCE_DENIED/);
  const thirdEvidenceClaim = evidenceClaim('evidence_claim_nonce_0003');
  psql(admin, `UPDATE public."PrintJob" SET status='STOPPED' WHERE id='${evidenceJobId}'`);
  denied(app, evidenceReceipt('INTENT', thirdEvidenceClaim.attemptId, 'evidence_stopped_intent_1'), /CONNECTOR_DISPATCH_EVIDENCE_EXPIRED/);
  psql(admin, `UPDATE public."PrintJob" SET status='SENT' WHERE id='${evidenceJobId}'`);
  assert.equal(json(app, evidenceReceipt('INTENT', thirdEvidenceClaim.attemptId, 'evidence_intent_nonce_1')).authorized, true);
  denied(app, evidenceReceipt('INTENT', thirdEvidenceClaim.attemptId, 'evidence_intent_nonce_2'), /CONNECTOR_DISPATCH_EVIDENCE_EXPIRED/);
  psql(admin, `UPDATE public."PrintItem" SET "dispatchMetadata"=jsonb_set("dispatchMetadata",'{claimExpiresAt}',to_jsonb(now()-interval '1 minute')) WHERE id='${evidenceItemId}'`);
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('RECOVER_UNSUBMITTED','${requestId()}',1)`), '0');
  denied(app, evidenceReceipt('ABORT', thirdEvidenceClaim.attemptId, 'evidence_wrong_registration_1')
    .replace(`'${ids.registration}'`, `'${randomUUID()}'`), /query returned no rows/);
  denied(app, evidenceReceipt('ABORT', thirdEvidenceClaim.attemptId, 'evidence_wrong_printer_1')
    .replace(`'${ids.printer}'`, `'${ids.foreignPrinter}'`), /query returned no rows/);
  denied(app, evidenceReceipt('ABORT', thirdEvidenceClaim.attemptId, 'evidence_wrong_hash_001')
    .replace(`'${hash('evidence-payload')}',NULL`, `'${hash('wrong-payload')}',NULL`), /CONNECTOR_DISPATCH_EVIDENCE_DENIED/);
  assert.equal(json(app, evidenceReceipt('ABORT', thirdEvidenceClaim.attemptId, 'evidence_late_abort_1')).operation, 'ABORT');
  assert.equal(psql(admin, `SELECT state||':'||"pipelineState" FROM public."PrintItem" WHERE id='${evidenceItemId}'`), 'ISSUED:NEEDS_OPERATOR_ACTION',
    'lost INTENT response remains fenced and visible, never automatically retryable');
  assert.equal(psql(admin, `SELECT status||':'||"pipelineState" FROM public."PrintJob" WHERE id='${evidenceJobId}'`), 'PAUSED:NEEDS_OPERATOR_ACTION');
  denied(app, evidenceReceipt('ABORT', thirdEvidenceClaim.attemptId, 'evidence_repeat_abort_1'), /query returned no rows|CONNECTOR_DISPATCH_EVIDENCE_DENIED/);
  assert.equal(json(app, evidenceReceipt('ACK', thirdEvidenceClaim.attemptId, 'evidence_ack_nonce_0001')).operation, 'ACK');
  denied(app, evidenceReceipt('CONFIRM', secondEvidenceClaim.attemptId, 'evidence_stale_confirm_1'), /CONNECTOR_ATTEMPT_MISMATCH/);
  assert.equal(json(app, evidenceReceipt('FAIL', thirdEvidenceClaim.attemptId, 'evidence_fail_nonce_001', { reason: 'spool_failed' })).operation, 'FAIL');
  assert.equal(psql(admin, `SELECT state||':'||"pipelineState" FROM public."PrintItem" WHERE id='${evidenceItemId}'`), 'FROZEN:NEEDS_OPERATOR_ACTION');
  assert.equal(psql(admin, `SELECT "eventType"||':'||"nextState" FROM public."PrintItemEvent" WHERE "printItemId"='${evidenceItemId}' AND "eventType"='INCIDENT_RAISED' ORDER BY "createdAt" DESC LIMIT 1`), 'INCIDENT_RAISED:FROZEN');
  assert.equal(json(app, evidenceReceipt('FAIL', thirdEvidenceClaim.attemptId, 'evidence_fail_replay_001', { reason: 'spool_failed' })).idempotent, true);
  assert.equal(psql(admin, `SELECT status FROM public."QRCode" WHERE id='${evidenceQrId}'`), 'ALLOCATED');
  assert.equal(json(app, evidenceReceipt('CONFIRM', thirdEvidenceClaim.attemptId, 'evidence_late_confirm_1')).operation, 'CONFIRM');
  assert.equal(psql(admin, `SELECT status FROM public."QRCode" WHERE id='${evidenceQrId}'`), 'PRINTED',
    'late signed confirmation after protected FAIL may finalize an already ACKed attempt');
  psql(admin, `DELETE FROM public."PrintItemEvent" WHERE "printItemId"='${evidenceItemId}';
    DELETE FROM public."PrintAuditEvent" WHERE "printJobId"='${evidenceJobId}';
    DELETE FROM public."PrintItem" WHERE id='${evidenceItemId}';
    DELETE FROM public."QRCode" WHERE id='${evidenceQrId}';
    DELETE FROM public."PrintSession" WHERE id='${evidenceSessionId}';
    DELETE FROM public."PrintJob" WHERE id='${evidenceJobId}';
    UPDATE public."Batch" SET "lifecycleState"='PRINT_ACKNOWLEDGED',"printedAt"=NULL WHERE id='${ids.raceBatch}';`);
  psql(admin, `INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"updatedAt")
    VALUES('${evidenceJobId}','${ids.raceBatch}','${ids.maker}','${ids.printer}','PENDING','LOCAL_AGENT','QUEUED',1,now());
    INSERT INTO public."QRCode"(id,code,"licenseeId","batchId","printJobId",status,"updatedAt")
    VALUES('${evidenceQrId}','synthetic-timeout-${evidenceQrId}','${ids.licenseeA}','${ids.raceBatch}','${evidenceJobId}','ALLOCATED',now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","issuedItems","updatedAt")
    VALUES('${evidenceSessionId}','${evidenceJobId}','${ids.raceBatch}','${ids.maker}','${ids.registration}','${ids.printer}','ACTIVE',1,0,now());
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","updatedAt")
    VALUES('${evidenceItemId}','${evidenceSessionId}','${evidenceQrId}','synthetic-timeout','RESERVED','QUEUED',now());`);
  const timeoutClaim = evidenceClaim('evidence_claim_timeout_0001');
  assert.equal(json(app, evidenceReceipt('INTENT', timeoutClaim.attemptId, 'evidence_intent_timeout_1')).authorized, true);
  psql(admin, `UPDATE public."PrintItem" SET "dispatchMetadata"=jsonb_set("dispatchMetadata",'{claimExpiresAt}',to_jsonb(now()-interval '1 minute')) WHERE id='${evidenceItemId}'`);
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',1)`), '1');
  assert.equal(psql(admin, `SELECT state||':'||"pipelineState" FROM public."PrintItem" WHERE id='${evidenceItemId}'`), 'ISSUED:NEEDS_OPERATOR_ACTION',
    'a committed intent with no response or ACK must become an actionable fenced state');
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('RECOVER_UNSUBMITTED','${requestId()}',1)`), '0');
  assert.equal(json(app, evidenceReceipt('ACK', timeoutClaim.attemptId, 'evidence_ack_timeout_01')).operation, 'ACK');
  assert.equal(json(app, evidenceReceipt('CONFIRM', timeoutClaim.attemptId, 'evidence_confirm_late_1')).operation, 'CONFIRM');
  assert.equal(psql(admin, `SELECT status FROM public."QRCode" WHERE id='${evidenceQrId}'`), 'PRINTED',
    'late signed confirmation remains admissible after a protected timeout');
  psql(admin, `DELETE FROM public."PrintItemEvent" WHERE "printItemId"='${evidenceItemId}';
    DELETE FROM public."PrintAuditEvent" WHERE "printJobId"='${evidenceJobId}';
    DELETE FROM public."PrintItem" WHERE id='${evidenceItemId}';
    DELETE FROM public."QRCode" WHERE id='${evidenceQrId}';
    DELETE FROM public."PrintSession" WHERE id='${evidenceSessionId}';
    DELETE FROM public."PrintJob" WHERE id='${evidenceJobId}';
    UPDATE public."Batch" SET "lifecycleState"='PRINT_ACKNOWLEDGED',"printedAt"=NULL WHERE id='${ids.raceBatch}';`);
  const serializedOld='00000000-0000-4000-8000-000000000901',serializedNew='00000000-0000-4000-8000-000000000902';
  const serializedOldSession=randomUUID(),serializedNewSession=randomUUID(),serializedOldQr=randomUUID(),serializedNewQr=randomUUID();
  const serializedOldItem=randomUUID(),serializedNewItem=randomUUID();
  psql(admin,`INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"createdAt","updatedAt")
    VALUES('${serializedOld}','${ids.raceBatch}','${ids.maker}','${ids.printer}','SENT','LOCAL_AGENT','PRINTER_ACKNOWLEDGED',1,'1800-01-01',now()),
      ('${serializedNew}','${ids.raceBatch}','${ids.maker}','${ids.printer}','PENDING','LOCAL_AGENT','QUEUED',1,'1801-01-01',now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","issuedItems","updatedAt")
    VALUES('${serializedOldSession}','${serializedOld}','${ids.raceBatch}','${ids.maker}','${ids.registration}','${ids.printer}','ACTIVE',1,1,now()),
      ('${serializedNewSession}','${serializedNew}','${ids.raceBatch}','${ids.maker}','${ids.registration}','${ids.printer}','ACTIVE',1,0,now());
    INSERT INTO public."QRCode"(id,code,"licenseeId","batchId","printJobId",status,"updatedAt")
    VALUES('${serializedOldQr}','serialized-old-${serializedOldQr}','${ids.licenseeA}','${ids.raceBatch}','${serializedOld}','ALLOCATED',now()),
      ('${serializedNewQr}','serialized-new-${serializedNewQr}','${ids.licenseeA}','${ids.raceBatch}','${serializedNew}','ALLOCATED',now());
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","issuedAt","agentAckedAt","confirmationDeadlineAt","updatedAt")
    VALUES('${serializedOldItem}','${serializedOldSession}','${serializedOldQr}','serialized-old','AGENT_ACKED','PRINTER_ACKNOWLEDGED',now()-interval '20 minutes',now()-interval '20 minutes',now()-interval '10 minutes',now()),
      ('${serializedNewItem}','${serializedNewSession}','${serializedNewQr}','serialized-new','RESERVED','QUEUED',NULL,NULL,NULL,now());`);
  const serializedClaim=(nonce)=>`SELECT app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device',
    '${nonce}',now()::timestamp,'${requestId()}','CLAIM',NULL,NULL,'${ids.printer}','${hash(nonce)}',NULL,'{}'::jsonb)`;
  const holdTransition=async(sql,marker,role=app)=>{
    const holder=psqlAsync(role,`BEGIN; ${sql}; SELECT pg_sleep(4) /* ${marker} */; COMMIT`);
    let held=false;
    for(let attempt=0;attempt<120&&!held;attempt++){
      held=psql(admin,`SELECT count(*) FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND wait_event='PgSleep' AND query LIKE '%${marker}%'`) !== '0';
      if(!held)await new Promise(resolve=>setTimeout(resolve,25));
    }
    assert(held,`${marker}: transition must finish inside a still-open transaction`);
    const blocked=json(app,serializedClaim(`${marker}_claim`));
    assert.equal(blocked.available,false,`${marker}: no newer claim during uncertain transition`);
    assert.equal(psql(admin,`SELECT state FROM public."PrintItem" WHERE id='${serializedNewItem}'`),'RESERVED');
    const result=await holder;
    assert.equal(result.status,0,result.output);
  };
  await holdTransition(`SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${serializedOld}','STOP','Synthetic serial fence')`,'serial_stop');
  assert.equal(psql(admin,`SELECT status||':'||"pipelineState" FROM public."PrintJob" WHERE id='${serializedOld}'`),'STOPPED:NEEDS_OPERATOR_ACTION');
  psql(admin,`UPDATE public."PrintJob" SET status='SENT',"pipelineState"='PRINTER_ACKNOWLEDGED' WHERE id='${serializedOld}';
    UPDATE public."PrintSession" SET status='ACTIVE' WHERE id='${serializedOldSession}';
    UPDATE public."PrintItem" SET state='AGENT_ACKED',"pipelineState"='PRINTER_ACKNOWLEDGED' WHERE id='${serializedOldItem}';`);
  await holdTransition(`SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',1)`,'serial_reconcile',worker);
  assert.equal(psql(admin,`SELECT status||':'||"pipelineState" FROM public."PrintJob" WHERE id='${serializedOld}'`),'PAUSED:NEEDS_OPERATOR_ACTION');
  assert.equal(json(app,serializedClaim('serial_after_reconcile')).available,false);
  psql(admin,`DELETE FROM public."PrintItem" WHERE id IN ('${serializedOldItem}','${serializedNewItem}');
    DELETE FROM public."QRCode" WHERE id IN ('${serializedOldQr}','${serializedNewQr}');
    DELETE FROM public."PrintSession" WHERE id IN ('${serializedOldSession}','${serializedNewSession}');
    DELETE FROM public."PrintJob" WHERE id IN ('${serializedOld}','${serializedNew}');`);
  console.log('PASS PostgreSQL printer-scoped STOP/reconcile versus claim interleaving');
  const quorumBatchIds = quorumCases.map((entry) => `'${entry.batch}'`).join(",");
  const quorumJobIds = quorumCases.map((entry) => `'${entry.job}'`).join(",");
  const quorumQrIds = quorumCases.flatMap((entry) => entry.qrs).map((entry) => `'${entry.id}'`).join(",");
  psql(admin, `
    DELETE FROM public."PrintAuditEvent" WHERE "batchId" IN (${quorumBatchIds});
    DELETE FROM public."QRCode" WHERE id IN (${quorumQrIds});
    DELETE FROM public."PrintJob" WHERE id IN (${quorumJobIds});
    DELETE FROM public."Batch" WHERE id IN (${quorumBatchIds});
    ${quorumCases.map((entry) => `
      INSERT INTO public."Batch"(id,name,"licenseeId","manufacturerId","startCode","endCode","totalCodes","lifecycleState","sampleScanPolicy","updatedAt")
      VALUES('${entry.batch}','Quorum ${entry.key}','${ids.licenseeA}','${ids.maker}','${entry.qrs[0].displayCode}','${entry.qrs.at(-1).displayCode}',10,'PRINT_CONFIRMED','${JSON.stringify(entry.policy)}'::jsonb,now());
      INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"pipelineState",quantity,"confirmedAt","updatedAt")
      VALUES('${entry.job}','${entry.batch}','${ids.maker}','${ids.printer}','CONFIRMED','PRINT_CONFIRMED',10,now(),now());
      ${entry.qrs.map((qr) => `INSERT INTO public."QRCode"(id,code,"displayCode","licenseeId","batchId","printJobId",status,"updatedAt")
      VALUES('${qr.id}','${qr.code}','${qr.displayCode}','${ids.licenseeA}','${entry.batch}','${entry.job}','PRINTED',now());`).join("\n")}
    `).join("\n")}
  `);
  for (const entry of quorumCases) {
    let result;
    if (entry.key === "labels") {
      psql(admin, `INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType","actorId",metadata,"createdAt")
        VALUES('${randomUUID()}','${entry.batch}','${entry.job}','${entry.qrs[0].id}',
          'sample_scan_verified','${ids.maker}','{}'::jsonb,now())`);
    }
    for (const qr of entry.qrs.slice(entry.key === "labels" ? 1 : 0)) {
      result = json(app, `SELECT app_rls.printing_record_sample(
        '${caps.maker}','printing-sample-scan','${requestId()}','${entry.job}','${qr.code}','{}'::jsonb
      )`);
    }
    assert.equal(result.required, entry.required, `${entry.key} quorum requirement`);
    assert.equal(result.actual, entry.required, `${entry.key} quorum evidence count`);
    assert.equal(result.satisfied, true, `${entry.key} quorum satisfaction`);
    assert.equal(psql(admin, `SELECT "lifecycleState" FROM public."Batch" WHERE id='${entry.batch}'`), "SAMPLE_VERIFIED");
    if (entry.key === "labels") {
      assert.equal(json(app, `SELECT app_rls.printing_readiness('${caps.maker}','printing-readiness','${requestId()}',
        'RELEASE','${entry.batch}','{}'::jsonb)`).sampleCount, entry.required);
    }
  }
  denied(app, `SELECT app_rls.printing_release_batch(
    '${caps.maker}','printing-release','${requestId()}','${ids.batch}','APPROVE',NULL
  )`, /MAKER_CANNOT_APPROVE/);
  const released = json(app, `SELECT app_rls.printing_release_batch(
    '${caps.checker}','printing-release','${requestId()}','${ids.batch}','APPROVE','focused checker approval'
  )`);
  assert.equal(released.lifecycleState, "RELEASED");
  assert.equal(psql(admin, `SELECT code FROM public."QRCode" WHERE id='${ids.qr}'`), immutableCode);
  denied(app, `SELECT app_rls.printing_release_batch(
    '${caps.checker}','printing-release','${requestId()}','${ids.batch}','APPROVE',NULL
  )`, /BATCH_ALREADY_RELEASED/);
  denied(app, `SELECT app_rls.printing_create_job(
    '${caps.maker}','printing-create-job','${requestId()}','${ids.batch}','${ids.printer}',1,
    'LBL-0001','LBL-0001','LOCAL_AGENT','ZPL',NULL,
    '[{"qrCodeId":"${ids.qr}","tokenNonce":"${"a".repeat(64)}","tokenHash":"${hash("released-token")}","tokenIssuedAt":"${signedAt}","tokenExpiresAt":"${expires}"}]'::jsonb
  )`, /INVALID_STATE_TRANSITION/);

  const raceSql = (suffix, capability = caps.maker) => `SELECT app_rls.printing_create_job(
    '${capability}','printing-create-job','${requestId()}','${ids.raceBatch}','${ids.printer}',1,
    'LBL-0002','LBL-0002','LOCAL_AGENT','ZPL','${hash(`race-lock-${suffix}`)}',
    '[{"qrCodeId":"${ids.raceQr}","tokenNonce":"${suffix.repeat(64)}","tokenHash":"${hash(`race-token-${suffix}`)}","tokenIssuedAt":"${signedAt}","tokenExpiresAt":"${expires}"}]'::jsonb
  )`;
  denied(app, raceSql("e", caps.outsider), /PRINTING_BOUNDARY_DENIED/);
  psql(admin, `UPDATE public."Batch" SET "suspendedAt"=now() WHERE id='${ids.raceBatch}'`);
  denied(app, raceSql("d"), /INVALID_STATE_TRANSITION/);
  psql(admin, `UPDATE public."Batch" SET "suspendedAt"=NULL WHERE id='${ids.raceBatch}'`);
  const race = await Promise.all([psqlAsync(app, raceSql("b")), psqlAsync(app, raceSql("c"))]);
  assert.equal(race.filter((entry) => entry.status === 0).length, 1,
    `one concurrent print-job creation must win: ${JSON.stringify(race)}`);
  assert.equal(race.filter((entry) => entry.status !== 0).length, 1, "the conflicting print-job creation must fail closed");
  assert.match(race.find((entry) => entry.status !== 0).output, /ACTIVE_PRINT_JOB_EXISTS|BATCH_BUSY/);
  assert.equal(Number(psql(admin, `SELECT count(*) FROM public."PrintJob" WHERE "batchId"='${ids.raceBatch}'`)), 1);
  denied(app, `SELECT app_rls.printing_record_sample(
    '${caps.maker}','printing-sample-scan','${requestId()}','${created.job.id}','immutable-printing-race-code','{}'::jsonb
  )`, /QR_NOT_IN_PRINT_JOB/);

  const beforeAudit = Number(psql(admin, `SELECT count(*) FROM public."AuditLog" WHERE "entityId"='${ids.batch}'`));
  denied(app, `BEGIN; SELECT app_rls.printing_release_batch(
    '${caps.checker}','printing-release','${requestId()}','${ids.batch}','REJECT','rollback'
  ); SELECT 1/0; COMMIT`, /INVALID_STATE_TRANSITION|division by zero/);
  assert.equal(Number(psql(admin, `SELECT count(*) FROM public."AuditLog" WHERE "entityId"='${ids.batch}'`)), beforeAudit);

  denied(app, `SELECT app_rls.printing_worker_reconcile('RECONCILE_BATCHES','${requestId()}',10)`);
  denied(worker, `SELECT app_rls.printing_readiness('${caps.maker}','printing-readiness','${requestId()}','BATCH','${ids.batch}','{}'::jsonb)`);
  denied(worker, `SELECT app_rls.printing_test_label_job(NULL,'${requestId()}','CLAIM','${ids.printer}','{}'::jsonb,'{}'::jsonb)`);
  assert.doesNotThrow(() => psql(worker, `SELECT app_rls.printing_worker_reconcile('RECONCILE_BATCHES','${requestId()}',10)`));

  // A non-subject list must reach its unchanged tenant/actor authorization branch.
  const reissueId="50000000-0000-4000-8000-000000000901";
  psql(admin, `INSERT INTO public."PrintReissueRequest"(id,"originalPrintJobId","requestedByUserId","licenseeId","manufacturerId","batchId","requestedByRole","targetApproverRole",reason,"updatedAt")
    VALUES('${reissueId}','${created.job.id}','${ids.maker}','${ids.licenseeA}','${ids.maker}','${ids.batch}','MANUFACTURER_ADMIN','LICENSEE_ADMIN','Local list certification',now())`);
  const listSql=(cap,subject="NULL",options="{}")=>`SELECT app_rls.printing_readiness('${cap}','printing-readiness','${requestId()}','REISSUE_LIST',${subject},'${options}'::jsonb)`;
  assert(json(app,listSql(caps.checker)).some(row=>row.id===reissueId));
  assert(json(app,listSql(caps.maker)).some(row=>row.id===reissueId));
  psql(admin,`UPDATE public."Batch" SET "manufacturerId"='${ids.outsider}' WHERE id='${ids.batch}'`);
  assert.deepEqual(json(app,listSql(caps.maker)),[]);
  psql(admin,`UPDATE public."Batch" SET "manufacturerId"='${ids.maker}' WHERE id='${ids.batch}'; DELETE FROM public."ManufacturerLicenseeLink" WHERE "manufacturerId"='${ids.maker}' AND "licenseeId"='${ids.licenseeA}'; INSERT INTO public."ManufacturerLicenseeLink"("manufacturerId","licenseeId","isPrimary","updatedAt") VALUES('${ids.maker}','${ids.licenseeB}',true,now())`);
  assert.deepEqual(json(app,listSql(caps.maker)),[]);
  assert.deepEqual(json(app,`SET app.printing_licensee_id='${ids.licenseeA}'; ${listSql(caps.maker)}`),[]);
  psql(admin,`DELETE FROM public."ManufacturerLicenseeLink" WHERE "manufacturerId"='${ids.maker}'; INSERT INTO public."ManufacturerLicenseeLink"("manufacturerId","licenseeId","isPrimary","updatedAt") VALUES('${ids.maker}','${ids.licenseeA}',true,now())`);
  assert(json(app,listSql(caps.maker)).some(row=>row.id===reissueId));
  assert.deepEqual(json(app,listSql(caps.outsider)),[]);
  psql(admin,`UPDATE public."User" SET "orgId"='${ids.orgB}' WHERE id='${ids.checker}'`);
  assert.deepEqual(json(app,listSql(caps.checker)),[]);
  psql(admin,`UPDATE public."User" SET "orgId"='${ids.orgA}' WHERE id='${ids.checker}'; UPDATE public."Licensee" SET "isActive"=false WHERE id='${ids.licenseeA}'`);
  assert.deepEqual(json(app,listSql(caps.checker)),[]);
  assert.deepEqual(json(app,listSql(caps.maker)),[]);
  psql(admin,`UPDATE public."Licensee" SET "isActive"=true WHERE id='${ids.licenseeA}'`);
  assert(json(app,listSql(caps.checker,"'00000000-0000-4000-8000-000000000000'")).some(row=>row.id===reissueId));
  assert.deepEqual(json(app,`SET app.role='SUPER_ADMIN'; SET app.printing_licensee_id='${ids.licenseeA}'; ${listSql(caps.outsider)}`),[]);
  denied(app,listSql("")); denied(app,listSql("Z".repeat(43)));
  denied(app,`SET app.auth_session_verified='1'; SET app.printing_role='SUPER_ADMIN'; ${listSql("")}`);
  denied(app,`SELECT * FROM public."PrintReissueRequest" LIMIT 1`);
  psql(admin,`UPDATE public."User" SET role='MANUFACTURER_ADMIN' WHERE id='${ids.outsider}'`);
  assert.deepEqual(json(app,listSql(caps.outsider)),[]);
  psql(admin,`UPDATE public."User" SET role='ORG_ADMIN' WHERE id='${ids.outsider}'`);
  denied(app,listSql(caps.outsider));
  psql(admin,`UPDATE public."User" SET role='LICENSEE_ADMIN' WHERE id='${ids.outsider}'`);
  for(const role of ['SUPER_ADMIN','PLATFORM_SUPER_ADMIN']) {
    psql(admin,`UPDATE public."User" SET role='${role}' WHERE id='${ids.checker}'`);
    assert(json(app,listSql(caps.checker,"NULL",'{"limit":1}')).some(row=>row.id===reissueId));
    assert(json(app,listSql(caps.checker,"NULL",'{"limit":10000}')).length<=200);
  }
  psql(admin,`UPDATE public."User" SET role='LICENSEE_ADMIN',"isActive"=false WHERE id='${ids.checker}'`);
  denied(app,listSql(caps.checker));
  psql(admin,`UPDATE public."User" SET "isActive"=true WHERE id='${ids.checker}'; UPDATE public."RefreshToken" SET "sessionCapabilityRevokedAt"=now() WHERE id='${ids.checkerRefresh}'`);
  denied(app,listSql(caps.checker));
  psql(admin,`UPDATE public."RefreshToken" SET "sessionCapabilityRevokedAt"=NULL WHERE id='${ids.checkerRefresh}'`);

  process.env.NODE_ENV="test";
  process.env.JWT_SECRET="local-printing-http-certification-secret-only";
  process.env.DATABASE_URL=app;
  const { createBackendApp }=require("../../../dist/app");
  const { signAccessToken }=require("../../../dist/services/auth/tokenService");
  const { sealCookieToken }=require("../../../dist/services/auth/cookieTokenProtectionService");
  const server=await new Promise(resolve=>{const server=createBackendApp().listen(0,"127.0.0.1",()=>resolve(server));});
  const httpList=async(name,expected,extraHeaders={},endpoint="print-reissue-requests",httpServer=server)=>{
    const role=name==="maker"?"MANUFACTURER_ADMIN":"LICENSEE_ADMIN";
    const scopeVersion=name==="maker"?psql(admin,`SELECT to_char("updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') FROM public."ManufacturerLicenseeLink" WHERE "manufacturerId"='${ids.maker}' AND "licenseeId"='${ids.licenseeA}'`):null;
    const headers=name?{
      authorization:`Bearer ${signAccessToken({userId:ids[name],email:"printing-http@example.invalid",role,sessionId:ids[`${name}Refresh`],orgId:name==="outsider"?ids.orgB:ids.orgA,licenseeId:name==="outsider"?ids.licenseeB:ids.licenseeA,scopeVersion,authenticatedAt:new Date().toISOString()})}`,
      "x-database-session-capability":sealCookieToken(caps[name],"auth.database-session"),...extraHeaders,
    }:extraHeaders;
    const response=await fetch(`http://127.0.0.1:${httpServer.address().port}/api/manufacturer/${endpoint}`,{headers});
    assert.equal(response.status,expected,`printing list HTTP status ${response.status}`);
    return response.json();
  };
  try {
    assert((await httpList("checker",200)).data.some(row=>row.id===reissueId));
    assert((await httpList("maker",200)).data.some(row=>row.id===reissueId));
    assert((await httpList("checker",200,{"x-request-id":"not-a-uuid"})).data.some(row=>row.id===reissueId),
      "server request-ID normalization preserves authorized database-backed printing reads");
    assert.deepEqual((await httpList("outsider",200)).data,[]);
    await httpList(null,401);
    await httpList("checker",401,{"x-database-session-capability":"invalid"});
    psql(admin,`UPDATE public."User" SET "isActive"=false WHERE id='${ids.checker}'`);
    await httpList("checker",401);
    psql(admin,`UPDATE public."User" SET "isActive"=true WHERE id='${ids.checker}'`);
  } finally { await new Promise(resolve=>server.close(resolve)); }

  // Fence an eligible queued job while concurrent authenticated claims race
  // the request. Already accepted work remains acknowledgeable/confirmable.
  const maintenanceSql = (capability, operation) => `SELECT app_rls.printing_printer_administration(
    '${capability}','printing-printer-admin','${requestId()}','${operation}','${ids.printer}','{}'::jsonb)`;
  denied(app, maintenanceSql(caps.outsider, 'MAINTENANCE_REQUEST'), /PRINTING_BOUNDARY_DENIED|query returned no rows/);
  denied(app, `SELECT app_rls.printing_maintenance_gate('forged','REQUEST','forged','{}'::jsonb)`, /permission denied/);
  const diagnosticReservation=requestId();
  const reserveDiagnostic=id=>`SELECT app_rls.printing_printer_administration('${caps.maker}','printing-printer-admin','${id}','DIAGNOSTIC_LEASE','${ids.printer}','{}'::jsonb)`;
  json(app,reserveDiagnostic(diagnosticReservation));
  denied(app,reserveDiagnostic(diagnosticReservation),/DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  const nextDiagnostic=requestId();
  denied(app,reserveDiagnostic(nextDiagnostic),/DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  const completeDiagnostic=id=>`SELECT app_rls.printing_printer_administration('${caps.maker}','printing-printer-admin','${id}','DIAGNOSTIC_COMPLETE','${ids.printer}','{"outcome":"confirmed","deviceJobRef":"synthetic-odometer:1"}'::jsonb)`;
  const abortDiagnostic=id=>`SELECT app_rls.printing_printer_administration('${caps.maker}','printing-printer-admin','${id}','DIAGNOSTIC_ABORT','${ids.printer}','{"outcome":"pre_dispatch_rejected","reason":"synthetic baseline unavailable before transmission"}'::jsonb)`;
  const rejectedDiagnostic=requestId();
  denied(app,abortDiagnostic(requestId()),/PRINTING_MAINTENANCE_DENIED/);
  denied(app,abortDiagnostic(diagnosticReservation).replace('pre_dispatch_rejected','uncertain'),/PRINTING_MAINTENANCE_DENIED/);
  denied(app,`SELECT app_rls.printing_printer_administration('${caps.outsider}','printing-printer-admin','${diagnosticReservation}','DIAGNOSTIC_ABORT','${ids.printer}',
    '{"outcome":"pre_dispatch_rejected","reason":"forged"}'::jsonb)`,/PRINTING_BOUNDARY_DENIED/);
  json(app,completeDiagnostic(diagnosticReservation));
  json(app,reserveDiagnostic(rejectedDiagnostic));
  json(app,abortDiagnostic(rejectedDiagnostic));
  denied(app,abortDiagnostic(rejectedDiagnostic),/PRINTING_MAINTENANCE_DENIED/);
  denied(app,completeDiagnostic(rejectedDiagnostic),/PRINTING_MAINTENANCE_DENIED/);
  denied(app,reserveDiagnostic(rejectedDiagnostic),/DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  const diagnosticInventory=json(app,reserveDiagnostic(nextDiagnostic));
  assert.equal(diagnosticInventory.diagnostics[diagnosticReservation].state,'CONFIRMED','completed diagnostic history remains durable');
  assert.equal(diagnosticInventory.diagnostics[rejectedDiagnostic].state,'REJECTED_PRE_DISPATCH','proved pre-dispatch failure is terminal and auditable');
  assert.equal(diagnosticInventory.diagnostics[nextDiagnostic].state,'ACCEPTED');
  psql(admin,`UPDATE public."SystemCheckpoint" SET value=jsonb_set(value,ARRAY['diagnostics','${nextDiagnostic}','acceptedAt'],
    to_jsonb(now()-interval '2 days'),false) WHERE key LIKE 'connector-maintenance:%' AND value->'diagnostics' ? '${nextDiagnostic}'`);
  denied(app,reserveDiagnostic(requestId()),/DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  psql(admin, `UPDATE public."PrintJob" SET status='SENT' WHERE id='${created.job.id}';
    UPDATE public."PrintSession" SET status='ACTIVE' WHERE "printJobId"='${created.job.id}';
    UPDATE public."PrintItem" SET state='ISSUED' WHERE id='${claim.printItemId}';`);
  const issuedBefore = psql(admin, `SELECT count(*) FROM public."PrintItem" WHERE state='ISSUED'`);
  const fencing = psqlAsync(app, `BEGIN; ${maintenanceSql(caps.maker,'MAINTENANCE_REQUEST')};
    SELECT pg_sleep(1.5) /* connector_maintenance_race */; COMMIT;`);
  let fenceHeld = false;
  for (let probe = 0; probe < 100 && !fenceHeld; probe++) {
    fenceHeld = Number(psql(admin, `SELECT count(*) FROM pg_stat_activity WHERE pid<>pg_backend_pid()
      AND query LIKE '%connector_maintenance_race%' AND wait_event='PgSleep'`)) > 0;
    if (!fenceHeld) await new Promise(resolve => setTimeout(resolve, 25));
  }
  if(!fenceHeld) assert.equal((await fencing).status,0,'maintenance request must succeed before its race can be certified');
  assert(fenceHeld, 'maintenance transaction must hold its lock before racing claims');
  const fencedClaims = await Promise.all(Array.from({ length: 4 }, (_, index) => psqlAsync(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','maintenance_race_${index}',now()::timestamp,
    '${requestId()}','CLAIM','${requestId()}',NULL,'${ids.printer}',NULL,NULL,'{}'::jsonb)`)));
  assert.equal((await fencing).status, 0);
  for (const result of fencedClaims) {
    assert.notEqual(result.status, 0);
    assert.match(result.output, /CONNECTOR_MAINTENANCE_FENCED/);
  }
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintItem" WHERE state='ISSUED'`), issuedBefore);
  const fenceStatus = json(app, maintenanceSql(caps.maker,'MAINTENANCE_STATUS'));
  assert.equal(fenceStatus.state,'DISPATCH_FENCED');
  const advisoryHolder = new PrismaClient({ datasources: { db: { url: admin } } });
  try {
    await advisoryHolder.$transaction(async tx => {
      await tx.$queryRawUnsafe(`SELECT pg_advisory_xact_lock(hashtextextended('printing_printer_${ids.printer}',0))::text AS held`);
      const lockedClaim = await psqlAsync(app, `SELECT app_rls.printing_connector_event(
        '${ids.registration}','printing-agent','printing-device','maintenance_lock_race_1',now()::timestamp,
        '${requestId()}','CLAIM','${requestId()}',NULL,'${ids.printer}',NULL,NULL,'{}'::jsonb)`);
      assert.notEqual(lockedClaim.status, 0, `fenced claim returned ${lockedClaim.output}`);
      assert.match(lockedClaim.output, /CONNECTOR_MAINTENANCE_FENCED/);
    }, { timeout: 10000 });
  } finally { await advisoryHolder.$disconnect(); }
  assert.equal(fenceStatus.upgradeAllowed,false,'backend fencing alone must never authorize legacy replacement');
  const settledLocalDiagnostics=json(app,maintenanceSql(caps.maker,'MAINTENANCE_INVENTORY'));
  assert.equal(settledLocalDiagnostics.inventory.localDiagnostics.length,0,
    'physically confirmed local diagnostic history does not require reconciliation');
  const fencedAck = json(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','maintenance_ack_1',now()::timestamp,
    '${requestId()}','ACK','${created.job.id}','${claim.printItemId}','${ids.printer}','${hash('maint-ack')}','synthetic-spool','{}'::jsonb)`);
  assert.equal(fencedAck.operation,'ACK');
  const fencedConfirmation = json(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','maintenance_confirm',now()::timestamp,
    '${requestId()}','CONFIRM','${created.job.id}','${claim.printItemId}','${ids.printer}','${hash('maint-confirm')}','synthetic-spool','{}'::jsonb)`);
  assert.equal(fencedConfirmation.operation,'CONFIRM');

  const maintainedSession=requestId();
  json(app,open(maintainedSession,maintainedSession).replaceAll(ids.discoveredPrinter,ids.printer));
  json(app,advance(maintainedSession,1).replaceAll(ids.discoveredPrinter,ids.printer));
  denied(app,socketClaim(maintainedSession).replaceAll(ids.discoveredPrinter,ids.printer),/CONNECTOR_MAINTENANCE_FENCED/);
  denied(app, `SELECT app_rls.printing_test_label_job(NULL,'${requestId()}','CLAIM','${ids.printer}',
    jsonb_build_object('registrationId','${ids.registration}','agentId','printing-agent','deviceFingerprint','printing-device',
      'nonce','maintenance_diagnostic_claim','issuedAt',now()),'{}'::jsonb)`,/CONNECTOR_MAINTENANCE_FENCED/);
  const gatewayPrinter=randomUUID(), directPrinter=randomUUID(),gatewaySecret=hash('disposable-maintenance-gateway');
  psql(admin,`INSERT INTO public."Printer"(id,name,"connectionType","commandLanguage","deliveryMode","gatewayId","gatewaySecretHash","orgId","licenseeId","assignedUserId","isActive","updatedAt")
    VALUES('${gatewayPrinter}','isolated gateway','NETWORK_DIRECT','ZPL','SITE_GATEWAY','isolated-maintenance-gateway','${gatewaySecret}','${ids.orgA}','${ids.licenseeA}','${ids.maker}',true,now()),
    ('${directPrinter}','isolated direct','NETWORK_DIRECT','ZPL','DIRECT',NULL,NULL,'${ids.orgA}','${ids.licenseeA}','${ids.maker}',true,now());
    UPDATE public."PrintJob" SET "printerId"='${directPrinter}',"printMode"='NETWORK_DIRECT' WHERE "batchId"='${ids.raceBatch}';
    UPDATE public."PrintSession" SET "printerId"='${directPrinter}' WHERE "batchId"='${ids.raceBatch}';`);
  const gatewayCheck=(diagnosticRequestId)=>`SELECT app_rls.printing_gateway_job('isolated-maintenance-gateway','${gatewaySecret}','${requestId()}','CHECK_DISPATCH','NETWORK_DIRECT',NULL,NULL,
    '${JSON.stringify(diagnosticRequestId?{diagnosticRequestId}:{})}'::jsonb)`;
  const gatewayDiagnostic=(operation,id)=>`SELECT app_rls.printing_printer_administration('${caps.maker}','printing-printer-admin','${id}','${operation}','${gatewayPrinter}',
    '${operation==='DIAGNOSTIC_COMPLETE'?'{"outcome":"confirmed","deviceJobRef":"synthetic-odometer:2"}':'{}'}'::jsonb)`;
  assert.equal(json(app,gatewayCheck()).allowed,true);
  const gatewayLease=requestId();
  json(app,gatewayDiagnostic('DIAGNOSTIC_LEASE',gatewayLease));
  denied(app,gatewayCheck(),/DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  denied(app,`SELECT app_rls.printing_gateway_job('isolated-maintenance-gateway','${gatewaySecret}','${requestId()}','CLAIM','NETWORK_DIRECT',NULL,NULL,'{}'::jsonb)`,
    /DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  denied(app,gatewayCheck(requestId()),/DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  assert.equal(json(app,gatewayCheck(gatewayLease)).allowed,true,'gateway diagnostic may claim only its own lease');
  denied(app,gatewayDiagnostic('DIAGNOSTIC_LEASE',requestId()),/DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  json(app,gatewayDiagnostic('DIAGNOSTIC_COMPLETE',gatewayLease));
  assert.equal(json(app,gatewayCheck()).allowed,true,'completed diagnostic history must not block later work');
  const concurrentLeases=[requestId(),requestId()];
  const leaseRace=await Promise.all(concurrentLeases.map(id=>psqlAsync(app,gatewayDiagnostic('DIAGNOSTIC_LEASE',id))));
  assert.equal(leaseRace.filter(result=>result.status===0).length,1,'one concurrent diagnostic may own physical evidence');
  assert.match(leaseRace.find(result=>result.status!==0).output,/DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  denied(app,`SELECT app_rls.printing_printer_administration('${caps.outsider}','printing-printer-admin','${requestId()}','DIAGNOSTIC_COMPLETE','${gatewayPrinter}',
    '{"outcome":"confirmed","deviceJobRef":"forged"}'::jsonb)`,/PRINTING_BOUNDARY_DENIED/);
  const winningLease=concurrentLeases[leaseRace.findIndex(result=>result.status===0)];
  json(app,gatewayDiagnostic('DIAGNOSTIC_COMPLETE',winningLease));
  assert.equal(json(app,gatewayCheck()).allowed,true);
  await require('./gatewayClaimLifecycleFixture')({admin,worker,app,capability:caps.maker,psql,appFactory:createBackendApp,printerId:gatewayPrinter,batchId:ids.raceBatch,secret:'disposable-maintenance-gateway',hash});
  // Restore the worker-race fixture's transport after gateway failure injection.
  psql(admin,`UPDATE public."PrintJob" SET "printerId"='${directPrinter}',"printMode"='NETWORK_DIRECT',status='PENDING',"pipelineState"='QUEUED' WHERE "batchId"='${ids.raceBatch}';
    UPDATE public."PrintSession" SET "printerId"='${directPrinter}',status='ACTIVE' WHERE "batchId"='${ids.raceBatch}';
    UPDATE public."PrintItem" pi SET state='RESERVED',"pipelineState"='QUEUED',"agentAckedAt"=NULL,
      "dispatchedAt"=NULL,"dispatchMetadata"=NULL,"printConfirmedAt"=NULL FROM public."PrintSession" ps WHERE ps.id=pi."printSessionId" AND ps."batchId"='${ids.raceBatch}';`);
  const directDiagnostic=(operation,id)=>`SELECT app_rls.printing_printer_administration('${caps.maker}','printing-printer-admin','${id}','${operation}','${directPrinter}',
    '${operation==='DIAGNOSTIC_COMPLETE'?'{"outcome":"confirmed","deviceJobRef":"synthetic-odometer:3"}':'{}'}'::jsonb)`;
  const workerClaim=()=>`SELECT app_rls.printing_worker_network_job('CLAIM_DIRECT','${requestId()}',NULL,'{}'::jsonb)`;
  const directLease=requestId();
  json(app,directDiagnostic('DIAGNOSTIC_LEASE',directLease));
  assert.equal(json(app,gatewayCheck()).allowed,true,'a separate physical printer remains dispatchable');
  denied(worker,workerClaim(),/DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  json(app,directDiagnostic('DIAGNOSTIC_COMPLETE',directLease));
  assert.equal(json(worker,workerClaim()).available,true,'completed diagnostic permits a new physical reservation');
  denied(app,directDiagnostic('DIAGNOSTIC_LEASE',requestId()),/DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  psql(admin,`UPDATE public."PrintItem" pi SET state='FAILED',"agentAckedAt"=now() FROM public."PrintSession" ps
    WHERE ps.id=pi."printSessionId" AND ps."batchId"='${ids.raceBatch}'`);
  denied(app,directDiagnostic('DIAGNOSTIC_LEASE',requestId()),/DIAGNOSTIC_RECONCILIATION_REQUIRED/);
  psql(admin,`UPDATE public."PrintJob" SET status='PENDING',"pipelineState"='QUEUED' WHERE "batchId"='${ids.raceBatch}';
    UPDATE public."PrintItem" pi SET state='RESERVED',"pipelineState"='QUEUED',"agentAckedAt"=NULL FROM public."PrintSession" ps WHERE ps.id=pi."printSessionId" AND ps."batchId"='${ids.raceBatch}';`);
  await require('./backendNetworkLifecycleFixture')({admin,worker,app,capability:caps.maker,psql,printerId:directPrinter,gatewayPrinterId:gatewayPrinter,batchId:ids.raceBatch,foreignItemId:claim.printItemId});
  json(app,maintenanceSql(caps.maker,'MAINTENANCE_REQUEST').replace(ids.printer,gatewayPrinter));
  json(app,maintenanceSql(caps.maker,'MAINTENANCE_REQUEST').replace(ids.printer,directPrinter));
  const networkAttempts=psql(admin,`SELECT sum("attemptCount") FROM public."PrintItem"`);
  for(const operation of ['CLAIM','CHECK_DISPATCH']) {
    denied(app,`SELECT app_rls.printing_gateway_job('isolated-maintenance-gateway','${gatewaySecret}','${requestId()}','${operation}','NETWORK_DIRECT',NULL,NULL,'{}'::jsonb)`,/CONNECTOR_MAINTENANCE_FENCED/);
  }
  denied(worker,`SELECT app_rls.printing_worker_network_job('CLAIM_DIRECT','${requestId()}',NULL,'{}'::jsonb)`,/CONNECTOR_MAINTENANCE_FENCED/);
  denied(app,maintenanceSql(caps.maker,'DIAGNOSTIC_LEASE').replace(ids.printer,directPrinter),/CONNECTOR_MAINTENANCE_FENCED/);
  assert.equal(psql(admin,`SELECT sum("attemptCount") FROM public."PrintItem"`),networkAttempts,'fenced gateway, worker and diagnostic paths cannot reserve additional physical work');
  // Real authenticated route and FORCE-RLS database; disposable evidence key.
  const authority=generateKeyPairSync('ed25519');
  process.env.CONNECTOR_ISOLATION_AUTHORITY_PUBLIC_KEY_PEM=authority.publicKey.export({type:'spki',format:'pem'}).toString();
  const { getConnectorReleaseManifest } = require('../../../dist/services/connectorReleaseService');
  const { getConnectorUpgradeCertificationPermit } = require('../../../dist/services/connectorUpgradeCertification');
  const releases = getConnectorReleaseManifest().releases;
  const bridge = releases.find(release => release.version === '2026.11.29.3');
  const recoveryRelease = releases.find(release => release.version === '2026.11.29.4');
  const permitEnv = ['GIT_SHA', 'RELEASE_GIT_SHA', 'CONNECTOR_UPGRADE_CERTIFICATION_PERMIT'];
  const previousPermitEnv = permitEnv.map(key => process.env[key]);
  const backendSourceSha = process.env.GIT_SHA || hash('disposable-backend').slice(0, 40);
  process.env.GIT_SHA = process.env.RELEASE_GIT_SHA = backendSourceSha;

  const certifyHop = (identity, release, sourceVersion) => {
    const candidate = release.certification;
    const binding = {
      ...identity, sourceVersion, targetVersion: release.version,
      sourceSha256: candidate.upgradeSources.find(source => source.version === sourceVersion).runtimeSha256,
      targetSha256: candidate.runtimeSha256, installerSha256: candidate.installerSha256,
    };
    const { attemptId, manufacturerId, tenantId, agentId, deviceFingerprint, printerId, registrationId } = binding;
    const permit = {
      attemptId, manufacturerId, tenantId, agentId, deviceFingerprint, printerId, registrationId,
      sourceVersion, targetVersion: release.version, sourceRuntimeSha256: binding.sourceSha256,
      targetRuntimeSha256: binding.targetSha256, targetInstallerSha256: binding.installerSha256,
      targetSourceSha: candidate.targetSourceSha, backendSourceSha,
      issuedAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 60 * 60_000).toISOString(),
    };
    process.env.CONNECTOR_UPGRADE_CERTIFICATION_PERMIT = JSON.stringify(permit);
    assert.deepEqual(getConnectorUpgradeCertificationPermit(), permit, 'fixture must use the manifest-qualified upgrade hop');
    return binding;
  };
  const preserveUnissuedSql = readFileSync(path.join(__dirname,
    "../../../../scripts/rls/production-successor/connector-upgrade-preserve-unissued/forward.sql"), "utf8")
    .replaceAll("mscqr_prd_rls_phase2_", "mscqr_rls_cert_");
  psql(admin, `BEGIN;
${preserveUnissuedSql}
COMMIT;`);
  const maintenanceServer=await new Promise(resolve=>{const server=createBackendApp().listen(0,'127.0.0.1',()=>resolve(server));});
  let lastAuthorizeEvidence;
  const postMaintenance=async(name,body,expected,printerId=ids.printer)=>{
    if(body?.action==='authorize' && body.evidence?.signature!=='AAAA' && !JSON.parse(body.evidence.statement).challengeId) {
      const statement=JSON.parse(body.evidence.statement);
      const challengeId=randomUUID();
      const proofSha256=hash(challengeId);
      const challenge={purpose:'mscqr-connector-upgrade-device-proof-v1',attemptId:statement.binding.attemptId,
        challengeId,nonce:'N'.repeat(43),agentId:statement.binding.agentId,
        deviceFingerprint:statement.binding.deviceFingerprint,manufacturerId:statement.binding.manufacturerId,
        tenantId:statement.binding.tenantId,printerId:statement.binding.printerId,
        registrationId:statement.binding.registrationId,sourceVersion:statement.binding.sourceVersion,
        currentVersion:statement.binding.sourceVersion,
        targetVersion:statement.binding.targetVersion,expiresAt:new Date(Date.now()+120000).toISOString()};
      const redis=await require('../../../dist/services/redisService').getRedisClient();
      assert(redis,'disposable PostgreSQL certification requires Redis for device proof');
      await redis.set(`connector-upgrade:attempt:${challenge.attemptId}`,
        JSON.stringify({...Object.fromEntries(['agentId','deviceFingerprint','manufacturerId','tenantId','printerId',
          'registrationId','sourceVersion','targetVersion'].map(key=>[key,challenge[key]])),
          fenceRequestId:statement.binding.fenceRequestId,historicalSession:false}), 'PX',900000);
      await redis.set(`connector-upgrade:proof:${challengeId}`,JSON.stringify({challenge,proofSha256}),'PX',120000);
      const withProof={...statement,challengeId,deviceProofSha256:proofSha256};
      if(typeof statement.padding==='string') {
        // Preserve the signed-size boundary exercised by the history fixture.
        const added=JSON.stringify(withProof).length-body.evidence.statement.length;
        if(added>0 && withProof.padding.length>=added) withProof.padding=withProof.padding.slice(added);
      }
      const next=JSON.stringify(withProof);
      body={...body,evidence:{statement:next,signature:require('crypto').sign(null,Buffer.from(next),authority.privateKey).toString('base64')}};
      lastAuthorizeEvidence=body.evidence;
    }
    const role=name==='maker'?'MANUFACTURER_ADMIN':'LICENSEE_ADMIN';
    const scopeVersion=name==='maker'?psql(admin,`SELECT to_char("updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') FROM public."ManufacturerLicenseeLink" WHERE "manufacturerId"='${ids.maker}' AND "licenseeId"='${ids.licenseeA}'`):null;
    const headers=name?{authorization:`Bearer ${signAccessToken({userId:ids[name],email:'printing-http@example.invalid',role,sessionId:ids[`${name}Refresh`],orgId:name==='outsider'?ids.orgB:ids.orgA,licenseeId:name==='outsider'?ids.licenseeB:ids.licenseeA,scopeVersion,authenticatedAt:new Date().toISOString()})}`,
      // Synchronous bulk fixture setup can outlive HTTP keep-alive timers.
      // Use a fresh connection; never retry a one-use authorization request.
      'x-database-session-capability':sealCookieToken(caps[name],'auth.database-session'),'content-type':'application/json',connection:'close'}:{'content-type':'application/json',connection:'close'};
    const response=await fetch(`http://127.0.0.1:${maintenanceServer.address().port}/api/manufacturer/printers/${printerId}/maintenance`,{method:'POST',headers,body:JSON.stringify(body)});
    const result=await response.json();
    if(expected!==undefined)assert.equal(response.status,expected,JSON.stringify(result));
    return {status:response.status,...result};
  };
  try {
    await postMaintenance(null,{action:'inventory'},401);
    await postMaintenance('outsider',{action:'inventory'},403);
    const snapshot=(await postMaintenance('maker',{action:'inventory'},200)).data;
    assert(snapshot.inventory.settledHistory.items>0,'inventory summary must see real FORCE-RLS protected history');
    assert.equal(snapshot.inventory.items.length,0,'the previously confirmed items are settled, not unresolved work');
    assert(snapshot.inventory.settledDiagnostics>=1,'completed diagnostic history remains auditable without individual reconciliation');
    assert.equal(snapshot.inventory.diagnostics[diagnosticReservation],undefined);
    assert.equal(snapshot.inventory.diagnostics[nextDiagnostic].state,'ACCEPTED','expired ambiguous diagnostic remains unresolved');
    const binding=certifyHop({printerId:ids.printer,registrationId:ids.registration,tenantId:ids.orgA,manufacturerId:ids.maker,
      agentId:'printing-agent',deviceFingerprint:'printing-device',publicKeySha256:hash(signingPublicKey),fenceRequestId:snapshot.requestId,attemptId:randomUUID(),
      statePath:'C:\\isolated-fixture\\.authenticqr\\local-print-agent-state.json',protocolVersion:'local-agent-direct-v2',...Object.fromEntries(['stateSha256','stateDiscoverySha256','configurationSha256','startupSha256','wrapperSha256','payloadSha256','sourcePayloadSha256','uninstallerSha256','uninstallDataSha256','uninstallRegistrationSha256'].map(field=>[field,hash(field)]))}, bridge, '2026.11.24.1');
    const reconciliations=[...snapshot.inventory.items.map(item=>({itemId:item.id,outcome:'VOID_NO_REPLAY',reference:'isolated-synthetic-reconciliation'})),
      ...Object.keys(snapshot.inventory.diagnostics).map(diagnosticId=>({diagnosticId,outcome:'VOID_NO_REPLAY',reference:'isolated-synthetic-diagnostic'})),
      ...snapshot.inventory.localDiagnostics.map(entry=>({diagnosticId:entry.job.testJobId,outcome:'VOID_NO_REPLAY',reference:'isolated-synthetic-local-diagnostic'}))];
    const statement={purpose:'mscqr-legacy-connector-isolation-v1',binding,workDigest:snapshot.workDigest,verifiedAt:new Date().toISOString(),expiresAt:new Date(Date.now()+600000).toISOString(),
      isolationEvidence:[{kind:'dispatch-isolation',sha256:hash('isolated'),reference:'disposable-environment'},{kind:'connector-work-inventory',sha256:hash('inventory'),reference:'simulated-transport'}],reconciliations};
    const signedEvidence=value=>{const statement=JSON.stringify(value);return {statement,signature:require('crypto').sign(null,Buffer.from(statement),authority.privateKey).toString('base64')};};
    await postMaintenance('maker',{action:'authorize',evidence:{...signedEvidence(statement),signature:'AAAA'}},409);
    // Empty reconciliation is valid for this now-settled workset. The history
    // fixture below requires every entry for a real three-item unresolved set.
    await postMaintenance('maker',{action:'authorize',evidence:signedEvidence({...statement,binding:{...binding,tenantId:ids.orgB}})},409);
    await postMaintenance('maker',{action:'authorize',evidence:signedEvidence({...statement,binding:{...binding,deviceFingerprint:'wrong-device'}})},409);
    // Earlier lifecycle cases share the same actor quota; isolate the renewal
    // assertions without changing the production rate limit.
    const rateRedis=await require('../../../dist/services/redisService').getRedisClient();
    assert(rateRedis);
    const routeKey=require('../../../dist/middleware/publicRateLimit').buildPublicActorRateLimitKey(
      {user:{userId:ids.maker}},'print.mutation',req=>req.user.userId);
    await rateRedis.del(`rl:${routeKey}`);
    const authorityResult=await postMaintenance('maker',{action:'authorize',evidence:signedEvidence(statement)},200);
    const recoveredAuthorization=await postMaintenance('maker',{action:'authorize',evidence:lastAuthorizeEvidence},200);
    assert.equal(recoveredAuthorization.data.token,authorityResult.data.token,'lost response must recover the same authorization');
    const expiredChallengeId=randomUUID();
    const expiredProofSha256=hash(expiredChallengeId);
    const expiredStatement={...statement,challengeId:expiredChallengeId,deviceProofSha256:expiredProofSha256};
    const expiredChallenge={purpose:'mscqr-connector-upgrade-device-proof-v1',attemptId:binding.attemptId,
      challengeId:expiredChallengeId,nonce:'N'.repeat(43),agentId:binding.agentId,
      deviceFingerprint:binding.deviceFingerprint,manufacturerId:binding.manufacturerId,tenantId:binding.tenantId,
      printerId:binding.printerId,registrationId:binding.registrationId,sourceVersion:binding.sourceVersion,
      currentVersion:binding.sourceVersion,targetVersion:binding.targetVersion,
      expiresAt:new Date(Date.now()-1000).toISOString()};
    const expiredRedis=await require('../../../dist/services/redisService').getRedisClient();
    await expiredRedis.set(`connector-upgrade:proof:${expiredChallengeId}`,
      JSON.stringify({challenge:expiredChallenge,proofSha256:expiredProofSha256}),'PX',120000);
    await postMaintenance('maker',{action:'authorize',evidence:signedEvidence(expiredStatement)},403);
    let token=authorityResult.data.token;
    await postMaintenance('maker',{action:'consume',token,binding:{...binding,attemptId:randomUUID()}},403);
    const consumeResults=await Promise.all([postMaintenance('maker',{action:'consume',token,binding}),postMaintenance('maker',{action:'consume',token,binding})]);
    assert.deepEqual(consumeResults.map(result=>result.status).sort(),[200,200],'identical concurrent consumption must be safe to retry');
    await postMaintenance('maker',{action:'verify',token,binding},200);
    const expiredToken=token;
    psql(admin,`UPDATE public."SystemCheckpoint" SET value=jsonb_set(value,'{upgrade,expiresAt}',to_jsonb((clock_timestamp()-interval '1 second')::text))
      WHERE key LIKE 'connector-maintenance:%' AND value->'upgrade'->'binding'->>'attemptId'='${binding.attemptId}'`);
    await postMaintenance('maker',{action:'verify',token,binding},403);
    const renewal={...statement,verifiedAt:new Date().toISOString(),expiresAt:new Date(Date.now()+600000).toISOString()};
    token=(await postMaintenance('maker',{action:'authorize',evidence:signedEvidence(renewal)},200)).data.token;
    await postMaintenance('maker',{action:'consume',token,binding},200);
    await postMaintenance('maker',{action:'verify',token:expiredToken,binding},403);
    await postMaintenance('maker',{action:'verify',token,binding},200);
    assert.equal(psql(admin,`SELECT state FROM public."PrintItem" WHERE id='${claim.printItemId}'`),'PRINT_CONFIRMED','authorization must not reset lifecycle records');
    const releaseStatement={...statement,purpose:'mscqr-upgrade-verification-v1',tokenHash:hash(token),runtime:{version:binding.targetVersion,sha256:binding.targetSha256,
      agentId:binding.agentId,deviceFingerprint:binding.deviceFingerprint,processCount:1,verificationSha256:hash('disposable-runtime-verification')}};
    await postMaintenance('maker',{action:'release',evidence:signedEvidence(statement)},409);
    await postMaintenance('maker',{action:'release',evidence:signedEvidence({...releaseStatement,
      isolationEvidence:[statement.isolationEvidence[0],{...statement.isolationEvidence[1],sha256:hash('changed-journal')}],
    })},403);
    await postMaintenance('maker',{action:'release',evidence:signedEvidence({...releaseStatement,runtime:{...releaseStatement.runtime,processCount:2}})},403);
    const releaseStatusSql=bound=>`SELECT app_rls.printing_upgrade_handoff('RELEASE_STATUS','${hash(token)}','${JSON.stringify(bound)}'::jsonb)`;
    denied(app,releaseStatusSql(binding),/UPGRADE_HANDOFF_DENIED/);
    const released=await postMaintenance('maker',{action:'release',evidence:signedEvidence(releaseStatement)},200);
    assert.equal(released.data.dispatchFenced,false);
    assert.equal(json(app,maintenanceSql(caps.maker,'MAINTENANCE_STATUS')).state,'ACTIVE');
    assert.deepEqual(json(app,releaseStatusSql(binding)),{released:true,dispatchFenced:false,binding});
    denied(app,releaseStatusSql({...binding,printerId:randomUUID()}),/UPGRADE_HANDOFF_DENIED/);
    await require('./maintenanceHistoryFixture')({admin,app,psql,psqlAsync,ids,capability:caps.maker,templateJobId:created.job.id,postMaintenance,binding,statement,signedEvidence,hash,
      authorizeFixtureHop: identity => certifyHop(identity, recoveryRelease, bridge.version)});
  } finally {
    await new Promise(resolve=>maintenanceServer.close(resolve));
    await require('../../../dist/services/redisService').closeRedisConnections();
    delete process.env.CONNECTOR_ISOLATION_AUTHORITY_PUBLIC_KEY_PEM;
    for (const [index, key] of permitEnv.entries()) {
      if (previousPermitEnv[index] === undefined) delete process.env[key];
      else process.env[key] = previousPermitEnv[index];
    }
  }

  const stopJobId = "50000000-0000-4000-8000-000000000597";
  const stopBatchId = "50000000-0000-4000-8000-000000000503";
  const stopSessionId = "50000000-0000-4000-8000-000000000598";
  const stopQrId = "50000000-0000-4000-8000-000000000699";
  const stopItemId = "50000000-0000-4000-8000-000000000799";
  psql(admin, `
    INSERT INTO public."Batch"(id,name,"licenseeId","manufacturerId","startCode","endCode","totalCodes","lifecycleState","sampleScanPolicy","updatedAt")
      VALUES('${stopBatchId}','Stopped Print Recovery Batch','${ids.licenseeA}','${ids.maker}','LBL-0003','LBL-0003',1,'CODES_GENERATED','{"mode":"ONE_PER_PRINT_JOB"}',now());
    INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"itemCount","updatedAt")
      VALUES('${stopJobId}','${stopBatchId}','${ids.maker}','${ids.printer}','PENDING','LOCAL_AGENT','QUEUED',1,1,now());
    INSERT INTO public."QRCode"(id,code,"licenseeId","batchId","printJobId",status,"tokenNonce","tokenIssuedAt","tokenExpiresAt","tokenHash","issuanceMode","updatedAt")
      VALUES('${stopQrId}','synthetic-stop-code','${ids.licenseeA}','${stopBatchId}','${stopJobId}','ACTIVATED',
        '${"a".repeat(64)}',now(),now()+interval '1 day','${hash("stopped-token")}','GOVERNED_PRINT',now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","updatedAt")
      VALUES('${stopSessionId}','${stopJobId}','${stopBatchId}','${ids.maker}','${ids.registration}','${ids.printer}','ACTIVE',1,now());
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","updatedAt")
      VALUES('${stopItemId}','${stopSessionId}','${stopQrId}','synthetic-stop-code','RESERVED','QUEUED',now());
    INSERT INTO public."AuditLog"(id,"userId","orgId","licenseeId",action,"entityType","entityId",details)
      VALUES(gen_random_uuid()::text,'${ids.maker}','${ids.orgA}','${ids.licenseeA}','PRINT_JOB_CREATED','PrintJob','${stopJobId}',
        jsonb_build_object('batchId','${stopBatchId}','printerId','${ids.printer}','quantity',1,'printSessionId','${stopSessionId}'));
  `);
  const stopSql = (capability) => `SELECT app_rls.printing_control_job(
    '${capability}','printing-job-control','${requestId()}','${stopJobId}','STOP','Synthetic operator stop'
  )`;
  denied(app, stopSql(caps.outsider), /PRINTING_BOUNDARY_DENIED/);
  denied(app, `BEGIN; ${stopSql(caps.maker)}; SELECT 1/0; COMMIT`, /division by zero/);
  assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${stopJobId}'`), "PENDING");
  assert.equal(psql(admin, `SELECT state FROM public."PrintItem" WHERE id='${stopItemId}'`), "RESERVED");
  assert.equal(psql(admin, `SELECT count(*) FROM public."AuditLog" WHERE action='PRINT_JOB_STOP' AND "entityId"='${stopJobId}'`), "0");
  const stopped = json(app, stopSql(caps.maker));
  assert.equal(stopped.status, "STOPPED");
  assert.equal(stopped.sessionStatus, "STOPPED");
  assert.equal(json(app, `SELECT app_rls.printing_readiness('${caps.maker}','printing-readiness','${requestId()}','JOB','${stopJobId}','{}'::jsonb)`).job.status, "STOPPED");
  assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${stopJobId}'`), "STOPPED");
  assert.equal(psql(admin, `SELECT state FROM public."PrintItem" WHERE id='${stopItemId}'`), "CANCELLED");
  assert.equal(json(app, stopSql(caps.maker)).idempotent, true);
  assert.equal(psql(admin, `SELECT count(*) FROM public."AuditLog" WHERE action='PRINT_JOB_STOP' AND "entityId"='${stopJobId}'`), "1");
  const stoppedReadiness = json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTABLE_ITEMS','${stopBatchId}','{}'::jsonb)`);
  assert(!stoppedReadiness.printableItems.some(item => item.id === stopQrId),
    "ordinary creation must not advertise a stopped item's already-linked QR");
  const canRequestStopped = () => json(app, `SELECT app_rls.printing_run_projection(
    '${caps.maker}','printing-readiness','${requestId()}','JOB','${stopJobId}','{}'::jsonb)`)
    .job.runSummary.allowedActions.includes("requestReissue");
  assert.equal(canRequestStopped(), true, "stopped work proven unissued can request reissue");
  const stoppedReissue = () => `SELECT app_rls.printing_reissue_request(
    '${caps.maker}','printing-reissue','${requestId()}','CREATE',NULL,
    '${stopJobId}',NULL,NULL,NULL,'Stopped before dispatch',NULL)`;
  denied(app, stoppedReissue().replace(`'${caps.maker}'`, `'${caps.outsider}'`), /PRINTING_BOUNDARY_DENIED|query returned no rows/);
  psql(admin, `UPDATE public."Batch" SET "lifecycleState"='RELEASED',"releasedAt"=now() WHERE id='${stopBatchId}'`);
  assert.equal(canRequestStopped(), false);
  denied(app, stoppedReissue(), /INVALID_STATE_TRANSITION/);
  psql(admin, `UPDATE public."Batch" SET "lifecycleState"='CODES_GENERATED',"releasedAt"=NULL WHERE id='${stopBatchId}'`);
  psql(admin, `UPDATE public."Batch" SET "suspendedAt"=now() WHERE id='${stopBatchId}'`);
  assert.equal(canRequestStopped(), false);
  denied(app, stoppedReissue(), /INVALID_STATE_TRANSITION/);
  psql(admin, `UPDATE public."Batch" SET "suspendedAt"=NULL WHERE id='${stopBatchId}'`);
  for (const lifecycle of ['FAILED','PRINT_CONFIRMED','SAMPLE_VERIFIED']) {
    psql(admin, `UPDATE public."Batch" SET "lifecycleState"='${lifecycle}' WHERE id='${stopBatchId}'`);
    denied(app, stoppedReissue(), /INVALID_STATE_TRANSITION/);
  }
  psql(admin, `UPDATE public."Batch" SET "lifecycleState"='CODES_GENERATED' WHERE id='${stopBatchId}'`);
  const rejectUnsafeStop = (mutate, restore) => {
    psql(admin, mutate);
    assert.equal(canRequestStopped(), false);
    denied(app, stoppedReissue(), /PHYSICAL_OUTCOME_UNCONFIRMED/);
    psql(admin, restore);
  };
  rejectUnsafeStop(
    `UPDATE public."PrintItem" SET state='ISSUED',"issuedAt"=now(),"attemptCount"=1 WHERE id='${stopItemId}'`,
    `UPDATE public."PrintItem" SET state='CANCELLED',"issuedAt"=NULL,"attemptCount"=0 WHERE id='${stopItemId}'`);
  rejectUnsafeStop(
    `UPDATE public."PrintItem" SET "agentAckedAt"=now() WHERE id='${stopItemId}'`,
    `UPDATE public."PrintItem" SET "agentAckedAt"=NULL WHERE id='${stopItemId}'`);
  rejectUnsafeStop(
    `UPDATE public."PrintItem" SET "dispatchMetadata"='{"transportReference":"spooled"}'::jsonb WHERE id='${stopItemId}'`,
    `UPDATE public."PrintItem" SET "dispatchMetadata"=NULL WHERE id='${stopItemId}'`);
  rejectUnsafeStop(
    `UPDATE public."PrintItem" SET "confirmationEvidence"='{"physical":true}'::jsonb WHERE id='${stopItemId}'`,
    `UPDATE public."PrintItem" SET "confirmationEvidence"=NULL WHERE id='${stopItemId}'`);
  rejectUnsafeStop(
    `UPDATE public."PrintJob" SET "completedAt"=NULL WHERE id='${stopJobId}'`,
    `UPDATE public."PrintJob" SET "completedAt"=now() WHERE id='${stopJobId}'`);
  rejectUnsafeStop(
    `UPDATE public."PrintSession" SET "completedAt"=NULL WHERE id='${stopSessionId}'`,
    `UPDATE public."PrintSession" SET "completedAt"=now() WHERE id='${stopSessionId}'`);
  rejectUnsafeStop(
    `UPDATE public."PrintItem" SET code='wrong-code' WHERE id='${stopItemId}'`,
    `UPDATE public."PrintItem" SET code='synthetic-stop-code' WHERE id='${stopItemId}'`);
  rejectUnsafeStop(
    `UPDATE public."QRCode" SET "tokenNonce"=NULL WHERE id='${stopQrId}'`,
    `UPDATE public."QRCode" SET "tokenNonce"='${"a".repeat(64)}' WHERE id='${stopQrId}'`);
  rejectUnsafeStop(
    `INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState","actorUserId")
      VALUES('50000000-0000-4000-8000-000000000796','${stopItemId}','ISSUED','RESERVED','ISSUED','${ids.maker}')`,
    `DELETE FROM public."PrintItemEvent" WHERE id='50000000-0000-4000-8000-000000000796'`);
  rejectUnsafeStop(
    `INSERT INTO public."PrintJobChunk"(id,"printJobId","printSessionId","registrationId","idempotencyKey",
      "startSequence","endSequence","itemCount","itemIds","updatedAt") VALUES(
      '50000000-0000-4000-8000-000000000795','${stopJobId}','${stopSessionId}',
      '${ids.registration}','synthetic-stopped-conflicting-chunk',1,1,1,'["${stopItemId}"]'::jsonb,now())`,
    `DELETE FROM public."PrintJobChunk" WHERE id='50000000-0000-4000-8000-000000000795'`);
  rejectUnsafeStop(
    `UPDATE public."QRCode" SET "licenseeId"='${ids.licenseeB}' WHERE id='${stopQrId}'`,
    `UPDATE public."QRCode" SET "licenseeId"='${ids.licenseeA}' WHERE id='${stopQrId}'`);
  const stopConflictJobId = "50000000-0000-4000-8000-000000000594";
  const stopConflictSessionId = "50000000-0000-4000-8000-000000000595";
  const createStopConflict = `INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"itemCount","updatedAt")
    VALUES('${stopConflictJobId}','${stopBatchId}','${ids.maker}','${ids.printer}','PENDING','LOCAL_AGENT','QUEUED',1,1,now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerId",status,"totalItems","updatedAt")
    VALUES('${stopConflictSessionId}','${stopConflictJobId}','${stopBatchId}','${ids.maker}','${ids.printer}','ACTIVE',1,now())`;
  const clearStopConflict = `DELETE FROM public."PrintSession" WHERE id='${stopConflictSessionId}';
    DELETE FROM public."PrintJob" WHERE id='${stopConflictJobId}'`;
  psql(admin, createStopConflict);
  assert.equal(canRequestStopped(), false);
  denied(app, stoppedReissue(), /PHYSICAL_OUTCOME_UNCONFIRMED/);
  psql(admin, `UPDATE public."PrintSession" SET status='FAILED' WHERE id='${stopConflictSessionId}'`);
  assert.equal(canRequestStopped(), true, "a stale job status without an active session cannot block a request");
  assert.equal(json(app, `BEGIN; ${stoppedReissue()}; ROLLBACK`).status, "PENDING");
  psql(admin, clearStopConflict);
  const concurrentStoppedRequests = await Promise.all([psqlAsync(app, stoppedReissue()), psqlAsync(app, stoppedReissue())]);
  assert(concurrentStoppedRequests.every(result => result.status === 0), concurrentStoppedRequests.map(result => result.output).join("\n"));
  const [stoppedRequest, repeatedStoppedRequest] = concurrentStoppedRequests.map(result => JSON.parse(result.output));
  assert.equal(stoppedRequest.id, repeatedStoppedRequest.id);
  assert.deepEqual([stoppedRequest.idempotent, repeatedStoppedRequest.idempotent].sort(), [false, true]);
  assert.equal(stoppedRequest.originalPrintJobId, stopJobId);
  assert.equal(stoppedRequest.status, "PENDING");
  assert.equal(canRequestStopped(), false, "pending requests already have a workflow");
  psql(admin, `UPDATE public."QRCode" SET "tokenExpiresAt"=now()-interval '1 second' WHERE id='${stopQrId}'`);
  const expiredRetry = json(app, stoppedReissue());
  assert.equal(expiredRetry.id, stoppedRequest.id);
  assert.equal(expiredRetry.idempotent, true);
  psql(admin, `UPDATE public."QRCode" SET "tokenExpiresAt"=now()+interval '1 day' WHERE id='${stopQrId}'`);
  psql(admin, `UPDATE public."PrintReissueRequest" SET status='APPROVED',"approvedByUserId"='${ids.checker}',
    "approvedAt"=now() WHERE id='${stoppedRequest.id}'`);
  assert.equal(canRequestStopped(), false, "approved requests already have a workflow");
  const executeStopped = () => `SELECT app_rls.printing_reissue_request(
    '${caps.maker}','printing-reissue','${requestId()}','EXECUTE','${stoppedRequest.id}',
    NULL,NULL,NULL,NULL,NULL,NULL)`;
  denied(app, executeStopped().replace(`'${caps.maker}'`, `'${caps.outsider}'`), /PRINTING_BOUNDARY_DENIED|query returned no rows/);
  psql(admin, createStopConflict);
  assert.equal(json(app, stoppedReissue()).id, stoppedRequest.id);
  denied(app, executeStopped(), /PHYSICAL_OUTCOME_UNCONFIRMED/);
  psql(admin, clearStopConflict);
  psql(admin, `INSERT INTO public."PrintJobChunk"(id,"printJobId","printSessionId","registrationId","idempotencyKey",
    "startSequence","endSequence","itemCount","itemIds","updatedAt") VALUES(
    '50000000-0000-4000-8000-000000000795','${stopJobId}','${stopSessionId}',
    '${ids.registration}','synthetic-stopped-conflicting-chunk',1,1,1,'["${stopItemId}"]'::jsonb,now())`);
  denied(app, executeStopped(), /PHYSICAL_OUTCOME_UNCONFIRMED/);
  psql(admin, `DELETE FROM public."PrintJobChunk" WHERE id='50000000-0000-4000-8000-000000000795'`);
  psql(admin, `UPDATE public."Batch" SET "lifecycleState"='RELEASED',"releasedAt"=now() WHERE id='${stopBatchId}'`);
  assert.equal(json(app, stoppedReissue()).idempotent, true, "an existing request remains idempotent after release");
  denied(app, executeStopped(), /INVALID_STATE_TRANSITION/);
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintJob" WHERE "reprintOfJobId"='${stopJobId}'`), "0");
  psql(admin, `UPDATE public."Batch" SET "lifecycleState"='CODES_GENERATED',"releasedAt"=NULL WHERE id='${stopBatchId}'`);
  psql(admin, `UPDATE public."Batch" SET "lifecycleState"='FAILED' WHERE id='${stopBatchId}'`);
  assert.equal(json(app, stoppedReissue()).idempotent, true);
  denied(app, executeStopped(), /INVALID_STATE_TRANSITION/);
  psql(admin, `UPDATE public."Batch" SET "lifecycleState"='CODES_GENERATED' WHERE id='${stopBatchId}'`);
  psql(admin, `UPDATE public."QRCode" SET "tokenExpiresAt"=clock_timestamp()+interval '1 second' WHERE id='${stopQrId}'`);
  denied(app, `BEGIN; SELECT pg_sleep(2); ${executeStopped()}; ROLLBACK`, /PHYSICAL_OUTCOME_UNCONFIRMED/);
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintJob" WHERE "reprintOfJobId"='${stopJobId}'`), "0");
  psql(admin, `UPDATE public."QRCode" SET "tokenExpiresAt"=now()+interval '1 day' WHERE id='${stopQrId}'`);
  psql(admin, `UPDATE public."PrinterAgentSession" SET "lastSignedHeartbeatAt"=now()-interval '36 seconds'
    WHERE id='${maintainedSession}'`);
  denied(app, executeStopped(), /PRINTER_ATTESTATION_STALE/);
  json(app, advance(maintainedSession,2).replaceAll(ids.discoveredPrinter,ids.printer));
  psql(admin, `UPDATE public."PrintJob" SET status='FAILED' WHERE id='${stopJobId}'`);
  const archivedEvidenceId = randomUUID();
  psql(admin, `INSERT INTO public."PrintAuditEvent"(id,"batchId","printJobId","qrCodeId","eventType")
    VALUES('${archivedEvidenceId}','${stopBatchId}','${stopJobId}','${stopQrId}','CONNECTOR_INTENT')`);
  denied(app, executeStopped(), /NOT_ENOUGH_CODES/);
  psql(admin, `DELETE FROM public."PrintAuditEvent" WHERE id='${archivedEvidenceId}';
    INSERT INTO public."PrintItemEvent"(id,"printItemId","eventType","previousState","nextState")
    VALUES('${archivedEvidenceId}','${stopItemId}','AGENT_ACKED','ISSUED','AGENT_ACKED')`);
  denied(app, executeStopped(), /NOT_ENOUGH_CODES/);
  psql(admin, `DELETE FROM public."PrintItemEvent" WHERE id='${archivedEvidenceId}';
    UPDATE public."PrintJob" SET status='STOPPED' WHERE id='${stopJobId}'`);
  const recoveredStop = json(app, executeStopped());
  assert.equal(recoveredStop.status, "EXECUTED");
  assert.equal(json(app, executeStopped()).idempotent, true);
  assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${stopJobId}'`), "STOPPED");
  assert.equal(psql(admin, `SELECT status FROM public."PrintSession" WHERE id='${stopSessionId}'`), "STOPPED");
  assert.equal(psql(admin, `SELECT "printSessionId"||':'||state FROM public."PrintItem" WHERE id='${stopItemId}'`),
    `${psql(admin, `SELECT id FROM public."PrintSession" WHERE "printJobId"='${recoveredStop.replacementPrintJobId}'`)}:RESERVED`);
  assert.equal(psql(admin, `SELECT "printJobId"||':'||status FROM public."QRCode" WHERE id='${stopQrId}'`),
    `${recoveredStop.replacementPrintJobId}:ACTIVATED`);
  assert.equal(psql(admin, `SELECT "reprintOfJobId" FROM public."PrintJob" WHERE id='${recoveredStop.replacementPrintJobId}'`), stopJobId);
  assert.equal(psql(admin, `SELECT count(*) FROM public."AuditLog" WHERE action='PRINT_REISSUE_EXECUTE'
    AND details->>'originalPrintJobId'='${stopJobId}'
    AND details->>'replacementPrintJobId'='${recoveredStop.replacementPrintJobId}'`), "1");

  const unclaimedJobId = "50000000-0000-4000-8000-000000000599";
  const unclaimedSessionId = "50000000-0000-4000-8000-000000000587";
  const unclaimedQrId = "50000000-0000-4000-8000-000000000697";
  const unclaimedItemId = "50000000-0000-4000-8000-000000000797";
  psql(admin, `
    INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"updatedAt")
      VALUES('${unclaimedJobId}','${ids.raceBatch}','${ids.maker}','${ids.printer}','PENDING','LOCAL_AGENT','QUEUED',1,now());
    INSERT INTO public."QRCode"(id,code,"licenseeId","batchId",status,"updatedAt")
      VALUES('${unclaimedQrId}','synthetic-unclaimed-code','${ids.licenseeA}','${ids.raceBatch}','ALLOCATED',now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerId",status,"totalItems","updatedAt")
      VALUES('${unclaimedSessionId}','${unclaimedJobId}','${ids.raceBatch}','${ids.maker}','${ids.printer}','ACTIVE',1,now());
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","updatedAt")
      VALUES('${unclaimedItemId}','${unclaimedSessionId}','${unclaimedQrId}','synthetic-unclaimed-code','RESERVED','QUEUED',now());
  `);
  denied(app, `SELECT app_rls.printing_control_job('${caps.outsider}','printing-job-control','${requestId()}','${unclaimedJobId}','ABANDON','Wrong tenant')`, /PRINTING_BOUNDARY_DENIED/);
  for (const absentEvidence of ["NULL", "'null'::jsonb", "'{}'::jsonb"]) {
    psql(admin, `UPDATE public."PrintItem" SET "confirmationEvidence"=${absentEvidence} WHERE id='${unclaimedItemId}'`);
    assert.doesNotThrow(() => psql(app, `BEGIN; SELECT app_rls.printing_control_job(
      '${caps.maker}','printing-job-control','${requestId()}','${unclaimedJobId}','ABANDON','Never claimed'); ROLLBACK`));
  }
  psql(admin, `UPDATE public."PrintItem" SET "confirmationEvidence"='{"physical":true}'::jsonb WHERE id='${unclaimedItemId}'`);
  denied(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${unclaimedJobId}','ABANDON','Unsafe evidence')`, /PHYSICAL_OUTCOME_UNCONFIRMED/);
  psql(admin, `UPDATE public."PrintItem" SET "confirmationEvidence"='null'::jsonb WHERE id='${unclaimedItemId}'`);
  assert.equal(json(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${unclaimedJobId}','ABANDON','Never claimed')`).status, "CANCELLED");
  assert.equal(psql(admin, `SELECT status FROM public."PrintSession" WHERE id='${unclaimedSessionId}'`), "CANCELLED");
  assert.equal(psql(admin, `SELECT state FROM public."PrintItem" WHERE id='${unclaimedItemId}'`), "CANCELLED");
  assert.equal(json(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${unclaimedJobId}','ABANDON','Never claimed')`).idempotent, true);
  assert.equal(psql(admin, `SELECT count(*) FROM public."AuditLog" WHERE action='PRINT_JOB_ABANDON' AND "entityId"='${unclaimedJobId}'`), "1");

  const orphanJobId = "50000000-0000-4000-8000-000000000596";
  psql(admin, `INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,quantity,"updatedAt")
    VALUES('${orphanJobId}','${ids.raceBatch}','${ids.maker}','${ids.printer}','PENDING',1,now())`);
  denied(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${orphanJobId}','STOP','Synthetic missing session')`, /query returned no rows/);
  assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${orphanJobId}'`), "PENDING");

  const readRun = (id, capability = caps.maker) => json(app,
    `SELECT app_rls.printing_run_projection('${capability}','printing-readiness','${requestId()}','JOB','${id}','{}'::jsonb)`);
  const listRuns = (batchId, capability = caps.maker) => json(app,
    `SELECT app_rls.printing_run_projection('${capability}','printing-readiness','${requestId()}','JOB_LIST','${batchId}','{"batchId":"${batchId}","limit":100}'::jsonb)`);
  const expiredJobId = "50000000-0000-4000-8000-000000000592";
  const expiredSessionId = "50000000-0000-4000-8000-000000000582";
  const expiredQrId = "50000000-0000-4000-8000-000000000692";
  const expiredItemId = "50000000-0000-4000-8000-000000000792";
  psql(admin, `
    INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"updatedAt")
      VALUES('${expiredJobId}','${ids.raceBatch}','${ids.maker}','${ids.printer}','SENT','LOCAL_AGENT','SENT_TO_PRINTER',1,now());
    INSERT INTO public."QRCode"(id,code,"licenseeId","batchId","printJobId",status,"updatedAt")
      VALUES('${expiredQrId}','synthetic-expired-code','${ids.licenseeA}','${ids.raceBatch}','${expiredJobId}','ACTIVATED',now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","issuedItems","updatedAt")
      VALUES('${expiredSessionId}','${expiredJobId}','${ids.raceBatch}','${ids.maker}','${ids.registration}','${ids.printer}','ACTIVE',1,1,now());
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","issuedAt","agentAckedAt","confirmationDeadlineAt","updatedAt")
      VALUES('${expiredItemId}','${expiredSessionId}','${expiredQrId}','synthetic-expired-code','AGENT_ACKED','PRINTER_ACKNOWLEDGED',now()-interval '20 minutes',now()-interval '20 minutes',now()-interval '10 minutes',now());
  `);
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',10)`), "1");
  assert.equal(psql(admin, `SELECT state||':'||"pipelineState" FROM public."PrintItem" WHERE id='${expiredItemId}'`), "AGENT_ACKED:NEEDS_OPERATOR_ACTION");
  assert.equal(psql(admin, `SELECT status||':'||"pipelineState" FROM public."PrintJob" WHERE id='${expiredJobId}'`), "PAUSED:NEEDS_OPERATOR_ACTION");
  assert.equal(psql(admin, `SELECT status FROM public."PrintSession" WHERE id='${expiredSessionId}'`), "PAUSED");
  assert.equal(psql(admin, `SELECT "confirmationDeadlineAt" IS NOT NULL FROM public."PrintItem" WHERE id='${expiredItemId}'`), "t");
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',10)`), "0");
  denied(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${expiredJobId}','ABANDON','Unsafe release')`, /PHYSICAL_OUTCOME_UNCONFIRMED/);
  denied(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${expiredJobId}','RESUME','Unsafe replay')`, /PHYSICAL_OUTCOME_UNCONFIRMED/);
  const fencedSummary = readRun(expiredJobId).job.runSummary;
  assert.equal(fencedSummary.complete, true);
  assert.equal(fencedSummary.uncertainCount, 1);
  assert.equal(fencedSummary.confirmedCount, 0);
  assert.equal(fencedSummary.pendingCount, 0);
  assert.deepEqual(fencedSummary.allowedActions, ["stop"]);
  assert.deepEqual(listRuns(ids.raceBatch).find((row) => row.id === expiredJobId).runSummary, fencedSummary);
  assert.equal(listRuns(ids.raceBatch, caps.outsider).some((row) => row.id === expiredJobId), false);
  const foreignMakerId = randomUUID();
  const foreignMakerSession = randomUUID();
  const foreignMakerCapability = "Y".repeat(43);
  psql(admin, `
    INSERT INTO public."User"(id,email,name,role,"orgId",status,"isActive","updatedAt")
      VALUES('${foreignMakerId}','same-brand-other-maker@example.invalid','Other maker','MANUFACTURER_ADMIN','${ids.orgA}','ACTIVE',true,now());
    INSERT INTO public."ManufacturerLicenseeLink"("manufacturerId","licenseeId","isPrimary","updatedAt")
      VALUES('${foreignMakerId}','${ids.licenseeA}',true,now());
    INSERT INTO public."RefreshToken"(id,"orgId","userId","tokenHash","expiresAt","authenticatedAt","mfaVerifiedAt")
      VALUES('${foreignMakerSession}','${ids.orgA}','${foreignMakerId}','${hash("other-maker-refresh")}',now()+interval '1 day',now(),now());
  `);
  psql(preauth, `SELECT id FROM app_auth.issue_authenticated_session_capability(
    '${foreignMakerSession}','${hash("other-maker-refresh")}','${foreignMakerCapability}','ADMIN_MFA',(now()+interval '1 hour')::timestamp)`);
  assert.deepEqual(listRuns(ids.raceBatch, foreignMakerCapability), []);
  boundaryDenied(app, batchHistory(foreignMakerCapability, ids.raceBatch, ids.licenseeA));
  denied(app, `SELECT app_rls.printing_run_projection('${foreignMakerCapability}','printing-readiness','${requestId()}','JOB','${expiredJobId}','{}'::jsonb)`,
    /PRINTING_BOUNDARY_DENIED|query returned no rows/);
  denied(app, `SELECT app_rls.printing_run_projection('${caps.outsider}','printing-readiness','${requestId()}','JOB','${expiredJobId}','{}'::jsonb)`, /PRINTING_BOUNDARY_DENIED|query returned no rows/);
  assert.equal(fencedSummary.operator, null);
  assert.deepEqual(fencedSummary.serialRange, { startCode: null, endCode: null });

  const historicalJobId = requestId();
  const historicalSessionId = requestId();
  const historicalQrIds = [requestId(), requestId()];
  psql(admin, `
    INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,quantity,"updatedAt")
      VALUES('${historicalJobId}','${ids.raceBatch}','${ids.maker}','${ids.printer}','CANCELLED',2,now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerId",status,"totalItems","updatedAt")
      VALUES('${historicalSessionId}','${historicalJobId}','${ids.raceBatch}','${ids.maker}','${ids.printer}','CANCELLED',2,now());
    INSERT INTO public."QRCode"(id,code,"displayCode","licenseeId","batchId","printJobId",status,"updatedAt")
      VALUES('${historicalQrIds[0]}','history-serial-a','E2E-100001','${ids.licenseeA}','${ids.raceBatch}','${historicalJobId}','ACTIVATED',now()),
            ('${historicalQrIds[1]}','history-serial-c','E2E-100003','${ids.licenseeA}','${ids.raceBatch}',NULL,'ACTIVATED',now());
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","updatedAt")
      VALUES('${requestId()}','${historicalSessionId}','${historicalQrIds[0]}','history-serial-a','CANCELLED','STOPPED',now()),
            ('${requestId()}','${historicalSessionId}','${historicalQrIds[1]}','history-serial-c','CANCELLED','STOPPED',now());
  `);
  assert.deepEqual(readRun(historicalJobId).job.runSummary.serialRange,
    { startCode: null, endCode: null, kind: "sparse" });
  psql(admin, `UPDATE public."QRCode" SET "displayCode"='E2E-100002' WHERE id='${historicalQrIds[1]}'`);
  assert.deepEqual(readRun(historicalJobId).job.runSummary.serialRange,
    { startCode: "E2E-100001", endCode: "E2E-100002", kind: "contiguous" });
  psql(admin, `DELETE FROM public."PrintJob" WHERE id='${historicalJobId}';
    DELETE FROM public."QRCode" WHERE id IN ('${historicalQrIds[0]}','${historicalQrIds[1]}')`);

  psql(admin, `UPDATE public."PrintJob" SET quantity=2 WHERE id='${expiredJobId}'`);
  const incomplete = readRun(expiredJobId).job.runSummary;
  assert.equal(incomplete.complete, false);
  assert.equal(incomplete.confirmedCount, null);
  assert.equal(incomplete.uncertainCount, null);
  psql(admin, `UPDATE public."PrintJob" SET quantity=1 WHERE id='${expiredJobId}'`);
  assert.equal(psql(admin, `SELECT "printJobId" FROM public."QRCode" WHERE id='${expiredQrId}'`), expiredJobId);
  denied(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','disconnected_nonce_1',now()::timestamp,
    '${requestId()}','CONFIRM','${expiredJobId}','${expiredItemId}','${ids.printer}','${hash("disconnected-confirm")}',
    'spool-expired','{"deliveryMode":"PERSISTENT_SESSION","sessionId":"${sessionA}"}'::jsonb
  )`, /CONNECTOR_SESSION_NOT_ACTIVE/);
  const lateConfirmation = json(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','late_confirm_nonce_1',now()::timestamp,
    '${requestId()}','CONFIRM','${expiredJobId}','${expiredItemId}','${ids.printer}','${hash("late-confirm")}',
    'spool-expired','{"physical":true}'::jsonb
  )`);
  assert.equal(lateConfirmation.remainingToPrint, 0);
  assert.equal(readRun(expiredJobId).job.runSummary.confirmedCount, 1);
  assert.deepEqual(readRun(expiredJobId).job.runSummary.allowedActions, ["requestReissue"]);

  assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${expiredJobId}'`), "CONFIRMED");
  assert.equal(psql(admin, `SELECT status FROM public."PrintSession" WHERE id='${expiredSessionId}'`), "COMPLETED");
  assert.equal(psql(admin, `SELECT status FROM public."QRCode" WHERE id='${expiredQrId}'`), "PRINTED");
  assert.equal(psql(admin, `SELECT "failureReason" IS NULL FROM public."PrintJob" WHERE id='${expiredJobId}'`), "t");
  assert.equal(json(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','late_confirm_nonce_2',now()::timestamp,
    '${requestId()}','CONFIRM','${expiredJobId}','${expiredItemId}','${ids.printer}','${hash("late-confirm-retry")}',
    'spool-expired','{"physical":true}'::jsonb
  )`).idempotent, true);

  const retiredJobId = '197d65b3-cbea-4ff4-8a2f-258e4dcf5493', retiredSessionId = randomUUID();
  const retiredQrId = randomUUID(), retiredItemId = '15ed142e-0e30-4270-8bd0-3bcc304875f0';
  const boundaryHash = 'd506fb1403ea5a1367e6d76eb1a580530cadaadb12e565ae5b55e1e06c93c421';
  const retireReason = `sha256:${boundaryHash} Owner authorized irreversible QR retirement after device boundary`;
  psql(admin, `
    INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"updatedAt")
      VALUES('${retiredJobId}','${ids.raceBatch}','${ids.maker}','${ids.printer}','PAUSED','LOCAL_AGENT','NEEDS_OPERATOR_ACTION',1,now());
    INSERT INTO public."QRCode"(id,code,"licenseeId","batchId","printJobId",status,"updatedAt")
      VALUES('${retiredQrId}','retired-unknown-code','${ids.licenseeA}','${ids.raceBatch}','${retiredJobId}','ACTIVATED',now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","issuedItems","updatedAt")
      VALUES('${retiredSessionId}','${retiredJobId}','${ids.raceBatch}','${ids.maker}','${ids.registration}','${ids.printer}','PAUSED',1,1,now());
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","issuedAt","dispatchedAt","agentAckedAt","updatedAt")
      VALUES('${retiredItemId}','${retiredSessionId}','${retiredQrId}','retired-unknown-code','AGENT_ACKED','NEEDS_OPERATOR_ACTION',now(),now(),now(),now());
  `);
  const retire = (capability, reason = retireReason) => `SELECT app_rls.printing_control_job(
    '${capability}','printing-job-control','${requestId()}','${retiredJobId}','RETIRE_UNCERTAIN','${reason}')`;
  denied(app, retire(caps.outsider), /PRINTING_BOUNDARY_DENIED/);
  denied(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}',
    '${retiredJobId}','RETIRE_UNCERTAIN',NULL)`, /PRINTING_INVALID_INPUT/);
  denied(app, retire(caps.maker, 'No device boundary evidence'), /PRINTING_INVALID_INPUT/);
  denied(app, retire(caps.maker, `sha256:${hash('unverified boundary')} Different boundary record`), /PRINTING_BOUNDARY_DENIED/);
  denied(app, `UPDATE public."QRCode" SET status='BLOCKED' WHERE id='${retiredQrId}'`, /permission denied/);
  denied(app, `BEGIN; ${retire(caps.maker)}; SELECT 1/0; COMMIT`, /division by zero/);
  assert.equal(psql(admin, `SELECT status FROM public."QRCode" WHERE id='${retiredQrId}'`), 'ACTIVATED');
  const retireRace = await Promise.all([psqlAsync(app, retire(caps.maker)), psqlAsync(app, retire(caps.maker))]);
  assert(retireRace.every(result => result.status === 0), retireRace.map(result => result.output).join('\n'));
  assert.deepEqual(retireRace.map(result => JSON.parse(result.output).idempotent).sort(), [false, true]);
  assert.equal(json(app, retire(caps.maker)).idempotent, true);
  denied(app, retire(caps.maker, `sha256:${hash('different evidence')} Different boundary record`), /PRINTING_BOUNDARY_DENIED/);
  assert.equal(psql(admin, `SELECT status||':'||("blockedAt" IS NOT NULL) FROM public."QRCode" WHERE id='${retiredQrId}'`), 'BLOCKED:true');
  assert.equal(psql(admin, `SELECT state||':'||"pipelineState" FROM public."PrintItem" WHERE id='${retiredItemId}'`), 'CANCELLED:STOPPED');
  assert.equal(psql(admin, `SELECT status||':'||"pipelineState" FROM public."PrintJob" WHERE id='${retiredJobId}'`), 'STOPPED:STOPPED');
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintAuditEvent" WHERE "printJobId"='${retiredJobId}' AND "eventType"='QR_RETIRED_UNCERTAIN'`), '1');
  assert.equal(psql(admin, `SELECT count(*) FROM public."AuditLog" WHERE "entityId"='${retiredJobId}' AND action='PRINT_JOB_RETIRE_UNCERTAIN'`), '1');
  const retiredClaim = json(app, `BEGIN; SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','retired_claim_${requestId()}',now()::timestamp,
    '${requestId()}','CLAIM','${retiredJobId}',NULL,'${ids.printer}','${hash('retired-claim')}',NULL,'{}'::jsonb); ROLLBACK`);
  assert.notEqual(retiredClaim.printItemId, retiredItemId, 'retired item must not be claimed again');
  denied(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','retired_ack_${requestId()}',now()::timestamp,
    '${requestId()}','ACK','${retiredJobId}','${retiredItemId}','${ids.printer}','${hash('retired-ack')}',
    'unknown-spool','{}'::jsonb)`, /PRINT_ACK_REQUIRED|INVALID_STATE_TRANSITION/);
  denied(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','retired_late_${requestId()}',now()::timestamp,
    '${requestId()}','CONFIRM','${retiredJobId}','${retiredItemId}','${ids.printer}','${hash('retired-late')}',
    'unknown-spool','{"physical":true}'::jsonb)`, /PRINT_ACK_REQUIRED|INVALID_STATE_TRANSITION/);
  assert.equal(psql(admin, `SELECT status FROM public."QRCode" WHERE id='${retiredQrId}'`), 'BLOCKED');

  const originalRaceLifecycle = psql(admin, `SELECT "lifecycleState" FROM public."Batch" WHERE id='${ids.raceBatch}'`);
  psql(admin, `UPDATE public."Batch" SET "lifecycleState"='PRINT_CONFIRMED' WHERE id='${ids.raceBatch}'`);
  const createHistoricalReissue = (quantity, capability = caps.maker) => `SELECT app_rls.printing_reissue_request(
    '${capability}','printing-reissue','${requestId()}','CREATE',NULL,
    '${expiredJobId}',${quantity ?? 'NULL'},NULL,NULL,'Historical run reissue request before release',NULL)`;
  for (const { status, quantity } of [
    { status: "CONFIRMED", quantity: 1 },
    { status: "PARTIALLY_COMPLETED", quantity: 2 },
    { status: "FAILED", quantity: 1 },
  ]) {
    psql(admin, `UPDATE public."PrintJob" SET status='${status}',quantity=${quantity} WHERE id='${expiredJobId}'`);
    const summary = readRun(expiredJobId).job.runSummary;
    assert.equal(summary.complete, status !== "PARTIALLY_COMPLETED");
    assert.deepEqual(summary.allowedActions, ["requestReissue"]);
    assert.equal(json(app, `BEGIN; ${createHistoricalReissue(null)}; ROLLBACK`).status, "PENDING");
  }
  psql(admin, `UPDATE public."PrintJob" SET status='CONFIRMED',"printMode"='NETWORK_DIRECT' WHERE id='${expiredJobId}'`);
  denied(app, createHistoricalReissue(1, foreignMakerCapability), /PRINTING_BOUNDARY_DENIED|query returned no rows/);
  const confirmedRequest = json(app, createHistoricalReissue(1));
  assert.deepEqual(readRun(expiredJobId).job.runSummary.allowedActions, []);
  const reissueApproverId = randomUUID();
  const reissueApproverSession = randomUUID();
  const reissueApproverCapability = "Q".repeat(43);
  psql(admin, `INSERT INTO public."User"(id,email,name,role,status,"isActive","updatedAt")
    VALUES('${reissueApproverId}','final-reissue-approver@example.invalid','Final approver','SUPER_ADMIN','ACTIVE',true,now());
    INSERT INTO public."RefreshToken"(id,"userId","tokenHash","expiresAt","authenticatedAt","mfaVerifiedAt")
    VALUES('${reissueApproverSession}','${reissueApproverId}','${hash("reissue-approver-refresh")}',now()+interval '1 day',now(),now())`);
  psql(preauth, `SELECT id FROM app_auth.issue_authenticated_session_capability(
    '${reissueApproverSession}','${hash("reissue-approver-refresh")}','${reissueApproverCapability}','ADMIN_MFA',
    (now()+interval '1 hour')::timestamp)`);
  const reviewReissue = (capability, operation) => `SELECT app_rls.printing_reissue_request(
    '${capability}','printing-reissue','${requestId()}','${operation}','${confirmedRequest.id}',
    NULL,NULL,NULL,NULL,NULL,'Checked original print run evidence')`;
  boundaryDenied(app, reviewReissue(caps.checker, "APPROVE"));
  boundaryDenied(app, reviewReissue(caps.outsider, "FORWARD"));
  boundaryDenied(app, reviewReissue(reissueApproverCapability, "APPROVE"));
  const forwarded = json(app, reviewReissue(caps.checker, "FORWARD"));
  assert.equal(forwarded.status, "PENDING");
  assert.equal(forwarded.targetApproverRole, "SUPER_ADMIN");
  boundaryDenied(app, reviewReissue(caps.checker, "APPROVE"));
  const approved = json(app, reviewReissue(reissueApproverCapability, "APPROVE"));
  assert.equal(approved.status, "APPROVED");
  assert.equal(approved.approvedByUserId, reissueApproverId);
  assert.deepEqual(readRun(expiredJobId).job.runSummary.allowedActions, []);
  denied(app, `SELECT app_rls.printing_reissue_request(
    '${caps.maker}','printing-reissue','${requestId()}','EXECUTE','${confirmedRequest.id}',
    NULL,NULL,NULL,NULL,NULL,NULL)`, /NOT_ENOUGH_CODES/);
  assert.equal(psql(admin, `SELECT "printJobId" FROM public."QRCode" WHERE id='${expiredQrId}'`), expiredJobId);
  psql(admin, `DELETE FROM public."PrintReissueRequest" WHERE id='${confirmedRequest.id}';
    UPDATE public."PrintJob" SET "printMode"='LOCAL_AGENT' WHERE id='${expiredJobId}'`);
  psql(admin, `UPDATE public."Batch" SET "lifecycleState"='${originalRaceLifecycle}' WHERE id='${ids.raceBatch}'`);

  const createExpiredRun = (label, count, unexpired = 0) => {
    const jobId = randomUUID();
    const sessionId = randomUUID();
    psql(admin, `
      INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"updatedAt")
        VALUES('${jobId}','${ids.raceBatch}','${ids.maker}','${ids.printer}','SENT','LOCAL_AGENT','SENT_TO_PRINTER',${count + unexpired},now());
      INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","issuedItems","updatedAt")
        VALUES('${sessionId}','${jobId}','${ids.raceBatch}','${ids.maker}','${ids.registration}','${ids.printer}','ACTIVE',${count + unexpired},${count + unexpired},now());
      INSERT INTO public."QRCode"(id,code,"licenseeId","batchId","printJobId",status,"updatedAt")
        SELECT gen_random_uuid()::text,'expiry-${label}-'||n,'${ids.licenseeA}','${ids.raceBatch}','${jobId}','ACTIVATED',now()
        FROM generate_series(1,${count + unexpired}) n;
      INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","issuedAt","agentAckedAt","confirmationDeadlineAt","updatedAt")
        SELECT gen_random_uuid()::text,'${sessionId}',q.id,q.code,'AGENT_ACKED','PRINTER_ACKNOWLEDGED',
          now()-interval '20 minutes',now()-interval '20 minutes',
          CASE WHEN substring(q.code from '[0-9]+$')::integer<=${count} THEN now()-interval '10 minutes' ELSE now()+interval '10 minutes' END,now()
        FROM public."QRCode" q WHERE q."printJobId"='${jobId}';
    `);
    return { jobId, sessionId };
  };
  const recentNullDeadline = createExpiredRun('recent-null-deadline', 1);
  psql(admin, `UPDATE public."PrintItem" SET "agentAckedAt"=clock_timestamp(),"confirmationDeadlineAt"=NULL
    WHERE "printSessionId"='${recentNullDeadline.sessionId}'`);
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',50)`), '0',
    'a recent acknowledgement without an explicit deadline must remain confirmable');
  const recentNullItemId = psql(admin, `SELECT id FROM public."PrintItem" WHERE "printSessionId"='${recentNullDeadline.sessionId}'`);
  json(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','recent_null_confirm',now()::timestamp,
    '${requestId()}','CONFIRM','${recentNullDeadline.jobId}','${recentNullItemId}','${ids.printer}',
    '${hash('recent-null-confirm')}','spool-recent','{"physical":true}'::jsonb
  )`);
  const legacyNullDeadline = createExpiredRun('legacy-null-deadline', 1);
  psql(admin, `UPDATE public."PrintItem" SET "confirmationDeadlineAt"=NULL
    WHERE "printSessionId"='${legacyNullDeadline.sessionId}'`);
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',50)`), '1',
    'an old acknowledged item with no deadline must reach operator reconciliation');
  assert.equal(psql(admin, `SELECT state||':'||"pipelineState" FROM public."PrintItem"
    WHERE "printSessionId"='${legacyNullDeadline.sessionId}'`), 'AGENT_ACKED:NEEDS_OPERATOR_ACTION');
  assert.equal(psql(admin, `SELECT status||':'||"pipelineState" FROM public."PrintJob"
    WHERE id='${legacyNullDeadline.jobId}'`), 'PAUSED:NEEDS_OPERATOR_ACTION');
  assert.equal(psql(admin, `SELECT count(*) FROM public."QRCode" WHERE "printJobId"='${legacyNullDeadline.jobId}' AND status='ACTIVATED'`), '1');
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',50)`), '0',
    'an acknowledged item already awaiting operator action must not be processed again');
  const legacyNullItemId = psql(admin, `SELECT id FROM public."PrintItem" WHERE "printSessionId"='${legacyNullDeadline.sessionId}'`);
  json(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','legacy_null_late_confirm',now()::timestamp,
    '${requestId()}','CONFIRM','${legacyNullDeadline.jobId}','${legacyNullItemId}','${ids.printer}',
    '${hash('legacy-null-confirm')}','spool-legacy','{"physical":true}'::jsonb
  )`);
  assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${legacyNullDeadline.jobId}'`), 'CONFIRMED');
  const resumed = createExpiredRun('resume', 1, 1);
  const [resumedExpired, resumedReserved] = psql(admin, `SELECT string_agg(id,',' ORDER BY code) FROM public."PrintItem" WHERE "printSessionId"='${resumed.sessionId}'`).split(',');
  psql(admin, `UPDATE public."PrintItem" SET state='RESERVED',"pipelineState"='QUEUED',"issuedAt"=NULL,
    "agentAckedAt"=NULL,"confirmationDeadlineAt"=NULL WHERE id='${resumedReserved}'`);
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',50)`), '1');
  json(app, `SELECT app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device','resume_confirm_nonce_1',now()::timestamp,
    '${requestId()}','CONFIRM','${resumed.jobId}','${resumedExpired}','${ids.printer}','${hash('resume-confirm')}','spool-resume','{"physical":true}'::jsonb)`);
  assert.equal(psql(admin, `SELECT status||':'||"pipelineState" FROM public."PrintJob" WHERE id='${resumed.jobId}'`), 'PAUSED:PAUSED');
  const resumable = readRun(resumed.jobId).job.runSummary;
  assert.equal(resumable.confirmedCount, 1);
  assert.equal(resumable.pendingCount, 1);
  assert.equal(resumable.uncertainCount, 0);
  assert(resumable.allowedActions.includes("resume"));
  assert.equal(json(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${resumed.jobId}','RESUME','Continue reserved work')`).sessionStatus, 'RESUME_PENDING');
  psql(admin, `UPDATE public."PrintJob" SET "createdAt"='2000-01-01' WHERE id='${resumed.jobId}'`);
  const resumedClaim = json(app, `SELECT app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device','resume_claim_nonce_1',now()::timestamp,
    '${requestId()}','CLAIM','${resumed.jobId}',NULL,'${ids.printer}','${hash('resume-claim')}',NULL,'{}'::jsonb)`);
  assert.equal(resumedClaim.printJobId, resumed.jobId);
  assert.equal(resumedClaim.printItemId, resumedReserved);
  assert.equal(psql(admin, `SELECT status FROM public."PrintSession" WHERE id='${resumed.sessionId}'`), 'ACTIVE');

  for (const count of [1, 49, 50, 51, 100, 125]) {
    const run = createExpiredRun(`limit${count}`, count);
    let processed = 0;
    for (let pass = 0; pass < Math.ceil(count / 50) + 1; pass++) {
      const next = Number(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',50)`));
      assert(next <= 50, `reconciliation exceeds its page bound for ${count} items`);
      processed += next;
      if (next === 0) break;
    }
    assert.equal(processed, count, `all ${count} expired acknowledgements need bounded reconciliation`);
    assert.equal(psql(admin, `SELECT count(*) FROM public."PrintItem" WHERE "printSessionId"='${run.sessionId}' AND "pipelineState"='NEEDS_OPERATOR_ACTION'`), String(count));
    assert.equal(psql(admin, `SELECT status||':'||"pipelineState" FROM public."PrintJob" WHERE id='${run.jobId}'`), 'PAUSED:NEEDS_OPERATOR_ACTION');
    assert.equal(psql(admin, `SELECT status FROM public."PrintSession" WHERE id='${run.sessionId}'`), 'PAUSED');
    assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',50)`), '0');
  }
  const alreadyPaused = createExpiredRun('already-paused', 1);
  psql(admin, `UPDATE public."PrintJob" SET status='PAUSED',"pipelineState"='PAUSED' WHERE id='${alreadyPaused.jobId}';
    UPDATE public."PrintSession" SET status='PAUSED' WHERE id='${alreadyPaused.sessionId}'`);
  denied(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${alreadyPaused.jobId}','RESUME','Unsafe in-flight work')`, /PHYSICAL_OUTCOME_UNCONFIRMED/);
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',50)`), '1');
  assert.equal(psql(admin, `SELECT status||':'||"pipelineState" FROM public."PrintJob" WHERE id='${alreadyPaused.jobId}'`), 'PAUSED:NEEDS_OPERATOR_ACTION');
  const partial = createExpiredRun('partial', 2);
  psql(admin, `UPDATE public."QRCode" SET "issuanceMode"='GOVERNED_PRINT',
      "tokenNonce"=replace(id,'-',''),"tokenHash"=encode(sha256(convert_to(id,'UTF8')),'hex'),
      "tokenIssuedAt"=now(),"tokenExpiresAt"=now()+interval '1 hour'
      WHERE "printJobId"='${partial.jobId}';
    UPDATE public."PrintItem" SET "attemptCount"=1 WHERE "printSessionId"='${partial.sessionId}';`);
  const partialItems = psql(admin, `SELECT string_agg(id,',' ORDER BY code) FROM public."PrintItem" WHERE "printSessionId"='${partial.sessionId}'`).split(',');
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',1)`), '1');
  const firstPartial = psql(admin, `SELECT id FROM public."PrintItem" WHERE "printSessionId"='${partial.sessionId}' AND "pipelineState"='NEEDS_OPERATOR_ACTION'`);
  psql(admin, `UPDATE public."Batch" SET "suspendedAt"=now() WHERE id='${ids.raceBatch}'`);
  assert.equal(json(app, `SELECT app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device','partial_confirm_nonce_1',now()::timestamp,
    '${requestId()}','CONFIRM','${partial.jobId}','${firstPartial}','${ids.printer}','${hash('partial-confirm-1')}','spool-partial','{"physical":true}'::jsonb)`).operation, 'CONFIRM');
  assert.equal(psql(admin, `SELECT count(*) FROM public."QRCode" WHERE "printJobId"='${partial.jobId}' AND "customerVerifiableAt" IS NOT NULL`), '1',
    'a partial confirmation activates only its exact QR');
  psql(admin, `UPDATE public."Batch" SET "suspendedAt"=NULL WHERE id='${ids.raceBatch}'`);
  assert.equal(psql(admin, `SELECT status||':'||"pipelineState" FROM public."PrintJob" WHERE id='${partial.jobId}'`), 'PAUSED:NEEDS_OPERATOR_ACTION',
    'unmarked overdue work must keep the parent paused');
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',1)`), '1');
  const secondPartial = partialItems.find((id) => id !== firstPartial);
  assert.equal(json(app, `SELECT app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device','partial_confirm_nonce_2',now()::timestamp,
    '${requestId()}','CONFIRM','${partial.jobId}','${secondPartial}','${ids.printer}','${hash('partial-confirm-2')}','spool-partial','{"physical":true}'::jsonb)`).remainingToPrint, 0);
  assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${partial.jobId}'`), 'CONFIRMED');
  assert.equal(psql(admin, `SELECT count(*) FROM public."QRCode" WHERE "printJobId"='${partial.jobId}' AND "customerVerifiableAt" IS NOT NULL`), '2');
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintAuditEvent" WHERE "printJobId"='${partial.jobId}' AND "eventType"='AUTOMATIC_ACTIVATION'`), '2');
  assert.equal(json(app, `SELECT app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device','partial_ack_retry_nonce_1',now()::timestamp,
    '${requestId()}','ACK','${partial.jobId}','${firstPartial}','${ids.printer}','${hash('partial-ack-retry')}','spool-partial','{}'::jsonb)`).idempotent, true);
  const concurrentRun = createExpiredRun('concurrent', 100);
  const simultaneous = await Promise.all(Array.from({ length: 2 }, () =>
    psqlAsync(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',50)`)));
  assert(simultaneous.every((result) => result.status === 0), JSON.stringify(simultaneous));
  const concurrentProcessed = simultaneous.reduce((sum, result) => sum + Number(result.output), 0);
  assert(concurrentProcessed <= 100);
  assert.equal(Number(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',50)`)) + concurrentProcessed, 100);
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintItem" WHERE "printSessionId"='${concurrentRun.sessionId}' AND "pipelineState"='NEEDS_OPERATOR_ACTION'`), '100');

  const mixed = createExpiredRun('mixed', 1, 2);
  const [expiredMixed, laterAcked, laterFailed] = psql(admin, `SELECT string_agg(id,',' ORDER BY code) FROM public."PrintItem" WHERE "printSessionId"='${mixed.sessionId}'`).split(',');
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',50)`), '1');
  psql(admin, `UPDATE public."PrintItem" SET state='ISSUED',"pipelineState"='SENT_TO_PRINTER',"agentAckedAt"=NULL,"confirmationDeadlineAt"=NULL WHERE id IN ('${laterAcked}','${laterFailed}')`);
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintJob" WHERE id='${mixed.jobId}' AND status IN ('PENDING','SENT')`), '0',
    'the paused job must not be selected for a new claim');
  const receipt = (operation, itemId, nonce, details = '{}') => `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','${nonce}',now()::timestamp,
    '${requestId()}','${operation}','${mixed.jobId}','${itemId}','${ids.printer}','${hash(nonce)}','spool-mixed','${details}'::jsonb)`;
  assert.equal(json(app, receipt('ACK', laterAcked, 'paused_ack_nonce_1')).operation, 'ACK');
  assert.equal(json(app, receipt('ACK', laterAcked, 'paused_ack_nonce_2')).idempotent, true);
  denied(app, receipt('ACK', laterAcked, 'paused_ack_nonce_1'), /duplicate key/);
  assert.equal(json(app, receipt('CONFIRM', expiredMixed, 'paused_confirm_nonce_1', '{"physical":true}')).operation, 'CONFIRM');
  assert.equal(psql(admin, `SELECT status||':'||"pipelineState" FROM public."PrintJob" WHERE id='${mixed.jobId}'`), 'PAUSED:NEEDS_OPERATOR_ACTION');
  assert.equal(json(app, receipt('FAIL', laterFailed, 'paused_fail_nonce_1', '{"reason":"definite_pre_dispatch_failure"}')).operation, 'FAIL');
  assert.equal(json(app, receipt('FAIL', laterFailed, 'paused_fail_nonce_2', '{"reason":"definite_pre_dispatch_failure"}')).idempotent, true);
  assert.equal(psql(admin, `SELECT status||':'||"pipelineState" FROM public."PrintJob" WHERE id='${mixed.jobId}'`), 'PAUSED:NEEDS_OPERATOR_ACTION');
  assert.equal(json(app, receipt('CONFIRM', laterAcked, 'paused_confirm_nonce_2', '{"physical":true}')).operation, 'CONFIRM');
  assert.equal(psql(admin, `SELECT status FROM public."PrintSession" WHERE id='${mixed.sessionId}'`), 'FAILED');
  assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${mixed.jobId}'`), 'FAILED');
  assert.equal(json(app, receipt('FAIL', laterFailed, 'paused_fail_nonce_3')).idempotent, true);
  assert.equal(psql(admin, `SELECT status FROM public."QRCode" q JOIN public."PrintItem" pi ON pi."qrCodeId"=q.id WHERE pi.id='${laterFailed}'`), 'ACTIVATED');
  denied(app, receipt('ACK', laterFailed, 'paused_invalid_ack'), /query returned no rows|INVALID_STATE_TRANSITION/);
  denied(app, receipt('CONFIRM', laterFailed, 'paused_invalid_confirm'), /query returned no rows|PRINT_ACK_REQUIRED/);
  denied(app, receipt('ACK', randomUUID(), 'paused_cross_item'), /query returned no rows/);
  denied(app, `SELECT app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device','paused_wrong_printer',now()::timestamp,
    '${requestId()}','ACK','${mixed.jobId}','${laterAcked}','${ids.foreignPrinter}','${hash('wrong-printer')}',NULL,'{}'::jsonb)`, /query returned no rows/);

  const stoppedFailure = createExpiredRun('stopped-failure', 1);
  const stoppedFailureItem = psql(admin, `SELECT id FROM public."PrintItem" WHERE "printSessionId"='${stoppedFailure.sessionId}'`);
  json(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${stoppedFailure.jobId}','STOP','Stop uncertain work')`);
  assert.equal(json(app, `SELECT app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device','stopped_fail_nonce_1',now()::timestamp,
    '${requestId()}','FAIL','${stoppedFailure.jobId}','${stoppedFailureItem}','${ids.printer}','${hash('stopped-fail')}','spool-stop','{"reason":"definite_connector_failure"}'::jsonb)`).operation, 'FAIL');
  assert.equal(psql(admin, `SELECT status||':'||"pipelineState" FROM public."PrintJob" WHERE id='${stoppedFailure.jobId}'`), 'STOPPED:STOPPED');
  assert.equal(psql(admin, `SELECT state FROM public."PrintItem" WHERE id='${stoppedFailureItem}'`), 'FAILED');
  assert.equal(json(app, `SELECT app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device','stopped_fail_nonce_2',now()::timestamp,
    '${requestId()}','FAIL','${stoppedFailure.jobId}','${stoppedFailureItem}','${ids.printer}','${hash('stopped-fail-retry')}','spool-stop','{}'::jsonb)`).idempotent, true);

  const raceStop = async (suffix, itemState, connectorOperation) => {
    const jobId = `50000000-0000-4000-8000-00000000059${suffix}`;
    const sessionId = `50000000-0000-4000-8000-00000000058${suffix}`;
    const qrId = `50000000-0000-4000-8000-00000000069${suffix}`;
    const itemId = `50000000-0000-4000-8000-00000000079${suffix}`;
    psql(admin, `
      INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"updatedAt")
        VALUES('${jobId}','${ids.raceBatch}','${ids.maker}','${ids.printer}','SENT','LOCAL_AGENT','SENT_TO_PRINTER',1,now());
      INSERT INTO public."QRCode"(id,code,"licenseeId","batchId","printJobId",status,"updatedAt")
        VALUES('${qrId}','synthetic-stop-race-${suffix}','${ids.licenseeA}','${ids.raceBatch}','${jobId}','ALLOCATED',now());
      INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","issuedItems","updatedAt")
        VALUES('${sessionId}','${jobId}','${ids.raceBatch}','${ids.maker}','${ids.registration}','${ids.printer}','ACTIVE',1,1,now());
      INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","issuedAt","agentAckedAt","updatedAt")
        VALUES('${itemId}','${sessionId}','${qrId}','synthetic-stop-race-${suffix}','${itemState}',
          '${itemState === "AGENT_ACKED" ? "PRINTER_ACKNOWLEDGED" : "SENT_TO_PRINTER"}',now(),
          ${itemState === "AGENT_ACKED" ? "now()" : "NULL"},now());
    `);
    const marker = `stop_${connectorOperation.toLowerCase()}_probe`;
    const holder = psqlAsync(admin, `BEGIN; SELECT id FROM public."PrintJob" WHERE id='${jobId}' FOR UPDATE;
      DO $hold$ BEGIN
        WHILE (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'
          AND (query LIKE '%printing_connector_event(%' OR query LIKE '%printing_control_job(%')
          AND cardinality(pg_blocking_pids(pid))>0)<2 LOOP
          IF clock_timestamp()>transaction_timestamp()+interval '10 seconds' THEN RAISE EXCEPTION 'stop race did not reach job lock'; END IF;
          PERFORM pg_sleep(0.05);
          PERFORM pg_stat_clear_snapshot();
        END LOOP;
      END $hold$; COMMIT; /* ${marker}_holder */`);
    let lockHeld = false;
    for (let attempt = 0; attempt < 80 && !lockHeld; attempt += 1) {
      lockHeld = Number(psql(admin, `SELECT count(*) FROM pg_stat_activity WHERE wait_event='PgSleep' AND query LIKE '%${marker}_holder%'`)) > 0;
      if (!lockHeld) await new Promise(resolve => setTimeout(resolve, 25));
    }
    assert(lockHeld, "stop race holder must acquire the job lock");
    const connector = psqlAsync(app, `SELECT app_rls.printing_connector_event(
      '${ids.registration}','printing-agent','printing-device','stop_race_${suffix}_${connectorOperation.toLowerCase()}_nonce',now()::timestamp,
      '${requestId()}','${connectorOperation}','${jobId}','${itemId}','${ids.printer}','${hash(marker)}','synthetic-spool','{}'::jsonb
    ) /* ${marker} */`);
    const stop = psqlAsync(app, `SELECT app_rls.printing_control_job(
      '${caps.maker}','printing-job-control','${requestId()}','${jobId}','STOP','Concurrent synthetic stop'
    ) /* ${marker} */`);
    const [holderResult, connectorResult, stopResult] = await Promise.all([holder, connector, stop]);
    assert.equal(holderResult.status, 0, JSON.stringify({ holder: holderResult.output, connector: connectorResult.output, stop: stopResult.output }));
    assert.equal(stopResult.status, 0, stopResult.output);
    const final = json(admin, `SELECT jsonb_build_object('job',(SELECT status FROM public."PrintJob" WHERE id='${jobId}'),
      'pipeline',(SELECT "pipelineState" FROM public."PrintJob" WHERE id='${jobId}'),
      'session',(SELECT status FROM public."PrintSession" WHERE id='${sessionId}'),
      'item',(SELECT state FROM public."PrintItem" WHERE id='${itemId}'),
      'qr',(SELECT status FROM public."QRCode" WHERE id='${qrId}'),
      'stopAudit',(SELECT count(*) FROM public."AuditLog" WHERE action='PRINT_JOB_STOP' AND "entityId"='${jobId}'))`);
    return { jobId, itemId, connectorResult, stopResult: JSON.parse(stopResult.output), final };
  };
  const ackRace = await raceStop("5", "ISSUED", "ACK");
  assert.deepEqual([ackRace.final.job, ackRace.final.session, ackRace.final.item, ackRace.final.qr],
    ["STOPPED", "STOPPED", ackRace.connectorResult.status === 0 ? "AGENT_ACKED" : "ISSUED", "ALLOCATED"]);
  assert.equal(ackRace.final.pipeline, 'NEEDS_OPERATOR_ACTION');
  assert.equal(ackRace.final.stopAudit, 1);
  const heldClaimJob = randomUUID();
  const heldClaimSession = randomUUID();
  const heldClaimQr = randomUUID();
  const heldClaimItem = randomUUID();
  psql(admin, `
    INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"createdAt","updatedAt")
      VALUES('${heldClaimJob}','${ids.raceBatch}','${ids.maker}','${ids.printer}','PENDING','LOCAL_AGENT','QUEUED',1,'1900-01-01',now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","updatedAt")
      VALUES('${heldClaimSession}','${heldClaimJob}','${ids.raceBatch}','${ids.maker}','${ids.registration}','${ids.printer}','ACTIVE',1,now());
    INSERT INTO public."QRCode"(id,code,"licenseeId","batchId","printJobId",status,"updatedAt")
      VALUES('${heldClaimQr}','synthetic-held-claim','${ids.licenseeA}','${ids.raceBatch}','${heldClaimJob}','ACTIVATED',now());
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","updatedAt")
      VALUES('${heldClaimItem}','${heldClaimSession}','${heldClaimQr}','synthetic-held-claim','RESERVED','QUEUED',now());
  `);
  const blockedClaim = json(app, `SELECT app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device','stopped_claim_nonce_1',now()::timestamp,
    '${requestId()}','CLAIM',NULL,NULL,'${ids.printer}','${hash('stopped-claim')}',NULL,'{}'::jsonb)`);
  assert.equal(blockedClaim.available, false);
  assert.equal(blockedClaim.reconciliationRequired, true);
  const stoppedAck = json(app, `SELECT app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device','stopped_ack_nonce_1',now()::timestamp,
    '${requestId()}','ACK','${ackRace.jobId}','${ackRace.itemId}','${ids.printer}','${hash('stopped-ack')}','spool-stop','{}'::jsonb)`);
  assert(stoppedAck.operation === 'ACK' || stoppedAck.idempotent === true);
  assert.equal(json(app, `SELECT app_rls.printing_connector_event('${ids.registration}','printing-agent','printing-device','stopped_confirm_nonce_1',now()::timestamp,
    '${requestId()}','CONFIRM','${ackRace.jobId}','${ackRace.itemId}','${ids.printer}','${hash('stopped-confirm')}','spool-stop','{"physical":true}'::jsonb)`).operation, 'CONFIRM');
  assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${ackRace.jobId}'`), 'CONFIRMED');
  const confirmRace = await raceStop("4", "AGENT_ACKED", "CONFIRM");
  assert([0, 1].includes(Number(confirmRace.final.stopAudit)));
  assert.deepEqual([confirmRace.final.job, confirmRace.final.session, confirmRace.final.item, confirmRace.final.qr],
    ["CONFIRMED", "COMPLETED", "PRINT_CONFIRMED", "PRINTED"]);

  psql(admin, `UPDATE public."Batch" SET "lifecycleState"='CODES_GENERATED',"releasedAt"=NULL,"suspendedAt"=NULL
    WHERE id='${ids.raceBatch}'`);
  const uncertainJobId = "50000000-0000-4000-8000-000000000593";
  const uncertainSessionId = "50000000-0000-4000-8000-000000000583";
  const uncertainItemId = "50000000-0000-4000-8000-000000000793";
  const uncertainQrId = "50000000-0000-4000-8000-000000000693";
  psql(admin, `
    INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"updatedAt")
      VALUES('${uncertainJobId}','${ids.raceBatch}','${ids.maker}','${ids.printer}','SENT','LOCAL_AGENT','SENT_TO_PRINTER',1,now());
    INSERT INTO public."QRCode"(id,code,"licenseeId","batchId","printJobId",status,"updatedAt")
      VALUES('${uncertainQrId}','synthetic-uncertain-code','${ids.licenseeA}','${ids.raceBatch}','${uncertainJobId}','ALLOCATED',now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","issuedItems","updatedAt")
      VALUES('${uncertainSessionId}','${uncertainJobId}','${ids.raceBatch}','${ids.maker}','${ids.registration}','${ids.printer}','ACTIVE',1,1,now());
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","issuedAt","updatedAt")
      VALUES('${uncertainItemId}','${uncertainSessionId}','${uncertainQrId}','synthetic-uncertain-code','ISSUED','SENT_TO_PRINTER',now(),now());
  `);
  const uncertainFail = () => `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','uncertain_${requestId()}',now()::timestamp,
    '${requestId()}','FAIL','${uncertainJobId}','${uncertainItemId}','${ids.printer}','${hash('uncertain')}',NULL,
    '{"reason":"physical_outcome_unconfirmed","outcomeIndeterminate":true}'::jsonb
  )`;
  json(app, uncertainFail());
  assert.equal(psql(admin, `SELECT status||':'||"pipelineState" FROM public."PrintJob" WHERE id='${uncertainJobId}'`), "PAUSED:NEEDS_OPERATOR_ACTION");
  assert.equal(psql(admin, `SELECT state||':'||"pipelineState" FROM public."PrintItem" WHERE id='${uncertainItemId}'`), "FROZEN:NEEDS_OPERATOR_ACTION");
  assert.equal(psql(admin, `SELECT status FROM public."QRCode" WHERE id='${uncertainQrId}'`), "ALLOCATED");
  const uncertainReissue = () => `SELECT app_rls.printing_reissue_request(
    '${caps.maker}','printing-reissue','${requestId()}','CREATE',NULL,
    '${uncertainJobId}',1,NULL,NULL,'Physical outcome is unconfirmed',NULL
  )`;
  denied(app, uncertainReissue(), /PRINTING_BOUNDARY_DENIED/);
  denied(app, `SELECT app_rls.printing_connector_event(
    '${ids.registration}','printing-agent','printing-device','uncertain_confirm_${requestId()}',now()::timestamp,
    '${requestId()}','CONFIRM','${uncertainJobId}','${uncertainItemId}','${ids.printer}','${hash('uncertain')}',NULL,'{}'::jsonb
  )`, /PRINT_ACK_REQUIRED/);
  denied(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${uncertainJobId}','RESUME','Unsafe replay')`, /PHYSICAL_OUTCOME_UNCONFIRMED/);
  denied(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${uncertainJobId}','ABANDON','Unsafe release')`, /PHYSICAL_OUTCOME_UNCONFIRMED/);
  json(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${uncertainJobId}','STOP','Hold for reconciliation')`);
  assert.equal(psql(admin, `SELECT state FROM public."PrintItem" WHERE id='${uncertainItemId}'`), "FROZEN");
  assert.equal(psql(admin, `SELECT "pipelineState" FROM public."PrintJob" WHERE id='${uncertainJobId}'`), "NEEDS_OPERATOR_ACTION");
  assert.equal(readRun(uncertainJobId).job.runSummary.allowedActions.includes("requestReissue"), false);
  denied(app, `SELECT app_rls.printing_control_job('${caps.maker}','printing-job-control','${requestId()}','${uncertainJobId}','ABANDON','Unsafe release')`, /PHYSICAL_OUTCOME_UNCONFIRMED/);
  denied(app, uncertainReissue(), /PHYSICAL_OUTCOME_UNCONFIRMED/);
  const approvedUncertainReissueId = "50000000-0000-4000-8000-000000000902";
  psql(admin, `INSERT INTO public."PrintReissueRequest"(id,"originalPrintJobId","requestedByUserId","approvedByUserId","licenseeId","manufacturerId","batchId","requestedByRole","targetApproverRole",quantity,status,reason,"approvedAt","updatedAt")
    VALUES('${approvedUncertainReissueId}','${uncertainJobId}','${ids.maker}','${ids.checker}','${ids.licenseeA}','${ids.maker}','${ids.raceBatch}','MANUFACTURER_ADMIN','LICENSEE_ADMIN',1,'APPROVED','Prior approval',now(),now())`);
  denied(app, `SELECT app_rls.printing_reissue_request(
    '${caps.maker}','printing-reissue','${requestId()}','EXECUTE','${approvedUncertainReissueId}',
    NULL,NULL,NULL,NULL,'Prior approval',NULL
  )`, /PHYSICAL_OUTCOME_UNCONFIRMED/);
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintJob" WHERE "reprintOfJobId"='${uncertainJobId}'`), "0");
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintItemEvent" WHERE "printItemId"='${uncertainItemId}' AND "eventType"='INCIDENT_RAISED'`), "1");
  assert.equal(psql(admin, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='public' AND c.relname IN ('PrintItemEvent','PrintJobChunk')
      AND c.relrowsecurity AND c.relforcerowsecurity`), "2");
  denied(app, `SELECT "printItemId" FROM public."PrintItemEvent" LIMIT 1`, /permission denied/);
  denied(app, `SELECT "printJobId" FROM public."PrintJobChunk" LIMIT 1`, /permission denied/);

  const catalog = json(admin, `SELECT jsonb_build_object(
    'force',(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
      WHERE n.nspname='public' AND c.relname IN ('Batch','QRCode','PrintJob','PrintSession','PrintItem','Printer','PrinterRegistration','PrinterAgentSession')
        AND c.relrowsecurity AND c.relforcerowsecurity),
    'publicExecute',(SELECT count(*) FROM information_schema.routine_privileges
      WHERE specific_schema IN ('app_rls','app_worker') AND grantee='PUBLIC' AND routine_name LIKE 'printing_%'),
    'ownerSafe',(SELECT count(*) FROM pg_roles WHERE rolname IN ('mscqr_rls_cert_owner','mscqr_rls_cert_auth_owner')
      AND NOT rolcanlogin AND NOT rolbypassrls),
    'ownerTables',(SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid=c.relowner
      WHERE r.rolname='mscqr_rls_cert_auth_owner' AND c.relkind IN ('r','p')),
    'immutable',(SELECT code FROM public."QRCode" WHERE id='${ids.qr}'),
    'audit',(SELECT count(*) FROM public."AuditLog" WHERE "entityId" IN ('${ids.batch}','${created.job.id}')),
    'outbox',(SELECT count(*) FROM public."SecurityEventOutbox" WHERE "licenseeId"='${ids.licenseeA}')
  )`);
  assert.equal(catalog.force, 8);
  assert.equal(catalog.publicExecute, 0);
  assert.equal(catalog.ownerSafe, 2);
  assert.equal(catalog.ownerTables, 0);
  assert.equal(catalog.immutable, immutableCode);
  assert(catalog.audit >= 3);
  assert(catalog.outbox >= 3);

  const { printingSessionPrerequisiteSql } = require("../../../dist/rls-waves/session-c/c02/printingSessionPrerequisite");
  assert.equal(psql(app, printingSessionPrerequisiteSql("mscqr_rls_cert_")), "t|t|t|t|t",
    "The restricted runtime role must independently verify its installed C02 session prerequisite");

  const launchPrintingWorker = (overrides = {}) => {
    const child = spawn(process.execPath, [path.resolve(__dirname, "../../../dist/worker.js")], {
      cwd: path.resolve(__dirname, "../../.."),
      env: {
        ...process.env,
        NODE_ENV: "test", DATABASE_URL: worker, MSCQR_C03_WORKER_DATABASE_URL: worker,
        MSCQR_WORKER_MODE: "printing", REDIS_URL: redisUrl.toString(), REDIS_HOST: "",
        RUN_PRINT_RECONCILER: "true", RUN_DISTRIBUTED_LEASES: "true",
        INTEGRATION_DISABLE_BACKGROUND_LOOPS: "false", INTEGRATION_WORKER_BOOT_ONLY: "false",
        PRINT_CONFIRMATION_RECONCILE_INTERVAL_MS: "5000", LOG_FORMAT: "json",
        ...overrides,
      },
    });
    let logs = "";
    child.stdout.on("data", (chunk) => { logs += chunk; });
    child.stderr.on("data", (chunk) => { logs += chunk; });
    return { child, logs: () => logs };
  };
  const waitForWorker = async (check, workers, timeoutMs = 20_000) => {
    const until = Date.now() + timeoutMs;
    while (Date.now() < until) {
      if (check()) return;
      assert(workers.every(({ child }) => child.exitCode === null), workers.map(({ logs }) => logs()).join("\n"));
      await new Promise((resolve) => setTimeout(resolve, 200));
    }
    assert.fail(`Printing worker did not reach its expected state: ${workers.map(({ logs }) => logs()).join("\n")}`);
  };
  const stopWorker = async ({ child, logs }) => {
    if (child.exitCode !== null || child.signalCode !== null) {
      assert.equal(child.exitCode, 0);
      return;
    }
    child.kill("SIGTERM");
    await new Promise((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error(`Printing worker did not shut down: ${logs()}`)), 20_000);
      child.once("exit", () => { clearTimeout(timeout); resolve(); });
    });
    assert.equal(child.exitCode, 0);
  };
  const workerTimings = {};
  const leaseProbe = spawnSync(process.execPath, [path.resolve(__dirname, "../../printingRedisLease.test.js")], {
    cwd: path.resolve(__dirname, "../../.."), encoding: "utf8", timeout: 20_000,
    env: { ...process.env, REDIS_URL: redisUrl.toString(), REDIS_HOST: "", MSCQR_WORKER_MODE: "printing",
      RUN_DISTRIBUTED_LEASES: "true", INTEGRATION_DISABLE_BACKGROUND_LOOPS: "false" },
  });
  assert.equal(leaseProbe.status, 0, `${leaseProbe.stdout || ""}${leaseProbe.stderr || ""}`);
  await require("../../../dist/services/redisService").closeRedisConnections();
  const unconfiguredRedisWorker = launchPrintingWorker({ REDIS_URL: "", REDIS_HOST: "" });
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("Printing worker did not reject unconfigured Redis")), 10_000);
    unconfiguredRedisWorker.child.once("exit", () => { clearTimeout(timeout); resolve(); });
  });
  assert.equal(unconfiguredRedisWorker.child.exitCode, 1, unconfiguredRedisWorker.logs());
  assert.match(unconfiguredRedisWorker.logs(), /Printing worker requires configured Redis for distributed leases/);
  const unavailableRedisWorker = launchPrintingWorker({ REDIS_URL: "redis://127.0.0.1:1" });
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("Printing worker did not reject unavailable Redis")), 10_000);
    unavailableRedisWorker.child.once("exit", () => { clearTimeout(timeout); resolve(); });
  });
  assert.equal(unavailableRedisWorker.child.exitCode, 1, unavailableRedisWorker.logs());
  assert.doesNotMatch(unavailableRedisWorker.logs(), /Printing worker started/);
  const workerRun = createExpiredRun("actual-printing-worker", 1);
  psql(admin, `UPDATE public."PrintItem" SET "confirmationDeadlineAt"=NULL WHERE "printSessionId"='${workerRun.sessionId}'`);
  const liveWorker = launchPrintingWorker();
  const firstCycleStartedAt = Date.now();
  try {
    await waitForWorker(() => psql(admin, `SELECT count(*) FROM public."PrintItem" WHERE "printSessionId"='${workerRun.sessionId}' AND "pipelineState"='NEEDS_OPERATOR_ACTION'`) === "1" && /Printing reconciliation cycle completed/.test(liveWorker.logs()), [liveWorker]);
    assert.match(liveWorker.logs(), /Printing worker started/);
    assert.match(liveWorker.logs(), /Printing reconciliation cycle completed/);
  } finally {
    await stopWorker(liveWorker);
  }
  workerTimings.oneItemMs = Date.now() - firstCycleStartedAt;
  assert.equal(psql(admin, `SELECT count(*) FROM public."QRCode" WHERE "printJobId"='${workerRun.jobId}' AND status='ACTIVATED'`), "1");
  const tenItemRun = createExpiredRun("actual-printing-worker-ten", 10);
  const restartedWorker = launchPrintingWorker();
  const tenStartedAt = Date.now();
  try {
    await waitForWorker(() => psql(admin, `SELECT count(*) FROM public."PrintItem" WHERE "printSessionId"='${tenItemRun.sessionId}' AND "pipelineState"='NEEDS_OPERATOR_ACTION'`) === "10" && /Printing reconciliation cycle completed/.test(restartedWorker.logs()), [restartedWorker]);
    assert.match(restartedWorker.logs(), /Printing worker started/);
  } finally {
    await stopWorker(restartedWorker);
  }
  workerTimings.tenItemsMs = Date.now() - tenStartedAt;
  const interruptedWorker = launchPrintingWorker();
  try {
    await waitForWorker(() => /Printing reconciliation cycle completed/.test(interruptedWorker.logs()), [interruptedWorker]);
    const workerRole = psql(worker, "SELECT current_user");
    assert.match(workerRole, /^mscqr_rls_cert_[a-z_]+$/);
    assert.notEqual(psql(admin, `SELECT count(*) FROM pg_stat_activity WHERE usename='${workerRole}' AND datname=current_database()`), "0");
    psql(admin, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename='${workerRole}' AND datname=current_database() AND pid<>pg_backend_pid()`);
    const reconnectRun = createExpiredRun("actual-worker-db-reconnect", 1);
    const completedBeforeReconnect = (interruptedWorker.logs().match(/Printing reconciliation cycle completed/g) || []).length;
    await waitForWorker(() => psql(admin, `SELECT count(*) FROM public."PrintItem" WHERE "printSessionId"='${reconnectRun.sessionId}' AND "pipelineState"='NEEDS_OPERATOR_ACTION'`) === "1" && (interruptedWorker.logs().match(/Printing reconciliation cycle completed/g) || []).length > completedBeforeReconnect, [interruptedWorker]);
  } finally {
    await stopWorker(interruptedWorker);
  }
  const concurrentWorkerRun = createExpiredRun("actual-concurrent-workers", 150);
  const overlap = [launchPrintingWorker(), launchPrintingWorker()];
  const overlapStartedAt = Date.now();
  const completedCycles = ({ logs }) => (logs().match(/Printing reconciliation cycle completed/g) || []).length;
  try {
    await waitForWorker(() => psql(admin, `SELECT count(*) FROM public."PrintItem" WHERE "printSessionId"='${concurrentWorkerRun.sessionId}' AND "pipelineState"='NEEDS_OPERATOR_ACTION'`) === "150" && overlap.some(({ logs }) => /Printing reconciliation cycle completed/.test(logs())), overlap, 45_000);
    assert(overlap.every(({ logs }) => /Printing worker started/.test(logs())), overlap.map(({ logs }) => logs()).join("\n"));
    assert(overlap.every(({ logs }) => /"redisLease":true/.test(logs())), "overlap proof must run with Redis coordination");
    const beforeHandoff = overlap.map(completedCycles);
    await waitForWorker(() => overlap.some((entry, index) => completedCycles(entry) > beforeHandoff[index]), overlap, 45_000);
    const firstHolder = overlap.findIndex((entry, index) => completedCycles(entry) > beforeHandoff[index]);
    const otherBeforeStop = completedCycles(overlap[1 - firstHolder]);
    await stopWorker(overlap[firstHolder]);
    await waitForWorker(() => completedCycles(overlap[1 - firstHolder]) > otherBeforeStop, [overlap[1 - firstHolder]], 45_000);
  } finally {
    await Promise.all(overlap.map(stopWorker));
  }
  workerTimings.hundredFiftyItemsMs = Date.now() - overlapStartedAt;
  assert.equal(psql(worker, `SELECT app_rls.printing_worker_reconcile('EXPIRE_CONFIRMATIONS','${requestId()}',50)`), "0");
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintItem" WHERE "printSessionId"='${concurrentWorkerRun.sessionId}' AND state='AGENT_ACKED'`), "150");
  assert.equal(psql(admin, `SELECT count(*) FROM public."QRCode" WHERE "printJobId"='${concurrentWorkerRun.jobId}' AND status='ACTIVATED'`), "150");

  // Certify the 1,000/200 product case through the connector's database
  // confirmation boundary, not through direct QR updates or batch release.
  const largePartialRun = createExpiredRun("connector-partial-1000", 0, 1000);
  psql(admin, `UPDATE public."QRCode" SET "issuanceMode"='GOVERNED_PRINT',
      "tokenNonce"=replace(id,'-',''),"tokenHash"=encode(sha256(convert_to(id,'UTF8')),'hex'),
      "tokenIssuedAt"=now(),"tokenExpiresAt"=now()+interval '1 hour'
      WHERE "printJobId"='${largePartialRun.jobId}';
    UPDATE public."PrintItem" SET "attemptCount"=1 WHERE "printSessionId"='${largePartialRun.sessionId}';`);
  assert.equal(psql(admin, `SELECT count(*) FROM public."QRCode" WHERE "printJobId"='${largePartialRun.jobId}'`), "1000");
  assert.equal(psql(admin, `SELECT count(*) FROM public."QRCode" WHERE "printJobId"='${largePartialRun.jobId}' AND "customerVerifiableAt" IS NOT NULL`), "0");
  const largeConfirmedItems = psql(admin, `SELECT string_agg(id,',' ORDER BY code) FROM (
    SELECT id,code FROM public."PrintItem" WHERE "printSessionId"='${largePartialRun.sessionId}' ORDER BY code LIMIT 200
  ) selected`).split(",");
  assert.equal(largeConfirmedItems.length, 200);
  psql(app, `DO $partial_1000$
    DECLARE item_id text; sequence_no integer:=0;
    BEGIN
      FOREACH item_id IN ARRAY ARRAY[${largeConfirmedItems.map(id => `'${id}'`).join(",")}]::text[]
      LOOP
        sequence_no:=sequence_no+1;
        PERFORM app_rls.printing_connector_event(
          '${ids.registration}','printing-agent','printing-device',
          'partial_1000_nonce_'||sequence_no,clock_timestamp()::timestamp,
          gen_random_uuid()::text,'CONFIRM','${largePartialRun.jobId}',item_id,
          '${ids.printer}',encode(sha256(convert_to('partial-1000-'||sequence_no,'UTF8')),'hex'),
          'spool-partial-1000-'||sequence_no,'{"physical":true}'::jsonb);
      END LOOP;
      IF sequence_no<>200 THEN RAISE EXCEPTION 'Expected exactly 200 connector confirmations'; END IF;
    END $partial_1000$;`);
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintItem" WHERE "printSessionId"='${largePartialRun.sessionId}' AND state='PRINT_CONFIRMED'`), "200");
  assert.equal(psql(admin, `SELECT count(*) FROM public."QRCode" WHERE "printJobId"='${largePartialRun.jobId}' AND status='PRINTED' AND "customerVerifiableAt" IS NOT NULL`), "200");
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintAuditEvent" WHERE "printJobId"='${largePartialRun.jobId}' AND "eventType"='AUTOMATIC_ACTIVATION'`), "200");
  assert.equal(psql(admin, `SELECT count(*) FROM public."PrintItem" WHERE "printSessionId"='${largePartialRun.sessionId}' AND state='AGENT_ACKED'`), "800");
  assert.equal(psql(admin, `SELECT count(*) FROM public."QRCode" WHERE "printJobId"='${largePartialRun.jobId}' AND "customerVerifiableAt" IS NULL`), "800");
  assert.equal(psql(admin, `SELECT status FROM public."PrintJob" WHERE id='${largePartialRun.jobId}'`), "SENT",
    "the partial job must not require or fabricate whole-batch release");

  // A stopped legacy device has no fresh session. Only an already fenced,
  // manufacturer-owned registration may recover its historical signed version.
  psql(admin, `UPDATE public."PrinterAgentSession" SET "connectionState"='DISCONNECTED',
    "revokedAt"=now(),"selectedPrinterId"='${ids.printer}',
    metadata=jsonb_set(metadata,'{connectorVersion}','"2026.11.6.2"'::jsonb)
    WHERE "registrationId"='${ids.registration}'`);
  denied(app,deviceBinding(caps.maker,ids.printer), /PRINTING_BOUNDARY_DENIED|query returned no rows/);
  assert.equal(json(app,maintenanceSql(caps.maker,'MAINTENANCE_REQUEST')).state,'DISPATCH_FENCED');
  assert.equal(json(app,deviceBinding(caps.maker,ids.printer)).sourceVersion,'2026.11.6.2');
  assert.equal(json(app,deviceBinding(caps.maker,ids.printer)).historicalSession,true);
  psql(admin, `UPDATE public."PrinterAgentSession" SET metadata=jsonb_set(metadata,'{connectorVersion}','"2026.11.9.1"'::jsonb)
    WHERE "registrationId"='${ids.registration}'`);
  assert.equal(json(app,deviceBinding(caps.maker,ids.printer)).sourceVersion,'2026.11.9.1',
    'fenced historical binding is version agnostic; certified digest policy is enforced before authorization');
  denied(app,deviceBinding(caps.outsider,ids.printer), /PRINTING_BOUNDARY_DENIED|query returned no rows/);
  psql(admin, `UPDATE public."PrinterAgentSession" SET "connectionState"='SUPERSEDED'
    WHERE "registrationId"='${ids.registration}'`);
  const stoppedBinding = json(app, deviceBinding(caps.maker, ids.printer));
  assert.equal(stoppedBinding.sourceVersion, null, "registration fallback must not invent executable provenance");
  assert.equal(stoppedBinding.sessionId, undefined);
  assert.equal(stoppedBinding.registrationId, ids.registration);
  assert.ok(stoppedBinding.stoppedFenceRequestId);
  denied(app, deviceBinding(caps.outsider, ids.printer), /PRINTING_BOUNDARY_DENIED|query returned no rows/);
  psql(admin, `UPDATE public."PrinterAgentSession" SET "connectionState"='DISCONNECTED'
    WHERE "registrationId"='${ids.registration}'`);
  denied(app,'SELECT "agentId" FROM public."PrinterAgentSession" LIMIT 1', /permission denied/);

  // Retirement uses a separate synthetic registration so prior maintenance
  // and print evidence remain available for the rest of this fixture.
  psql(admin, `INSERT INTO public."PrinterRegistration"(id,"userId","orgId","licenseeId",
      "deviceFingerprint","agentId","publicKeyPem","trustStatus","approvedAt","updatedAt")
    VALUES('${ids.retirementRegistration}','${ids.maker}','${ids.orgA}','${ids.licenseeA}',
      'retirement-fixture-device','retirement-fixture-agent','-----BEGIN PUBLIC KEY----- fixture',
      'TRUSTED',now(),now());
    INSERT INTO public."Printer"(id,name,"connectionType","commandLanguage","nativePrinterId",
      "agentId","deviceFingerprint","printerRegistrationId","orgId","licenseeId",
      "assignedUserId","createdByUserId","isActive","updatedAt")
    VALUES('${ids.retirementPrinter}','Retirement Fixture','LOCAL_AGENT','ZPL','retirement-native',
      'retirement-fixture-agent','retirement-fixture-device','${ids.retirementRegistration}',
      '${ids.orgA}','${ids.licenseeA}','${ids.maker}','${ids.maker}',true,now());
    INSERT INTO public."Printer"(id,name,"connectionType","commandLanguage","nativePrinterId",
      "agentId","deviceFingerprint","printerRegistrationId","orgId","licenseeId",
      "assignedUserId","createdByUserId","isActive","updatedAt")
    VALUES('${ids.retirementSiblingPrinter}','Retirement Sibling','LOCAL_AGENT','ZPL','retirement-native-sibling',
      'retirement-fixture-agent','retirement-fixture-device','${ids.retirementRegistration}',
      '${ids.orgA}','${ids.licenseeA}','${ids.maker}','${ids.maker}',true,now());`);
  const retireSql=(capability)=>`SELECT app_rls.printing_printer_administration(
    '${capability}','printing-printer-admin','${requestId()}','RETIRE','${ids.retirementPrinter}','{}'::jsonb)`;
  const retirementFenceSql=`SELECT app_rls.printing_printer_administration(
    '${caps.maker}','printing-printer-admin','${requestId()}','MAINTENANCE_REQUEST','${ids.retirementPrinter}','{}'::jsonb)`;
  boundaryDenied(app,retireSql(caps.outsider));
  psql(admin, `UPDATE public."User" SET role='MANUFACTURER_ADMIN' WHERE id='${ids.outsider}'`);
  boundaryDenied(app,retireSql(caps.outsider));
  psql(admin, `UPDATE public."User" SET role='LICENSEE_ADMIN' WHERE id='${ids.outsider}'`);
  boundaryDenied(app, `SELECT app_rls.printing_printer_administration(
    '${caps.maker}','printing-printer-admin','${requestId()}','RETIRE',
    '50000000-0000-4000-8000-000000009999','{}'::jsonb)`,/PRINTING_BOUNDARY_DENIED/);
  denied(app,retireSql(caps.maker),/CONNECTOR_RETIREMENT_FENCE_REQUIRED/);
  assert.equal(json(app,retirementFenceSql).state,'DISPATCH_FENCED');
  const retirementCheckpoint=psql(admin,`SELECT key FROM public."SystemCheckpoint"
    WHERE value->>'scope'=jsonb_build_array('local','${ids.retirementRegistration}')::text`);
  assert.match(retirementCheckpoint,/^connector-maintenance:[a-f0-9]{64}$/);
  const retirementStatusSql=()=>`SELECT app_rls.printing_printer_administration(
    '${caps.maker}','printing-printer-admin','${requestId()}','MAINTENANCE_STATUS','${ids.retirementPrinter}','{}'::jsonb)`;
  for(const upgradeState of ['AUTHORIZED','CONSUMED']) {
    psql(admin,`UPDATE public."SystemCheckpoint" SET value=jsonb_set(value,'{upgrade}',
      '{"state":"${upgradeState}","tokenHash":"synthetic-private-token"}'::jsonb)
      WHERE key='${retirementCheckpoint}'`);
    const projected=json(app,retirementStatusSql());
    assert.equal(projected.upgradeInProgress,true);
    assert.equal(Object.hasOwn(projected,'upgrade'),false,'status must not reveal upgrade credentials');
    denied(app,retireSql(caps.maker),/CONNECTOR_RETIREMENT_FENCE_REQUIRED/);
  }
  psql(admin,`UPDATE public."SystemCheckpoint" SET value=value-'upgrade'
    WHERE key='${retirementCheckpoint}'`);
  assert.equal(json(app,retirementStatusSql()).upgradeInProgress,false);
  const inFlightJobId=randomUUID(), inFlightSessionId=randomUUID();
  const inFlightQrId=randomUUID(), inFlightItemId=randomUUID();
  psql(admin, `INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"updatedAt")
    VALUES('${inFlightJobId}','${ids.raceBatch}','${ids.maker}','${ids.retirementSiblingPrinter}','SENT','LOCAL_AGENT','SENT_TO_PRINTER',1,now());
    INSERT INTO public."QRCode"(id,code,"licenseeId","batchId","printJobId",status,"updatedAt")
    VALUES('${inFlightQrId}','synthetic-retirement-${inFlightQrId}','${ids.licenseeA}','${ids.raceBatch}','${inFlightJobId}','ALLOCATED',now());
    INSERT INTO public."PrintSession"(id,"printJobId","batchId","manufacturerId","printerRegistrationId","printerId",status,"totalItems","issuedItems","updatedAt")
    VALUES('${inFlightSessionId}','${inFlightJobId}','${ids.raceBatch}','${ids.maker}','${ids.retirementRegistration}','${ids.retirementSiblingPrinter}','ACTIVE',1,1,now());
    INSERT INTO public."PrintItem"(id,"printSessionId","qrCodeId",code,state,"pipelineState","issuedAt","updatedAt")
    VALUES('${inFlightItemId}','${inFlightSessionId}','${inFlightQrId}','synthetic-retirement','ISSUED','SENT_TO_PRINTER',now(),now());`);
  denied(app,retireSql(caps.maker),/CONNECTOR_RETIREMENT_RECONCILIATION_REQUIRED/);
  psql(admin, `UPDATE public."PrintItem" SET state='AGENT_ACKED',"pipelineState"='PRINTER_ACKNOWLEDGED',
    "agentAckedAt"=now() WHERE id='${inFlightItemId}'`);
  denied(app,retireSql(caps.maker),/CONNECTOR_RETIREMENT_RECONCILIATION_REQUIRED/);
  assert.equal(psql(admin,`SELECT "trustStatus"::text FROM public."PrinterRegistration"
    WHERE id='${ids.retirementRegistration}'`),'TRUSTED');
  assert.equal(psql(admin,`SELECT "isActive"::text FROM public."Printer"
    WHERE id='${ids.retirementSiblingPrinter}'`),'true');
  psql(admin, `UPDATE public."PrintItem" SET state='FROZEN',"pipelineState"='NEEDS_OPERATOR_ACTION'
    WHERE id='${inFlightItemId}'`);
  const historicalItems=psql(admin,`SELECT count(*) FROM public."PrintItem"`);
  assert.deepEqual(json(app,retireSql(caps.maker)),{
    printerId:ids.retirementPrinter,registrationId:ids.retirementRegistration,
    retired:true,idempotent:false,dispatchFenced:true,
  });
  assert.equal(json(app,retireSql(caps.maker)).idempotent,true);
  assert.equal(psql(admin,`SELECT "trustStatus"::text FROM public."PrinterRegistration"
    WHERE id='${ids.retirementRegistration}'`),'REVOKED');
  assert.equal(psql(admin,`SELECT "isActive"::text FROM public."Printer"
    WHERE id='${ids.retirementPrinter}'`),'false');
  assert.equal(psql(admin,`SELECT "isActive"::text FROM public."Printer"
    WHERE id='${ids.retirementSiblingPrinter}'`),'false');
  assert.equal(psql(admin,`SELECT count(*) FROM public."PrintItem"`),historicalItems);
  assert.equal(psql(admin,`SELECT state FROM public."PrintItem" WHERE id='${inFlightItemId}'`),'FROZEN');
  denied(app,`SELECT app_rls.printing_connector_event('${ids.retirementRegistration}',
    'retirement-fixture-agent','retirement-fixture-device','retirement_claim_nonce',now()::timestamp,
    '${requestId()}','CLAIM',NULL,NULL,'${ids.retirementPrinter}',NULL,NULL,'{}'::jsonb)`,
    /CONNECTOR_BOUNDARY_DENIED|query returned no rows/);

  // An expired ACKed diagnostic can close without evidence of physical output.
  const diagnosticPrinter = randomUUID(), diagnosticRegistration = randomUUID(), diagnosticSession = randomUUID();
  const unknownId = randomUUID(), oldQueued = randomUUID();
  const diagnosticPayload = "^XA^FDMSCQR TEST^FS^XZ";
  const diagnosticHash = hash(diagnosticPayload);
  psql(admin, `INSERT INTO public."PrinterRegistration"(id,"userId","orgId","licenseeId","deviceFingerprint","agentId","publicKeyPem","trustStatus","approvedAt","updatedAt")
    VALUES ('${diagnosticRegistration}','${ids.maker}','${ids.orgA}','${ids.licenseeA}','diagnostic-device','diagnostic-agent',
      '${signingPublicKey.replace(/'/g, "''")}','TRUSTED',now(),now());
    INSERT INTO public."Printer"(id,name,model,"connectionType","commandLanguage","nativePrinterId","printerRegistrationId","orgId","licenseeId","assignedUserId","createdByUserId","agentId","deviceFingerprint","isActive","capabilitySummary","updatedAt")
    VALUES ('${diagnosticPrinter}','ZDesigner ZT410-300dpi ZPL','ZT410','LOCAL_AGENT','ZPL','diagnostic-queue','${diagnosticRegistration}',
      '${ids.orgA}','${ids.licenseeA}','${ids.maker}','${ids.maker}','diagnostic-agent','diagnostic-device',true,'{"languages":["ZPL"],"dpi":300}'::jsonb,now());`);
  assert.equal(json(app, sessionSql("OPEN", diagnosticSession, {
    connectionId: randomUUID(), helloNonce: `signed_hello_${diagnosticSession}`, expirySeconds: 3600,
    printerId: diagnosticPrinter, selectedPrinterId: "diagnostic-queue",
    agentId: "diagnostic-agent", deviceFingerprint: "diagnostic-device",
  }, diagnosticRegistration)).state, "CONNECTED");
  const diagnosticHeartbeat = () => json(app, sessionSql("ADVANCE", diagnosticSession, {
    messageSeq: 1, messageType: "heartbeat", signatureVerified: true,
    signedPayloadHash: hash("diagnostic-heartbeat"), signatureHash: hash("diagnostic-signature"),
    heartbeatNonce: `nonce_${diagnosticSession}`, heartbeatIssuedAt: new Date().toISOString(),
    printerId: diagnosticPrinter, selectedPrinterId: "diagnostic-queue",
    agentId: "diagnostic-agent", deviceFingerprint: "diagnostic-device",
    printerHealth: { healthVersion: 1, selectedPrinterId: "diagnostic-queue", observedAt: new Date().toISOString(),
      discovered: true, queueAvailable: true, online: true },
  }, diagnosticRegistration));
  assert.equal(diagnosticHeartbeat().lastMessageSeq, 1);
  const queueRecoveryDiagnostic = id => json(app, `SELECT app_rls.printing_test_label_job(
    '${caps.maker}','${requestId()}','QUEUE','${diagnosticPrinter}','{}'::jsonb,jsonb_build_object(
      'testJobId','${id}','status','PENDING','expiresAt',now()+interval '1 minute','code','TEST',
      'payloadContent','${diagnosticPayload}','payloadHash','${diagnosticHash}'))`);
  const recoverAsUnknown = (capability, printer = diagnosticPrinter, id = unknownId) => `SELECT app_rls.printing_test_label_job(
    '${capability}','${requestId()}','REQUEST_UNKNOWN','${printer}','{}'::jsonb,'${JSON.stringify({ testJobId: id })}'::jsonb)`;
  const diagnosticMessage = (operation, job = {}, generation = "0", sessionId = diagnosticSession) => `SELECT app_rls.printing_test_label_job(
    NULL,'${requestId()}','${operation}','${diagnosticPrinter}',
    jsonb_build_object('registrationId','${diagnosticRegistration}','agentId','diagnostic-agent','deviceFingerprint','diagnostic-device',
      'nonce','nonce_${requestId()}','issuedAt',now(),'sessionId','${sessionId}','diagnosticRecoveryVersion','1',
      'diagnosticRecoveryGeneration','${generation}'),'${JSON.stringify(job)}'::jsonb)`;
  const expireRecoveryDiagnostic = () => psql(admin, `UPDATE public."Printer" SET metadata=jsonb_set(
    metadata,'{pendingLocalAgentTestLabel,expiresAt}',to_jsonb(now()-interval '1 minute'),false) WHERE id='${diagnosticPrinter}'`);
  const unclaimed = randomUUID();
  assert.equal(queueRecoveryDiagnostic(unclaimed).status, "PENDING");
  expireRecoveryDiagnostic();
  assert.equal(json(app, diagnosticMessage("CLAIM")).available, false);
  assert.equal(psql(admin, `SELECT metadata->'pendingLocalAgentTestLabel'->>'status' FROM public."Printer" WHERE id='${diagnosticPrinter}'`), "EXPIRED");
  assert.equal(queueRecoveryDiagnostic(unknownId).status, "PENDING");
  assert.equal(json(app, diagnosticMessage("CLAIM")).status, "CLAIMED");
  assert.equal(json(app, diagnosticMessage("ACK", { testJobId: unknownId, metadata: { deviceJobRef: "synthetic-original-spool" } })).status, "ACKED");
  assert.equal(json(app, diagnosticMessage("COMPLETION_UNAVAILABLE", { testJobId: unknownId })).status, "ACKED");
  const recoveryReadServer = await new Promise(resolve => {
    const listener = createBackendApp().listen(0, "127.0.0.1", () => resolve(listener));
  });
  try {
    const deadline = psql(admin, `SELECT metadata->'pendingLocalAgentTestLabel'->>'expiresAt' FROM public."Printer" WHERE id='${diagnosticPrinter}'`);
    const ownPrinters = await httpList("maker", 200, {}, "printers", recoveryReadServer);
    assert.deepEqual(ownPrinters.data.find(row => row.id === diagnosticPrinter)?.diagnosticRecovery, {
      diagnosticId: unknownId, expiresAt: deadline,
    });
    assert(Date.parse(deadline) > Date.now());
    const foreignPrinters = await httpList("outsider", 200, {}, "printers", recoveryReadServer);
    assert(!foreignPrinters.data.some(row => row.id === diagnosticPrinter), "foreign scope must not expose the recovery deadline");
  } finally {
    await new Promise(resolve => recoveryReadServer.close(resolve));
  }
  denied(app, recoverAsUnknown(caps.maker), /DIAGNOSTIC_STATE_CHANGED/);
  expireRecoveryDiagnostic();
  assert.match(psql(app, recoverAsUnknown(caps.outsider), true, true), /ERROR:\s+42501:\s+PRINTING_TEST_LABEL_DENIED/);
  denied(app, recoverAsUnknown(caps.maker, ids.foreignPrinter), /query returned no rows|PRINTING_TEST_LABEL_DENIED/);
  denied(app, recoverAsUnknown(caps.maker, diagnosticPrinter, unclaimed), /DIAGNOSTIC_STATE_CHANGED/);
  const operatorAdmissionBatch = randomUUID();
  const operatorAdmissionQr = randomUUID();
  psql(admin, `INSERT INTO public."Batch"(id,name,"licenseeId","manufacturerId","startCode","endCode","totalCodes","lifecycleState","sampleScanPolicy","updatedAt")
    VALUES('${operatorAdmissionBatch}','Operator admission','${ids.licenseeA}','${ids.maker}','OP-1','OP-1',1,'CODES_GENERATED','{"mode":"ONE_PER_PRINT_JOB"}',now());
    INSERT INTO public."QRCode"(id,code,"displayCode","licenseeId","batchId",status,"updatedAt")
    VALUES('${operatorAdmissionQr}','${operatorAdmissionQr}','OP-1','${ids.licenseeA}','${operatorAdmissionBatch}','ALLOCATED',now());`);
  const inventoryBefore = psql(admin, `SELECT jsonb_object_agg(status,count) FROM
    (SELECT status,count(*) FROM public."QRCode" GROUP BY status) buckets`);
  psql(admin, `INSERT INTO public."PrintJob"(id,"batchId","manufacturerId","printerId",status,"printMode","pipelineState",quantity,"updatedAt")
    VALUES('${oldQueued}','${ids.batch}','${ids.maker}','${diagnosticPrinter}','PENDING','LOCAL_AGENT','QUEUED',1,now())`);
  assert.equal(json(app, recoverAsUnknown(caps.maker)).status, "WAITING_FOR_CONNECTOR");
  assert.equal(json(app, recoverAsUnknown(caps.maker)).idempotent, true);
  const fence = json(app, diagnosticMessage("CLAIM"));
  assert.equal(fence.recovery, true);
  assert.equal(fence.testJobId, unknownId);
  assert.equal(fence.payloadHash, diagnosticHash);
  assert.equal(fence.payloadContent, undefined, "a fence instruction must never carry a printable payload");
  const fenced = { testJobId: unknownId, recoveryRequestId: fence.recoveryRequestId, payloadHash: diagnosticHash };
  denied(app, diagnosticMessage("SETTLE_UNKNOWN", fenced, "1"), /DIAGNOSTIC_STATE_CHANGED/);
  denied(app, diagnosticMessage("SETTLE_UNKNOWN", fenced, "0", randomUUID()), /CONNECTOR_SESSION_NOT_ACTIVE/);
  denied(app, diagnosticMessage("SETTLE_UNKNOWN", { ...fenced, payloadHash: hash("different") }), /DIAGNOSTIC_STATE_CHANGED/);
  assert.equal(json(app, diagnosticMessage("SETTLE_UNKNOWN", fenced)).status, "UNKNOWN");
  assert.equal(json(app, diagnosticMessage("SETTLE_UNKNOWN", fenced)).idempotent, true);
  denied(app, diagnosticMessage("CONFIRM", { testJobId: unknownId }), /DIAGNOSTIC_STATE_CHANGED/);
  assert.equal(psql(admin,`SELECT count(*) FROM public."AuditLog" WHERE action='PRINTER_TEST_LABEL_UNKNOWN_SETTLED'
    AND "entityId"='${diagnosticPrinter}' AND details->'ackMetadata'->>'deviceJobRef'='synthetic-original-spool'`), "1");
  assert.equal(psql(admin,`SELECT coalesce(metadata->>'lastTestLabelConfirmedAt','absent') FROM public."Printer" WHERE id='${diagnosticPrinter}'`), "absent");
  assert.equal(psql(admin, `SELECT jsonb_object_agg(status,count) FROM
    (SELECT status,count(*) FROM public."QRCode" GROUP BY status) buckets`), inventoryBefore);
  assert.equal(json(app, `SELECT app_rls.printing_connector_event('${diagnosticRegistration}','diagnostic-agent','diagnostic-device',
    'nonce_${requestId()}',now()::timestamp,'${requestId()}','CLAIM',NULL,NULL,'${diagnosticPrinter}',NULL,NULL,'{}'::jsonb)`).available, false);
  assert.equal(psql(admin,`SELECT status FROM public."PrintJob" WHERE id='${oldQueued}'`), "PENDING");
  const legacyDiagnosticId = randomUUID();
  assert.equal(queueRecoveryDiagnostic(legacyDiagnosticId).status, "PENDING");
  assert.equal(json(app, diagnosticMessage("CLAIM")).status, "CLAIMED");
  assert.equal(json(app, diagnosticMessage("ACK", {
    testJobId: legacyDiagnosticId, metadata: { deviceJobRef: "synthetic-legacy-spool" },
  })).status, "ACKED");
  expireRecoveryDiagnostic();
  // Historical ACKs predate the typed completion-unavailable message.
  const legacyReadiness = json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`);
  assert.equal(legacyReadiness.printerId, diagnosticPrinter);
  assert.equal(legacyReadiness.diagnosticRecoveryId, legacyDiagnosticId);
  assert.equal(legacyReadiness.diagnosticRecoveryRequired, true);
  assert.equal(legacyReadiness.eligibleForPrinting, false);
  assert.equal(json(app, recoverAsUnknown(caps.maker, diagnosticPrinter, legacyDiagnosticId)).status, "WAITING_FOR_CONNECTOR");
  const legacyFence = json(app, diagnosticMessage("CLAIM"));
  assert.equal(legacyFence.testJobId, legacyDiagnosticId);
  assert.equal(legacyFence.payloadContent, undefined);
  assert.equal(json(app, diagnosticMessage("SETTLE_UNKNOWN", {
    testJobId: legacyDiagnosticId, recoveryRequestId: legacyFence.recoveryRequestId, payloadHash: legacyFence.payloadHash,
  })).status, "UNKNOWN");
  denied(app, diagnosticMessage("CONFIRM", { testJobId: legacyDiagnosticId }), /DIAGNOSTIC_STATE_CHANGED/);
  const { createDiagnosticChallenge } = require("../../../dist/services/printerDiagnosticChallenge");
  const operatorHello = { type: "hello", registrationId: diagnosticRegistration, agentId: "diagnostic-agent",
    deviceFingerprint: "diagnostic-device", selectedPrinterId: "diagnostic-queue", connectorVersion: "2026.12.6.1",
    nonce: randomUUID(), issuedAt: new Date().toISOString(),
    printerHealth: { capabilities: { supportsPersistentPrintSession: true } } };
  operatorHello.signature = sessionSigning.signPrinterAgentPayload(signingPrivateKey,
    sessionSigning.buildPrinterAgentSessionPayload({ ...operatorHello, messageType: "hello" }));
  const operatorSession = await signedSessionBoundary.openTrustedPrinterAgentSession(operatorHello);
  let operatorSequence = 0;
  const signedOperatorMessage = (type, extra = {}) => {
    const frame = { type, sessionId: operatorSession.id, messageSeq: ++operatorSequence,
      nonce: randomUUID(), issuedAt: new Date().toISOString(), ...extra };
    frame.signature = sessionSigning.signPrinterAgentPayload(signingPrivateKey,
      sessionSigning.buildPrinterAgentSessionPayload({ ...frame, messageType: type,
        registrationId: diagnosticRegistration, agentId: operatorHello.agentId, deviceFingerprint: operatorHello.deviceFingerprint,
        selectedPrinterId: operatorHello.selectedPrinterId, connectorVersion: operatorHello.connectorVersion }));
    return frame;
  };
  const sendOperator = (type, extra) =>
    signedSessionBoundary.handleTrustedSessionProgressMessage(operatorSession, signedOperatorMessage(type, extra));
  const refreshOperatorHealth = () => sendOperator("heartbeat", {
    printerHealth: { healthVersion: 1, selectedPrinterId: operatorHello.selectedPrinterId,
      observedAt: new Date().toISOString(), discovered: true, queueAvailable: true, online: true },
  });
  const readOperatorReadiness = () => json(app, `SELECT app_rls.printing_readiness(
    '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`);
  const operatorProductionAdmission = () => `SELECT app_rls.printing_create_job(
    '${caps.maker}','printing-create-job','${requestId()}','${operatorAdmissionBatch}','${diagnosticPrinter}',1,
    NULL,NULL,'LOCAL_AGENT','ZPL',NULL,jsonb_build_array(jsonb_build_object(
       'qrCodeId','${operatorAdmissionQr}','tokenNonce','${hash("operator-admission-nonce")}',
       'tokenHash','${hash("operator-admission-token")}',
       'tokenIssuedAt',clock_timestamp(),'tokenExpiresAt',clock_timestamp()+interval '1 minute')))`;
  const assertProductionBlocked = () => {
    assert.equal(readOperatorReadiness().eligibleForPrinting, false);
    denied(app, operatorProductionAdmission(), /PRINTER_TEST_LABEL_REQUIRED/);
  };
  const operatorServer = await new Promise(resolve => {
    const listener = createBackendApp().listen(0, "127.0.0.1", () => resolve(listener));
  });
  try {
    const operatorCase = async ({ exhaust, faultProof = false, lateAck = false, firstAttempt = false, expiryRace = false }) => {
      const testJobId = randomUUID();
      const intentId = randomUUID();
      const resourcePath = `/diagnostic-${testJobId}`;
      psql(admin, `UPDATE public."Printer" SET "resourcePath"='${resourcePath}' WHERE id='${diagnosticPrinter}'`);
      const challenge = createDiagnosticChallenge([testJobId, ids.maker, ids.orgA, ids.licenseeA,
        diagnosticPrinter, diagnosticRegistration]);
      const input = { testJobId, intentId, status: "PENDING", expiresAt: new Date(Date.now() + 90_000).toISOString(),
        code: "TEST", payloadType: "ZPL", printerRegistrationId: diagnosticRegistration, ...challenge };
      const queued = json(app, `SELECT app_rls.printing_test_label_job('${caps.maker}','${requestId()}',
        'QUEUE','${diagnosticPrinter}','{}'::jsonb,'${JSON.stringify(input)}'::jsonb)`);
      assert.equal(queued.status, "PENDING");
      assert.equal(queued.sealedPayload, undefined);
      await refreshOperatorHealth();
      assertProductionBlocked();
      const claim = await signedSessionBoundary.buildNextPrintChunkForSession(operatorSession);
      assert.equal(claim.type, "test_label");
      assert.equal(claim.testJobId, testJobId);
      const challengeCode = /Verification code: ([0-9]{6})/.exec(claim.payloadContent)[1];
      assert.equal(claim.verifier, undefined);
      assert.equal(claim.sealedPayload, undefined);
      assert.equal(json(app, diagnosticMessage("CLAIM", {}, "0", operatorSession.id)).available, false,
        "the challenge has only one printable claim");
      const ack = { testJobId, deviceJobRef: "winspool-id:diagnostic-queue:42",
        payloadHash: challenge.payloadHash, printPath: "windows-raw-zpl" };
      await assert.rejects(sendOperator("test_ack", { ...ack, payloadHash: hash("other") }), /Raw query failed|DIAGNOSTIC_STATE_CHANGED/);
      await assert.rejects(sendOperator("test_ack", { ...ack, deviceJobRef: "winspool-id:foreign:42" }),
        /Raw query failed|DIAGNOSTIC_STATE_CHANGED/);
      if (lateAck) psql(admin, `UPDATE public."Printer" SET metadata=jsonb_set(metadata,
        '{pendingLocalAgentTestLabel,expiresAt}',to_jsonb(clock_timestamp())) WHERE id='${diagnosticPrinter}'`);
      if (lateAck) {
        assert.equal(readOperatorReadiness().diagnosticVerification.settledIntentId, null);
        assert.equal(readOperatorReadiness().diagnosticRecoveryRequired, true);
        assert.equal(json(app, diagnosticMessage("CLAIM", {}, "0", operatorSession.id)).available, false);
        assert.equal(psql(admin, `SELECT metadata->'pendingLocalAgentTestLabel'->>'status'
          FROM public."Printer" WHERE id='${diagnosticPrinter}'`), "CLAIMED");
      }
      assert.equal((await sendOperator("test_ack", ack)).ok, true);
      if (lateAck) {
        assert.equal(readOperatorReadiness().diagnosticVerification.settledIntentId, null);
        assert.equal(readOperatorReadiness().diagnosticRecoveryRequired, true);
        assert.equal(psql(admin, `SELECT coalesce(metadata->'pendingLocalAgentTestLabel'->>'verificationExpiresAt','absent')
          FROM public."Printer" WHERE id='${diagnosticPrinter}'`), "absent");
        const late = await psqlAsync(app, recoverAsUnknown(caps.maker, diagnosticPrinter, testJobId));
        assert.equal(late.status, 0);
        const fence = json(app, diagnosticMessage("CLAIM", {}, "0", operatorSession.id));
        assert.equal(json(app, diagnosticMessage("SETTLE_UNKNOWN", { testJobId, recoveryRequestId: fence.recoveryRequestId,
          payloadHash: challenge.payloadHash }, "0", operatorSession.id)).status, "UNKNOWN");
        assert.equal(readOperatorReadiness().diagnosticVerification.settledIntentId, intentId);
        return;
      }
      const deadline = psql(admin, `SELECT metadata->'pendingLocalAgentTestLabel'->>'verificationExpiresAt'
        FROM public."Printer" WHERE id='${diagnosticPrinter}'`);
      assert(Date.parse(deadline) > Date.now());
      assertProductionBlocked();
      assert.equal((await sendOperator("test_ack", ack)).ok, true);
      assert.equal(psql(admin, `SELECT metadata->'pendingLocalAgentTestLabel'->>'verificationExpiresAt'
        FROM public."Printer" WHERE id='${diagnosticPrinter}'`), deadline);
      assert.equal((await sendOperator("test_completion_unavailable", { testJobId })).ok, true);
      await assert.rejects(sendOperator("test_confirmed", ack), /Raw query failed|DIAGNOSTIC_STATE_CHANGED/);
      denied(app, recoverAsUnknown(caps.maker, diagnosticPrinter, testJobId), /DIAGNOSTIC_STATE_CHANGED/);
      const printerResponse = await httpList("maker", 200, {}, "printers", operatorServer);
      const projected = printerResponse.data.find(row => row.id === diagnosticPrinter);
      assert.equal(projected.diagnosticVerification.status, "AWAITING_OPERATOR");
      for (const secret of [challenge.verifier, challenge.sealedPayload, challenge.payloadHash, challenge.verificationBinding]) {
        assert(!JSON.stringify(printerResponse).includes(secret));
      }
      assert(!JSON.stringify(printerResponse).includes("Verification code:"));
      const scopeVersion=psql(admin,`SELECT to_char("updatedAt" AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
        FROM public."ManufacturerLicenseeLink" WHERE "manufacturerId"='${ids.maker}' AND "licenseeId"='${ids.licenseeA}'`);
      const verify = async (verificationCode, idempotencyKey = randomUUID(), diagnosticId = testJobId, printerId = diagnosticPrinter) => {
        const response = await fetch(`http://127.0.0.1:${operatorServer.address().port}/api/manufacturer/printers/${printerId}/test-label/verify`, {
          method: "POST", headers: { "content-type": "application/json", "x-idempotency-key": idempotencyKey,
            authorization: `Bearer ${signAccessToken({userId:ids.maker,email:"printing-http@example.invalid",role:"MANUFACTURER_ADMIN",
              sessionId:ids.makerRefresh,orgId:ids.orgA,licenseeId:ids.licenseeA,scopeVersion,authenticatedAt:new Date().toISOString()})}`,
            "x-database-session-capability":sealCookieToken(caps.maker,"auth.database-session") },
          body: JSON.stringify({ diagnosticId, verificationCode, readableLabelConfirmed: true }),
        });
        return { status: response.status, body: await response.json() };
      };
      assert.equal((await verify(challengeCode, randomUUID(), randomUUID())).status, 409);
      if (firstAttempt) {
        const signedOut = await fetch(`http://127.0.0.1:${operatorServer.address().port}/api/manufacturer/printers/${diagnosticPrinter}/test-label/verify`, {
          method: "POST", headers: { "content-type": "application/json", "x-idempotency-key": randomUUID() },
          body: JSON.stringify({ diagnosticId:testJobId, verificationCode:challengeCode, readableLabelConfirmed:true }),
        });
        assert.equal(signedOut.status,401);
        assert.equal((await verify(challengeCode, randomUUID(), testJobId, ids.foreignPrinter)).status,403);
        psql(admin,`UPDATE public."Printer" SET "resourcePath"='/operator-fixture-change' WHERE id='${diagnosticPrinter}'`);
        assert.equal((await verify(challengeCode)).status,409);
        psql(admin,`UPDATE public."Printer" SET "resourcePath"='${resourcePath}' WHERE id='${diagnosticPrinter}'`);
        const [correct, recovery] = await Promise.all([
          verify(challengeCode), psqlAsync(app, recoverAsUnknown(caps.maker, diagnosticPrinter, testJobId)),
        ]);
        assert.equal(correct.status,200, JSON.stringify(correct.body));
        assert.notEqual(recovery.status,0);
        return;
      }
      if (expiryRace) {
        psql(admin,`UPDATE public."Printer" SET metadata=jsonb_set(jsonb_set(metadata,
          '{pendingLocalAgentTestLabel,verificationExpiresAt}',to_jsonb(clock_timestamp())),
          '{pendingLocalAgentTestLabel,recoveryEligibleAt}',to_jsonb(clock_timestamp())) WHERE id='${diagnosticPrinter}'`);
        const [expired, recovery] = await Promise.all([
          verify(challengeCode), psqlAsync(app, recoverAsUnknown(caps.maker, diagnosticPrinter, testJobId)),
        ]);
        assert([409,410].includes(expired.status), JSON.stringify(expired.body));
        assert.equal(recovery.status,0);
        const fence = json(app, diagnosticMessage("CLAIM", {}, "0", operatorSession.id));
        assert.equal(json(app, diagnosticMessage("SETTLE_UNKNOWN", { testJobId, recoveryRequestId:fence.recoveryRequestId,
          payloadHash:challenge.payloadHash }, "0", operatorSession.id)).status,"UNKNOWN");
        return;
      }
      const wrong = challengeCode === "000000" ? "000001" : "000000";
      const firstKey = randomUUID();
      const first = await verify(wrong, firstKey);
      assert.equal(first.status, 422, JSON.stringify(first.body));
      assert.equal(first.body.data.attemptsRemaining, 4);
      assertProductionBlocked();
      assert.deepEqual(await verify(wrong, firstKey), first);
      assert.equal((await verify(challengeCode, firstKey)).status, 409);
      const others = await Promise.all([verify(wrong), verify(wrong), verify(wrong)]);
      assert.deepEqual(others.map(result => result.body.data?.attemptsRemaining).sort(), [1,2,3]);
      const lastKey = randomUUID();
      if (faultProof) {
        for (const [table, predicate] of [
          ["AuditLog", `action <> 'PRINTER_TEST_LABEL_OPERATOR_VERIFIED'`],
          ["SecurityEventOutbox", `coalesce(payload->>'action','') <> 'PRINTER_TEST_LABEL_OPERATOR_VERIFIED'`],
        ]) {
          const constraint = `"operator_verification_fixture_fault"`;
          psql(admin, `BEGIN; SET LOCAL ROLE "mscqr_rls_cert_owner";
            ALTER TABLE public."${table}" ADD CONSTRAINT ${constraint} CHECK (${predicate}) NOT VALID; COMMIT;`);
          try {
            assert.equal((await verify(challengeCode, lastKey)).status, 500);
            const pending = json(admin, `SELECT metadata->'pendingLocalAgentTestLabel' FROM public."Printer"
              WHERE id='${diagnosticPrinter}'`);
            assert.equal(pending.status, "ACKED");
            assert.equal(pending.verificationAttempts.length, 4);
            assert.equal(psql(admin, `SELECT count(*) FROM public."AuditLog" WHERE action='PRINTER_TEST_LABEL_OPERATOR_VERIFIED'
              AND details->>'testJobId'='${testJobId}'`), "0");
          } finally {
            psql(admin, `BEGIN; SET LOCAL ROLE "mscqr_rls_cert_owner";
              ALTER TABLE public."${table}" DROP CONSTRAINT ${constraint}; COMMIT;`);
          }
        }
      }
      const final = await verify(exhaust ? wrong : challengeCode, lastKey);
      assert.equal(final.status, exhaust ? 429 : 200, JSON.stringify(final.body));
      assert.deepEqual(await verify(exhaust ? wrong : challengeCode, lastKey), final);
      if (exhaust) {
        assert.equal((await verify(challengeCode)).status, 429);
        assertProductionBlocked();
        psql(admin, `UPDATE public."Printer" SET metadata=jsonb_set(metadata,
          '{pendingLocalAgentTestLabel,recoveryEligibleAt}',to_jsonb(now()-interval '1 second')) WHERE id='${diagnosticPrinter}'`);
        assert.equal(json(app, recoverAsUnknown(caps.maker, diagnosticPrinter, testJobId)).status, "WAITING_FOR_CONNECTOR");
        const fence = json(app, diagnosticMessage("CLAIM", {}, "0", operatorSession.id));
        assert.equal(json(app, diagnosticMessage("SETTLE_UNKNOWN", { testJobId,
          recoveryRequestId: fence.recoveryRequestId, payloadHash: challenge.payloadHash }, "0", operatorSession.id)).status, "UNKNOWN");
        assertProductionBlocked();
        return;
      }
      assert.equal(final.body.data.evidenceType, "OPERATOR_ATTESTED");
      assert.equal((await sendOperator("test_completion_unavailable", { testJobId })).ok, true);
      const settled = json(admin, `SELECT metadata->'pendingLocalAgentTestLabel' FROM public."Printer"
        WHERE id='${diagnosticPrinter}'`);
      assert.equal(settled.confirmedAt, undefined);
      assert.equal(settled.ackMetadata.deviceJobRef, ack.deviceJobRef);
      assert.equal(settled.verifier, undefined);
      assert.equal(psql(admin, `SELECT count(*) FROM public."AuditLog" WHERE action='PRINTER_TEST_LABEL_OPERATOR_VERIFIED'
        AND details->>'testJobId'='${testJobId}'`), "1");
      assert.equal(psql(admin, `SELECT count(*) FROM public."SecurityEventOutbox" WHERE payload->>'action'='PRINTER_TEST_LABEL_OPERATOR_VERIFIED'
        AND payload->'details'->>'testJobId'='${testJobId}'`), "1");
      const updated = await httpList("maker", 200, {}, "printers", operatorServer);
      assert.equal(updated.data.find(row => row.id === diagnosticPrinter).diagnosticVerification.status, "OPERATOR_VERIFIED");
      await refreshOperatorHealth();
      assert.equal(readOperatorReadiness().eligibleForPrinting, true);
      assert.equal(json(app, `BEGIN; ${operatorProductionAdmission()}; ROLLBACK;`).job.status, "PENDING");
      psql(admin,`UPDATE public."Printer" SET "resourcePath"='/operator-retest' WHERE id='${diagnosticPrinter}'`);
      const changed = json(app, `SELECT app_rls.printing_readiness(
        '${caps.maker}','printing-readiness','${requestId()}','PRINTER_STATUS','${ids.maker}','{}'::jsonb)`);
      assert.equal(changed.diagnosticVerification.status, "READY_TO_TEST");
      assert.equal(changed.eligibleForPrinting, false, "a changed configuration remains blocked for production");
      assert.equal(changed.eligibleForDiagnostic, true, "a changed configuration may print the replacement diagnostic");
      assertProductionBlocked();
      const queueReplacement = (intentId) => fetch(`http://127.0.0.1:${operatorServer.address().port}/api/manufacturer/printers/${diagnosticPrinter}/test-label`, {
        method:"POST", headers: { "content-type":"application/json", "x-idempotency-key":`printer-test-label:${intentId}`,
          authorization:`Bearer ${signAccessToken({userId:ids.maker,email:"printing-http@example.invalid",role:"MANUFACTURER_ADMIN",
            sessionId:ids.makerRefresh,orgId:ids.orgA,licenseeId:ids.licenseeA,scopeVersion,authenticatedAt:new Date().toISOString()})}`,
          "x-database-session-capability":sealCookieToken(caps.maker,"auth.database-session") },
        body: JSON.stringify({ verificationMode:"OPERATOR_CHALLENGE" }),
      });
      const replacementIntentId = randomUUID();
      const replacement = await queueReplacement(replacementIntentId);
      const replacementBody = await replacement.json();
      assert.equal(replacement.status, 200, JSON.stringify(replacementBody));
      const replaced = replacementBody.data;
      assert.equal(replaced.outcome, "queued");
      assert.notEqual(replaced.diagnosticId, testJobId);
      const replay = await queueReplacement(replacementIntentId);
      assert.equal(replay.status, 200);
      assert.equal((await replay.json()).data.diagnosticId, replaced.diagnosticId);
      assert.equal(readOperatorReadiness().diagnosticVerification.settledIntentId, null);
      assertProductionBlocked();
      psql(admin, `UPDATE public."Printer" SET metadata=jsonb_set(metadata,
        '{pendingLocalAgentTestLabel,expiresAt}',to_jsonb(clock_timestamp())) WHERE id='${diagnosticPrinter}'`);
      assert.equal(readOperatorReadiness().diagnosticVerification.status, "EXPIRED");
      assert.equal(readOperatorReadiness().diagnosticVerification.settledIntentId, replacementIntentId);
      assertProductionBlocked();
      assert.equal(json(app, diagnosticMessage("CLAIM", {}, "0", operatorSession.id)).available, false);
      const expiredDiagnostic = json(admin, `SELECT jsonb_build_object('status', job->>'status', 'dispatchEvidence',
        job ?| ARRAY['claimedAt','ackedAt','ackMetadata','serverClaim','serverBoundAck','recoveryRequestId'])
        FROM public."Printer" p CROSS JOIN LATERAL (SELECT p.metadata->'pendingLocalAgentTestLabel' AS job) diagnostic
        WHERE p.id='${diagnosticPrinter}'`);
      assert.deepEqual(expiredDiagnostic, { status: "EXPIRED", dispatchEvidence: false });
      assert.equal(readOperatorReadiness().diagnosticVerification.settledIntentId, replacementIntentId);
      assertProductionBlocked();

      const newIntentId = randomUUID();
      const retry = await queueReplacement(newIntentId);
      const retryBody = await retry.json();
      assert.equal(retry.status, 200, JSON.stringify(retryBody));
      assert.notEqual(retryBody.data.diagnosticId, replaced.diagnosticId);
      const retryClaim = await signedSessionBoundary.buildNextPrintChunkForSession(operatorSession);
      assert.equal(retryClaim.testJobId, retryBody.data.diagnosticId);
      const retryCode = /Verification code: ([0-9]{6})/.exec(retryClaim.payloadContent)[1];
      assert.equal((await sendOperator("test_ack", { ...ack, testJobId: retryClaim.testJobId,
        payloadHash: retryClaim.payloadHash })).ok, true);
      assertProductionBlocked();
      const retryVerified = await verify(retryCode, randomUUID(), retryClaim.testJobId);
      assert.equal(retryVerified.status, 200, JSON.stringify(retryVerified.body));
      assert.equal(readOperatorReadiness().diagnosticVerification.settledIntentId, newIntentId);
      assert.equal(readOperatorReadiness().eligibleForPrinting, true);
      assert.equal(json(app, `BEGIN; ${operatorProductionAdmission()}; ROLLBACK;`).job.status, "PENDING");
      assert.equal(psql(admin, `SELECT metadata->'lastOperatorVerifiedDiagnostic'->'configuration'->>'resourcePath'
        FROM public."Printer" WHERE id='${diagnosticPrinter}'`), "/operator-retest");
    };
    // Prior fixture phases share this maker's limiter bucket. Start the separate operator
    // scenario at the normal empty bucket without adjusting any application rate limits.
    const redis = await require("../../../dist/services/redisService").getRedisClient();
    await redis.del(`rl:public:print.mutation:actor:${hash(ids.maker).slice(0, 16)}:resource:global`);
    await operatorCase({ lateAck:true });
    await operatorCase({ firstAttempt:true });
    await operatorCase({ expiryRace:true });
    await operatorCase({ exhaust:true });
    await operatorCase({ exhaust:false, faultProof:true });
    assert.equal(psql(admin, `SELECT jsonb_object_agg(status,count) FROM
      (SELECT status,count(*) FROM public."QRCode" GROUP BY status) buckets`), inventoryBefore);
    assert.equal(psql(admin,`SELECT status FROM public."PrintJob" WHERE id='${oldQueued}'`), "PENDING");
  } finally {
    await new Promise(resolve => operatorServer.close(resolve));
  }

  await verifyDrainHeartbeat(admin, app);

  const priorRecoveryInverse = readFileSync(path.resolve(__dirname,
    "../../../../scripts/rls/production-successor/printing-recovery/rollback.sql"), "utf8")
    .replaceAll("mscqr_prd_rls_phase2_", "mscqr_rls_cert_");
  psql(admin, `BEGIN;\n${priorRecoveryInverse}\nCOMMIT;`);
  const rollback = readFileSync(
    path.resolve(__dirname, "../../../src/rls-waves/session-c/c02/printingLifecycleRollback.sql"),
    "utf8"
  ).replaceAll('"mscqr_prd_rls_phase2_auth_owner"', '"mscqr_rls_cert_auth_owner"');
  const functionRollbackAt = rollback.indexOf("REVOKE ALL ON FUNCTION");
  assert(functionRollbackAt > 0, "printing rollback must separate policy and function ownership phases");
  psql(admin, `BEGIN;
    SET LOCAL ROLE "mscqr_rls_cert_owner";
    ${rollback.slice(0, functionRollbackAt)}
    RESET ROLE;
    SET LOCAL ROLE "mscqr_rls_cert_auth_owner";
    ${rollback.slice(functionRollbackAt)}
    RESET ROLE;
    COMMIT;`);
  const remainingPrintingPolicies=psql(admin, `SELECT coalesce(string_agg(tablename||'.'||policyname,',' ORDER BY tablename,policyname),'')
    FROM pg_policies WHERE schemaname='public' AND (policyname LIKE 'printing_lifecycle_%' OR policyname LIKE 'printing_upgrade_%' OR policyname LIKE 'printing_run_projection_%' OR policyname LIKE 'manufacturer_batch_history_%')`);
  assert.equal(remainingPrintingPolicies, '', `printing rollback left policies: ${remainingPrintingPolicies}`);
  assert.equal(psql(admin, `SELECT has_column_privilege('mscqr_rls_cert_auth_owner','public."PrintItemEvent"','details','SELECT')`), 'f',
    'upgrade-only event privilege must be removed during lifecycle rollback');
  assert.equal(Number(psql(admin, `SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='app_rls' AND (p.proname LIKE 'printing_%' OR p.proname='manufacturer_batch_history')`)), 0);
  assert.equal(Number(psql(admin, `SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE
    (n.nspname='app_auth' AND p.proname='require_authenticated_session')
    OR (n.nspname='app_rls' AND p.proname IN ('read_licensee_directory','session_c_admin_command','qr_allocate_range'))`)), 4);
  if (process.env.MSCQR_PRINTING_PERFORMANCE_EVIDENCE_PATH) {
    assert(path.isAbsolute(process.env.MSCQR_PRINTING_PERFORMANCE_EVIDENCE_PATH));
    writeFileSync(process.env.MSCQR_PRINTING_PERFORMANCE_EVIDENCE_PATH, `${JSON.stringify(workerTimings, null, 2)}\n`);
  }
  console.log("Release Fix 5 PostgreSQL 18 printing lifecycle proof passed");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
}).finally(async () => {
  await require("../../../dist/services/redisService").closeRedisConnections();
  await require("../../../dist/config/database").default.$disconnect();
}).catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
