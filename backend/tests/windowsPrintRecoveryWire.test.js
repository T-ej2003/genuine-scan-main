const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { createHash, generateKeyPairSync, randomUUID } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');
const { reserveAutomaticDispatch, priorDispatchExists } = require('../dist/local-print-agent/dispatchJournal');
const { persistSignedPrintCompletion, createReceiptRecoverySession, signWindowsQuiescence } = require('../dist/local-print-agent/printRecoveryClient');
const { verifyCompletionEnvelope, verifyReceiptDelivery, verifyQuiescenceEnvelope } = require('../dist/services/printRecoveryWire');
const { bindWindowsStoppedGeneration, guardWindowsSubmissionScript, persistWindowsExecutionStop, reserveWindowsQuiescenceChallenge, persistWindowsQuiescenceProof, persistAuthenticatedWindowsRelease } = require('../dist/local-print-agent/executionGenerationFence');
const { createWindowsRecoverySocket } = require('../dist/local-print-agent/windowsRecoverySocket');
const { buildPrinterAgentSessionPayload, signPrinterAgentPayload, verifyPrinterAgentPayloadSignature } = require('../dist/services/printerAgentSigningService');

const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });
const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
const binding = [randomUUID(), 'agent', 'fingerprint', randomUUID()];
const selectedQueue = 'Isolated USB001 fixture';
const backendUrl = 'http://localhost:19190';
const device = { serial: 'fixture', port: 'USB001', firmware: 'V75.20.21Z', driverVersion: '8.6.4.23832' };
const original = [...binding, randomUUID(), randomUUID(), randomUUID(), randomUUID(), randomUUID(), 'a'.repeat(64), 'zebra-hv:original'];
const attempt = { printJobId: original[4], printItemId: original[6], attemptId: original[8], payloadHash: original[9], printerId: selectedQueue };
const now = new Date('2026-11-29T20:05:01.000Z');
const nonce = Buffer.alloc(32, 7).toString('base64url');
const expiresAt = '2026-11-29T20:05:30.000Z';
const runtime = { ...device, portName: device.port, printerId: selectedQueue };

test('the signed spool acknowledgement binds the Windows job reference and submission time', () => {
  const fields = { messageType: 'label_spooled', registrationId: binding[0], agentId: binding[1],
    deviceFingerprint: binding[2], selectedPrinterId: selectedQueue, sessionId: randomUUID(),
    chunkId: randomUUID(), printJobId: original[4], printItemId: original[6], messageSeq: 3,
    nonce, issuedAt: now.toISOString(), deviceJobRef: 'winspool-id:queue:4',
    spoolIdentity: { documentName: 'MSCQR Label', submittedAt: now.toISOString() } };
  const bytes = buildPrinterAgentSessionPayload(fields);
  const signature = signPrinterAgentPayload(privateKeyPem, bytes);
  const verifies = input => verifyPrinterAgentPayloadSignature({
    publicKeyPem, payload: buildPrinterAgentSessionPayload(input), signature,
  });
  assert.equal(verifies(fields), true);
  assert.equal(verifies({ ...fields, deviceJobRef: 'winspool-id:queue:5' }), false);
  assert.equal(verifies({ ...fields, spoolIdentity: { ...fields.spoolIdentity, submittedAt: expiresAt } }), false);
  assert.equal(verifies({ ...fields, spoolIdentity: undefined }), false);
});

test('Mac verifies the original receipt and fresh session authorization, exact ack survives restart', async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'mscqr-wire-receipt-'));
  const journal = process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR;
  process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR = path.join(directory, 'journal');
  try {
    await reserveAutomaticDispatch(attempt);
    const returnedTokenSha256 = 'b'.repeat(64);
    const persisted = await persistSignedPrintCompletion({ backendUrl, original, selectedQueue, device,
      returnedTokenSha256, observedAt: now.toISOString(), privateKeyPem });
    let firstEnvelope;
    const active = randomUUID();
    const recovery = exchange => createReceiptRecoverySession({ backendUrl, binding, currentAgentSessionId: active, privateKeyPem, exchange });
    const challenge = () => ({ currentAgentSessionId: active, challengeId: randomUUID(), nonce, expiresAt });
    const deliver = challenge();
    const firstSession = randomUUID();
    const first = createReceiptRecoverySession({ backendUrl, binding, currentAgentSessionId: firstSession, privateKeyPem,
      exchange: async ({ envelopeBase64url }) => { firstEnvelope = envelopeBase64url; throw Error('ack lost'); } });
    await assert.rejects(first({ ...challenge(), currentAgentSessionId: firstSession }, now), /ack lost/);
    await assert.rejects(first(deliver, now), /another session/);
    await assert.rejects(recovery(async () => ({ challengeId: randomUUID(), committedReceiptDigest: persisted }))(challenge(), now), /does not match/);
    await assert.rejects(recovery(async () => assert.fail('expired delivery'))({ ...challenge(), expiresAt: now.toISOString() }, now), /stale/);
    await recovery(async ({ statement, signature, envelopeBase64url }) => {
      assert.equal(envelopeBase64url, firstEnvelope);
      const bytes = Buffer.from(envelopeBase64url, 'base64url');
      const parsed = verifyCompletionEnvelope(bytes, publicKeyPem, device, original, returnedTokenSha256);
      assert.equal(parsed.receiptEnvelopeDigest, persisted);
      const expected = ['mscqr.print.receipt-delivery.v1', ...binding, active, deliver.challengeId, nonce, expiresAt,
        createHash('sha256').update(bytes).digest('hex')];
      verifyReceiptDelivery(statement, signature, publicKeyPem, expected, now);
      return { challengeId: deliver.challengeId, committedReceiptDigest: parsed.receiptEnvelopeDigest };
    })(deliver, now);
    await recovery(async () => assert.fail('acked receipt was retried'))(challenge(), now);
    assert.equal(await priorDispatchExists(attempt), true);
  } finally {
    if (journal === undefined) delete process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR;
    else process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR = journal;
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('authenticated reconnect retrieves a lost release without clearing the printer again', async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'mscqr-wire-socket-stop-'));
  const stateFile = process.env.PRINT_AGENT_STATE_FILE;
  process.env.PRINT_AGENT_STATE_FILE = path.join(directory, 'state.json');
  try {
    const job = randomUUID();
    const command = [...binding, '7', randomUUID(), nonce, expiresAt];
    const firstId = randomUUID();
    const firstFrames = [];
    const first = createWindowsRecoverySocket({ backendUrl, binding, sessionId: firstId, privateKeyPem, runtime,
      send: frame => firstFrames.push(frame), sendHeartbeat: async () => assert.fail('release was lost') });
    await first.handle({ type: 'print_execution_stopped', printJobId: job });
    assert.throws(() => first.assertChunkGeneration(undefined), /durable Windows execution generation/);
    first.requestQuiescence();
    assert.deepEqual(firstFrames, [{ type: 'request_print_quiescence', printJobId: job }]);
    bindWindowsStoppedGeneration(job, '7');
    reserveWindowsQuiescenceChallenge('7', command[5], expiresAt, firstId, now);
    const { statement } = signWindowsQuiescence({ binding: command, device, observedAt: now.toISOString(), windowsJobs: [],
      beforeClear: [true, 1, 0, 2], pausedAfterClear: [true, 0, 0, 0], afterResume: [false, 0, 0, 0], privateKeyPem });
    persistWindowsQuiescenceProof(statement, firstId, now);
    first.close();

    const laterFrames = [];
    const next = createWindowsRecoverySocket({ backendUrl, binding, sessionId: randomUUID(), privateKeyPem, runtime,
      send: frame => laterFrames.push(frame), sendHeartbeat: async () => { laterFrames.push(next.heartbeatFields()); } });
    const release = ['mscqr.print.generation-release.v1', ...binding, '7', command[5], statement[11], '8'];
    await assert.rejects(next.handle({ type: 'print_generation_release', printJobId: job, release }), /stopped job requested/);
    next.requestQuiescence();
    await next.handle({ type: 'print_generation_release', printJobId: job, release });
    assert.deepEqual(laterFrames, [{ type: 'request_print_quiescence', printJobId: job },
      { executionGeneration: '8', executionDeviceSerial: device.serial }]);
    assert.throws(() => next.assertChunkGeneration('7'), /durable Windows execution generation/);
    assert.doesNotThrow(() => next.assertChunkGeneration('8'));
  } finally {
    if (stateFile === undefined) delete process.env.PRINT_AGENT_STATE_FILE;
    else process.env.PRINT_AGENT_STATE_FILE = stateFile;
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('socket retries the same durable receipt after disconnect and only the exact acknowledgement drains it', async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'mscqr-wire-socket-'));
  const journal = process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR;
  process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR = path.join(directory, 'journal');
  try {
    assert.equal(await reserveAutomaticDispatch(attempt), true);
    const digest = await persistSignedPrintCompletion({ backendUrl, original, selectedQueue, device,
      returnedTokenSha256: '9'.repeat(64), observedAt: new Date().toISOString(), privateKeyPem });
    const open = () => {
      const frames = [];
      const sessionId = randomUUID();
      const socket = createWindowsRecoverySocket({ backendUrl, binding, sessionId, privateKeyPem, runtime,
        send: frame => frames.push(frame), sendHeartbeat: async () => assert.fail('receipt recovery must not change dispatch generation') });
      return { socket, frames, challenge: { type: 'receipt_recovery_challenge', currentAgentSessionId: sessionId,
        challengeId: randomUUID(), nonce, expiresAt: new Date(Date.now() + 30_000).toISOString() } };
    };
    const waitForFrame = async (frames) => {
      for (let i = 0; i < 100; i++) {
        const found = frames.find(frame => frame.type === 'recover_print_receipt');
        if (found) return found;
        await new Promise(resolve => setTimeout(resolve, 10));
      }
      assert.fail('receipt delivery frame was not sent');
    };
    const first = open();
    await first.socket.requestReceipt();
    assert.deepEqual(first.frames, [{ type: 'request_receipt_recovery' }]);
    const firstDelivery = first.socket.handle(first.challenge);
    const initial = await waitForFrame(first.frames);
    const failed = assert.rejects(firstDelivery, /disconnected/);
    first.socket.close();
    await failed;

    const next = open();
    await next.socket.requestReceipt();
    const nextDelivery = next.socket.handle(next.challenge);
    const retry = await waitForFrame(next.frames);
    assert.equal(initial.envelopeBase64url, retry.envelopeBase64url);
    assert.notEqual(initial.statement[5], retry.statement[5]);
    await next.socket.handle({ type: 'print_receipt_committed', challengeId: first.challenge.challengeId, committedReceiptDigest: digest });
    await next.socket.handle({ type: 'print_receipt_committed', challengeId: next.challenge.challengeId, committedReceiptDigest: digest });
    await nextDelivery;
    const after = open();
    await after.socket.requestReceipt();
    assert.deepEqual(after.frames, []);
    assert.equal(await reserveAutomaticDispatch(attempt), false);
  } finally {
    if (journal === undefined) delete process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR;
    else process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR = journal;
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('signed quiescence and durable successor release reject stale sessions and evidence', async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'mscqr-wire-stop-'));
  const stateFile = process.env.PRINT_AGENT_STATE_FILE;
  process.env.PRINT_AGENT_STATE_FILE = path.join(directory, 'state.json');
  try {
    const challenge = [...binding, '8', randomUUID(), nonce, expiresAt];
    const session = randomUUID();
    const { statement, envelope } = signWindowsQuiescence({ binding: challenge, device, observedAt: now.toISOString(),
      windowsJobs: [['job-2', 'cancelled'], ['job-1', 'already-terminal']], beforeClear: [true, 1, 0, 2],
      pausedAfterClear: [true, 0, 0, 0], afterResume: [false, 0, 0, 0], privateKeyPem });
    verifyQuiescenceEnvelope(envelope, publicKeyPem, device, challenge, new Date(now.getTime() - 1000), now);
    persistWindowsExecutionStop('8');
    reserveWindowsQuiescenceChallenge('8', challenge[5], expiresAt, session, now);
    persistWindowsQuiescenceProof(statement, session, now);
    assert.throws(() => reserveWindowsQuiescenceChallenge('8', challenge[5], expiresAt, session, now), /cannot be used/);
    const release = ['mscqr.print.generation-release.v1', ...binding, '8', challenge[5], statement[11], '9'];
    assert.throws(() => persistAuthenticatedWindowsRelease(release, randomUUID()), /authenticated session/);
    assert.throws(() => persistAuthenticatedWindowsRelease([...release.slice(0, 7), 'b'.repeat(64), '9'], session), /outstanding proof/);
    assert.equal(persistAuthenticatedWindowsRelease(release, session), '9');
    assert.equal(persistAuthenticatedWindowsRelease(release, session), '9');
    const shell = process.platform === 'win32' ? 'powershell.exe' :
      process.env.MSCQR_TEST_WINDOWS_SPOOL_POWERSHELL || (process.env.GITHUB_ACTIONS === 'true' ? 'pwsh' : null);
    if (shell) {
      const invoke = async (source) => {
        const script = path.join(directory, 'submit.ps1');
        await fs.writeFile(script, source.join(os.EOL));
        const result = spawnSync(shell, ['-NoProfile', '-NonInteractive', '-File', script],
          { encoding: 'utf8', timeout: 10000 });
        assert.ifError(result.error);
        return result;
      };
      const submit = generation => invoke(guardWindowsSubmissionScript(["Write-Output 'SUBMITTED'"], undefined, generation));
      const marker = path.join(directory, 'maintenance-fence.json');
      const pending = marker + '.hold-release-pending';
      assert.doesNotMatch((await submit('8')).stdout, /SUBMITTED/);
      assert.doesNotMatch((await submit(undefined)).stdout, /SUBMITTED/);
      assert.match((await submit('9')).stdout, /SUBMITTED/);
      await fs.writeFile(marker, '{}');
      assert.match((await submit('9')).stderr, /Connector maintenance prevents Windows submission/);
      await fs.rename(marker, pending);
      assert.match((await submit('9')).stderr, /Connector maintenance prevents Windows submission/);
      await fs.unlink(pending);
      persistWindowsExecutionStop('9');
      assert.match((await submit('9')).stderr, /execution generation is stopped or superseded/);
      assert.match((await invoke(guardWindowsSubmissionScript(["Write-Output 'CLEARED'"], '9'))).stdout, /CLEARED/);
      await fs.writeFile(marker, '{}');
      assert.match((await invoke(guardWindowsSubmissionScript(["Write-Output 'CLEARED'"], '9'))).stderr,
        /Connector maintenance prevents Windows submission/);
    }
    assert.throws(() => persistWindowsExecutionStop('8'), /already stopped or released/);
    persistWindowsExecutionStop('9');
    assert.throws(() => persistAuthenticatedWindowsRelease(release, session), /authenticated session/);
  } finally {
    if (stateFile === undefined) delete process.env.PRINT_AGENT_STATE_FILE;
    else process.env.PRINT_AGENT_STATE_FILE = stateFile;
    await fs.rm(directory, { recursive: true, force: true });
  }
});
