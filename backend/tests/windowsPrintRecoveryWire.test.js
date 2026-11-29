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
const { guardWindowsSubmissionScript, persistWindowsExecutionStop, reserveWindowsQuiescenceChallenge, persistWindowsQuiescenceProof, persistAuthenticatedWindowsRelease } = require('../dist/local-print-agent/executionGenerationFence');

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
    if (process.platform === 'win32') {
      const submit = async (generation) => {
        const script = path.join(directory, 'submit.ps1');
        await fs.writeFile(script, guardWindowsSubmissionScript(["Write-Output 'SUBMITTED'"], undefined, generation).join(os.EOL));
        return spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-File', script],
          { encoding: 'utf8', timeout: 5000 });
      };
      assert.doesNotMatch((await submit('8')).stdout, /SUBMITTED/);
      assert.doesNotMatch((await submit(undefined)).stdout, /SUBMITTED/);
      assert.match((await submit('9')).stdout, /SUBMITTED/);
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
