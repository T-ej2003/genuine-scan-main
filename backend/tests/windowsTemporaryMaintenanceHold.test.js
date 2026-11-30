const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { generateKeyPairSync, randomBytes, randomUUID } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { EventEmitter, once } = require('node:events');
const { test } = require('node:test');
const { afterMaintenanceResponse, createMaintenanceHold, readMaintenanceHoldTicket, maintenanceHoldStatus } = require('../dist/local-print-agent/maintenanceHold');
const { completeMaintenanceFenceRelease, enterMaintenanceFence, maintenanceCheckpoint, maintenanceHoldPendingPath,
  runUnfencedWork } = require('../dist/local-print-agent/maintenanceFence');
const { inspectDispatchJournal, reserveAutomaticDispatch } = require('../dist/local-print-agent/dispatchJournal');
const { verifyPrinterAgentPayloadSignature } = require('../dist/services/printerAgentSigningService');
const { withWindowsSubmissionMutex } = require('../dist/local-print-agent/windowsMaintenanceDrain');

test('same-registration hold drains, survives restart, and rejects stale or interrupted release', async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'mscqr-hold-'));
  const oldState = process.env.PRINT_AGENT_STATE_FILE;
  const oldJournal = process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR;
  process.env.PRINT_AGENT_STATE_FILE = path.join(dir, 'state.json');
  process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR = path.join(dir, 'journal');
  try {
    await fs.writeFile(process.env.PRINT_AGENT_STATE_FILE, 'fixture identity');
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const identity = { agentId: 'fixture-agent', deviceFingerprint: 'fixture-device', version: '2026.11.29.3',
      runtimeSha256: 'a'.repeat(64), launcherSha256: 'b'.repeat(64), queue: 'Isolated queue',
      privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
    const origin = 'https://fixture.invalid';
    const printerId = randomUUID();
    let registrationId = randomUUID();
    let session = { registrationId, selectedPrinterId: identity.queue, connected: true };
    let backend = 'unset';
    let deviceReady = false;
    let interruptRelease = false;
    let socketClose, fenceObserved;
    const dependencies = { origin, identity: async () => identity, session: () => session, pause: enterMaintenanceFence,
      fence: () => { enterMaintenanceFence(); fenceObserved?.(); return socketClose; },
      checkpoint: () => ({ ...maintenanceCheckpoint(), socketClosed: !session.connected }), journal: inspectDispatchJournal,
      drain: async queue => { assert.equal(queue, identity.queue); if (!deviceReady) throw Error('accepted device work'); },
      localReleasePending: () => require('node:fs').existsSync(maintenanceHoldPendingPath()),
      release: commit => completeMaintenanceFenceRelease(() => { if (interruptRelease) throw Error('release interrupted'); commit(); }),
      status: async (host, token, binding) => maintenanceHoldStatus(host, token, binding, async (url, options) => {
        assert.equal(url.href, `${origin}/api/connector-upgrade/handoff`);
        assert.equal(options.redirect, 'error');
        assert.equal(JSON.parse(options.body).action, 'hold-status');
        if (backend === 'unset') return new Response('{}', { status: 403 });
        return Response.json({ success: true, data: { authorized: true, dispatchFenced: backend === 'fenced',
          released: backend !== 'fenced', binding: backend === 'tampered' ? { ...binding, registrationId: randomUUID() } : binding } });
      }),
    };
    let manager = createMaintenanceHold(dependencies);
    const abandoned = await manager.ticket({ printerId, create: true });
    identity.runtimeSha256 = '9'.repeat(64);
    await assert.rejects(manager.ticket({ printerId, create: false }), /no longer identifies/);
    const newRuntime = await manager.ticket({ printerId, create: true });
    assert.notEqual(newRuntime.attemptId, abandoned.attemptId);
    identity.queue = 'New isolated queue';
    session.selectedPrinterId = identity.queue;
    const newQueue = await manager.ticket({ printerId, create: true });
    assert.notEqual(newQueue.attemptId, newRuntime.attemptId);
    registrationId = randomUUID();
    session.registrationId = registrationId;
    const newRegistration = await manager.ticket({ printerId, create: true });
    assert.notEqual(newRegistration.attemptId, newQueue.attemptId);
    const otherPrinter = await manager.ticket({ printerId: randomUUID(), create: true });
    assert.notEqual(otherPrinter.attemptId, newRegistration.attemptId);
    const ticket = await manager.ticket({ printerId, create: true });
    assert.notEqual(ticket.attemptId, otherPrinter.attemptId);
    assert.deepEqual(Object.keys(ticket).sort(), ['attemptId', 'tokenHash']);
    const binding = { ...ticket, printerId, registrationId, agentId: identity.agentId, deviceFingerprint: identity.deviceFingerprint,
      manufacturerId: 'fixture-manufacturer', tenantId: null, version: identity.version, runtimeSha256: identity.runtimeSha256 };
    const challenge = action => ({ purpose: 'mscqr-connector-temporary-hold-v1', action, binding,
      challengeId: randomUUID(), nonce: randomBytes(32).toString('base64url'), expiresAt: new Date(Date.now() + 60_000).toISOString() });
    const request = await manager.proof(challenge('hold-request'));
    assert.equal(JSON.parse(request.statement).windowsDrain, null);
    identity.runtimeSha256 = '8'.repeat(64);
    await assert.rejects(manager.ticket({ printerId, create: true }), /no longer identifies/);
    assert.equal(readMaintenanceHoldTicket().attemptId, ticket.attemptId);
    identity.runtimeSha256 = binding.runtimeSha256;
    assert.equal(verifyPrinterAgentPayloadSignature({ publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
      payload: request.statement, signature: request.signature }), true);
    const stale = { ...challenge('hold-ready'), expiresAt: '2000-01-01T00:00:00.000Z' };
    await assert.rejects(manager.proof(stale), /expired/);
    await assert.rejects(manager.proof(challenge('hold-ready')), /backend/);
    assert.equal(maintenanceCheckpoint().fenced, false);
    await reserveAutomaticDispatch({ printJobId: 'fixture-job', printItemId: 'fixture-item', printerId, payloadHash: 'b'.repeat(64) });
    const saved = await inspectDispatchJournal();
    let complete;
    const accepted = runUnfencedWork(() => new Promise(resolve => { complete = resolve; }));
    manager = createMaintenanceHold(dependencies);
    assert.equal(await manager.recoverAtStartup(), 'retry-request');
    assert.equal(maintenanceCheckpoint().fenced, true);
    const retry = await manager.proof(challenge('hold-request'));
    assert.equal(JSON.parse(retry.statement).challenge.binding.attemptId, ticket.attemptId);
    backend = 'fenced';
    await assert.rejects(manager.proof(challenge('hold-ready')), /draining/);
    await assert.rejects(runUnfencedWork(async () => assert.fail('maintenance diagnostic executed')), /maintenance fence/);
    complete();
    await accepted;
    session = { ...session, connected: false };
    manager = createMaintenanceHold(dependencies);
    assert.equal(await manager.recoverAtStartup(), 'held');
    await assert.rejects(manager.proof(challenge('hold-ready')), /device work/);
    deviceReady = true;
    session = { ...session, connected: true };
    let completeSocketClose;
    socketClose = new Promise(resolve => { completeSocketClose = resolve; });
    const fenceStarted = new Promise(resolve => { fenceObserved = resolve; });
    const draining = manager.proof(challenge('hold-ready'));
    await fenceStarted;
    session = { ...session, connected: false };
    completeSocketClose();
    const ready = await draining;
    assert.equal(JSON.parse(ready.statement).windowsDrain.journalSha256, saved.sha256);
    await manager.proof(challenge('hold-release'));
    await assert.rejects(manager.finish({ printerId }), /not released/);
    backend = 'tampered';
    await assert.rejects(manager.finish({ printerId }), /binding/);
    backend = 'released';
    assert.equal((await manager.finish({ printerId })).restart, true);
    manager = createMaintenanceHold(dependencies);
    assert.equal(await manager.recoverAtStartup(), 'verify-restart');
    session = { ...session, connected: true, registrationId: randomUUID() };
    await assert.rejects(manager.verifyRestart(), /not trusted/);
    session = { ...session, registrationId };
    interruptRelease = true;
    await assert.rejects(manager.verifyRestart(), /interrupted/);
    const checkModule = require.resolve('../dist/local-print-agent/maintenanceFence');
    const restart = spawnSync(process.execPath, ['-e', `process.exit(require(${JSON.stringify(checkModule)}).maintenanceFenced()?0:1)`]);
    assert.equal(restart.status, 0);
    interruptRelease = false;
    await manager.verifyRestart();
    assert.equal(readMaintenanceHoldTicket().phase, 'released');
    assert.equal(maintenanceCheckpoint().fenced, false);
    assert.equal(await fs.readFile(process.env.PRINT_AGENT_STATE_FILE, 'utf8'), 'fixture identity');
    assert.deepEqual(await inspectDispatchJournal(), saved);
  } finally {
    if (oldState === undefined) delete process.env.PRINT_AGENT_STATE_FILE; else process.env.PRINT_AGENT_STATE_FILE = oldState;
    if (oldJournal === undefined) delete process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR; else process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR = oldJournal;
    await fs.rm(dir, { recursive: true, force: true });
  }
});

test('a committed release requests one restart even when its response is aborted', () => {
  for (const event of ['finish', 'close', null]) {
    const response = Object.assign(new EventEmitter(), { destroyed: event === null, writableFinished: false });
    let restarts = 0;
    afterMaintenanceResponse(response, () => restarts++);
    if (event) {
      assert.equal(restarts, 0);
      response.emit(event);
      response.emit('finish');
      response.emit('close');
    }
    assert.equal(restarts, 1);
  }
});

test('Windows drain cannot acquire the submission lock while a child is active', { skip: process.platform !== 'win32' }, async () => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'mscqr-hold-lock-'));
  const oldState = process.env.PRINT_AGENT_STATE_FILE;
  process.env.PRINT_AGENT_STATE_FILE = path.join(dir, 'state.json');
  const args = (body, drain) => ['-NoProfile', '-NonInteractive', '-EncodedCommand',
    Buffer.from(withWindowsSubmissionMutex(body, drain).join('\r\n'), 'utf16le').toString('base64')];
  let child;
  try {
    child = spawn('powershell.exe', args(["[Console]::WriteLine('LOCKED')", 'Start-Sleep -Seconds 8'], false));
    const closed = once(child, 'close');
    const [output] = await Promise.race([once(child.stdout, 'data'), closed]);
    assert.match(String(output), /LOCKED/);
    enterMaintenanceFence();
    const proof = () => spawnSync('powershell.exe', args(["[Console]::WriteLine('DRAINED')"], true), { encoding: 'utf8' });
    assert.notEqual(proof().status, 0);
    child.kill();
    await closed;
    assert.match(proof().stdout, /DRAINED/);
    const submission = spawnSync('powershell.exe', args(["[Console]::WriteLine('SUBMITTED')"], false), { encoding: 'utf8' });
    assert.notEqual(submission.status, 0);
    assert.doesNotMatch(submission.stdout, /SUBMITTED/);
    completeMaintenanceFenceRelease(() => {});
  } finally {
    child?.kill();
    if (oldState === undefined) delete process.env.PRINT_AGENT_STATE_FILE; else process.env.PRINT_AGENT_STATE_FILE = oldState;
    await fs.rm(dir, { recursive: true, force: true });
  }
});
