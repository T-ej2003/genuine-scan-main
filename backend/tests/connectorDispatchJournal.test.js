const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { constants } = require('node:fs');
const modulePath = require.resolve('../dist/local-print-agent/dispatchJournal');

(async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'mscqr-dispatch-test-'));
  const input = { printJobId: 'synthetic-job', printItemId: 'synthetic-item', printerId: 'simulator', payloadHash: 'synthetic-hash' };
  try {
    const worker = () => new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ['-e', `require(${JSON.stringify(modulePath)}).reserveAutomaticDispatch(${JSON.stringify(input)}).then(x=>process.exit(x?0:2)).catch(()=>process.exit(3))`], {
        env: { ...process.env, PRINT_AGENT_DISPATCH_JOURNAL_DIR: root }, stdio: 'ignore',
      });
      child.on('error', reject); child.on('exit', resolve);
    });
    const results = await Promise.all(Array.from({ length: 8 }, worker));
    assert.equal(results.filter(x => x === 0).length, 1, 'only one process may reserve automatic dispatch');
    assert.equal(results.filter(x => x === 2).length, 7);
    assert.equal(await worker(), 2, 'restart after reservation must not authorize a second spool');
    const files = await fs.readdir(root);
    assert.equal(files.length, 1);
    await fs.writeFile(path.join(root, files[0]), '{interrupted journal');
    assert.equal(await worker(), 2, 'incomplete evidence must also block replay');
    process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR = root;
    const {reserveAutomaticDispatch}=require(modulePath);
    const {shouldReportLocalPrintFailureToBackend}=require('../dist/local-print-agent/directPrintWorker');
    const realOpen=fs.open;
    fs.open=async(...args)=>{
      const handle=await realOpen(...args);
      handle.sync=async()=>{throw new Error('injected fsync ambiguity after reservation creation');};
      return handle;
    };
    try {
      await assert.rejects(reserveAutomaticDispatch({...input,printItemId:'fsync-uncertain'}),error=>{
        assert.equal(error.errorCode,'dispatch_reconciliation_required');
        assert.equal(shouldReportLocalPrintFailureToBackend(error,false),false,'REST must preserve reservation-write uncertainty');
        return true;
      });
    } finally {fs.open=realOpen;}
    assert.equal(await reserveAutomaticDispatch({...input,printItemId:'fsync-uncertain'}),false,'partial write must remain non-replayable');
    fs.open=async(...args)=>{
      const handle=await realOpen(...args);
      if(String(args[0]).endsWith('.json')) {
        const close=handle.close.bind(handle);
        handle.close=async()=>{await close();throw Error('injected close uncertainty');};
      }
      return handle;
    };
    try {await assert.rejects(reserveAutomaticDispatch({...input,printItemId:'close-uncertain'}),
      {errorCode:'dispatch_reconciliation_required'});} finally {fs.open=realOpen;}
    assert.equal(await reserveAutomaticDispatch({...input,printItemId:'close-uncertain'}),false,
      'close failure cannot authorize a second attempt');
    const ordering = [];
    fs.open = async (...args) => {
      const handle = await realOpen(...args);
      if (String(args[0]).endsWith('.json')) {
        if(process.platform==='win32') assert.equal(args[1],'wx','Windows must retain exclusive creation');
        else assert(Number(args[1]) & constants.O_SYNC, 'POSIX reservation creation must request synchronized metadata writes');
        const write = handle.writeFile.bind(handle), sync = handle.sync.bind(handle);
        handle.writeFile = async (...writeArgs) => { ordering.push('FILE_WRITE'); return write(...writeArgs); };
        handle.sync = async () => { ordering.push('FILE_SYNC'); return sync(); };
      } else {
        const sync = handle.sync.bind(handle);
        handle.sync = async () => { ordering.push('DIRECTORY_SYNC'); return sync(); };
      }
      return handle;
    };
    try {
      assert.equal(await reserveAutomaticDispatch({...input,printItemId:'ordered'}),true);
      ordering.push('DISPATCH');
    } finally { fs.open=realOpen; }
    assert.deepEqual(ordering,process.platform==='win32' ? ['FILE_WRITE','FILE_SYNC','DISPATCH'] :
      ['FILE_WRITE','FILE_SYNC','DIRECTORY_SYNC','DISPATCH']);
    if (process.platform !== 'win32') {
      fs.open = async (...args) => {
        const handle=await realOpen(...args);
        if (String(args[0])===root) handle.sync=async()=>{throw Error('injected directory sync failure');};
        return handle;
      };
      try {
        await assert.rejects(reserveAutomaticDispatch({...input,printItemId:'directory-uncertain'}),error=>{
          assert.equal(error.errorCode,'dispatch_reconciliation_required'); return true;
        });
      } finally {fs.open=realOpen;}
      assert.equal(await reserveAutomaticDispatch({...input,printItemId:'directory-uncertain'}),false,
        'failed directory sync cannot authorize a second physical attempt');
    }
    assert.equal(await reserveAutomaticDispatch({...input,printJobId:'new-governed-reissue'}),true,'governed replacement job may retain the existing item identity');
    assert.equal(await reserveAutomaticDispatch({...input,printJobId:'new-governed-reissue'}),false,'replacement job is itself at most once');
    const {legacyDispatchKey}=require(modulePath);
    const legacy={...input,printItemId:'legacy-item',state:'ATTEMPT_RESERVED'};
    await fs.writeFile(path.join(root,`${legacyDispatchKey(legacy.printItemId)}.json`),JSON.stringify(legacy));
    assert.equal(await reserveAutomaticDispatch(legacy),false,'v1 original reservation blocks original job redelivery');
    assert.equal(await reserveAutomaticDispatch({...legacy,printJobId:'approved-reissue-of-legacy'}),false,'ambiguous item-only markers must not be inferred to authorize another physical attempt');
    const { createHash } = require('node:crypto');
    const { runPersistentPrintChunk, runPersistentDiagnosticTestJob } = require('../dist/local-print-agent/directPrintWorker');
    const zpl = require('../dist/printing/printPayloadSafety').buildKnownGoodDiagnosticZplPayload();
    const payloadHash = createHash('sha256').update(zpl).digest('hex');
    const payload = { chunkId: 'first-chunk', printJobId: 'synthetic-job', printer: { languages: ['ZPL'], dpi: 300 }, labels: [{
      printItemId: 'reconnect-item', attemptId: 'first-attempt', code: 'synthetic', scanUrl: 'http://127.0.0.1/synthetic',
      payloadContent: zpl, payloadHash, payloadType: 'ZPL', commandLanguage: 'ZPL',
    }] };
    let spools = 0;
    const events = [];
    const uncertainOutcomes = [];
    const adapters = {
      send: async (_ws, _session, _printer, event) => {
        events.push(event.type);
        if (event.type === 'label_failed') uncertainOutcomes.push(event.error);
        if (event.type === 'label_spooled') throw new Error('injected lost receipt');
      },
      print: async () => { spools++; return { printPath: 'USB_RAW', labelLanguage: 'ZPL', jobRef: 'simulated' }; },
      evidence: async (entry) => { events.push(entry.action); },
      wait: async () => { throw new Error('unexpected confirmation'); },
    };
    const session = () => ({ sessionId: 'synthetic', registrationId: 'synthetic', selectedPrinterId: 'simulator', messageSeq: 0 });
    let closed = 0;
    const socket = { close: () => { closed++; } };
    const beforeUnsupported = (await fs.readdir(root)).length;
    await assert.rejects(runPersistentPrintChunk(socket, session(), { ...payload, chunkId: 'unsupported-chunk', printer: { languages: [], dpi: null } }, 'simulator', adapters),
      { errorCode: 'unsupported_printer_language' });
    assert.equal(closed, 1, 'a rejected chunk must close the session so the pending server chunk can be recovered');
    assert.equal((await fs.readdir(root)).length, beforeUnsupported, 'unsupported printer must fail before durable dispatch reservation');
    assert.equal(spools, 0, 'unsupported printer must not reach the spooler');
    await assert.rejects(runPersistentPrintChunk(socket, session(), payload, 'simulator', adapters), /injected lost receipt/);
    await assert.rejects(runPersistentPrintChunk(socket, session(), { ...payload, chunkId: 'reconnected-chunk' }, 'simulator', adapters),
      { errorCode: 'dispatch_reconciliation_required' });
    assert.equal(spools, 1, 'reconnect must not submit a second automatic physical attempt');
    assert(events.indexOf('dispatch_intent') < events.indexOf('chunk_ack'), 'durable backend intent must precede acceptance ACK');
    assert(events.indexOf('chunk_ack') < events.indexOf('label_spooled'), 'acceptance ACK must precede spool receipt');
    await assert.rejects(runPersistentPrintChunk(socket, session(), { ...payload, chunkId: 'no-intent-chunk', labels: [{ ...payload.labels[0], attemptId: 'second-attempt' }] }, 'simulator', {
      ...adapters, evidence: async (entry) => { if (entry.action === 'dispatch_intent') throw Error('injected backend outage'); },
    }), /injected backend outage/);
    assert.equal(spools, 1, 'backend intent outage must never reach Windows');
    assert.equal(closed, 4, 'each failed chunk must close its persistent session');
    assert.deepEqual(uncertainOutcomes, ['physical_outcome_unconfirmed'],
      'the attempted spool reports uncertainty; a competing reservation must not report a false terminal state');
    assert(!events.includes('chunk_failed'), 'a failed receipt must not confirm physical failure');
    const crashCase = async (stage) => {
      const sequence = [];
      let windowsCalls = 0;
      const crashPayload = { ...payload, chunkId: `crash-${stage}`, labels: [{ ...payload.labels[0], printItemId: `crash-${stage}`, attemptId: `attempt-${stage}` }] };
      const crashAdapters = {
        evidence: async ({ action }) => {
          sequence.push(action);
          if (action === 'dispatch_intent') {
            const { dispatchReservationKey } = require(modulePath);
            await fs.access(path.join(root, `${dispatchReservationKey(crashPayload.printJobId, crashPayload.labels[0].printItemId, crashPayload.labels[0].attemptId)}.json`));
            if (stage === 'before-intent') throw Error('injected intent outage');
          }
        },
        send: async (_ws, _session, _printer, event) => { sequence.push(event.type); if (stage === 'after-ack' && event.type === 'chunk_ack') throw Error('injected disconnect after ACK'); },
        print: async () => { windowsCalls++; if (stage === 'during-windows') throw Error('injected ambiguous Windows submission'); return { printPath: 'USB_RAW', labelLanguage: 'ZPL', jobRef: 'simulated' }; },
        wait: async () => ({ confirmed: true }),
      };
      await assert.rejects(runPersistentPrintChunk(socket, session(), crashPayload, 'simulator', crashAdapters));
      assert.equal(windowsCalls, stage === 'during-windows' ? 1 : 0);
      assert(sequence.includes('dispatch_intent'));
      assert.equal(sequence.includes('abort_unsubmitted'), stage === 'before-intent',
        'only a provably uncommitted intent may be aborted');
      assert.equal(sequence.includes('label_failed'), stage !== 'before-intent',
        'accepted or ambiguous attempts must retain the backend fence');
      await assert.rejects(runPersistentPrintChunk(socket, session(), crashPayload, 'simulator', crashAdapters),
        { errorCode: 'dispatch_reconciliation_required' });
      assert.equal(windowsCalls, stage === 'during-windows' ? 1 : 0,
        'restart must not repeat a possibly submitted physical attempt');
    };
    for (const stage of ['before-intent', 'after-ack', 'during-windows']) await crashCase(stage);
    const missingSpoolIdentity = { ...payload, reportWindowsSpoolIdentity: true, chunkId: 'missing-spool-identity',
      labels: [{ ...payload.labels[0], printItemId: 'missing-spool-identity-item' }] };
    const submission = { printJobId: payload.printJobId, printItemId: missingSpoolIdentity.labels[0].printItemId,
      attemptId: missingSpoolIdentity.labels[0].attemptId, printerId: 'simulator', payloadHash };
    const acceptedEvents = [];
    let acceptedSubmissions = 0;
    let queueChecks = 0;
    const missingIdentityAdapters = {
      print: async ({ captureWindowsSpoolIdentity }) => {
        assert.equal(captureWindowsSpoolIdentity, true);
        acceptedSubmissions++;
        return { printPath: 'windows-raw-zpl', labelLanguage: 'ZPL', jobRef: 'winspool-id:simulator:42' };
      },
      send: async (_ws, _session, _printer, event) => acceptedEvents.push(event),
      evidence: async ({ action }) => assert.equal(action, 'dispatch_intent'),
      wait: async () => { queueChecks++; return { confirmed: true }; },
    };
    await assert.rejects(runPersistentPrintChunk(socket, session(), missingSpoolIdentity, 'simulator', missingIdentityAdapters),
      /accepted the print job, but its spool identity could not be verified/);
    assert.deepEqual(acceptedEvents.map(({ type }) => type), ['chunk_ack', 'label_spooled', 'label_failed']);
    assert.equal(acceptedEvents[1].deviceJobRef, 'winspool-id:simulator:42');
    assert.equal(acceptedEvents[1].spoolIdentity, undefined);
    assert.equal(acceptedEvents[2].error, 'physical_outcome_unconfirmed');
    assert.equal(queueChecks, 0, 'queue status cannot resolve a submission whose spool identity is unknown');
    const restart = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ['-e', `require(${JSON.stringify(modulePath)}).reserveAutomaticDispatch(${JSON.stringify(submission)}).then(x=>process.exit(x?0:2)).catch(()=>process.exit(3))`], {
        env: { ...process.env, PRINT_AGENT_DISPATCH_JOURNAL_DIR: root }, stdio: 'ignore',
      });
      child.on('error', reject); child.on('exit', resolve);
    });
    assert.equal(restart, 2, 'an accepted submission with missing identity must remain fenced after restart');
    await assert.rejects(runPersistentPrintChunk(socket, session(), missingSpoolIdentity, 'simulator', missingIdentityAdapters),
      { errorCode: 'dispatch_reconciliation_required' });
    assert.equal(acceptedSubmissions, 1, 'identity recovery must never repeat the physical submission');

    let testSpools = 0;
    const diagnosticEvents = [];
    const diagnostic = { expiresAt: new Date(Date.now() + 60_000).toISOString(), testJobId: 'diagnostic-item', executionGeneration: '7', payloadContent: zpl, payloadHash, payloadType: 'ZPL', printer: { languages: ['ZPL'], dpi: 300 } };
    const diagnosticAdapters = {
      send: async (_ws, _session, _printer, event) => diagnosticEvents.push(event.type),
      print: async ({ windowsSubmissionGeneration }) => {
        assert.equal(windowsSubmissionGeneration, '7', 'the approved generation must reach the Windows submission guard');
        testSpools++;
        return { printPath: 'USB_RAW', labelLanguage: 'ZPL', jobRef: 'simulated' };
      },
      wait: async () => ({ confirmed: false, confirmationUnavailable: true }),
    };
    assert.deepEqual(await runPersistentDiagnosticTestJob({}, session(), diagnostic, 'simulator', diagnosticAdapters),
      { outcome: 'COMPLETION_UNAVAILABLE' });
    const { fenceDiagnosticDispatch } = require(modulePath);
    await fenceDiagnosticDispatch(diagnostic.testJobId, 'simulator', payloadHash);
    await assert.rejects(fenceDiagnosticDispatch(diagnostic.testJobId, 'wrong-queue', payloadHash),
      { errorCode: 'dispatch_reconciliation_required' });
    const legacyTestId = '124c4d4a-695f-4f7b-9948-da65c7edea1f';
    const legacyTestIdentity = `diagnostic:${legacyTestId}`;
    const { dispatchReservationKey } = require(modulePath);
    const legacyTestJournal = path.join(root, `${dispatchReservationKey(legacyTestIdentity, legacyTestIdentity)}.json`);
    const historicalReservation = Buffer.from(JSON.stringify({
      printJobId: legacyTestIdentity, printItemId: legacyTestIdentity, printerId: 'simulator', payloadHash,
      journalVersion: 2, state: 'ATTEMPT_RESERVED', reservedAt: '2026-12-03T12:01:57.812Z',
    }));
    await fs.writeFile(legacyTestJournal, historicalReservation, { flag: 'wx' });
    await fenceDiagnosticDispatch(legacyTestId, 'simulator', payloadHash);
    assert.deepEqual(await fs.readFile(legacyTestJournal), historicalReservation, 'recovery must retain original journal evidence');
    await assert.rejects(runPersistentDiagnosticTestJob({}, session(), {
      ...diagnostic, testJobId: legacyTestId,
    }, 'simulator', diagnosticAdapters), { errorCode: 'dispatch_reconciliation_required' });
    await fenceDiagnosticDispatch('claimed-but-not-submitted', 'simulator', payloadHash);
    await assert.rejects(runPersistentDiagnosticTestJob({}, session(), {
      ...diagnostic, testJobId: 'claimed-but-not-submitted',
    }, 'simulator', diagnosticAdapters), { errorCode: 'dispatch_reconciliation_required' });
    await assert.rejects(runPersistentDiagnosticTestJob({}, session(), {
      ...diagnostic, testJobId: 'expired', expiresAt: new Date(0).toISOString(),
    }, 'simulator', diagnosticAdapters), { errorCode: 'diagnostic_expired' });
    await assert.rejects(runPersistentDiagnosticTestJob({}, session(), diagnostic, 'simulator', diagnosticAdapters),
      { errorCode: 'dispatch_reconciliation_required' });
    assert.equal(testSpools, 1);
    assert.deepEqual(diagnosticEvents, ['test_ack', 'test_completion_unavailable'], 'spool acceptance must not confirm the diagnostic');
    if (process.platform !== 'win32') {
      const newRoot=path.join(root,'created-parent','journal');
      const synced=[];
      process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR=newRoot;
      fs.open=async (...args)=>{
        const handle=await realOpen(...args);
        if(!String(args[0]).endsWith('.json')) {
          const sync=handle.sync.bind(handle);
          handle.sync=async()=>{synced.push(String(args[0]));return sync();};
        }
        return handle;
      };
      try {assert.equal(await reserveAutomaticDispatch({...input,printItemId:'new-root'}),true);}
      finally {fs.open=realOpen;process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR=root;}
      assert(synced.includes(root) && synced.includes(path.join(root,'created-parent')) && synced.includes(newRoot),
        'new journal ancestors and the reservation directory must be synced');
    }
    console.log('Connector dispatch journal concurrency and restart tests passed');
  } finally { await fs.rm(root, { recursive: true, force: true }); }
})().catch(error => { console.error(error); process.exitCode = 1; });
