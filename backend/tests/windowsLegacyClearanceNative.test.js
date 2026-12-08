const assert = require("node:assert/strict");
const { test } = require("node:test");
const { createHash, generateKeyPairSync } = require("node:crypto");
const { mkdtempSync, mkdirSync, rmSync, writeFileSync, readFileSync } = require("node:fs");
const { spawnSync } = require("node:child_process");
const { tmpdir } = require("node:os");
const path = require("node:path");

const vectors = require("./fixtures/legacy-print-execution-clearance-v1.json");
const { readLegacyJournalCoverage } = require("../dist/local-print-agent/legacyClearanceJournal");
const { createLegacyClearanceCheckpoints, legacyBarrierBinding } = require("../dist/local-print-agent/legacyClearanceCheckpoints");
const { createLegacyClearanceSocket, disabledLegacyNativeClearance } = require("../dist/local-print-agent/legacyClearanceSocket");
const { legacyClearanceDigest, verifyLegacyClearanceActivation, verifyLegacyClearanceCapability } =
  require("../dist/services/legacyPrintClearanceWire");
const { dispatchReservationKey } = require("../dist/local-print-agent/dispatchJournal");
const { createWindowsRecoverySocket } = require("../dist/local-print-agent/windowsRecoverySocket");
const { profile, challenge, obligations } = vectors;
const scope = obligations[1];
const at = new Date(vectors.now);
const fresh = new Date(vectors.activation.statement[8]);
const keys = generateKeyPairSync("ed25519");
const privateKeyPem = keys.privateKey.export({ format: "pem", type: "pkcs8" });
const publicKeyPem = keys.publicKey.export({ format: "pem", type: "spki" });
const digest = bytes => createHash("sha256").update(bytes).digest("hex");

function fixture(t) {
  const root = mkdtempSync(path.join(tmpdir(), "mscqr-legacy-native-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const dir = path.join(root, "dispatch-journal");
  mkdirSync(dir);
  const files = obligations[3].map(([item, attempt, , payload, , issued]) => {
    const filename = path.join(dir, dispatchReservationKey(scope[7], item, attempt) + ".json");
    const record = { journalVersion: 3, state: "ATTEMPT_RESERVED", printJobId: scope[7],
      printItemId: item, attemptId: attempt, printerId: scope[6], payloadHash: payload, reservedAt: issued };
    writeFileSync(filename, JSON.stringify(record));
    return filename;
  });
  return { root, dir, files };
}

test("journal covers exact original files in obligation order and never rewrites bytes", async t => {
  const f = fixture(t);
  const before = f.files.map(name => readFileSync(name));
  const p = await readLegacyJournalCoverage(obligations, f.dir);
  assert.deepEqual(p.coverage[2].map(row => row[3]), before.map(digest));
  await p.verifyUnchanged();
  assert.deepEqual(f.files.map(name => readFileSync(name)), before);
});

for (const scenario of ["missing", "wrong digest", "wrong queue", "schema two", "unexpected extra", "duplicated obligation", "late receipt"]) {
  test("journal rejects " + scenario, async t => {
    const f = fixture(t);
    const o = structuredClone(obligations);
    if (scenario === "missing") rmSync(f.files[0]);
    if (scenario === "unexpected extra") writeFileSync(path.join(f.dir,"extra.json"), "{}");
    if (scenario === "duplicated obligation") o[3].push(o[3][0]);
    if (scenario === "late receipt") {
      const dir = f.dir + ".completion-receipts-v1";
      mkdirSync(dir);
      writeFileSync(path.join(dir, path.basename(f.files[0]).replace(/\.json$/, ".receipt")), "{}");
    }
    const changes = { "wrong digest": { payloadHash: "0".repeat(64) }, "wrong queue": { printerId: "untrusted queue" },
      "schema two": { journalVersion: 2 } };
    if (changes[scenario]) writeFileSync(f.files[0], JSON.stringify({ ...JSON.parse(readFileSync(f.files[0])), ...changes[scenario] }));
    await assert.rejects(readLegacyJournalCoverage(o, f.dir));
  });
}

test("bytes changing while the proof is being built invalidate coverage", async t => {
  const f = fixture(t);
  const old = await readLegacyJournalCoverage(obligations, f.dir);
  writeFileSync(f.files[0], readFileSync(f.files[0], "utf8") + " ");
  await assert.rejects(old.verifyUnchanged(), /JOURNAL_CHANGED/);
});

const buildCheckpoints = root => createLegacyClearanceCheckpoints(path.join(root,"records"),
  () => readFileSync(path.join(root,"anchor"), "utf8"),
  value => writeFileSync(path.join(root,"anchor"), legacyBarrierBinding(value), { flag: "wx" }));

function spawnBoundary(root, boundary) {
  const modulePath = require.resolve("../dist/local-print-agent/legacyClearanceCheckpoints");
  const vectorPath = require.resolve("./fixtures/legacy-print-execution-clearance-v1.json");
  const code = `
    const fs=require('node:fs'); const path=require('node:path');
    const {createLegacyClearanceCheckpoints,legacyBarrierBinding}=require(${JSON.stringify(modulePath)});
    const f=${JSON.stringify(root)}, v=require(${JSON.stringify(vectorPath)});
    const ledger=createLegacyClearanceCheckpoints(path.join(f,'records'),()=>fs.readFileSync(path.join(f,'anchor'),'utf8'),
      x=>fs.writeFileSync(path.join(f,'anchor'),legacyBarrierBinding(x),{flag:'wx'}));
    const time=new Date(v.now); const phase=${JSON.stringify(boundary)};
    if(phase==='barrier')ledger.establish(v.challenge,time);
    if(phase==='started')ledger.startNative();
    if(phase==='proof')ledger.recordProof(v.digests.proofEnvelope);
    if(phase==='release')ledger.recordRelease(v.release,new Date(v.activation.statement[8]));
    if(phase==='activated')ledger.recordActivated(v.activated,v.challenge[2]);
    process.kill(process.pid);
  `;
  const result = spawnSync(process.execPath, ["-e",code], { encoding:"utf8" });
  assert.ok(result.signal || result.status !== 0);
  assert.equal(result.stderr,"");
}

test("separate processes terminate after each persistence boundary; only exact durable activation opens admission", t => {
  const { root } = fixture(t);
  const generation = vectors.release[4];
  for (const phase of ["barrier","started","proof","release","activated"]) {
    spawnBoundary(root, phase);
    const reopened = buildCheckpoints(root);
    assert.equal(reopened.allows(scope[2], scope[5], generation), phase === "activated");
    assert.equal(reopened.allows(scope[2], scope[5], "1"), false);
  }
  const reopened = buildCheckpoints(root);
  assert.equal(reopened.allows("foreign", scope[5], generation), false);
  rmSync(path.join(root,"records","release.json"));
  assert.throws(() => reopened.allows(scope[2], scope[5], generation), /CHECKPOINT_CHAIN_MISMATCH/);
});

test("lost activation response keeps the reopened ledger closed and allows the same release under a fresh session", t => {
  const { root } = fixture(t);
  for (const phase of ["barrier","started","proof","release"]) spawnBoundary(root,phase);
  const reopened = buildCheckpoints(root);
  assert.equal(reopened.allows(scope[2], scope[5], vectors.release[4]), false);
  assert.throws(() => reopened.recordRelease(vectors.release.map((value, i) => i === 4 ? "99" : value), fresh));
  assert.throws(() => reopened.recordActivated(vectors.activated, profile[1]), /ACTIVATED_BINDING/);
  const accepted = vectors.activated.map((value, i) => i === 2 ? profile[1] : value);
  reopened.recordActivated(accepted,profile[1]);
  assert.equal(reopened.allows(scope[2],scope[5],vectors.release[4]),true);
});

test("interrupted record and lost stop marker fail closed", t => {
  const { root } = fixture(t);
  spawnBoundary(root,"barrier");
  const reopened = buildCheckpoints(root);
  const directory = path.join(root,"records");
  writeFileSync(path.join(directory,"interrupted.part"), "truncated");
  assert.throws(() => reopened.startNative(), /INTERRUPTED_OR_UNKNOWN_CHECKPOINT/);
  rmSync(path.join(directory,"interrupted.part"));
  rmSync(path.join(root,"anchor"));
  assert.throws(() => reopened.verify());
});

test("compatibility stop marker leaves the old runtime fenced", t => {
  const { root } = fixture(t);
  const old = process.env.PRINT_AGENT_STATE_FILE;
  process.env.PRINT_AGENT_STATE_FILE = path.join(root,"agent-state.json");
  t.after(() => {
    if (old === undefined) delete process.env.PRINT_AGENT_STATE_FILE;
    else process.env.PRINT_AGENT_STATE_FILE = old;
  });
  const { persistAuthenticatedWindowsStopNotice, windowsLegacyClearanceCheckpoints, readWindowsExecutionState,
    bindWindowsStoppedGeneration } = require("../dist/local-print-agent/executionGenerationFence");
  persistAuthenticatedWindowsStopNotice(scope[7]);
  windowsLegacyClearanceCheckpoints().establish(challenge, at);
  const marker = JSON.parse(readFileSync(path.join(root,"windows-execution-stop.json"),"utf8"));
  assert.equal(marker.version,1);
  assert.equal(marker.release,undefined);
  assert.equal(marker.stoppedJobId,undefined);
  assert.equal(readWindowsExecutionState().fenced,true);
  assert.throws(() => bindWindowsStoppedGeneration(scope[7],challenge[4]));
  assert.throws(() => windowsLegacyClearanceCheckpoints().establish(challenge,at));
  rmSync(path.join(root,"windows-execution-stop.json"));
  assert.throws(() => readWindowsExecutionState(),/LEGACY_STOP_MISSING/);
});

function socketFixture(t, native) {
  const { root, dir } = fixture(t);
  let now = new Date(challenge[8]);
  const frames = [];
  const checkpoints = buildCheckpoints(root);
  const socket = createLegacyClearanceSocket({ scope, profile, sessionId: challenge[2],
    admittedSourceSha: profile[6], privateKeyPem, journalRoot: dir, checkpoints,
    current: () => true, now: () => now, native, send: frame => frames.push(frame) });
  return { socket, frames, checkpoints, time: next => { now = next; } };
}

test("fenced native software fixture emits canonical proof, release activation and applies exact acknowledgement", async t => {
  const [, , observation] = JSON.parse(Buffer.from(vectors.proof.envelopeBase64url, "base64url"));
  const f = socketFixture(t, async ({verifyJournal}) => {
    await verifyJournal();
    f.time(at);
    return { device: observation[5], drainedAt: observation[9], isolationSha256: observation[10],
      exclusiveFrom: observation[11], startedAt: observation[12], observedAt: observation[13],
      spool: observation[14], before: observation[15], paused: observation[16], resumed: observation[17] };
  });
  f.socket.advertise();
  const capability = f.frames[0];
  verifyLegacyClearanceCapability(capability.statement, capability.signature, { profile, agentId: scope[3],
    deviceFingerprint: scope[4], currentAgentSessionId: challenge[2], admittedConnectorSourceSha: profile[6],
    publicKeyPem, now: new Date(challenge[8]) });
  await f.socket.handle({ type: "print_legacy_clearance_capability_accepted", profile });
  assert.deepEqual(f.frames[1],{ type: "request_print_legacy_clearance", printJobId: scope[7] });
  await f.socket.handle({ type: "print_legacy_clearance_challenge", challenge, obligations });
  const proofBytes = Buffer.from(f.frames[2].envelopeBase64url,"base64url");
  assert.equal(proofBytes.toString(),JSON.stringify(JSON.parse(proofBytes)));
  const release = structuredClone(vectors.release);
  release[8] = digest(proofBytes);
  f.time(fresh);
  await f.socket.handle({ type: "print_legacy_clearance_release", release });
  const activation = f.frames[3];
  verifyLegacyClearanceActivation(activation.statement, activation.signature, { release, currentAgentSessionId: challenge[2], publicKeyPem, now:fresh });
  assert.equal(f.checkpoints.allows(scope[2],scope[5],release[4]),false);
  await f.socket.handle({ type: "print_legacy_clearance_activated",
    activation: ["mscqr.print.legacy-clearance-activated.v1",legacyClearanceDigest(release),challenge[2],release[4]] });
  assert.equal(f.checkpoints.allows(scope[2],scope[5],release[4]),true);
});

test("expiry and changed authoritative digest refuse before the adapter runs", async t => {
  const f = socketFixture(t, async () => assert.fail("Adapter must not run"));
  f.socket.advertise();
  await f.socket.handle({ type: "print_legacy_clearance_capability_accepted", profile });
  const altered = structuredClone(obligations);
  altered[3][0][9] = "a".repeat(64);
  await assert.rejects(f.socket.handle({ type: "print_legacy_clearance_challenge", challenge, obligations: altered }),/CHALLENGE_BINDING/);
  f.time(new Date(challenge[9]));
  await assert.rejects(f.socket.handle({ type: "print_legacy_clearance_challenge", challenge, obligations }),/CHALLENGE_BINDING/);
});

test("default native provider does not advertise or execute clearance", async t => {
  const f = socketFixture(t, disabledLegacyNativeClearance);
  f.socket.advertise();
  assert.deepEqual(f.frames,[]);
  await assert.rejects(f.socket.handle({ type: "print_legacy_clearance_capability_accepted", profile }),/CAPABILITY_BINDING/);
  await assert.rejects(disabledLegacyNativeClearance({}),/ISOLATION_NOT_QUALIFIED/);
});

test("no exact-reference fallback for an authorised legacy scope", async t => {
  const {root,dir}=fixture(t);
  const native = async () => assert.fail("Adapter must not run");
  const runtime = { printerId: scope[6], serial: profile[5][0], portName:profile[5][2], firmware: profile[5][3],
    driverVersion: profile[5][4] };
  const f = createWindowsRecoverySocket({ backendUrl:"https://127.0.0.1", sessionId:challenge[2],privateKeyPem,
    binding:scope.slice(2,6),runtime,send:()=>undefined,sendHeartbeat:async()=>undefined,
    legacyAuthorization:{scope,profile,admittedSourceSha:profile[6],checkpoints:buildCheckpoints(root),journalRoot:dir,native} });
  await assert.rejects(f.handle({type:"print_quiescence_challenge"}),/CANNOT_USE_EXACT_REFERENCE/);
  assert.throws(()=>createWindowsRecoverySocket({ backendUrl:"https://127.0.0.1",sessionId:challenge[2],privateKeyPem,
    binding:scope.slice(2,6),runtime:{...runtime,serial:"another printer"},send:()=>undefined,sendHeartbeat:async()=>undefined,
    legacyAuthorization:{scope,profile,admittedSourceSha:profile[6],checkpoints:buildCheckpoints(root),journalRoot:dir,native} }),/DEVICE_BINDING/);
});

test("the native submission child reopens the exact activated successor ledger", {skip:process.platform !== "win32"}, t => {
  const {root} = fixture(t);
  const prior = process.env.PRINT_AGENT_STATE_FILE;
  process.env.PRINT_AGENT_STATE_FILE = path.join(root,"agent-state.json");
  t.after(() => {
    if (prior === undefined) delete process.env.PRINT_AGENT_STATE_FILE;
    else process.env.PRINT_AGENT_STATE_FILE = prior;
  });
  const { persistAuthenticatedWindowsStopNotice, windowsLegacyClearanceCheckpoints, guardWindowsSubmissionScript } =
    require("../dist/local-print-agent/executionGenerationFence");
  const generation = vectors.release[4];
  const file = path.join(root,"guard.ps1");
  const guard = gen => guardWindowsSubmissionScript(["Write-Output 'ADMITTED'"], undefined, gen).join("\n");
  const child = script => {
    writeFileSync(file,script);
    return spawnSync("powershell.exe", ["-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",file],
      {encoding:"utf8",timeout:10000});
  };
  persistAuthenticatedWindowsStopNotice(scope[7]);
  const ledger = windowsLegacyClearanceCheckpoints();
  ledger.establish(challenge,at);
  ledger.startNative();
  ledger.recordProof(vectors.digests.proofEnvelope);
  ledger.recordRelease(vectors.release,fresh);
  assert.throws(() => guard(generation), /NOT_ACTIVATED/);
  assert.doesNotMatch(child(guard()).stdout,/ADMITTED/);
  ledger.recordActivated(vectors.activated,challenge[2]);
  assert.throws(() => guard("99"), /NOT_ACTIVATED/);
  const candidate = guard(generation);
  const admitted = child(candidate);
  assert.equal(admitted.status, 0, admitted.stderr || String(admitted.error));
  assert.match(admitted.stdout,/ADMITTED/);
  assert.doesNotMatch(child(guard()).stdout,/ADMITTED/);
  const ack = path.join(root,"windows-legacy-clearance-v1","activated.json");
  writeFileSync(ack,readFileSync(ack,"utf8")+" ");
  assert.doesNotMatch(child(candidate).stdout,/ADMITTED/);
  assert.throws(() => guard(generation), /NONCANONICAL_CHECKPOINT/);
});

test("proof rejects incorrect Ed25519 signature and oversized decoded payload", () => {
  const { verifyLegacyClearanceProof } = require("../dist/services/legacyPrintClearanceWire");
  const trusted = { profile, obligations, challenge, currentAgentSessionId:challenge[2],
    publicKeyPem:vectors.publicKeyPem, now:at };
  const wrong = JSON.parse(Buffer.from(vectors.proof.envelopeBase64url,"base64url"));
  wrong[3] = Buffer.alloc(64,255).toString("base64url");
  assert.throws(() => verifyLegacyClearanceProof(Buffer.from(JSON.stringify(wrong)).toString("base64url"),trusted),/INVALID_SIGNATURE/);
  assert.throws(() => verifyLegacyClearanceProof(Buffer.alloc(65537).toString("base64url"),trusted),/CANONICAL_BYTES/);
});

for (const [phase, prerequisites, operation] of [
  ["barrier", [], "ledger.establish(v.challenge,new Date(v.now))"],
  ["native start", ["barrier"], "ledger.startNative()"],
  ["proof", ["barrier","started"], "ledger.recordProof(v.digests.proofEnvelope)"],
  ["release", ["barrier","started","proof"], "ledger.recordRelease(v.release,new Date(v.activation.statement[8]))"],
  ["activation", ["barrier","started","proof","release"], "ledger.recordActivated(v.activated,v.challenge[2])"],
]) {
  test(`process loss before ${phase} publication leaves a blocked job`, t => {
    const {root} = fixture(t);
    for (const boundary of prerequisites) spawnBoundary(root,boundary);
    const modulePath = require.resolve("../dist/local-print-agent/legacyClearanceCheckpoints");
    const vectorPath = require.resolve("./fixtures/legacy-print-execution-clearance-v1.json");
    const code = `
      const fs=require('node:fs'); const path=require('node:path');
      const {createLegacyClearanceCheckpoints,legacyBarrierBinding}=require(${JSON.stringify(modulePath)});
      const f=${JSON.stringify(root)}, v=require(${JSON.stringify(vectorPath)});
      const anchor=path.join(f,'anchor');
      const ledger=createLegacyClearanceCheckpoints(path.join(f,'records'),
        ()=>fs.readFileSync(anchor,'utf8'), c=>fs.writeFileSync(anchor,legacyBarrierBinding(c)));
      fs.linkSync=()=>process.kill(process.pid);
      ${operation};
    `;
    const result=spawnSync(process.execPath,["-e",code],{encoding:"utf8"});
    assert.ok(result.signal || result.status!==0);
    assert.equal(result.stderr,"");
    assert.throws(()=>buildCheckpoints(root).verify(),/INTERRUPTED_OR_UNKNOWN_CHECKPOINT/);
  });
}

for (const [name, change, error] of [
  ["unexpected live spool work", evidence => {
    evidence.spool.push([obligations[3][0][0], obligations[3][0][1],
      "winspool-id:" + scope[6] + ":999", "unexpected", vectors.now, "CANCELLED"]);
  }, /SPOOL_COVERAGE/],
  ["pending formats after clearance", evidence => { evidence.paused[1] = 1; }, /DEVICE_STATUS/],
  ["partial format after clearance", evidence => { evidence.paused[2] = 1; }, /DEVICE_STATUS/],
  ["labels remaining after clearance", evidence => { evidence.paused[3] = 1; }, /DEVICE_STATUS/],
  ["different physical printer", evidence => { evidence.device = [...evidence.device]; evidence.device[0] = "OTHER"; }, /DEVICE_BINDING/],
  ["residual device buffer after resume", evidence => { evidence.resumed[3] = 1; }, /DEVICE_STATUS/],
]) {
  test(`synthetic software boundary rejects ${name} before sending proof`, async t => {
    const [, , native] = JSON.parse(Buffer.from(vectors.proof.envelopeBase64url, "base64url"));
    const f = socketFixture(t, async () => {
      f.time(at);
      const evidence = { device: native[5], drainedAt: native[9], isolationSha256: native[10],
        exclusiveFrom: native[11], startedAt: native[12], observedAt: native[13], spool: native[14],
        before: native[15], paused: native[16], resumed: native[17] };
      change(evidence);
      return evidence;
    });
    f.socket.advertise();
    await f.socket.handle({ type: "print_legacy_clearance_capability_accepted", profile });
    await assert.rejects(f.socket.handle({ type: "print_legacy_clearance_challenge", challenge, obligations }), error);
    assert.deepEqual(f.frames.map(frame => frame.type), ["print_legacy_clearance_capability","request_print_legacy_clearance"]);
    assert.equal(f.checkpoints.allows(scope[2],scope[5],vectors.release[4]),false);
  });
}

test("an authenticated legacy challenge can fence historical work that predates stop notices", t => {
  const {root} = fixture(t);
  const prior = process.env.PRINT_AGENT_STATE_FILE;
  process.env.PRINT_AGENT_STATE_FILE = path.join(root,"agent-state.json");
  t.after(() => {
    if (prior === undefined) delete process.env.PRINT_AGENT_STATE_FILE;
    else process.env.PRINT_AGENT_STATE_FILE = prior;
  });
  const {readWindowsExecutionState, windowsLegacyClearanceCheckpoints} =
    require("../dist/local-print-agent/executionGenerationFence");
  assert.equal(readWindowsExecutionState(),null);
  const ledger = windowsLegacyClearanceCheckpoints();
  ledger.establish(challenge,at);
  assert.equal(readWindowsExecutionState().fenced,true);
  assert.equal(ledger.allows(scope[2],scope[5],vectors.release[4]),false);
  assert.equal(ledger.verify().barrier.value[1],legacyBarrierBinding(challenge));
  rmSync(path.join(root,"windows-execution-stop.json"));
  assert.throws(() => ledger.establish(challenge,at), /ENOENT/);
});
