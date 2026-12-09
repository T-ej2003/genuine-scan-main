const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const { once } = require("node:events");
const { generateKeyPairSync, randomUUID } = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { setTimeout: delay } = require("node:timers/promises");
const v = require("./fixtures/bounded-print-execution-recovery-v1.json");
const strict = require("./fixtures/legacy-print-execution-clearance-v1.json");
const { verifyBoundedRecoveryProof, verifyBoundedRecoveryActivation } = require("../dist/services/boundedPrintRecoveryWire");
const { legacyClearanceDigest } = require("../dist/services/legacyPrintClearanceWire");
const { signPrinterAgentPayload } = require("../dist/services/printerAgentSigningService");
const { dispatchReservationKey } = require("../dist/local-print-agent/dispatchJournal");
const { readBoundedHostDispositions } = require("../dist/local-print-agent/boundedHostDisposition");
const { createWindowsRecoverySocket } = require("../dist/local-print-agent/windowsRecoverySocket");
const fence = require("../dist/local-print-agent/executionGenerationFence");
const zebra = require("../dist/local-print-agent/zebraWindowsUsb");

const pair = () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return { privateKeyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString() };
};

function fixture(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mscqr-bounded-host-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const journal = path.join(root, "journal");
  const retained = path.join(root, "retained");
  fs.mkdirSync(journal);
  fs.mkdirSync(retained);
  const obligations = structuredClone(v.obligations);
  const scope = obligations[1];
  const keys = pair();
  const host = [];
  const originals = [];
  for (const [index, [item, attempt, , hash, , reserved]] of obligations[3].entries()) {
    const name = dispatchReservationKey(scope[7], item, attempt) + ".json";
    const original = { journalVersion: 3, state: "ATTEMPT_RESERVED", printJobId: scope[7], printItemId: item,
      attemptId: attempt, printerId: scope[6], payloadHash: hash, reservedAt: reserved };
    const file = path.join(journal, name);
    fs.writeFileSync(file, JSON.stringify(original));
    originals.push(file);
    const statement = ["mscqr.local.windows-host-disposition.v1", scope, item, attempt, hash,
      index === 0 ? "HOST_TRANSFER_COMPLETED" : "HOST_CANCELLATION_DRAINED",
      legacyClearanceDigest(["synthetic Windows native observation", index]), v.evidence[11][index][5]];
    const signed = signPrinterAgentPayload(keys.privateKeyPem, JSON.stringify(statement));
    const originalHost = path.join(retained, name);
    fs.writeFileSync(originalHost, JSON.stringify([statement, signed]));
    host.push(originalHost);
  }
  return { root, journal, retained, obligations, scope, originals, host, keys };
}

test("approved retained dispositions independently cover the exact original payloads, including missing reference", async t => {
  const f = fixture(t);
  const rows = await readBoundedHostDispositions(f.retained, f.keys.publicKeyPem, f.obligations);
  assert.ok(f.obligations[3].some(attempt => attempt[8] === null));
  assert.deepEqual(rows.map(row => row[3]), ["HOST_TRANSFER_COMPLETED", "HOST_CANCELLATION_DRAINED"]);
  assert.deepEqual(rows.map(row => row.slice(0, 3)), f.obligations[3].map(row => [row[0], row[1], row[3]]));
  await assert.rejects(readBoundedHostDispositions(f.retained, pair().publicKeyPem, f.obligations), /HOST_EVIDENCE_BINDING/);
  fs.unlinkSync(f.host[0]);
  await assert.rejects(readBoundedHostDispositions(f.retained, f.keys.publicKeyPem, f.obligations), /ENOENT/);
});

for (const scenario of ["native activation", "missing disposition", "changed physical binding", "uncleared device", "delayed helper", "expired challenge", "stale ready readback"]) {
  test("bounded Windows " + scenario, { skip: process.platform !== "win32" }, async t => {
    const f = fixture(t);
    const saved = Object.fromEntries(["PRINT_AGENT_STATE_FILE", "PRINT_AGENT_DISPATCH_JOURNAL_DIR"].map(name => [name, process.env[name]]));
    process.env.PRINT_AGENT_STATE_FILE = path.join(f.root, "state.json");
    process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR = f.journal;
    t.after(() => {
      for (const [name, value] of Object.entries(saved)) {
        if (value === undefined) delete process.env[name]; else process.env[name] = value;
      }
    });
    const profile = structuredClone(v.profile);
    profile[1][8] = new Date(Date.now() - 60_000).toISOString();
    profile[1][9] = new Date(Date.now() + 120_000).toISOString();
    const profileHash = legacyClearanceDigest(profile);
    const keys = pair();
    const device = profile[1][5];
    const runtime = {
      printerId: f.scope[6], serial: device[0], portName: device[2], firmware: device[3], driverVersion: device[4],
      powershell: path.join(process.env.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"),
    };
    let proofObservations = 0;
    let activationObservations = 0;
    const prior = [zebra.clearStoppedWindowsZebraBuffer, zebra.observeReadyStoppedWindowsZebra];
    zebra.clearStoppedWindowsZebraBuffer = async (_device, generation, jobs, mode) => {
      proofObservations += 1;
      assert.equal(generation, "legacy-v1");
      assert.deepEqual(jobs, []);
      assert.equal(mode, "bounded-operator-cleared");
      const pausedAt = new Date().toISOString();
      await delay(15);
      return {
        pausedAt, readyAt: new Date().toISOString(), windowsJobs: [],
        beforeClear: [true,scenario === "uncleared device" ? 1 : 0,0,0],
        pausedAfterClear: [true,0,0,0], afterResume: [false,0,0,0],
      };
    };
    zebra.observeReadyStoppedWindowsZebra = async () => {
      activationObservations += 1;
      return new Date(scenario === "stale ready readback" ? Date.now() - 45000 : Date.now()).toISOString();
    };
    t.after(() => { [zebra.clearStoppedWindowsZebraBuffer, zebra.observeReadyStoppedWindowsZebra] = prior; });
    const bind = () => {
      const sessionId = randomUUID();
      const frames = [];
      const socket = createWindowsRecoverySocket({ backendUrl: "http://127.0.0.1", sessionId, privateKeyPem: keys.privateKeyPem,
        binding: f.scope.slice(2,6), runtime, send: frame => frames.push(frame), sendHeartbeat: async () => undefined,
        qualification: { scope: f.scope, profile, admittedSourceSha: profile[1][6], policy: "bounded-v1",
          hostEvidence: { directory: f.retained, collectorPublicKeyPem: f.keys.publicKeyPem } } });
      return { socket, frames, sessionId };
    };
    if (scenario === "changed physical binding") {
      runtime.serial = "wrong-serial";
      assert.throws(bind, /DEVICE_BINDING/);
      return;
    }
    async function prepare(connection) {
      const requestId = randomUUID();
      const phase = { requestId, scope: f.scope, generation: f.obligations[2], profileSha256: profileHash };
      connection.socket.requestQuiescence();
      assert.equal(connection.frames[0].statement[0], "mscqr.print.bounded-recovery-capability.v1");
      await connection.socket.handle({ type: "print_legacy_clearance_capability_accepted", profile });
      assert.equal(connection.frames.length, 1);
      await connection.socket.handle({ ...phase, type: "print_legacy_clearance_operator_prepare" });
      assert.equal(connection.frames.at(-1).type, "print_legacy_clearance_operator_prepared");
      assert.equal(fence.readWindowsExecutionState().fenced, true);
      await connection.socket.handle({ ...phase, type: "print_legacy_clearance_operator_verify" });
      assert.equal(connection.frames.at(-1).type, "request_print_legacy_clearance");
      return requestId;
    }
    const initial = bind();
    if (scenario === "delayed helper") {
      const signal = path.join(f.root, "native-helper-hold");
      const done = path.join(f.root, "native-helper-release");
      const quote = value => "'" + value.replace(/'/g, "''") + "'";
      const script = fence.guardWindowsSubmissionScript([
        "  [IO.File]::WriteAllText(" + quote(signal) + ",'held')",
        "  $until=[DateTime]::UtcNow.AddSeconds(20)",
        "  while (!(Test-Path -LiteralPath " + quote(done) + ") -and [DateTime]::UtcNow -lt $until) { Start-Sleep -Milliseconds 50 }",
      ], undefined, undefined).join("\n");
      const helper = spawn(runtime.powershell, ["-NoProfile", "-NonInteractive", "-Command", script], { windowsHide: true });
      const exited = once(helper, "exit");
      try {
        const stopWaiting = Date.now() + 8_000;
        while (!fs.existsSync(signal) && Date.now() < stopWaiting) await delay(40);
        assert.ok(fs.existsSync(signal));
        await assert.rejects(prepare(initial), /Windows (print submission|maintenance)|Another Windows|Command failed/i);
        assert.equal(fence.readWindowsExecutionState().fenced, true);
        assert.equal(proofObservations, 0);
        assert.ok(!initial.frames.some(frame => frame.type === "print_legacy_clearance_operator_prepared"));
      } finally {
        fs.writeFileSync(done, "");
        const [code] = await exited;
        assert.equal(code, 0);
      }
      return;
    }
    const requestId = await prepare(initial);
    assert.throws(() => initial.socket.assertChunkGeneration(v.release[4]), /NOT_ACTIVATED/);
    const challenged = [...v.challenge];
    challenged[1] = randomUUID();
    challenged[2] = initial.sessionId;
    challenged[5] = profileHash;
    challenged[6] = legacyClearanceDigest(f.obligations);
    challenged[8] = new Date(Date.now() - (scenario === "expired challenge" ? 2000 : 0)).toISOString();
    challenged[9] = new Date(Date.now() + (scenario === "expired challenge" ? -1000 : 90000)).toISOString();
    challenged[10] = requestId;
    if (scenario === "missing disposition") fs.unlinkSync(f.host[0]);
    const submit = () => initial.socket.handle({ type: "print_legacy_clearance_challenge", challenge: challenged, obligations: f.obligations });
    const error = { "missing disposition": /ENOENT/, "uncleared device": /ZEBRA_NOT_CLEARED/, "expired challenge": /CHALLENGE_BINDING/ }[scenario];
    if (error) {
      await assert.rejects(submit(), error);
      assert.ok(!initial.frames.some(frame => frame.envelopeBase64url));
      assert.equal(proofObservations, scenario === "uncleared device" ? 1 : 0);
      assert.equal(fence.readWindowsExecutionState().fenced, true);
      return;
    }
    const originals = f.originals.map(file => fs.readFileSync(file));
    await submit();
    const proof = verifyBoundedRecoveryProof(initial.frames.at(-1).envelopeBase64url, { profile, obligations: f.obligations,
      challenge: challenged, operatorRequestId: requestId, currentAgentSessionId: initial.sessionId, now: new Date(),
      publicKeyPem: keys.publicKeyPem });
    const release = [...v.release];
    release[5] = legacyClearanceDigest(challenged);
    release[6] = profileHash;
    release[7] = challenged[6];
    release[8] = proof.envelopeSha256;
    release[9] = new Date().toISOString();
    if (scenario === "stale ready readback") {
      await assert.rejects(initial.socket.handle({ type: "print_legacy_clearance_release", release }), /ACTIVATION_BINDING/);
      assert.throws(() => initial.socket.assertChunkGeneration(release[4]), /NOT_ACTIVATED/);
      return;
    }
    // A lost release is recovered from original durable proof; a lost
    // activation acknowledgement then needs another fresh ready observation.
    await initial.socket.close();
    const retry = bind();
    await prepare(retry);
    await assert.rejects(retry.socket.handle({ type: "print_legacy_clearance_release", release: strict.release }));
    await retry.socket.handle({ type: "print_legacy_clearance_release", release });
    assert.throws(() => retry.socket.assertChunkGeneration(release[4]), /NOT_ACTIVATED/);
    await retry.socket.close();
    const final = bind();
    await prepare(final);
    await final.socket.handle({ type: "print_legacy_clearance_release", release });
    const activation = final.frames.at(-1);
    verifyBoundedRecoveryActivation(activation.statement, activation.signature, { release, currentAgentSessionId: final.sessionId,
      fenceSha256: proof.evidence[7], deviceSha256: legacyClearanceDigest(device), publicKeyPem: keys.publicKeyPem, now: new Date() });
    await final.socket.handle({ type: "print_legacy_clearance_activated", activation: [
      "mscqr.print.bounded-recovery-activated.v1", legacyClearanceDigest(release), final.sessionId, release[4],
    ] });
    final.socket.assertChunkGeneration(release[4]);
    assert.ok(fence.guardWindowsSubmissionScript(["Write-Output 'AUTHORIZED'"], undefined, release[4]).some(line => line.includes("AUTHORIZED")));
    assert.equal(proofObservations, 1);
    assert.equal(activationObservations, 2);
    assert.deepEqual(f.originals.map(file => fs.readFileSync(file)), originals);
  });
}
