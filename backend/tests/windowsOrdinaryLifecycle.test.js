const assert = require("node:assert/strict");
const { execFile, execFileSync } = require("node:child_process");
const { createHash, generateKeyPairSync, randomUUID } = require("node:crypto");
const { once } = require("node:events");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { setTimeout: delay } = require("node:timers/promises");
const { promisify } = require("node:util");
const { WebSocketServer } = require("ws");

const mockQueue = "Ordinary lifecycle synthetic queue";
const agent = "../dist/local-print-agent/";
const digest = value => createHash("sha256").update(value).digest("hex");

async function waitFor(fn, timeout = 12_000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const value = await fn();
    if (value) return value;
    await delay(40);
  }
  throw new Error("The expected synthetic lifecycle event did not arrive.");
}

if (process.argv[2] === "fixture") {
  process.argv.splice(2, 1);
  // Only the real spooler's interfaces are substituted. The actual worker,
  // journal, localhost authorization, process and WebSocket stay in use.
  const hardwareForbidden = () => { throw new Error("Native operations are disabled in this fixture."); };
  const childProcess = require("node:child_process");
  childProcess.execFile = hardwareForbidden;
  childProcess.spawn = hardwareForbidden;
  const cups = require(agent + "cups");
  const fixtureRoot = path.dirname(process.env.PRINT_AGENT_STATE_FILE);
  cups.listLocalPrinters = async () => {
    const hold = path.join(fixtureRoot, "hold-heartbeat-discovery");
    if (fs.existsSync(hold)) {
      fs.writeFileSync(path.join(fixtureRoot, "heartbeat-discovery-started"), "");
      await waitFor(() => !fs.existsSync(hold));
    }
    return {
      printers: [{ printerId: mockQueue, printerName: mockQueue, online: true, queueStatus: "Normal", model: "Synthetic ZPL",
        languages: ["ZPL"], connection: "usb", protocols: ["USB"], mediaSizes: [], dpi: 300 }],
      discoveryState: "AVAILABLE",
    };
  };
  if (!process.argv.some(arg => arg.startsWith("--lifecycle-"))) {
    const root = path.dirname(process.env.PRINT_AGENT_STATE_FILE);
    require(agent + "render").printLabel = async () => {
      fs.appendFileSync(path.join(root, "mock-submissions"), "1\n");
      return { printPath: "USB_RAW", labelLanguage: "ZPL", jobRef: "synthetic-spool-job" };
    };
    cups.waitForLocalPrintJobCompletion = async () => {
      await waitFor(() => fs.existsSync(path.join(root, "finish-synthetic-operation")), 55_000);
      return { confirmed: false, confirmationUnavailable: true };
    };
  }
  require(agent + "index");
} else if (process.platform === "win32") {
  const { test } = require("node:test");
  test("Windows launcher lifecycle drains synthetic work and restarts with its original signed identity", async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "mscqr-lifecycle-"));
    const journal = path.join(root, "journal");
    const receiptDir = journal + ".completion-receipts-v1";
    const outbox = path.join(receiptDir, "retained-synthetic.receipt");
    const identity = path.join(root, "state.json");
    const executionStop = path.join(root, "windows-execution-stop.json");
    const maintenance = path.join(root, "maintenance-fence.json");
    const release = path.join(root, "finish-synthetic-operation");
    const log = path.join(root, "agent.log");
    const cmd = path.join(root, "start-local-print-agent.cmd");
    const launcher = path.join(root, "MSCQR Connector.vbs");
    const installer = path.resolve(__dirname, "../local-print-agent/install/windows/install-startup-task.ps1");
    const run = promisify(execFile);
    const keys = generateKeyPairSync("ed25519");
    const publicKeyPem = keys.publicKey.export({ type: "spki", format: "pem" }).toString();
    const privateKeyPem = keys.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
    const agentId = randomUUID();
    const deviceFingerprint = randomUUID();
    const registrationId = randomUUID();
    const { buildPrinterAgentSessionPayload, verifyPrinterAgentPayloadSignature, signPrinterAgentPayload } =
      require("../dist/services/printerAgentSigningService");
    const { LOCAL_PRINT_AGENT_SOURCE_VERSION: version } = require("../dist/local-print-agent/version");
    const sessions = [];
    const backend = http.createServer();
    const wss = new WebSocketServer({ server: backend });
    const backendErrors = [];
    wss.on("connection", ws => {
      ws.on("error", error => backendErrors.push(error));
      const session = { ws, id: randomUUID(), frames: [], closed: false };
      ws.on("close", () => { session.closed = true; });
      ws.on("message", raw => {
        try {
          const frame = JSON.parse(String(raw));
          if (frame.type === "hello" || frame.type === "heartbeat") {
            const hello = frame.type === "hello";
            if (hello) {
              assert.equal(frame.agentId, agentId);
              assert.equal(frame.deviceFingerprint, deviceFingerprint);
              assert.equal(frame.selectedPrinterId, mockQueue);
            } else assert.equal(frame.sessionId, session.id);
            assert.equal(verifyPrinterAgentPayloadSignature({
              publicKeyPem,
              payload: buildPrinterAgentSessionPayload({
                messageType: frame.type, printerHealth: frame.printerHealth,
                registrationId: hello ? null : registrationId, agentId, deviceFingerprint,
                selectedPrinterId: mockQueue, connectorVersion: version,
                dispatchEvidenceVersion: hello ? 1 : null, workAdmission: frame.workAdmission, nonce: frame.nonce, issuedAt: frame.issuedAt,
                sessionId: hello ? null : session.id, messageSeq: hello ? null : frame.messageSeq,
              }),
              signature: frame.signature,
            }), true);
            if (hello) {
              sessions.push(session);
              ws.send(JSON.stringify({ type: "session_ready", sessionId: session.id, registrationId, heartbeatAdmission: 1 }));
            }
          }
          session.frames.push(frame);
          if (frame.messageSeq && frame.type !== "test_completion_unavailable") {
            ws.send(JSON.stringify({ type: "message_ack", messageSeq: frame.messageSeq }));
          }
        } catch (error) { backendErrors.push(error); ws.close(); }
      });
    });
    backend.listen(0, "127.0.0.1");
    await once(backend, "listening");
    const portProbe = http.createServer().listen(0, "127.0.0.1");
    await once(portProbe, "listening");
    const port = portProbe.address().port;
    await new Promise(resolve => portProbe.close(resolve));
    const local = "http://127.0.0.1:" + port;
    const env = Object.fromEntries(Object.entries(process.env).filter(([key]) =>
      /^(SystemRoot|WINDIR|ComSpec|Path|PATHEXT|TEMP|TMP|ProgramFiles|ProgramData|OS|NUMBER_OF_PROCESSORS)$/i.test(key)));
    Object.assign(env, {
      LOCALAPPDATA: root, APPDATA: root, USERPROFILE: root,
      PRINT_AGENT_HOST: "127.0.0.1", PRINT_AGENT_PORT: String(port), PRINT_AGENT_SESSION_HEARTBEAT_MS: "10000",
      PRINT_AGENT_VERSION: "2026.12.6.1", PRINT_AGENT_BUILD_VERSION: "2026.12.6.1", TEST_VERSION: version, PRINT_AGENT_LOCK_DIR: path.join(root, "lock"),
      PRINT_AGENT_STATE_FILE: identity, PRINT_AGENT_DISPATCH_JOURNAL_DIR: journal,
      TEST_INSTALLER: installer, TEST_ROOT: root, TEST_NODE: process.execPath, TEST_SCRIPT: __filename,
    });
    const invoke = async action => {
      const { stdout } = await run("cmd.exe", ["/d", "/s", "/c", '""' + cmd + '" ' + action + '"'],
        { env, windowsHide: true, windowsVerbatimArguments: true, timeout: 55_000 });
      return JSON.parse(stdout.trim());
    };
    try {
      fs.mkdirSync(receiptDir);
      fs.writeFileSync(outbox, "synthetic outbox bytes retained");
      fs.writeFileSync(identity, JSON.stringify({ agentId, deviceFingerprint, publicKeyPem, privateKeyPem,
        selectedPrinterId: mockQueue, backendUrl: "http://127.0.0.1:" + backend.address().port, calibrationProfiles: {} }));

      // Extract and execute only the two packaging functions in a temporary
      // root. This exercises the real wrapper and startup VBS without setup.
      execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", [
        "$ErrorActionPreference='Stop'",
        "$ast=[System.Management.Automation.Language.Parser]::ParseFile($env:TEST_INSTALLER,[ref]$null,[ref]$null)",
        "$EnvFile=Join-Path $env:TEST_ROOT 'agent.env'",
        "$LogDir=$env:TEST_ROOT",
        "$Wrapper=Join-Path $env:TEST_ROOT 'start-local-print-agent.cmd'",
        "$StartupLauncher=Join-Path $env:TEST_ROOT 'MSCQR Connector.vbs'",
        "$WebAppOrigin='http://127.0.0.1:61999'",
        "function Write-UpgradeLog {}",
        "foreach($name in @('Get-WrapperBody','Register-StartupLauncher')) { $node=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true); . ([scriptblock]::Create($node.Extent.Text)) }",
        "$cmd='\"{0}\" \"{1}\" fixture' -f $env:TEST_NODE,$env:TEST_SCRIPT",
        "Get-WrapperBody $cmd $env:TEST_ROOT $env:TEST_VERSION -PinVersion | Set-Content -LiteralPath $Wrapper -Encoding ASCII",
        "Register-StartupLauncher",
      ].join("; ")], { env, windowsHide: true });
      assert.equal((await invoke("status")).phase, "stopped");
      const starts = await Promise.all([invoke("start"), invoke("start")]);
      assert.deepEqual(starts.map(result => result.phase), ["running", "running"]);
      await waitFor(() => sessions[0]?.frames.some(frame => frame.type === "heartbeat"));
      assert.deepEqual(await invoke("status"), { phase: "running", version, connected: true });
      const runtime = await fetch(local + "/lifecycle/status").then(res => res.json());
      const stop = (body, headers = {}) => fetch(local + "/lifecycle/stop", {
        method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body),
      });
      assert.equal((await stop({})).status, 403);
      assert.equal((await stop({ challenge: runtime.challenge, signature: "A".repeat(86) })).status, 403);
      const valid = { challenge: runtime.challenge, signature: signPrinterAgentPayload(privateKeyPem,
        JSON.stringify(["mscqr.connector.ordinary-stop.v1", runtime.pid, runtime.challenge])) };
      assert.equal((await stop(valid, { Origin: "http://127.0.0.1:61999" })).status, 403);
      assert.equal((await invoke("stop")).phase, "stopped");
      await waitFor(() => sessions[0].closed);
      assert.equal(sessions.length, 1, "Concurrent START cannot create two workers");
      assert.equal(fs.existsSync(maintenance), false);
      assert.equal((await invoke("stop")).phase, "stopped");

      await invoke("start");
      await waitFor(() => sessions[1]?.frames.some(frame => frame.type === "heartbeat"));
      assert.equal((await stop(valid)).status, 403, "Prior process proof cannot be replayed");
      const payloadContent = require("../dist/printing/printPayloadSafety").buildKnownGoodDiagnosticZplPayload();
      const job = { type: "test_label", testJobId: randomUUID(), payloadContent, payloadHash: digest(payloadContent),
        expiresAt: new Date(Date.now() + 120_000).toISOString(), payloadType: "ZPL", commandLanguage: "ZPL",
        printer: { name: mockQueue, languages: ["ZPL"], dpi: 300 } };
      sessions[1].ws.send(JSON.stringify(job));
      await waitFor(() => sessions[1].frames.some(frame => frame.type === "test_ack"));
      const reservation = path.join(journal, fs.readdirSync(journal)[0]);
      assert.equal(JSON.parse(fs.readFileSync(reservation)).state, "ATTEMPT_RESERVED");
      const files = [identity, reservation, outbox];
      const expected = files.map(file => digest(fs.readFileSync(file)));
      const heldDiscovery = path.join(root, "hold-heartbeat-discovery");
      fs.writeFileSync(heldDiscovery, "");
      await waitFor(() => fs.existsSync(path.join(root, "heartbeat-discovery-started")));
      const stopStarted = performance.now();
      const pendingStop = invoke("stop");
      pendingStop.catch(() => undefined);
      await waitFor(async () => (await fetch(local + "/lifecycle/status").then(res => res.json())).phase === "stopping");
      assert.equal(sessions[1].closed, false);
      fs.unlinkSync(heldDiscovery);
      await waitFor(() => sessions[1].frames.some(frame => frame.type === "heartbeat" && frame.workAdmission === "draining"));
      assert.equal((await fetch(local + "/wake", { method: "POST" })).status, 409);
      sessions[1].ws.send(JSON.stringify({ ...job, testJobId: randomUUID() }));
      // Cross the 35-second backend freshness budget while the accepted work
      // is still active. The real Windows worker must keep signing heartbeats.
      await delay(Math.max(0, 36_000 - (performance.now() - stopStarted)));
      const draining = sessions[1].frames.filter(frame => frame.type === "heartbeat" && frame.workAdmission === "draining");
      assert.ok(draining.length >= 3);
      assert.ok(Date.now() - Date.parse(draining.at(-1).issuedAt) < 15_000);
      assert.equal(sessions[1].closed, false);
      assert.equal(fs.readFileSync(path.join(root, "mock-submissions"), "utf8"), "1\n");
      fs.writeFileSync(release, "");
      const terminal = await waitFor(() => sessions[1].frames.find(frame => frame.type === "test_completion_unavailable"));
      assert.equal(sessions[1].closed, false, "Stop must wait for server acceptance of outstanding progress");
      sessions[1].ws.send(JSON.stringify({ type: "message_ack", messageSeq: terminal.messageSeq }));
      assert.equal((await pendingStop).phase, "stopped");
      await waitFor(() => sessions[1].closed);
      assert.ok(sessions[1].frames.some(frame => frame.type === "test_completion_unavailable"));
      assert.deepEqual(files.map(file => digest(fs.readFileSync(file))), expected);

      assert.equal((await invoke("restart")).phase, "running");
      await waitFor(() => sessions[2]?.frames.some(frame => frame.type === "heartbeat"));
      sessions[2].ws.send(JSON.stringify(job));
      await waitFor(() => fs.readFileSync(log, "utf8").includes("Diagnostic attempt requires reconciliation; replay refused."));
      assert.equal(fs.readFileSync(path.join(root, "mock-submissions"), "utf8"), "1\n");

      fs.unlinkSync(release);
      const interrupted = { ...job, testJobId: randomUUID() };
      sessions[2].ws.send(JSON.stringify(interrupted));
      await waitFor(() => sessions[2].frames.some(frame => frame.type === "test_ack" && frame.testJobId === interrupted.testJobId));
      const journalBeforeDisconnect = fs.readdirSync(journal).sort().map(name => {
        const file = path.join(journal, name);
        return [file, digest(fs.readFileSync(file))];
      });
      const disconnectedStop = invoke("stop");
      disconnectedStop.catch(() => undefined);
      await waitFor(async () => (await fetch(local + "/lifecycle/status").then(res => res.json())).phase === "stopping");
      sessions[2].ws.terminate();
      fs.writeFileSync(release, "");
      assert.equal((await disconnectedStop).phase, "stopped");
      assert.equal(sessions.length, 3, "shutdown must not reconnect after the drain connection drops");
      assert.deepEqual(journalBeforeDisconnect.map(([file]) => [file, digest(fs.readFileSync(file))]), journalBeforeDisconnect);
      await invoke("start");
      await waitFor(() => sessions[3]?.frames.some(frame => frame.type === "heartbeat"));
      sessions[3].ws.send(JSON.stringify(interrupted));
      await waitFor(() => fs.readFileSync(log, "utf8").split("Diagnostic attempt requires reconciliation; replay refused.").length >= 3);
      assert.equal(fs.readFileSync(path.join(root, "mock-submissions"), "utf8"), "1\n1\n",
        "a disconnected drain must not resubmit either accepted job");

      fs.writeFileSync(executionStop, JSON.stringify({ version: 1, generation: "7", stoppedJobId: randomUUID() }));
      fs.writeFileSync(maintenance, JSON.stringify({ version: 1, state: "FENCED" }));
      const all = [...files, executionStop, maintenance];
      const retained = all.map(file => digest(fs.readFileSync(file)));
      assert.equal((await invoke("restart")).phase, "running");
      await waitFor(() => sessions[4]?.frames.some(frame => frame.type === "heartbeat"));
      assert.equal(await fetch(local + "/maintenance/checkpoint").then(res => res.json()).then(data => data.fenced), true);
      assert.equal((await invoke("stop")).phase, "stopped");
      assert.deepEqual(all.map(file => digest(fs.readFileSync(file))), retained);
      assert.deepEqual(backendErrors, []);
      console.log("PASS: signed start/restart and heartbeats, idle stop, synthetic active drain, unresolved reservation, retained outbox and fences, no duplicate mock submission after disconnect, unauthorized/replayed/browser stop denial.");
    } catch (error) {
      if (backendErrors.length) throw new AggregateError([error, ...backendErrors], "Synthetic backend assertions failed.");
      if (fs.existsSync(log)) error.message += "\nSynthetic connector log:\n" + fs.readFileSync(log, "utf8").slice(-3000);
      throw error;
    } finally {
      fs.rmSync(path.join(root, "hold-heartbeat-discovery"), { force: true });
      fs.writeFileSync(release, "");
      try { if (fs.existsSync(cmd)) await invoke("stop"); }
      finally {
        for (const peer of wss.clients) peer.close();
        await new Promise(resolve => wss.close(resolve));
        await new Promise(resolve => backend.close(resolve));
      }
    }
  });
}
