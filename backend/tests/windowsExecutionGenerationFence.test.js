const assert = require('node:assert/strict');
const { once } = require('node:events');
const { spawn, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const fencePath = require.resolve('../dist/local-print-agent/executionGenerationFence');
const { guardWindowsSubmissionScript } = require(fencePath);
const runScriptOptions = ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File'];

test('a stopped generation blocks a competing Windows child and remains blocked after restart', {
  skip: process.platform !== 'win32',
}, async () => {
  const fixture = fs.mkdtempSync(path.join(os.tmpdir(), "mscqr-fence-'"));
  const priorStateFile = process.env.PRINT_AGENT_STATE_FILE;
  const stateFile = path.join(fixture, 'state.json');
  process.env.PRINT_AGENT_STATE_FILE = stateFile;
  const script = path.join(fixture, 'submission.ps1');
  const heldScript = path.join(fixture, 'in-flight.ps1');
  let inFlight;
  try {
    fs.writeFileSync(script, guardWindowsSubmissionScript(["Write-Output 'SUBMITTED'"]).join(os.EOL));
    fs.writeFileSync(heldScript, guardWindowsSubmissionScript([
      "Write-Output 'ENTERED'", 'Start-Sleep -Seconds 10',
    ]).join(os.EOL));
    const submit = () => spawnSync('powershell.exe', [...runScriptOptions, script], { encoding: 'utf8', timeout: 15_000 });
    assert.match(submit().stdout, /SUBMITTED/);
    inFlight = spawn('powershell.exe', [...runScriptOptions, heldScript], { stdio: ['ignore', 'pipe', 'pipe'] });
    const closed = once(inFlight, 'close');
    const entered = once(inFlight.stdout, 'data').then(([bytes]) => bytes.toString());
    assert.match(await Promise.race([entered, closed.then(() => '')]), /ENTERED/);
    const stop = spawnSync(process.execPath, ['-e', `require(${JSON.stringify(fencePath)}).persistWindowsExecutionStop('old-generation')`],
      { encoding: 'utf8', env: process.env });
    assert.equal(stop.status, 0, stop.stderr);
    const competing = submit();
    assert.notEqual(competing.status, 0);
    assert.doesNotMatch(competing.stdout, /SUBMITTED/);
    assert.match(competing.stderr, /Another Windows print submission is in progress|A Windows submission is still active/);
    inFlight.kill();
    await closed;
    const afterTermination = submit();
    assert.notEqual(afterTermination.status, 0);
    assert.doesNotMatch(afterTermination.stdout, /SUBMITTED/);
    const restarted = /AbandonedMutexException|abandoned/i.test(afterTermination.stderr) ? submit() : afterTermination;
    assert.notEqual(restarted.status, 0);
    assert.doesNotMatch(restarted.stdout, /SUBMITTED/);
    assert.match(restarted.stderr, /execution generation is stopped/);
    const reconcile = (generation) => {
      fs.writeFileSync(script, guardWindowsSubmissionScript(["Write-Output 'RECONCILING'"], generation).join(os.EOL));
      return submit();
    };
    assert.match(reconcile('old-generation').stdout, /RECONCILING/);
    assert.match(reconcile('stale-generation').stderr, /exact execution generation is not stopped/);
    fs.writeFileSync(script, guardWindowsSubmissionScript(["Write-Output 'SUBMITTED'"]).join(os.EOL));
    fs.writeFileSync(path.join(fixture, 'windows-execution-stop.json'), '{torn');
    assert.match(submit().stderr, /execution generation is stopped/);
  } finally {
    inFlight?.kill();
    if (priorStateFile === undefined) delete process.env.PRINT_AGENT_STATE_FILE;
    else process.env.PRINT_AGENT_STATE_FILE = priorStateFile;
    fs.rmSync(fixture, { recursive: true, force: true });
  }
});
