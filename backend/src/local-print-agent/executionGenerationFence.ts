import { createHash, randomUUID } from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import { withWindowsSubmissionMutex } from "./windowsMaintenanceDrain";
import { boundedRecoveryActivated, boundedRecoveryChallenge, boundedRecoveryRelease } from "../services/boundedPrintRecoveryWire";
import { legacyClearanceDigest, legacyClearanceGeneration, legacyClearanceScope } from "../services/legacyPrintClearanceWire";
import { matchGenerationRelease, quiescenceStatement } from "../services/printRecoveryWire";
import { createClearanceCheckpoints, createLegacyClearanceCheckpoints } from "./legacyClearanceCheckpoints";

const stateDirectory = () => path.dirname(path.resolve(process.env.PRINT_AGENT_STATE_FILE ||
  path.join(os.homedir(), ".mscqr", "local-print-agent-state.json")));
const stopFile = () => path.join(stateDirectory(), "windows-execution-stop.json");

type Proof = ReturnType<typeof quiescenceStatement.parse>;
type Release = ReturnType<typeof matchGenerationRelease>;
type Stop = { version: 1; generation: string; legacyBinding?: string; executionPolicy?: "bounded-v1"; proof?: Proof; proofSession?: string; release?: Release;
  stoppedJobId?: string; challengeId?: string; challengeExpiry?: string; usedChallenges?: string[] };
const readStop = (): Stop => {
  const current = JSON.parse(fs.readFileSync(stopFile(), "utf8"));
  if (current?.version !== 1 || typeof current.generation !== "string" || !current.generation) throw new Error("Invalid execution stop.");
  return current;
};
export const readWindowsExecutionState = () => {
  try {
    const stop = readStop();
    return { fenced: !stop.release, stoppedJobId: stop.stoppedJobId, generation: stop.release?.[8],
      registrationId: stop.release?.[1], printerId: stop.release?.[4] };
  } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      if (fs.existsSync(path.join(stateDirectory(), "windows-legacy-clearance-v1")) || fs.existsSync(boundedDirectory())) throw new Error("LEGACY_STOP_MISSING");
      return null;
    }
    throw error;
  }
};

const replaceStop = (value: Stop, mustBeAbsent = false) => {
  const file = stopFile();
  const staged = `${file}.${randomUUID()}.part`;
  const fd = fs.openSync(staged, "wx", 0o600);
  try {
    try { fs.writeFileSync(fd, JSON.stringify(value)); fs.fsyncSync(fd); }
    finally { fs.closeSync(fd); }
    if (mustBeAbsent) fs.linkSync(staged, file);
    else fs.renameSync(staged, file);
    if (process.platform !== "win32") {
      const directory = fs.openSync(path.dirname(file), "r");
      try { fs.fsyncSync(directory); } finally { fs.closeSync(directory); }
    }
  } finally { if (fs.existsSync(staged)) fs.unlinkSync(staged); }
};


// The pre-operator barrier has the same scope and generation binding as the
// later challenge. It contains no challenge lifetime or device evidence.
const boundedDirectory = () => path.join(stateDirectory(), "windows-legacy-clearance-v1", "bounded-v1");
const boundedBinding = (scope: ReturnType<typeof legacyClearanceScope.parse>, generation: string) =>
  legacyClearanceDigest(["mscqr.print.bounded-recovery-local-barrier.v1", scope, generation]);

export const protectWindowsLegacyRecovery = (rawScope: unknown, rawGeneration: unknown, bounded = false) => {
  const scope = legacyClearanceScope.parse(rawScope);
  const generation = legacyClearanceGeneration.parse(rawGeneration);
  const binding = bounded ? boundedBinding(scope, generation) : legacyClearanceDigest([scope, generation]);
  const persist = (mustBeAbsent: boolean) => {
    replaceStop({ version: 1, generation: "legacy-v1", legacyBinding: binding, ...(bounded ? { executionPolicy: "bounded-v1" } : {}) }, mustBeAbsent);
    const reopened = readStop();
    if (reopened.generation !== "legacy-v1" || reopened.legacyBinding !== binding || reopened.release || (reopened.executionPolicy === "bounded-v1") !== bounded) {
      throw new Error("BARRIER_REOPEN_FAILED");
    }
  };
  let stop: Stop;
  try { stop = readStop(); }
  catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT" ||
        fs.existsSync(path.join(stateDirectory(), "windows-legacy-clearance-v1")) || fs.existsSync(boundedDirectory())) throw error;
    persist(true);
    return;
  }
  if (stop.generation === "legacy-v1") {
    if (stop.release || stop.legacyBinding !== binding || (stop.executionPolicy === "bounded-v1") !== bounded) throw new Error("LEGACY_STOP_BINDING");
    return;
  }
  if (stop.release || stop.stoppedJobId !== scope[7] ||
      (stop.generation !== "pending" && stop.generation !== generation)) {
    throw new Error("LEGACY_STOP_BINDING");
  }
  persist(false);
};

export const windowsLegacyClearanceCheckpoints = () => createLegacyClearanceCheckpoints(
  path.join(stateDirectory(), "windows-legacy-clearance-v1"),
  () => {
    const stop = readStop();
    if (stop.generation !== "legacy-v1" || stop.release || !stop.legacyBinding || stop.executionPolicy) throw new Error("LEGACY_STOP_MISSING");
    return stop.legacyBinding;
  },
  challenge => {
    protectWindowsLegacyRecovery(challenge[3], challenge[4]);
    if (fs.existsSync(path.join(stateDirectory(), "windows-legacy-clearance-v1", "barrier.json"))) {
      throw new Error("LEGACY_BARRIER_REQUIRES_RECONCILIATION");
    }
  },
);
export const windowsBoundedClearanceCheckpoints = (challengeDigest: string) => {
  if (!/^[0-9a-f]{64}$/.test(challengeDigest)) throw new Error("BOUNDED_CHECKPOINT_ID");
  return createClearanceCheckpoints({
    challenge: boundedRecoveryChallenge, release: boundedRecoveryRelease, activated: boundedRecoveryActivated,
    binding: challenge => boundedBinding(challenge[3], challenge[4]),
  }, path.join(boundedDirectory(), challengeDigest), () => {
    const stop = readStop();
    if (stop.generation !== "legacy-v1" || stop.executionPolicy !== "bounded-v1" || stop.release || !stop.legacyBinding) {
      throw new Error("BOUNDED_STOP_MISSING");
    }
    return stop.legacyBinding;
  }, challenge => {
    if (legacyClearanceDigest(challenge) !== challengeDigest) throw new Error("BOUNDED_CHECKPOINT_ID");
    protectWindowsLegacyRecovery(challenge[3], challenge[4], true);
  });
};

const activatedBoundedCheckpoint = (generation: string) => {
  if (!fs.lstatSync(boundedDirectory()).isDirectory()) throw new Error("BOUNDED_CHECKPOINT_DIRECTORY");
  const matches = fs.readdirSync(boundedDirectory()).flatMap(name => {
    if (!/^[0-9a-f]{64}$/.test(name)) throw new Error("BOUNDED_CHECKPOINT_ID");
    const checkpoint = windowsBoundedClearanceCheckpoints(name).verify();
    if (legacyClearanceDigest(checkpoint.barrier.value[0]) !== name) throw new Error("BOUNDED_CHECKPOINT_ID");
    return checkpoint.activated && checkpoint.release?.value[1][4] === generation ? [checkpoint] : [];
  });
  if (matches.length !== 1) throw new Error("BOUNDED_GENERATION_NOT_ACTIVATED");
  return matches[0];
};

// Only an authenticated, current server session may initiate Stop or record a release.
export const persistWindowsExecutionStop = (generation: string) => {
  if (!generation || generation.length > 256) throw new Error("Invalid stopped execution generation.");
  const file = stopFile();
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  let handle: number;
  try { handle = fs.openSync(file, "wx", 0o600); }
  catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    const existing = readStop();
    if (existing.generation === generation && !existing.release) return;
    if (existing.release?.[8] !== generation) throw new Error("Another execution generation is already stopped or released.");
    replaceStop({ version: 1, generation });
    return;
  }
  try {
    fs.writeFileSync(handle, JSON.stringify({ version: 1, generation }));
    fs.fsyncSync(handle);
  } finally { fs.closeSync(handle); }
};

export const persistAuthenticatedWindowsStopNotice = (printJobId: string) => {
  const current = readWindowsExecutionState();
  if (current?.stoppedJobId === printJobId) return current.fenced;
  if (current?.fenced) throw new Error("Another print job already owns the execution fence.");
  fs.mkdirSync(stateDirectory(), { recursive: true, mode: 0o700 });
  replaceStop({ version: 1, generation: current?.generation || "pending", stoppedJobId: printJobId });
  return true;
};

export const bindWindowsStoppedGeneration = (printJobId: string, generation: string) => {
  const stop = readStop();
  if (stop.generation === "legacy-v1") throw new Error("LEGACY_BARRIER_REQUIRES_RECONCILIATION");
  if (stop.stoppedJobId !== printJobId || stop.release || !/^(0|[1-9][0-9]{0,17})$/.test(generation) ||
      (stop.generation !== "pending" && stop.generation !== generation)) throw new Error("The challenge does not match the stopped job.");
  if (stop.generation === "pending") replaceStop({ ...stop, generation });
};

export const reserveWindowsQuiescenceChallenge = (generation: string, challengeId: string, expiresAt: string,
  currentSession: string, now = new Date()) => {
  const stop = readStop();
  if (!currentSession || stop.release || generation !== stop.generation || !(now.getTime() < Date.parse(expiresAt)) ||
      stop.usedChallenges?.includes(challengeId) || (stop.challengeExpiry && now.getTime() < Date.parse(stop.challengeExpiry))) {
    throw new Error("The quiescence challenge cannot be used.");
  }
  const usedChallenges = [...(stop.usedChallenges || []), challengeId];
  if (usedChallenges.length > 1024) throw new Error("Quiescence challenge history requires reconciliation.");
  replaceStop({ version: 1, generation, stoppedJobId: stop.stoppedJobId, proofSession: currentSession, challengeId, challengeExpiry: expiresAt, usedChallenges });
};

export const persistWindowsQuiescenceProof = (statement: Proof, currentSession: string, now = new Date()) => {
  const stop = readStop();
  const proof = quiescenceStatement.parse(statement);
  if (stop.release || stop.proof || proof[5] !== stop.generation || proof[6] !== stop.challengeId ||
      proof[8] !== stop.challengeExpiry || currentSession !== stop.proofSession ||
      Date.parse(proof[9]) > now.getTime() || !(now.getTime() < Date.parse(proof[8]))) {
    throw new Error("The quiescence proof does not match the reserved challenge.");
  }
  replaceStop({ ...stop, proof });
};

export const persistAuthenticatedWindowsRelease = (candidate: unknown, currentSession: string, recoveredJobId?: string) => {
  const stop = readStop();
  if (!currentSession || !stop.proof || (stop.proofSession !== currentSession &&
      (!recoveredJobId || stop.stoppedJobId !== recoveredJobId))) {
    throw new Error("The release must match the authenticated session holding the persisted proof.");
  }
  const release = matchGenerationRelease(candidate, quiescenceStatement.parse(stop.proof), stop.generation);
  if (!stop.release) replaceStop({ ...stop, release });
  return release[8];
};

// Gate in the process which invokes the Windows submission API. A spawned
// PowerShell may outlive the connector, so a Node-only counter cannot prove
// that submission has drained. Queue/device reconciliation must take the
// same mutex while the stop marker prevents any waiting child from submitting.
export const guardWindowsSubmissionScript = (body: string[], stoppedGeneration?: string, submissionGeneration?: string) => {
  const file = stopFile();
  const mutexId = createHash("sha256").update(file.toLowerCase()).digest("hex");
  const legacyDirectory = path.join(stateDirectory(), "windows-legacy-clearance-v1");
  const legacyMarker = submissionGeneration !== undefined && fs.existsSync(file) && readStop().generation === "legacy-v1";
  const legacyGuard = (() => {
    if (!legacyMarker) return null;
    const bounded = readStop().executionPolicy === "bounded-v1";
    const { barrier, started, proof, release, activated } = bounded
      ? activatedBoundedCheckpoint(submissionGeneration!) : windowsLegacyClearanceCheckpoints().verify();
    if (!started || !proof || !release || !activated || release.value[1][4] !== submissionGeneration) {
      throw new Error("LEGACY_GENERATION_NOT_ACTIVATED");
    }
    const bytes = fs.readFileSync(file);
    const marker = JSON.parse(bytes.toString("utf8"));
    if (marker.version !== 1 || marker.generation !== "legacy-v1" || marker.release ||
        marker.legacyBinding !== barrier.value[1]) throw new Error("LEGACY_STOP_MISSING");
    const markerDigest = createHash("sha256").update(bytes).digest("hex");
    // Verify the exact checkpoint chain again under the submission locks.
    return [
      "  $legacyHash = [Security.Cryptography.SHA256]::Create()",
      "  try {",
      ...[{ filename: file, digest: markerDigest }, barrier, started, proof, release, activated].flatMap(record => [
        `    $legacyBytes = [IO.File]::ReadAllBytes('${record.filename.replace(/'/g, "''")}')`,
        `    if ([BitConverter]::ToString($legacyHash.ComputeHash($legacyBytes)).Replace('-', '') -ine '${record.digest}') { throw 'Legacy execution checkpoint changed.' }`,
      ]),
      "  } finally { $legacyHash.Dispose() }",
    ];
  })();
  const guard = stoppedGeneration !== undefined ? [
    "  $stop = Get-Content -LiteralPath $stopFile -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop",
    `  if ($stop.version -ne 1 -or $stop.release -or $stop.generation -cne '${stoppedGeneration.replace(/'/g, "''")}') { throw 'The exact execution generation is not stopped.' }`,
  ] : legacyGuard || (submissionGeneration !== undefined ? [
    "  $stop = Get-Content -LiteralPath $stopFile -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop",
    `  if ($stop.version -ne 1 -or !$stop.release -or $stop.release[8] -cne '${submissionGeneration.replace(/'/g, "''")}') { throw 'The Windows print execution generation is stopped or superseded.' }`,
  ] : [
    "  try {",
    "    [void][IO.File]::GetAttributes($stopFile)",
    "    throw 'The Windows print execution generation is stopped.'",
    "  } catch [IO.FileNotFoundException] { } catch [IO.DirectoryNotFoundException] { }",
    `  if (Test-Path -LiteralPath '${legacyDirectory.replace(/'/g, "''")}') { throw 'Legacy execution checkpoint requires reconciliation.' }`,
  ]);
  // Hold the bridge mutex before the generation mutex for every device operation.
  return withWindowsSubmissionMutex([
    `$submissionMutex = [Threading.Mutex]::new($false, 'Global\\MSCQR-Submission-${mutexId}')`,
    "$ownsSubmissionMutex = $false",
    "try {",
    "  try { $ownsSubmissionMutex = $submissionMutex.WaitOne(0) }",
    "  catch [Threading.AbandonedMutexException] { $ownsSubmissionMutex = $true; throw }",
    "  if (-not $ownsSubmissionMutex) { throw 'Another Windows print submission is in progress.' }",
    `  $stopFile = '${file.replace(/'/g, "''")}'`,
    ...guard,
    ...body,
    "} finally {",
    "  if ($ownsSubmissionMutex) { $submissionMutex.ReleaseMutex() }",
    "  $submissionMutex.Dispose()",
    "}",
  ]);
};
