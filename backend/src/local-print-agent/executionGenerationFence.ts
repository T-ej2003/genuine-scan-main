import { createHash, randomUUID } from "crypto";
import fs from "fs";
import os from "os";
import path from "path";
import { matchGenerationRelease, quiescenceStatement } from "../services/printRecoveryWire";

const stateDirectory = () => path.dirname(path.resolve(process.env.PRINT_AGENT_STATE_FILE ||
  path.join(os.homedir(), ".mscqr", "local-print-agent-state.json")));
const stopFile = () => path.join(stateDirectory(), "windows-execution-stop.json");

type Proof = ReturnType<typeof quiescenceStatement.parse>;
type Release = ReturnType<typeof matchGenerationRelease>;
type Stop = { version: 1; generation: string; proof?: Proof; proofSession?: string; release?: Release;
  challengeId?: string; challengeExpiry?: string; usedChallenges?: string[] };
const readStop = (): Stop => {
  const current = JSON.parse(fs.readFileSync(stopFile(), "utf8"));
  if (current?.version !== 1 || typeof current.generation !== "string" || !current.generation) throw new Error("Invalid execution stop.");
  return current;
};

const replaceStop = (value: Stop) => {
  const file = stopFile();
  const staged = `${file}.${randomUUID()}.part`;
  const fd = fs.openSync(staged, "wx", 0o600);
  try {
    try { fs.writeFileSync(fd, JSON.stringify(value)); fs.fsyncSync(fd); }
    finally { fs.closeSync(fd); }
    fs.renameSync(staged, file);
    if (process.platform !== "win32") {
      const directory = fs.openSync(path.dirname(file), "r");
      try { fs.fsyncSync(directory); } finally { fs.closeSync(directory); }
    }
  } finally { if (fs.existsSync(staged)) fs.unlinkSync(staged); }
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

export const reserveWindowsQuiescenceChallenge = (generation: string, challengeId: string, expiresAt: string,
  currentSession: string, now = new Date()) => {
  const stop = readStop();
  if (!currentSession || stop.release || generation !== stop.generation || !(now.getTime() < Date.parse(expiresAt)) ||
      stop.usedChallenges?.includes(challengeId) || (stop.challengeExpiry && now.getTime() < Date.parse(stop.challengeExpiry))) {
    throw new Error("The quiescence challenge cannot be used.");
  }
  const usedChallenges = [...(stop.usedChallenges || []), challengeId];
  if (usedChallenges.length > 1024) throw new Error("Quiescence challenge history requires reconciliation.");
  replaceStop({ version: 1, generation, proofSession: currentSession, challengeId, challengeExpiry: expiresAt, usedChallenges });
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

export const persistAuthenticatedWindowsRelease = (candidate: unknown, currentSession: string) => {
  const stop = readStop();
  if (!currentSession || stop.proofSession !== currentSession || !stop.proof) {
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
  const guard = stoppedGeneration !== undefined ? [
    "  $stop = Get-Content -LiteralPath $stopFile -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop",
    `  if ($stop.version -ne 1 -or $stop.release -or $stop.generation -cne '${stoppedGeneration.replace(/'/g, "''")}') { throw 'The exact execution generation is not stopped.' }`,
  ] : submissionGeneration !== undefined ? [
    "  $stop = Get-Content -LiteralPath $stopFile -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop",
    `  if ($stop.version -ne 1 -or !$stop.release -or $stop.release[8] -cne '${submissionGeneration.replace(/'/g, "''")}') { throw 'The Windows print execution generation is stopped or superseded.' }`,
  ] : [
    "  try {",
    "    [void][IO.File]::GetAttributes($stopFile)",
    "    throw 'The Windows print execution generation is stopped.'",
    "  } catch [IO.FileNotFoundException] { } catch [IO.DirectoryNotFoundException] { }",
  ];
  return [
    "$ErrorActionPreference = 'Stop'",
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
  ];
};
