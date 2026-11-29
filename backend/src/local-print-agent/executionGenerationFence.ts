import { createHash } from "crypto";
import fs from "fs";
import os from "os";
import path from "path";

const stateDirectory = () => path.dirname(path.resolve(process.env.PRINT_AGENT_STATE_FILE ||
  path.join(os.homedir(), ".mscqr", "local-print-agent-state.json")));
const stopFile = () => path.join(stateDirectory(), "windows-execution-stop.json");

// Only a trusted caller may initiate Stop. There is intentionally no local
// release operation until the authenticated server contract is available.
export const persistWindowsExecutionStop = (generation: string) => {
  if (!generation || generation.length > 256) throw new Error("Invalid stopped execution generation.");
  const file = stopFile();
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  let handle: number;
  try { handle = fs.openSync(file, "wx", 0o600); }
  catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    const existing = JSON.parse(fs.readFileSync(file, "utf8"));
    if (existing.version !== 1 || existing.generation !== generation) throw new Error("An execution stop already exists.");
    return;
  }
  try {
    fs.writeFileSync(handle, JSON.stringify({ version: 1, generation }));
    fs.fsyncSync(handle);
  } finally { fs.closeSync(handle); }
};

// Gate in the process which invokes the Windows submission API. A spawned
// PowerShell may outlive the connector, so a Node-only counter cannot prove
// that submission has drained. Queue/device reconciliation must take the
// same mutex while the stop marker prevents any waiting child from submitting.
export const guardWindowsSubmissionScript = (body: string[], stoppedGeneration?: string) => {
  const file = stopFile();
  const mutexId = createHash("sha256").update(file.toLowerCase()).digest("hex");
  const guard = stoppedGeneration === undefined ? [
    "  try {",
    "    [void][IO.File]::GetAttributes($stopFile)",
    "    throw 'The Windows print execution generation is stopped.'",
    "  } catch [IO.FileNotFoundException] { } catch [IO.DirectoryNotFoundException] { }",
  ] : [
    "  $stop = Get-Content -LiteralPath $stopFile -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop",
    `  if ($stop.version -ne 1 -or $stop.generation -cne '${stoppedGeneration.replace(/'/g, "''")}') { throw 'The exact execution generation is not stopped.' }`,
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
