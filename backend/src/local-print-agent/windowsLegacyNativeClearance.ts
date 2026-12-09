import { execFile as exec } from "node:child_process";
import path from "node:path";
import { promisify } from "node:util";
import { guardWindowsSubmissionScript } from "./executionGenerationFence";
import { clearStoppedWindowsZebraBuffer, type ZebraUsbRuntime } from "./zebraWindowsUsb";
import type { LegacyNativeEvidence, QualifiedLegacyNativeProvider } from "./legacyClearanceSocket";

const execFile = promisify(exec);
const stop = "legacy-v1";

export const drainWindowsLegacySubmissions = async (powershell: string) => {
  if (process.platform !== "win32" || !path.isAbsolute(powershell)) throw new Error("WINDOWS_SUBMISSION_GUARD_UNAVAILABLE");
  // The wrapper takes the same bridge and generation mutexes as every
  // Windows submission. A busy or abandoned lock fails without device I/O.
  const drain = guardWindowsSubmissionScript(["  Write-Output 'DRAINED'"], stop).join("\n");
  const result = await execFile(powershell,
    ["-NoProfile", "-NonInteractive", "-Command", drain], { windowsHide: true, timeout: 8000 });
  if (result.stdout.trim() !== "DRAINED") throw new Error("WINDOWS_SUBMISSION_NOT_DRAINED");
};

// The socket owns the lease from operator preparation through activation.
export const assertWindowsLegacyDeviceBinding = (
  runtime: ZebraUsbRuntime, profile: Parameters<QualifiedLegacyNativeProvider>[0]["profile"],
) => {
  if (process.platform !== "win32" || runtime.printerId !== profile[4] ||
      runtime.serial !== profile[5][0] || runtime.portName !== profile[5][2] ||
      runtime.firmware !== profile[5][3] || runtime.driverVersion !== profile[5][4]) {
    throw new Error("LEGACY_CLEARANCE_DEVICE_BINDING");
  }
};

export const createWindowsLegacyNativeProvider = (runtime: ZebraUsbRuntime): QualifiedLegacyNativeProvider => async input => {
  assertWindowsLegacyDeviceBinding(runtime, input.profile);
  const check = () => {
    if (!input.isSessionCurrent() || Date.now() >= Date.parse(input.challenge[9])) throw new Error("LEGACY_CLEARANCE_SESSION_CLOSED");
  };
  check();
  const lease = input.lease;
  if (!lease) throw new Error("LEGACY_CLEARANCE_EXCLUSIVE_DEVICE_ISOLATION_NOT_QUALIFIED");
  const isolation = await lease.verify();
  if (!/^[a-f0-9]{64}$/.test(isolation.evidenceSha256) || !Number.isFinite(Date.parse(isolation.exclusiveFrom))) {
    throw new Error("EXCLUSIVE_DEVICE_ISOLATION_NOT_VERIFIED");
  }
  await input.verifyJournal();
  check();
  await drainWindowsLegacySubmissions(runtime.powershell);
  const drainedAt = new Date().toISOString();
  await input.verifyJournal();
  const beforeControl = await lease.verify();
  if (JSON.stringify(beforeControl) !== JSON.stringify(isolation)) throw new Error("EXCLUSIVE_DEVICE_ISOLATION_CHANGED");
  check();
  const pairs = input.obligations[3].flatMap(row => row[8] ? [{ item: row[0], attempt: row[1], ref: row[8] }] : []);
  const startedAt = new Date().toISOString();
  const readback = await clearStoppedWindowsZebraBuffer(runtime, stop,
    pairs.map(({ ref }) => ({ jobRef: ref[0], documentName: ref[1], submittedAt: ref[2] })), "operator-cleared");
  const observedAt = new Date().toISOString();
  const afterControl = await lease.verify();
  if (JSON.stringify(afterControl) !== JSON.stringify(isolation)) throw new Error("EXCLUSIVE_DEVICE_ISOLATION_CHANGED");
  await input.verifyJournal();
  check();
  const spool: LegacyNativeEvidence["spool"] = pairs.map(({ item, attempt, ref }) => {
    const matches = readback.windowsJobs.filter(([job]) => job === ref[0]);
    if (matches.length !== 1) throw new Error("WINDOWS_SPOOL_COVERAGE");
    const disposition: unknown = matches[0][1];
    if (disposition !== "already-terminal") throw new Error("UNKNOWN_LIVE_SPOOL_DISPOSITION");
    return [item, attempt, ...ref, "ALREADY_TERMINAL"];
  });
  return {
    device: input.profile[5], drainedAt, isolationSha256: isolation.evidenceSha256, exclusiveFrom: isolation.exclusiveFrom,
    startedAt, observedAt, spool, before: [...readback.beforeClear], paused: [...readback.pausedAfterClear], resumed: [...readback.afterResume],
  };
};
