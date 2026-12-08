import { execFile as exec } from "node:child_process";
import { promisify } from "node:util";
import { guardWindowsSubmissionScript } from "./executionGenerationFence";
import { clearStoppedWindowsZebraBuffer, type ZebraUsbRuntime } from "./zebraWindowsUsb";
import type { LegacyNativeEvidence, QualifiedLegacyNativeProvider } from "./legacyClearanceSocket";

const execFile = promisify(exec);
const stop = "legacy-v1";

type ExclusiveDeviceLease = {
  // This lease must be issued by the approved, enforcing isolation provider.
  // The caller cannot supply a readiness checkbox or a declared boolean.
  verify: () => Promise<{ evidenceSha256: string; exclusiveFrom: string }>;
};

type ExclusiveDeviceIsolation = <T>(
  profile: Parameters<QualifiedLegacyNativeProvider>[0]["profile"],
  runUnderLease: (lease: ExclusiveDeviceLease) => Promise<T>,
) => Promise<T>;

// The production connector supplies no isolation provider. A separately
// qualified integration must hold this lease across the entire callback.
export const createWindowsLegacyNativeProvider = (
  runtime: ZebraUsbRuntime,
  isolate: ExclusiveDeviceIsolation,
): QualifiedLegacyNativeProvider => async input => {
  if (process.platform !== "win32" || runtime.printerId !== input.profile[4] ||
      runtime.serial !== input.profile[5][0] || runtime.portName !== input.profile[5][2] ||
      runtime.firmware !== input.profile[5][3] || runtime.driverVersion !== input.profile[5][4]) {
    throw new Error("LEGACY_CLEARANCE_DEVICE_BINDING");
  }
  const check = () => {
    if (!input.isSessionCurrent() || Date.now() >= Date.parse(input.challenge[9])) throw new Error("LEGACY_CLEARANCE_SESSION_CLOSED");
  };
  check();
  return isolate(input.profile, async lease => {
    const isolation = await lease.verify();
    if (!/^[a-f0-9]{64}$/.test(isolation.evidenceSha256) || !Number.isFinite(Date.parse(isolation.exclusiveFrom))) {
      throw new Error("EXCLUSIVE_DEVICE_ISOLATION_NOT_VERIFIED");
    }
    await input.verifyJournal();
    check();
    // The wrapper takes the same bridge and generation mutexes as every
    // Windows submission. A busy or abandoned lock fails without device I/O.
    const drain = guardWindowsSubmissionScript(["  Write-Output 'DRAINED'"], stop).join("\n");
    const result = await execFile(runtime.powershell,
      ["-NoProfile", "-NonInteractive", "-Command", drain], { windowsHide: true, timeout: 8000 });
    if (result.stdout.trim() !== "DRAINED") throw new Error("WINDOWS_SUBMISSION_NOT_DRAINED");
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
      if (disposition !== "cancelled" && disposition !== "already-terminal") throw new Error("UNKNOWN_LIVE_SPOOL_DISPOSITION");
      return [item, attempt, ...ref, disposition === "cancelled" ? "CANCELLED" : "ALREADY_TERMINAL"];
    });
    return {
      device: input.profile[5], drainedAt, isolationSha256: isolation.evidenceSha256, exclusiveFrom: isolation.exclusiveFrom,
      startedAt, observedAt, spool, before: [...readback.beforeClear], paused: [...readback.pausedAfterClear], resumed: [...readback.afterResume],
    };
  });
};
