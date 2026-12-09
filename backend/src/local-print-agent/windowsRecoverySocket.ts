import { z } from "zod";
import { bindWindowsStoppedGeneration, persistAuthenticatedWindowsRelease, persistAuthenticatedWindowsStopNotice,
  protectWindowsLegacyRecovery, readWindowsExecutionState, windowsLegacyClearanceCheckpoints } from "./executionGenerationFence";
import { createReceiptRecoverySession, hasPendingPrintReceipt, reconcileWindowsQuiescenceChallenge,
  type RecoveryBinding } from "./printRecoveryClient";
import { clearStoppedWindowsZebraBuffer, observeReadyStoppedWindowsZebra, type ZebraUsbRuntime } from "./zebraWindowsUsb";
import { ordinaryConnectorStopping, runUnfencedWork } from "./maintenanceFence";
import { windowsSpoolWork } from "../services/printRecoveryWire";
import { createLegacyClearanceSocket } from "./legacyClearanceSocket";
import { assertWindowsLegacyDeviceBinding, createWindowsLegacyNativeProvider, drainWindowsLegacySubmissions } from "./windowsLegacyNativeClearance";

import { createBoundedClearanceSocket, type BoundedWindowsQualification } from "./boundedClearanceSocket";
import { readBoundedHostDispositions } from "./boundedHostDisposition";

type LegacyInput = Parameters<typeof createLegacyClearanceSocket>[0];
type StrictWindowsQualification = Pick<LegacyInput, "scope" | "profile" | "admittedSourceSha"> & {
  acquire: NonNullable<LegacyInput["operator"]>["acquire"];
};

export type WindowsLegacyQualification = StrictWindowsQualification | (Omit<BoundedWindowsQualification, "hostDispositions"> & {
  policy: "bounded-v1";
  hostEvidence: { directory: string; collectorPublicKeyPem: string };
});

const uuid = z.string().uuid();
const challenge = z.object({ currentAgentSessionId: uuid, challengeId: uuid, nonce: z.string().length(43),
  expiresAt: z.string().datetime({ precision: 3 }) });
const config = z.object({ printerId: uuid, printerQueue: z.string().min(1), powershell: z.string().min(1),
  zebraLibraryDirectory: z.string().min(1), windowsRuntimeDirectory: z.string().min(1), serial: z.string().min(1),
  firmware: z.string().min(1), driverVersion: z.string().min(1) }).strict();

export const readWindowsRecoveryConfig = (queue: string) => {
  const value = process.env.PRINT_AGENT_WINDOWS_RECOVERY;
  if (process.platform !== "win32" || !value) return null;
  const parsed = config.parse(JSON.parse(value));
  if (parsed.printerQueue !== queue) return null;
  return { printerId: parsed.printerId, runtime: { ...parsed, printerId: queue, portName: "USB001" } };
};

export const createWindowsRecoverySocket = (input: {
  backendUrl: string; binding: RecoveryBinding; sessionId: string; privateKeyPem: string; runtime: ZebraUsbRuntime;
  send: (message: Record<string, unknown>) => void; sendHeartbeat: () => Promise<void>;
  qualification?: WindowsLegacyQualification;
  legacyAuthorization?: Omit<Parameters<typeof createLegacyClearanceSocket>[0], "current" | "sessionId" | "privateKeyPem" | "send">;
}) => {
  type Ack = { challengeId: string; committedReceiptDigest: string };
  let open = true;
  const bounded = input.qualification && "policy" in input.qualification ? input.qualification : undefined;
  const qualification = input.qualification && "acquire" in input.qualification ? input.qualification : undefined;
  if (bounded) {
    const scope = bounded.scope;
    assertWindowsLegacyDeviceBinding(input.runtime, bounded.profile[1]);
    if (JSON.stringify(scope.slice(2, 6)) !== JSON.stringify(input.binding) || scope[6] !== input.runtime.printerId) {
      throw new Error("BOUNDED_DEVICE_BINDING");
    }
  }
  const legacyAuthorization = qualification ? {
    scope: qualification.scope, profile: qualification.profile, admittedSourceSha: qualification.admittedSourceSha,
    checkpoints: windowsLegacyClearanceCheckpoints(), native: createWindowsLegacyNativeProvider(input.runtime),
    operator: {
      protect: protectWindowsLegacyRecovery,
      acquire: async (profile: StrictWindowsQualification["profile"]) => {
        const lease = await qualification.acquire(profile);
        try {
          await drainWindowsLegacySubmissions(input.runtime.powershell);
          return lease;
        } catch (error) {
          await lease.close();
          throw error;
        }
      },
    },
  } : input.legacyAuthorization;
  if (legacyAuthorization) {
    const scope = legacyAuthorization.scope;
    const device = legacyAuthorization.profile[5];
    if (scope[2] !== input.binding[0] || scope[3] !== input.binding[1] || scope[4] !== input.binding[2] ||
        scope[5] !== input.binding[3] || scope[6] !== input.runtime.printerId || device[0] !== input.runtime.serial ||
        device[2] !== input.runtime.portName || device[3] !== input.runtime.firmware || device[4] !== input.runtime.driverVersion) {
      throw new Error("LEGACY_CLEARANCE_DEVICE_BINDING");
    }
  }
  const legacy = bounded ? createBoundedClearanceSocket({
    ...bounded, privateKeyPem: input.privateKeyPem, sessionId: input.sessionId,
    current: () => open && !ordinaryConnectorStopping(), send: input.send,
    drain: () => drainWindowsLegacySubmissions(input.runtime.powershell),
    hostDispositions: obligations => readBoundedHostDispositions(bounded.hostEvidence.directory,
      bounded.hostEvidence.collectorPublicKeyPem, obligations),
    observeCleared: async () => {
      const readback = await clearStoppedWindowsZebraBuffer(input.runtime, "legacy-v1", [], "bounded-operator-cleared");
      if (JSON.stringify(readback.beforeClear) !== "[true,0,0,0]" ||
          JSON.stringify(readback.pausedAfterClear) !== "[true,0,0,0]" ||
          JSON.stringify(readback.afterResume) !== "[false,0,0,0]" || readback.windowsJobs.length) {
        throw new Error("BOUNDED_ZEBRA_NOT_CLEARED");
      }
      return readback;
    },
    observeReady: () => observeReadyStoppedWindowsZebra(input.runtime, "legacy-v1"),
  }) : legacyAuthorization && createLegacyClearanceSocket({
    ...legacyAuthorization, sessionId: input.sessionId, privateKeyPem: input.privateKeyPem,
    current: () => open, send: input.send,
  });
  let receiptRequested = false;
  let requestedStop: string | undefined;
  let ack: { challengeId: string; resolve: (response: Ack) => void; reject: (error: Error) => void } | undefined;
  const receiveReceiptChallenge = createReceiptRecoverySession({ backendUrl: input.backendUrl, binding: input.binding,
    currentAgentSessionId: input.sessionId, privateKeyPem: input.privateKeyPem, exchange: delivery => new Promise<Ack>((resolve, reject) => {
      if (!open || ack) { reject(new Error("The receipt socket is unavailable.")); return; }
      const timer = setTimeout(() => { ack = undefined; reject(new Error("Receipt acknowledgement timed out.")); }, 10_000);
      ack = { challengeId: delivery.statement[6], resolve: reply => { clearTimeout(timer); resolve(reply); },
        reject: error => { clearTimeout(timer); reject(error); } };
      try { input.send({ type: "recover_print_receipt", ...delivery }); }
      catch (error) { ack.reject(error as Error); ack = undefined; }
    }) });

  const heartbeatFields = () => {
    if (legacy) {
      const generation = legacy.activatedGeneration();
      return generation ? { executionGeneration: generation, executionDeviceSerial: input.runtime.serial } : {};
    }
    const execution = readWindowsExecutionState();
    if (!execution?.generation || execution.registrationId !== input.binding[0] || execution.printerId !== input.binding[3]) return {};
    return { executionGeneration: execution.generation, executionDeviceSerial: input.runtime.serial };
  };
  const assertChunkGeneration = (generation?: string | null) => {
    if (legacy) {
      if (!generation || generation !== legacy.activatedGeneration()) throw new Error("LEGACY_GENERATION_NOT_ACTIVATED");
      return;
    }
    const execution = readWindowsExecutionState();
    const released = heartbeatFields().executionGeneration;
    if (execution?.fenced || (generation ?? undefined) !== released || (execution && !released)) {
      throw new Error("The print chunk does not match the durable Windows execution generation.");
    }
  };
  const requestReceipt = async () => {
    if (open && !receiptRequested && await hasPendingPrintReceipt(input.backendUrl, input.binding) && open && !receiptRequested) {
      receiptRequested = true;
      input.send({ type: "request_receipt_recovery" });
    }
  };
  const requestQuiescence = () => {
    if (!open) return;
    if (legacy) {
      legacy.advertise();
      return;
    }
    const execution = readWindowsExecutionState();
    if (!execution?.fenced || !execution.stoppedJobId || requestedStop) return;
    requestedStop = execution.stoppedJobId;
    input.send({ type: "request_print_quiescence", printJobId: requestedStop });
  };

  return {
    heartbeatFields, assertChunkGeneration, requestReceipt, requestQuiescence,
    awaitingLegacyActivation: () => Boolean((bounded || qualification) && legacy && !legacy.activatedGeneration()),
    close: () => {
      open = false;
      ack?.reject(new Error("Receipt socket disconnected."));
      ack = undefined;
      return legacy?.close();
    },
    onError: (code: string) => {
      if (code === "print_receipt_recovery_denied" || code === "print_receipt_conflict") {
        ack?.reject(new Error("The server declined receipt recovery."));
        ack = undefined;
        receiptRequested = false;
      }
      if (code === "print_quiescence_denied") requestedStop = undefined;
    },
    handle: async (frame: Record<string, unknown>) => {
      if (!open) return false;
      if (typeof frame.type === "string" && frame.type.startsWith("print_legacy_clearance_")) {
        if (!legacy || !await legacy.handle(frame)) throw new Error("LEGACY_CLEARANCE_NOT_AUTHORIZED");
        if ((bounded || qualification) && frame.type === "print_legacy_clearance_activated") await input.sendHeartbeat();
        return true;
      }
      if (legacy && (frame.type === "print_quiescence_challenge" || frame.type === "print_generation_release")) {
        throw new Error("LEGACY_CLEARANCE_CANNOT_USE_EXACT_REFERENCE_RECOVERY");
      }
      switch (frame.type) {
        case "receipt_recovery_challenge": {
          if (!receiptRequested) throw new Error("Unsolicited receipt challenge.");
          try { await receiveReceiptChallenge(challenge.parse(frame)); }
          finally { receiptRequested = false; }
          await requestReceipt();
          return true;
        }
        case "print_receipt_committed": {
          const reply = z.object({ challengeId: uuid, committedReceiptDigest: z.string().regex(/^[a-f0-9]{64}$/) }).parse(frame);
          if (ack?.challengeId === reply.challengeId) { const pending = ack; ack = undefined; pending.resolve(reply); }
          return true;
        }
        case "print_execution_stopped": {
          persistAuthenticatedWindowsStopNotice(uuid.parse(frame.printJobId));
          return true;
        }
        case "print_quiescence_challenge": {
          const details = challenge.extend({ printJobId: uuid, fencedGeneration: z.string(),
            issuedAt: z.string().datetime({ precision: 3 }), windowsJobs: z.array(z.string()).max(128),
            windowsSpoolWork: z.array(windowsSpoolWork).max(128).optional() }).parse(frame);
          const work = details.windowsSpoolWork ?? details.windowsJobs.map(jobRef => ({ jobRef }));
          if (work.length !== details.windowsJobs.length || work.some((entry, index) => entry.jobRef !== details.windowsJobs[index])) {
            throw new Error("The Windows spool reconciliation set does not match the challenge.");
          }
          if (details.printJobId !== requestedStop || details.currentAgentSessionId !== input.sessionId ||
              Date.parse(details.issuedAt) > Date.now()) throw new Error("Quiescence challenge is outside the current request.");
          bindWindowsStoppedGeneration(details.printJobId, details.fencedGeneration);
          const envelopeBase64url = await runUnfencedWork(() => reconcileWindowsQuiescenceChallenge({ binding: [...input.binding,
            details.fencedGeneration, details.challengeId, details.nonce, details.expiresAt], currentAgentSessionId: input.sessionId,
            runtime: input.runtime, work, privateKeyPem: input.privateKeyPem }));
          if (open) input.send({ type: "print_quiescence_proof", printJobId: details.printJobId,
            challengeId: details.challengeId, envelopeBase64url });
          return true;
        }
        case "print_generation_release": {
          const job = uuid.parse(frame.printJobId);
          if (job !== requestedStop) throw new Error("Release does not belong to the stopped job requested on this socket.");
          persistAuthenticatedWindowsRelease(frame.release, input.sessionId, job);
          requestedStop = undefined;
          await input.sendHeartbeat();
          return true;
        }
        default: return false;
      }
    },
  };
};
