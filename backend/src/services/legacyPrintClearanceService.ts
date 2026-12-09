import { randomBytes, randomUUID } from "node:crypto";
import { z } from "zod";
import prisma from "../config/database";
import { recordConnectorEvent } from "../rls-waves/session-c/c02/printingLifecycleRepository";
import { getRedisInstanceId, isRedisConfigured, publishRedisJson, subscribeRedisJson } from "./redisService";
import type { TrustedPrinterAgentSession } from "./printerAgentSessionService";
import {
  legacyClearanceActivated, legacyClearanceChallenge, legacyClearanceDigest, legacyClearanceObligations,
  legacyClearanceProfile, legacyClearanceRelease, legacyClearanceScope, legacyClearanceGeneration, verifyLegacyClearanceActivation,
  verifyLegacyClearanceCapability, verifyLegacyClearanceProof,
} from "./legacyPrintClearanceWire";

import {
  boundedRecoveryActivated, boundedRecoveryChallenge, boundedRecoveryProfile, boundedRecoveryRelease,
  verifyBoundedRecoveryActivation, verifyBoundedRecoveryCapability, verifyBoundedRecoveryProof,
} from "./boundedPrintRecoveryWire";

const signedFrame = z.object({ statement: z.unknown(), signature: z.string().max(86) });
const frames = z.discriminatedUnion("type", [
  signedFrame.extend({ type: z.literal("print_legacy_clearance_capability") }).strict(),
  z.object({ type: z.literal("print_legacy_clearance_operator_prepared"), requestId: z.string().uuid() }).strict(),
  z.object({ type: z.literal("request_print_legacy_clearance"), printJobId: z.string().uuid() }).strict(),
  z.object({ type: z.literal("print_legacy_clearance_proof"),
    envelopeBase64url: z.string().max(87_382).regex(/^[A-Za-z0-9_-]+$/) }).strict(),
  signedFrame.extend({ type: z.literal("activate_print_legacy_clearance") }).strict(),
]);
const qualification = z.array(z.object({
  connectorVersion: z.string().min(1).max(80),
  profile: legacyClearanceProfile,
  preGenerationEvidence: z.array(z.tuple([z.string().uuid(), z.string().uuid(), z.string().regex(/^[a-f0-9]{64}$/),
    z.string().regex(/^[a-f0-9]{64}$/)])).max(128).default([]),
}).strict()).max(128);

export const isLegacyClearanceFrame = (type: unknown) => type === "print_legacy_clearance_capability" ||
  type === "print_legacy_clearance_operator_prepared" || type === "request_print_legacy_clearance" || type === "print_legacy_clearance_proof" || type === "activate_print_legacy_clearance";

const deny = () => new Error("LEGACY_CLEARANCE_DENIED");
const configuredProfiles = () => {
  const strict = qualification.parse(JSON.parse(process.env.PRINT_LEGACY_CLEARANCE_PROFILES || "[]"))
    .map(entry => ({ ...entry, bounded: undefined }));
  // Windows integration and physical qualification must precede a production enablement path.
  if (process.env.NODE_ENV !== "test") return strict;
  const bounded = qualification.element.extend({ profile: boundedRecoveryProfile }).array().max(128)
    .parse(JSON.parse(process.env.PRINT_BOUNDED_EXECUTION_RECOVERY_TEST_PROFILES || "[]"))
    .map(entry => ({ ...entry, profile: entry.profile[1], bounded: entry.profile }));
  return [...strict, ...bounded];
};

export const configuredLegacyClearance = (binding: { registrationId: string; printerId: string }) => {
  try {
    const now = Date.now();
    return configuredProfiles().some(({ profile }) => profile[2] === binding.registrationId &&
      profile[3] === binding.printerId && Date.parse(profile[8]) <= now && now < Date.parse(profile[9]));
  } catch { return false; }
};

const admittedProfile = (session: TrustedPrinterAgentSession, now: Date) => {
  const configured = configuredProfiles();
  const matches = configured.filter(({ connectorVersion, profile }) => connectorVersion === session.connectorVersion &&
    profile[2] === session.registrationId && profile[3] === session.printerId && profile[4] === session.selectedPrinterId);
  if (session.dispatchEvidenceVersion !== 1 || matches.length !== 1 ||
      !(Date.parse(matches[0].profile[8]) <= +now && +now < Date.parse(matches[0].profile[9]))) throw deny();
  return matches[0];
};

const operatorTarget = z.object({
  manufacturerId: z.string().uuid(), licenseeId: z.string().uuid(), registrationId: z.string().uuid(),
  printerId: z.string().uuid(), jobId: z.string().uuid(),
});
type OperatorTarget = z.infer<typeof operatorTarget>;
type ActiveWindow = {
  requestId: string;
  target: OperatorTarget;
  phase: "PREPARING" | "AWAITING_OPERATOR" | "VERIFYING" | "ACTIVATING" | "ACTIVATED" | "FAILED";
  expiresAt: number;
  scope?: z.infer<typeof legacyClearanceObligations>[1];
  generation?: string;
  acknowledgement?: Promise<void>;
  profileSha256: string;
  procedure: z.infer<typeof legacyClearanceProfile>[5][5];
};
type QualifiedSocket = {
  session: TrustedPrinterAgentSession;
  send: (frame: Record<string, unknown>) => void;
  close: () => void;
  window?: ActiveWindow;
};
const sockets = new Map<string, QualifiedSocket>();
const matchesTarget = (socket: QualifiedSocket, target: OperatorTarget) =>
  socket.session.manufacturerId === target.manufacturerId && socket.session.registrationId === target.registrationId &&
  socket.session.printerId === target.printerId;
const sameTarget = (window: ActiveWindow, target: OperatorTarget) =>
  window.target.jobId === target.jobId && window.target.licenseeId === target.licenseeId;
const activeWindow = (session: TrustedPrinterAgentSession) => {
  const window = sockets.get(session.id)?.window;
  if (!window || window.expiresAt <= Date.now()) throw deny();
  return window;
};
export const registerLegacyOperatorSocket = (socket: QualifiedSocket) => {
  sockets.set(socket.session.id, socket);
  void subscribeOperatorRelay().catch(() => undefined);
};
export const failLegacyOperatorWindow = (id: string) => {
  const socket = sockets.get(id);
  if (socket?.window && socket.window.phase !== "ACTIVATED") socket.window.phase = "FAILED";
};
export const unregisterLegacyOperatorSocket = (id: string) => sockets.delete(id);
const localOperatorStatus = (target: OperatorTarget) => {
  const candidates = [...sockets.values()].filter(socket => matchesTarget(socket, target));
  if (candidates.length !== 1) return { phase: "UNAVAILABLE" as const };
  const socket = candidates[0];
  const window = socket.window;
  if (!window) {
    try { admittedProfile(socket.session, new Date()); } catch { return { phase: "UNAVAILABLE" as const }; }
    return { phase: "AVAILABLE" as const };
  }
  if (!sameTarget(window, target)) return { phase: "UNAVAILABLE" as const };
  return { requestId: window.requestId, procedure: window.procedure, phase: window.phase === "ACTIVATED" || window.expiresAt > Date.now() ? window.phase : "FAILED" as const };
};

const actOnLocalOperatorWindow = async (target: OperatorTarget, acknowledgement?: string) => {
  const candidates = [...sockets.values()].filter(socket => matchesTarget(socket, target));
  if (candidates.length !== 1) throw deny();
  const socket = candidates[0];
  const { session } = socket;
  const { profile, preGenerationEvidence, bounded } = admittedProfile(session, new Date());
  const profileSha256 = legacyClearanceDigest(bounded ?? profile);
  const policyDetails = bounded ? { executionPolicy: "bounded-v1" } : {};
  const existing = socket.window;
  if (existing) {
    if (!sameTarget(existing, target) || existing.expiresAt <= Date.now() || existing.profileSha256 !== profileSha256) throw deny();
    if (acknowledgement !== undefined) {
      if (acknowledgement !== existing.requestId || existing.phase === "PREPARING" || existing.phase === "FAILED") throw deny();
      if (existing.phase === "AWAITING_OPERATOR") {
        existing.acknowledgement ??= (async () => {
          const result = await recordConnectorEvent({
            registrationId: session.registrationId, agentId: session.agentId, deviceFingerprint: session.deviceFingerprint,
            printerId: session.printerId, issuedAt: new Date(), jobId: target.jobId, requestId: randomUUID(),
            nonce: randomBytes(32).toString("base64url"), operation: "LEGACY_OPERATOR_ACK",
            details: { ...policyDetails, sessionId: session.id, profileHash: profileSha256, profileExpiresAt: profile[9],
              nativeQueue: profile[4], preGenerationEvidence, operatorRequestId: existing.requestId },
          });
          if (result.acknowledged !== true || sockets.get(session.id) !== socket ||
              existing.phase !== "AWAITING_OPERATOR" || existing.expiresAt <= Date.now()) throw deny();
          existing.phase = "VERIFYING";
          socket.send({ type: "print_legacy_clearance_operator_verify", requestId: existing.requestId, scope: existing.scope,
            generation: existing.generation, profileSha256 });
        })().catch(error => { existing.acknowledgement = undefined; throw error; });
        await existing.acknowledgement;
      }
    }
    return localOperatorStatus(target);
  }
  if (acknowledgement !== undefined) throw deny();
  const window: ActiveWindow = { target, phase: "PREPARING", requestId: randomUUID(), profileSha256, procedure: profile[5][5],
    expiresAt: Math.min(Date.now() + 90_000, Date.parse(profile[9])) };
  socket.window = window;
  try {
    const result = await recordConnectorEvent({
      registrationId: session.registrationId, agentId: session.agentId, deviceFingerprint: session.deviceFingerprint,
      printerId: session.printerId, issuedAt: new Date(), jobId: target.jobId, requestId: window.requestId,
      nonce: randomBytes(32).toString("base64url"), operation: "LEGACY_PREPARE",
      details: { ...policyDetails, sessionId: session.id, profileHash: profileSha256, profileExpiresAt: profile[9],
        nativeQueue: profile[4], preGenerationEvidence, operatorExpiresAt: new Date(window.expiresAt).toISOString() },
    });
    window.scope = legacyClearanceScope.parse(result.scope);
    window.generation = legacyClearanceGeneration.parse(result.generation);
    if (window.scope[0] !== target.licenseeId || window.scope[1] !== target.manufacturerId ||
        window.scope[2] !== target.registrationId || window.scope[5] !== target.printerId || window.scope[7] !== target.jobId ||
        !window.generation || sockets.get(session.id) !== socket || window.expiresAt <= Date.now()) throw deny();
    socket.send({ type: "print_legacy_clearance_operator_prepare", requestId: window.requestId,
      scope: window.scope, generation: window.generation, profileSha256 });
    const timeout = setTimeout(() => {
      if (sockets.get(session.id) === socket && window.phase !== "ACTIVATED") socket.close();
    }, window.expiresAt - Date.now());
    timeout.unref();
    return localOperatorStatus(target);
  } catch (error) {
    window.phase = "FAILED";
    throw error;
  }
};

const relayChannel = "mscqr:printing:operator-window";
type OperatorStatus = ReturnType<typeof localOperatorStatus>;
type RelayResult = { status?: OperatorStatus };
const relayFrame = z.object({
  id: z.string().uuid(), origin: z.string().min(1), expiresAt: z.number(),
  target: operatorTarget, action: z.enum(["status", "act"]), acknowledgement: z.string().uuid().optional(),
});
const outstanding = new Map<string, (reply: RelayResult) => void>();
let relaySubscription: Promise<unknown> | undefined;

function subscribeOperatorRelay() {
  if (!isRedisConfigured()) return Promise.resolve();
  relaySubscription ??= subscribeRedisJson(relayChannel, payload => {
    if (payload?.replyTo === getRedisInstanceId()) {
      outstanding.get(payload.id)?.(payload.result);
      return;
    }
    const parsed = relayFrame.safeParse(payload);
    if (!parsed.success) return;
    const { id, origin, expiresAt, target, action, acknowledgement } = parsed.data;
    if (origin === getRedisInstanceId() || expiresAt <= Date.now() || ![...sockets.values()].some(socket => matchesTarget(socket, target))) return;
    void (async () => {
      let result: RelayResult = {};
      try {
        result = { status: action === "status" ? localOperatorStatus(target) : await actOnLocalOperatorWindow(target, acknowledgement) };
      } catch {
        // Return a generic refusal without leaking printer or tenant data.
      }
      await publishRedisJson(relayChannel, { id, replyTo: origin, result });
    })().catch(() => undefined);
  }).catch(error => {
    relaySubscription = undefined;
    throw error;
  });
  return relaySubscription;
}

async function relayToOperatorSocket(target: OperatorTarget, action: "status" | "act", acknowledgement?: string) {
  if (!isRedisConfigured()) return {};
  await subscribeOperatorRelay();
  const id = randomUUID();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const answer = new Promise<RelayResult>(resolve => {
      outstanding.set(id, resolve);
      timer = setTimeout(() => resolve({}), 2500);
      timer.unref();
    });
    if (!await publishRedisJson(relayChannel, { id, target, action, acknowledgement,
      origin: getRedisInstanceId(), expiresAt: Date.now() + 2500 })) return {};
    return await answer;
  } finally {
    if (timer) clearTimeout(timer);
    outstanding.delete(id);
  }
}

export async function actOnLegacyOperatorWindow(target: OperatorTarget, acknowledgement?: string) {
  if ([...sockets.values()].some(socket => matchesTarget(socket, target))) return actOnLocalOperatorWindow(target, acknowledgement);
  if (!configuredLegacyClearance(target)) throw deny();
  const { status } = await relayToOperatorSocket(target, "act", acknowledgement);
  if (!status || status.phase === "UNAVAILABLE") throw deny();
  return status;
}

export async function projectLegacyOperatorRecovery(row: {
  id: string; status: string; missingExecutionReferenceCount?: number | null;
  batch?: { licenseeId?: string }; runSummary?: { executionSafety?: string };
}, binding: { registrationId?: string; printerId?: string }, manufacturerId: string) {
  if (!binding.registrationId || !binding.printerId || !row.batch?.licenseeId ||
      row.status !== "STOPPED" || !(Number(row.missingExecutionReferenceCount) > 0)) return undefined;
  if (row.runSummary?.executionSafety === "VERIFIED" || row.runSummary?.executionSafety === "BOUNDED_ACTIVATED") return { phase: "ACTIVATED" as const };
  const target = { manufacturerId, licenseeId: row.batch.licenseeId, jobId: row.id,
    registrationId: binding.registrationId, printerId: binding.printerId };
  const status = localOperatorStatus(target);
  if (status.phase !== "UNAVAILABLE" || !configuredLegacyClearance(target)) return status;
  try {
    return (await relayToOperatorSocket(target, "status")).status || status;
  } catch {
    return status;
  }
}

export const handleLegacyClearanceFrame = async (session: TrustedPrinterAgentSession, input: unknown) => {
  const frame = frames.parse(input);
  const now = new Date();
  const { profile, preGenerationEvidence, bounded } = admittedProfile(session, now);
  const profileHash = legacyClearanceDigest(bounded ?? profile);
  const releaseContract = bounded ? boundedRecoveryRelease : legacyClearanceRelease;
  const challengeContract = bounded ? boundedRecoveryChallenge : legacyClearanceChallenge;
  const activationContract = bounded ? boundedRecoveryActivated : legacyClearanceActivated;
  const jobId = frame.type === "request_print_legacy_clearance" ? frame.printJobId : randomUUID();
  const request = {
    registrationId: session.registrationId, agentId: session.agentId, deviceFingerprint: session.deviceFingerprint,
    printerId: session.printerId, issuedAt: now, jobId, requestId: randomUUID(), nonce: randomBytes(32).toString("base64url"),
  };
  const details = { ...(bounded ? { executionPolicy: "bounded-v1" } : {}), sessionId: session.id, profileHash, profileExpiresAt: profile[9], nativeQueue: profile[4], preGenerationEvidence, operatorRequestId: sockets.get(session.id)?.window?.requestId };
  if (frame.type === "print_legacy_clearance_capability") {
    const capabilityContext = {
      agentId: session.agentId, deviceFingerprint: session.deviceFingerprint, currentAgentSessionId: session.id,
      publicKeyPem: session.publicKeyPem, now,
    };
    const statement = bounded ? verifyBoundedRecoveryCapability(frame.statement, frame.signature, {
      ...capabilityContext, profile: bounded,
    }) : verifyLegacyClearanceCapability(frame.statement, frame.signature, {
      profile, agentId: session.agentId, deviceFingerprint: session.deviceFingerprint, currentAgentSessionId: session.id,
      admittedConnectorSourceSha: profile[6], publicKeyPem: session.publicKeyPem, now,
    });
    await recordConnectorEvent({ ...request, nonce: statement[8], issuedAt: statement[9], operation: "LEGACY_CAPABILITY", details });
    return { type: "print_legacy_clearance_capability_accepted", profile: bounded ?? profile } as const;
  }
  const window = activeWindow(session);
  if (window.profileSha256 !== profileHash) throw deny();
  if (frame.type === "print_legacy_clearance_operator_prepared") {
    if (window.requestId !== frame.requestId || window.phase !== "PREPARING" || !window.scope) throw deny();
    window.phase = "AWAITING_OPERATOR";
    return { type: "operator_progress", jobId: window.target.jobId } as const;
  }
  if (frame.type === "request_print_legacy_clearance") {
    if (frame.printJobId !== window.target.jobId || !["VERIFYING", "ACTIVATING"].includes(window.phase)) throw deny();
    return prisma.$transaction(async client => {
      const result = await recordConnectorEvent({ ...request, operation: "LEGACY_CHALLENGE", details, client });
      if (result.release) return { type: "print_legacy_clearance_release", release: releaseContract.parse(result.release) } as const;
      const challenge = challengeContract.parse(result.challenge);
      if (!window.scope || challenge[4] !== window.generation ||
          legacyClearanceDigest(challenge[3]) !== legacyClearanceDigest(window.scope) ||
          window.expiresAt <= Date.now() || sockets.get(session.id)?.window !== window) throw deny();
      return { type: "print_legacy_clearance_challenge", challenge,
        obligations: legacyClearanceObligations.parse(result.obligations) } as const;
    });
  }
  if (frame.type === "print_legacy_clearance_proof" && !["VERIFYING", "ACTIVATING"].includes(window.phase)) throw deny();
  if (frame.type === "activate_print_legacy_clearance" && !["ACTIVATING", "ACTIVATED"].includes(window.phase)) throw deny();
  const response = await prisma.$transaction(async client => {
    const context = await recordConnectorEvent({ ...request, operation: "LEGACY_CONTEXT", details, client });
    if (frame.type === "print_legacy_clearance_proof") {
      if (context.release) {
        // Only the original canonical signed bytes can retrieve a committed result.
        const bytes = Buffer.from(frame.envelopeBase64url, "base64url");
        const release = releaseContract.parse(context.release);
        if (bytes.length > 64 * 1024 || bytes.toString("base64url") !== frame.envelopeBase64url ||
            legacyClearanceDigest(JSON.parse(bytes.toString("utf8"))) !== release[8] ||
            !Buffer.from(JSON.stringify(JSON.parse(bytes.toString("utf8")))).equals(bytes)) throw deny();
        return { type: "print_legacy_clearance_release", release } as const;
      }
      const challenge = challengeContract.parse(context.challenge);
      const obligations = legacyClearanceObligations.parse(context.obligations);
      const proofContext = { obligations, currentAgentSessionId: session.id, publicKeyPem: session.publicKeyPem, now: new Date() };
      const boundedVerified = bounded ? verifyBoundedRecoveryProof(frame.envelopeBase64url, {
        ...proofContext, profile: bounded, challenge: boundedRecoveryChallenge.parse(challenge), operatorRequestId: window.requestId,
      }) : undefined;
      const strictVerified = bounded ? undefined : verifyLegacyClearanceProof(frame.envelopeBase64url, {
        ...proofContext, profile, challenge: legacyClearanceChallenge.parse(challenge),
      });
      for (const [index, attempt] of obligations[3].entries()) {
        const journalHash = boundedVerified?.coverage[2][index][2] ?? strictVerified?.coverage[2][index][3];
        if (attempt[4] === null && !preGenerationEvidence.some(([item, id, payload, journal]) =>
          item === attempt[0] && id === attempt[1] && payload === attempt[3] && journal === journalHash)) throw deny();
      }
      const result = await recordConnectorEvent({ ...request, operation: "LEGACY_COMMIT", client,
        details: { ...details, challengeHash: legacyClearanceDigest(challenge),
          envelopeHash: boundedVerified?.envelopeSha256 ?? strictVerified?.envelopeSha256,
          ...(boundedVerified ? { boundedFenceHash: boundedVerified.evidence[7] } : {}) } });
      return { type: "print_legacy_clearance_release", release: releaseContract.parse(result.release) } as const;
    }
    const release = releaseContract.parse(context.release);
    const activationContext = { currentAgentSessionId: session.id, publicKeyPem: session.publicKeyPem, now: new Date() };
    const statement = bounded ? verifyBoundedRecoveryActivation(frame.statement, frame.signature, {
      ...activationContext, release: boundedRecoveryRelease.parse(release), fenceSha256: context.boundedFenceHash,
      deviceSha256: legacyClearanceDigest(profile[5]),
    }) : verifyLegacyClearanceActivation(frame.statement, frame.signature, {
      ...activationContext, release: legacyClearanceRelease.parse(release),
    });
    const result = await recordConnectorEvent({ ...request, operation: "LEGACY_ACTIVATE", nonce: statement[7],
      issuedAt: statement[8], client, details: { ...details, releaseHash: statement[1], checkpointHash: statement[6],
        ...(bounded ? { boundedFenceHash: context.boundedFenceHash } : {}) } });
    return { type: "print_legacy_clearance_activated", activation: activationContract.parse(result.activation) } as const;
  });
  window.phase = response.type === "print_legacy_clearance_activated" ? "ACTIVATED" : "ACTIVATING";
  return response;
};
