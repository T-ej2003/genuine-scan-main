import { randomBytes, randomUUID } from "node:crypto";
import { z } from "zod";
import prisma from "../config/database";
import { recordConnectorEvent } from "../rls-waves/session-c/c02/printingLifecycleRepository";
import type { TrustedPrinterAgentSession } from "./printerAgentSessionService";
import {
  legacyClearanceActivated, legacyClearanceChallenge, legacyClearanceDigest, legacyClearanceObligations,
  legacyClearanceProfile, legacyClearanceRelease, verifyLegacyClearanceActivation,
  verifyLegacyClearanceCapability, verifyLegacyClearanceProof,
} from "./legacyPrintClearanceWire";

const signedFrame = z.object({ statement: z.unknown(), signature: z.string().max(86) });
const frames = z.discriminatedUnion("type", [
  signedFrame.extend({ type: z.literal("print_legacy_clearance_capability") }).strict(),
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
  type === "request_print_legacy_clearance" || type === "print_legacy_clearance_proof" || type === "activate_print_legacy_clearance";

const deny = () => new Error("LEGACY_CLEARANCE_DENIED");
const configuredProfiles = () => qualification.parse(JSON.parse(process.env.PRINT_LEGACY_CLEARANCE_PROFILES || "[]"));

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

export const handleLegacyClearanceFrame = async (session: TrustedPrinterAgentSession, input: unknown) => {
  const frame = frames.parse(input);
  const now = new Date();
  const { profile, preGenerationEvidence } = admittedProfile(session, now);
  const profileHash = legacyClearanceDigest(profile);
  const jobId = frame.type === "request_print_legacy_clearance" ? frame.printJobId : randomUUID();
  const request = {
    registrationId: session.registrationId, agentId: session.agentId, deviceFingerprint: session.deviceFingerprint,
    printerId: session.printerId, issuedAt: now, jobId, requestId: randomUUID(), nonce: randomBytes(32).toString("base64url"),
  };
  const details = { sessionId: session.id, profileHash, profileExpiresAt: profile[9], nativeQueue: profile[4], preGenerationEvidence };
  if (frame.type === "print_legacy_clearance_capability") {
    const statement = verifyLegacyClearanceCapability(frame.statement, frame.signature, {
      profile, agentId: session.agentId, deviceFingerprint: session.deviceFingerprint, currentAgentSessionId: session.id,
      admittedConnectorSourceSha: profile[6], publicKeyPem: session.publicKeyPem, now,
    });
    await recordConnectorEvent({ ...request, nonce: statement[8], issuedAt: statement[9], operation: "LEGACY_CAPABILITY", details });
    return { type: "print_legacy_clearance_capability_accepted", profile } as const;
  }
  if (frame.type === "request_print_legacy_clearance") {
    return prisma.$transaction(async client => {
      const result = await recordConnectorEvent({ ...request, operation: "LEGACY_CHALLENGE", details, client });
      if (result.release) return { type: "print_legacy_clearance_release", release: legacyClearanceRelease.parse(result.release) } as const;
      return { type: "print_legacy_clearance_challenge", challenge: legacyClearanceChallenge.parse(result.challenge),
        obligations: legacyClearanceObligations.parse(result.obligations) } as const;
    });
  }
  return prisma.$transaction(async client => {
    const context = await recordConnectorEvent({ ...request, operation: "LEGACY_CONTEXT", details, client });
    if (frame.type === "print_legacy_clearance_proof") {
      if (context.release) {
        // Only the original canonical signed bytes can retrieve a committed result.
        const bytes = Buffer.from(frame.envelopeBase64url, "base64url");
        const release = legacyClearanceRelease.parse(context.release);
        if (bytes.length > 64 * 1024 || bytes.toString("base64url") !== frame.envelopeBase64url ||
            legacyClearanceDigest(JSON.parse(bytes.toString("utf8"))) !== release[8] ||
            !Buffer.from(JSON.stringify(JSON.parse(bytes.toString("utf8")))).equals(bytes)) throw deny();
        return { type: "print_legacy_clearance_release", release } as const;
      }
      const challenge = legacyClearanceChallenge.parse(context.challenge);
      const obligations = legacyClearanceObligations.parse(context.obligations);
      const verified = verifyLegacyClearanceProof(frame.envelopeBase64url, {
        profile, challenge, obligations, currentAgentSessionId: session.id, publicKeyPem: session.publicKeyPem, now: new Date(),
      });
      for (const [index, attempt] of obligations[3].entries()) {
        if (attempt[4] === null && !preGenerationEvidence.some(([item, id, payload, journal]) =>
          item === attempt[0] && id === attempt[1] && payload === attempt[3] && journal === verified.coverage[2][index][3])) throw deny();
      }
      const result = await recordConnectorEvent({ ...request, operation: "LEGACY_COMMIT", client,
        details: { ...details, challengeHash: legacyClearanceDigest(challenge), envelopeHash: verified.envelopeSha256 } });
      return { type: "print_legacy_clearance_release", release: legacyClearanceRelease.parse(result.release) } as const;
    }
    const release = legacyClearanceRelease.parse(context.release);
    const statement = verifyLegacyClearanceActivation(frame.statement, frame.signature, {
      release, currentAgentSessionId: session.id, publicKeyPem: session.publicKeyPem, now: new Date(),
    });
    const result = await recordConnectorEvent({ ...request, operation: "LEGACY_ACTIVATE", nonce: statement[7],
      issuedAt: statement[8], client, details: { ...details, releaseHash: statement[1], checkpointHash: statement[6] } });
    return { type: "print_legacy_clearance_activated", activation: legacyClearanceActivated.parse(result.activation) } as const;
  });
};
