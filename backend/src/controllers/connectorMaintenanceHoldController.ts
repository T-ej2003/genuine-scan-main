import { createPublicKey, randomBytes, randomUUID } from "crypto";
import type { Response } from "express";
import { z } from "zod";
import type { AuthRequest } from "../middleware/auth";
import { LOCAL_PRINT_AGENT_SOURCE_BUILD_VERSION } from "../local-print-agent/version";
import { administerPrintingPrinter } from "../rls-waves/session-c/c02/printingLifecycleRepository";
import { maintenanceHoldBindingSchema, maintenanceHoldProofSchema, maintenanceHoldSigningBytes } from "../services/connectorUpgradeDeviceProof";
import { getConnectorReleaseManifest } from "../services/connectorReleaseService";
import { verifyPrinterAgentPayloadSignature } from "../services/printerAgentSigningService";
import { getRedisClient } from "../services/redisService";
import { trustedBinding } from "./connectorUpgradeDeviceProofController";

const holdCapableVersions = new Set(["2026.11.29.3", LOCAL_PRINT_AGENT_SOURCE_BUILD_VERSION]);
const actions = { "hold-request": "MAINTENANCE_HOLD_REQUEST", "hold-ready": "MAINTENANCE_HOLD_READY",
  "hold-release": "MAINTENANCE_HOLD_RELEASE" } as const;
const actionSchema = z.enum(["hold-request", "hold-ready", "hold-release"]);
const terminalReconciliationSchema = z.object({
  jobId: z.string().uuid(),
  maintenanceCompleted: z.literal(true),
  earlierOutputSegregated: z.literal(true),
  delayedOutputRiskAccepted: z.literal(true),
}).strict();
const requestSchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("hold-challenge"), operation: actionSchema,
    attemptId: z.string().uuid(), tokenHash: z.string().regex(/^[a-f0-9]{64}$/),
    terminalReconciliation: terminalReconciliationSchema.optional() }).strict(),
  ...(["hold-request", "hold-ready", "hold-release"] as const).map(action => z.object({
    action: z.literal(action), statement: z.string().max(4096),
    signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/),
  }).strict()),
]);
const challengeKey = (id: string) => `connector-maintenance:hold-challenge:${id}`;
const terminalEnabled = () => ["test", "development"].includes(process.env.NODE_ENV || "") &&
  process.env.MSCQR_TERMINAL_PRINT_RECONCILIATION === "true";

export const requestConnectorMaintenanceHold = async (req: AuthRequest, res: Response) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    const request = requestSchema.parse(req.body);
    const { binding, sourceVersion, historicalSession, publicKeyPem } = await trustedBinding(req);
    const candidate = getConnectorReleaseManifest().releases.find(release => release.version === sourceVersion);
    const runtimeSha256 = candidate?.certification?.runtimeSha256;
    if (!sourceVersion || !holdCapableVersions.has(sourceVersion) || !runtimeSha256) throw new Error("MAINTENANCE_HOLD_UNAVAILABLE");
    const redis = await getRedisClient();
    if (!redis) throw new Error("MAINTENANCE_HOLD_UNAVAILABLE");
    if (request.action === "hold-challenge") {
      if (request.operation === "hold-request" && historicalSession) throw new Error("MAINTENANCE_HOLD_UNAVAILABLE");
      if (request.terminalReconciliation && !terminalEnabled())
        throw new Error("MAINTENANCE_HOLD_UNAVAILABLE");
      const challenge = {
        purpose: "mscqr-connector-temporary-hold-v1", action: request.operation,
        binding: maintenanceHoldBindingSchema.parse({ ...binding, version: sourceVersion,
          runtimeSha256, tokenHash: request.tokenHash, attemptId: request.attemptId }),
        challengeId: randomUUID(), nonce: randomBytes(32).toString("base64url"),
        expiresAt: new Date(Date.now() + 120_000).toISOString(),
      } as const;
      if (await redis.set(challengeKey(challenge.challengeId), JSON.stringify({
        challenge, terminalReconciliation: request.terminalReconciliation,
      }), "PX", 120_000, "NX") !== "OK")
        throw new Error("MAINTENANCE_HOLD_UNAVAILABLE");
      return res.json({ success: true, data: { challenge } });
    }
    const proof = maintenanceHoldProofSchema.parse(JSON.parse(request.statement));
    const { challenge, windowsDrain } = proof;
    const expected = maintenanceHoldBindingSchema.parse({ ...binding, version: sourceVersion,
      runtimeSha256, attemptId: challenge.binding.attemptId, tokenHash: challenge.binding.tokenHash });
    if (challenge.action !== request.action || Date.parse(challenge.expiresAt) <= Date.now() ||
        JSON.stringify(expected) !== JSON.stringify(challenge.binding) ||
        (request.action === "hold-request") !== (windowsDrain === null) ||
        maintenanceHoldSigningBytes(proof) !== request.statement ||
        createPublicKey(publicKeyPem).asymmetricKeyType !== "ed25519" ||
        !verifyPrinterAgentPayloadSignature({ publicKeyPem, payload: request.statement, signature: request.signature }))
      throw new Error("MAINTENANCE_HOLD_UNAVAILABLE");
    const issued = await redis.eval(
      'local v=redis.call("GET",KEYS[1]); if v then redis.call("DEL",KEYS[1]); end; return v',
      1, challengeKey(challenge.challengeId));
    // Validate the stored canonical challenge independently of the device.
    if (typeof issued !== "string") throw new Error("MAINTENANCE_HOLD_UNAVAILABLE");
    const stored = JSON.parse(issued);
    const terminal = terminalReconciliationSchema.optional().parse(stored.terminalReconciliation);
    if (maintenanceHoldSigningBytes({ challenge: stored.challenge ?? stored, windowsDrain }) !== request.statement ||
        (terminal && !terminalEnabled()))
      throw new Error("MAINTENANCE_HOLD_UNAVAILABLE");
    const data = await administerPrintingPrinter({
      capability: String(req.databaseSessionCapability || ""),
      requestId: String((req as AuthRequest & { requestId?: string }).requestId || ""),
      operation: actions[request.action], printerId: binding.printerId,
      payload: { binding: expected, windowsDrain,
        ...(terminal ? { terminalReconciliation: terminal, observationChallengeId: challenge.challengeId } : {}) },
    });
    return res.json({ success: true, data });
  } catch {
    return res.status(409).json({ success: false, error: "Connector maintenance hold could not be verified." });
  }
};
