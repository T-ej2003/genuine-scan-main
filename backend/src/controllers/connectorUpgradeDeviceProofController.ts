import { Response } from "express";
import { createHash, randomUUID } from "crypto";
import { z } from "zod";
import { AuthRequest } from "../middleware/auth";
import { administerPrintingPrinter, readUpgradeDeviceBinding } from "../rls-waves/session-c/c02/printingLifecycleRepository";
import { getConnectorReleaseManifest, isCertifiedUpgradeSource } from "../services/connectorReleaseService";
import { getConnectorUpgradeCertificationPermit, matchesConnectorUpgradeCertification } from "../services/connectorUpgradeCertification";
import { getRedisClient } from "../services/redisService";
import { createUpgradeDeviceChallenge, upgradeAttemptKey, upgradeChallengeSchema, upgradePairingKey, upgradeProofKey, verifyUpgradeDeviceChallenge } from "../services/connectorUpgradeDeviceProof";

const challengeKey = (id: string) => `connector-upgrade:challenge:${id}`;
const version = z.string().regex(/^\d+\.\d+\.\d+(?:\.\d+)?$/);
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const stoppedArtifacts = z.object({
  upgradeMode: z.literal("OFFLINE_EXISTING_INSTALL"),
  sourceVersion: version, targetVersion: version,
  sourceSha256: digest, targetSha256: digest, installerSha256: digest,
  publicKeySha256: digest, stateSha256: digest, stateDiscoverySha256: digest,
});
const newer = (target: string, source: string) => {
  const a = target.split(".").map(Number), b = source.split(".").map(Number);
  for (let i = 0; i < Math.max(a.length, b.length); i += 1) {
    if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) > (b[i] || 0);
  }
  return false;
};

export const preflightConnectorUpgradeCertification = async (req: AuthRequest, res: Response) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    const input = z.object({ agentId: z.string().min(3), deviceFingerprint: z.string().min(8),
      sourceVersion: version, sourceSha256: z.string().regex(/^[a-f0-9]{64}$/),
      targetVersion: version, installerSha256: z.string().regex(/^[a-f0-9]{64}$/) }).strict().parse(req.body);
    const permit = getConnectorUpgradeCertificationPermit();
    const release = getConnectorReleaseManifest().releases.find(item => item.version === input.targetVersion);
    if (!permit || release?.publishedAt !== null || release.productionSignedAvailable || release.platforms.windows ||
        input.agentId !== permit.agentId || input.deviceFingerprint !== permit.deviceFingerprint ||
        input.sourceVersion !== permit.sourceVersion || input.sourceSha256 !== permit.sourceRuntimeSha256 ||
        input.targetVersion !== permit.targetVersion || input.installerSha256 !== permit.targetInstallerSha256 ||
        !newer(input.targetVersion, input.sourceVersion)) throw new Error("CERTIFICATION_PREFLIGHT_DENIED");
    // This is eligibility only. Manufacturer authentication and device proof
    // remain mandatory before a maintenance authorization can be issued.
    return res.json({ success: true });
  } catch {
    return res.status(403).json({ success: false, error: "Controlled upgrade certification is unavailable." });
  }
};

export const trustedBinding = async (req: AuthRequest) => {
  if (!req.user) throw new Error("CONNECTOR_UPGRADE_DEVICE_PROOF_INVALID");
  const printerId = z.string().uuid().parse(req.params.id);
  const result = await readUpgradeDeviceBinding({ capability: String(req.databaseSessionCapability || ""),
    requestId: String((req as AuthRequest & { requestId?: string }).requestId || ""),
    printerId });
  const trusted = z.object({ agentId: z.string().min(3), deviceFingerprint: z.string().min(8),
    manufacturerId: z.string(), tenantId: z.string().nullable(), printerId: z.string().uuid(),
    registrationId: z.string().uuid(), publicKeyPem: z.string().min(1), sourceVersion: version.nullable(),
    historicalSession: z.boolean(), stoppedFenceRequestId: z.string().min(1).optional(), sessionId: z.string().min(1).optional() }).parse(result);
  if (trusted.manufacturerId !== req.user.userId || trusted.printerId !== printerId)
    throw new Error("CONNECTOR_UPGRADE_DEVICE_PROOF_INVALID");
  const { publicKeyPem, sourceVersion, historicalSession, stoppedFenceRequestId, sessionId, ...binding } = trusted;
  if (sourceVersion === null && !stoppedFenceRequestId) throw new Error("CONNECTOR_UPGRADE_FENCE_MISMATCH");
  return { publicKeyPem, sourceVersion, historicalSession, stoppedFenceRequestId, sessionId, binding };
};

export const issueConnectorUpgradeChallenge = async (req: AuthRequest, res: Response) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    const { targetVersion, attemptId, pairingId } = z.object({ targetVersion: version,
      attemptId: z.string().uuid().optional(), pairingId: z.string().uuid().optional() }).strict().parse(req.body);
    const { binding, sourceVersion: observedVersion, historicalSession, publicKeyPem, stoppedFenceRequestId } = await trustedBinding(req);
    const redis = await getRedisClient();
    if (!redis) throw new Error("CONNECTOR_UPGRADE_CHALLENGE_STORE_UNAVAILABLE");
    const previousRaw = attemptId && await redis.get(upgradeAttemptKey(attemptId));
    const previous = previousRaw ? JSON.parse(previousRaw) : null;
    if (attemptId && !previous) throw new Error("CONNECTOR_UPGRADE_ATTEMPT_NOT_FOUND");
    let stopped: z.infer<typeof stoppedArtifacts> | undefined;
    if (observedVersion === null || (stoppedFenceRequestId && (pairingId || previous?.upgradeMode === "OFFLINE_EXISTING_INSTALL"))) {
      const raw = !attemptId && pairingId ? await redis.get(upgradePairingKey(pairingId)) : null;
      const candidate = previous ?? (raw && JSON.parse(raw).binding);
      stopped = stoppedArtifacts.parse(candidate);
      if (candidate.agentId !== binding.agentId || candidate.deviceFingerprint !== binding.deviceFingerprint ||
          stopped.publicKeySha256 !== createHash("sha256").update(publicKeyPem).digest("hex") ||
          stopped.targetVersion !== targetVersion || (previous && previous.fenceRequestId !== stoppedFenceRequestId))
        throw new Error("CONNECTOR_UPGRADE_STOPPED_BINDING_INVALID");
    }
    const sourceVersion = stopped?.sourceVersion ?? observedVersion;
    if (!sourceVersion) throw new Error("CONNECTOR_UPGRADE_STOPPED_BINDING_INVALID");
    const release = getConnectorReleaseManifest().releases.find(item => item.version === targetVersion);
    const certified = release?.publishedAt != null && release.productionSignedAvailable && release.platforms.windows?.installationScope === "certified-upgrade";
    const unpublished = release?.publishedAt === null && !release.productionSignedAvailable && !release.platforms.windows;
    const permit = getConnectorUpgradeCertificationPermit();
    const certificationAttemptId = unpublished && permit &&
      (!attemptId || attemptId === permit.attemptId) &&
      (attemptId ? [permit.sourceVersion, targetVersion].includes(sourceVersion) : sourceVersion === permit.sourceVersion) &&
      matchesConnectorUpgradeCertification({ ...stopped, ...binding, sourceVersion: permit.sourceVersion,
        targetVersion, attemptId: permit.attemptId }, Date.now(), !!stopped)
      ? permit.attemptId : null;
    if (!certified && !certificationAttemptId)
      throw new Error("CONNECTOR_UPGRADE_DEVICE_PROOF_INVALID");
    if (stopped && certified && (release.platforms.windows?.sha256 !== stopped.installerSha256 ||
        !isCertifiedUpgradeSource(targetVersion, stopped.sourceVersion, stopped.sourceSha256)))
      throw new Error("CONNECTOR_UPGRADE_SOURCE_NOT_CERTIFIED");
    const id = attemptId || certificationAttemptId || (stopped && pairingId) || randomUUID();
    if (certificationAttemptId && id !== certificationAttemptId)
      throw new Error("CONNECTOR_UPGRADE_ATTEMPT_MISMATCH");
    let immutable = { ...binding, sourceVersion, targetVersion };
    if (attemptId) {
      if (Object.entries(binding).some(([key, value]) => previous[key] !== value) ||
          previous.targetVersion !== targetVersion || ![previous.sourceVersion, targetVersion].includes(sourceVersion) ||
          typeof previous.historicalSession !== "boolean" || !previous.fenceRequestId || !newer(targetVersion, previous.sourceVersion))
        throw new Error("CONNECTOR_UPGRADE_ATTEMPT_MISMATCH");
      immutable = { ...binding, sourceVersion: previous.sourceVersion, targetVersion };
      const status = await administerPrintingPrinter({ capability: String(req.databaseSessionCapability || ""),
        requestId: String((req as AuthRequest & { requestId?: string }).requestId || ""),
        operation: "MAINTENANCE_STATUS", printerId: binding.printerId, payload: {} });
      if (status.state !== "DISPATCH_FENCED" || status.requestId !== previous.fenceRequestId)
        throw new Error("CONNECTOR_UPGRADE_FENCE_MISMATCH");
    } else if (!newer(targetVersion, sourceVersion) ||
      await redis.set(upgradeAttemptKey(id), JSON.stringify({ ...stopped, ...immutable, historicalSession,
        ...(stopped ? { fenceRequestId: stoppedFenceRequestId } : {}) }), "PX", 86_400_000, "NX") !== "OK")
      throw new Error("CONNECTOR_UPGRADE_ATTEMPT_CONFLICT");
    const challenge = createUpgradeDeviceChallenge({ ...immutable, currentVersion: sourceVersion, attemptId: id });
    if (await redis.set(challengeKey(challenge.challengeId), JSON.stringify(challenge), "PX", 120_000, "NX") !== "OK")
      throw new Error("CONNECTOR_UPGRADE_CHALLENGE_STORE_UNAVAILABLE");
    return res.json({ success: true, data: { challenge } });
  } catch {
    return res.status(409).json({ success: false, error: "Connector upgrade device challenge is unavailable." });
  }
};

export const verifyConnectorUpgradeProof = async (req: AuthRequest, res: Response) => {
  res.setHeader("Cache-Control", "no-store");
  try {
    const { challengeId, signature } = z.object({ challengeId: z.string().uuid(),
      signature: z.string().regex(/^[A-Za-z0-9_-]{86}$/) }).strict().parse(req.body);
    const { binding, publicKeyPem, sourceVersion: observedVersion, stoppedFenceRequestId } = await trustedBinding(req);
    const redis = await getRedisClient();
    if (!redis) throw new Error("CONNECTOR_UPGRADE_CHALLENGE_STORE_UNAVAILABLE");
    const raw = await redis.eval('local v=redis.call("GET",KEYS[1]); if v then redis.call("DEL",KEYS[1]); end; return v', 1, challengeKey(challengeId));
    if (typeof raw !== "string") throw new Error("CONNECTOR_UPGRADE_DEVICE_PROOF_INVALID");
    const challenge = upgradeChallengeSchema.parse(JSON.parse(raw));
    if (challenge.challengeId !== challengeId) throw new Error("CONNECTOR_UPGRADE_DEVICE_PROOF_INVALID");
    const attempt = await redis.get(upgradeAttemptKey(challenge.attemptId));
    const original = attempt && JSON.parse(attempt);
    const stopped = original?.upgradeMode === "OFFLINE_EXISTING_INSTALL" ? stoppedArtifacts.parse(original) : null;
    const stoppedFenceMatches = stopped && original.fenceRequestId === stoppedFenceRequestId;
    const sourceVersion = stoppedFenceMatches ? stopped.sourceVersion : observedVersion;
    if (!original || Object.entries(binding).some(([key, value]) => original[key] !== value) ||
        (stopped && !stoppedFenceMatches && challenge.currentVersion !== original.targetVersion) ||
        original.sourceVersion !== challenge.sourceVersion || original.targetVersion !== challenge.targetVersion ||
        typeof original.historicalSession !== "boolean" ||
        !sourceVersion || challenge.currentVersion !== sourceVersion || ![original.sourceVersion, original.targetVersion].includes(sourceVersion))
      throw new Error("CONNECTOR_UPGRADE_DEVICE_PROOF_INVALID");
    const release = getConnectorReleaseManifest().releases.find(item => item.version === challenge.targetVersion);
    const certified = release?.publishedAt != null && release.productionSignedAvailable && release.platforms.windows?.installationScope === "certified-upgrade";
    const unpublished = release?.publishedAt === null && !release.productionSignedAvailable && !release.platforms.windows;
    if ((!certified && !(unpublished && matchesConnectorUpgradeCertification({ ...original, attemptId: challenge.attemptId }, Date.now(), !!stopped))) ||
        (stopped && certified && (release.platforms.windows?.sha256 !== stopped.installerSha256 ||
          !isCertifiedUpgradeSource(challenge.targetVersion, stopped.sourceVersion, stopped.sourceSha256))) ||
        !newer(challenge.targetVersion, original.sourceVersion))
      throw new Error("CONNECTOR_UPGRADE_DEVICE_PROOF_INVALID");
    const proof = verifyUpgradeDeviceChallenge({ challenge, signature, publicKeyPem,
      binding: { ...binding, attemptId: challenge.attemptId, sourceVersion: original.sourceVersion,
        currentVersion: sourceVersion, targetVersion: challenge.targetVersion } });
    if (await redis.set(upgradeProofKey(challengeId), JSON.stringify({ challenge, proofSha256: proof.proofSha256, publicKeyPem }),
      "PX", Math.max(1, Date.parse(challenge.expiresAt) - Date.now()), "NX") !== "OK")
      throw new Error("CONNECTOR_UPGRADE_DEVICE_PROOF_INVALID");
    return res.json({ success: true, attemptId: challenge.attemptId, challengeId, proofSha256: proof.proofSha256 });
  } catch {
    return res.status(403).json({ success: false, error: "Connector upgrade device proof was rejected." });
  }
};
