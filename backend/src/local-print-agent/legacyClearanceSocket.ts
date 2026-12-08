import { createPublicKey, randomBytes } from "node:crypto";
import { z } from "zod";
import { signPrinterAgentPayload } from "../services/printerAgentSigningService";
import { recoveryWireBytes } from "../services/printRecoveryWire";
import {
  legacyClearanceActivation, legacyClearanceCapability, legacyClearanceChallenge, legacyClearanceDigest,
  legacyClearanceObligations, legacyClearanceProfile, legacyClearanceRelease, verifyLegacyClearanceProof,
} from "../services/legacyPrintClearanceWire";
import { readLegacyJournalCoverage } from "./legacyClearanceJournal";
import type { createLegacyClearanceCheckpoints } from "./legacyClearanceCheckpoints";

type Profile = z.infer<typeof legacyClearanceProfile>;
type Challenge = z.infer<typeof legacyClearanceChallenge>;
type Obligations = z.infer<typeof legacyClearanceObligations>;
type Checkpoints = ReturnType<typeof createLegacyClearanceCheckpoints>;
type Status = [boolean, number, number, number];
type SpoolDisposition = [string, string, string, string, string, "CANCELLED" | "ALREADY_TERMINAL"];

export type LegacyNativeEvidence = {
  device: Profile[5];
  drainedAt: string;
  isolationSha256: string;
  exclusiveFrom: string;
  startedAt: string;
  observedAt: string;
  spool: SpoolDisposition[];
  before: Status;
  paused: Status;
  resumed: Status;
};

// A future qualified provider must hold exclusive device access and the existing
// submission mutex throughout this call. No provider is installed by default.
export type QualifiedLegacyNativeProvider = (input: {
  profile: Profile;
  challenge: Challenge;
  obligations: Obligations;
  verifyJournal: () => Promise<void>;
  isSessionCurrent: () => boolean;
}) => Promise<LegacyNativeEvidence>;

export const disabledLegacyNativeClearance: QualifiedLegacyNativeProvider = async () => {
  throw new Error("LEGACY_CLEARANCE_EXCLUSIVE_DEVICE_ISOLATION_NOT_QUALIFIED");
};

const capabilityAccepted = z.object({ type: z.literal("print_legacy_clearance_capability_accepted"), profile: legacyClearanceProfile }).strict();
const challenged = z.object({ type: z.literal("print_legacy_clearance_challenge"),
  challenge: legacyClearanceChallenge, obligations: legacyClearanceObligations }).strict();
const released = z.object({ type: z.literal("print_legacy_clearance_release"), release: legacyClearanceRelease }).strict();
const activated = z.object({ type: z.literal("print_legacy_clearance_activated"), activation: z.unknown() }).strict();
const wire = (record: unknown) => {
  const bytes = Buffer.from(JSON.stringify(record), "utf8");
  if (bytes.length > 64 * 1024) throw new Error("CANONICAL_BYTES");
  return bytes;
};

export const buildNativeLegacyProof = (input: {
  challenge: Challenge;
  obligations: Obligations;
  profile: Profile;
  coverage: Awaited<ReturnType<typeof readLegacyJournalCoverage>>["coverage"];
  observation: LegacyNativeEvidence;
  barrierDigest: string;
  barrierEstablishedAt: string;
  privateKeyPem: string;
  now: Date;
}) => {
  const { challenge, obligations, profile, coverage, observation } = input;
  const challengeDigest = legacyClearanceDigest(challenge);
  const obligationsDigest = legacyClearanceDigest(obligations);
  const coverageDigest = legacyClearanceDigest(coverage);
  const evidence = ["mscqr.print.legacy-clearance-native.v1", challengeDigest, obligationsDigest, coverageDigest,
    legacyClearanceDigest(profile), observation.device, challenge[4], input.barrierDigest, input.barrierEstablishedAt,
    observation.drainedAt, observation.isolationSha256, observation.exclusiveFrom, observation.startedAt,
    observation.observedAt, observation.spool, observation.before, observation.paused, observation.resumed];
  const statement = ["mscqr.print.legacy-clearance-proof.v1", challengeDigest, obligationsDigest, coverageDigest,
    legacyClearanceDigest(evidence), observation.observedAt];
  const base64url = wire([statement, coverage, evidence,
    signPrinterAgentPayload(input.privateKeyPem, recoveryWireBytes(statement).toString("utf8"))]).toString("base64url");
  const publicKeyPem = createPublicKey(input.privateKeyPem).export({ type: "spki", format: "pem" }).toString();
  const verified = verifyLegacyClearanceProof(base64url, {
    profile, obligations, challenge, currentAgentSessionId: challenge[2], publicKeyPem, now: input.now,
  });
  return { base64url, digest: verified.envelopeSha256 };
};

export const createLegacyClearanceSocket = (input: {
  scope: Obligations[1];
  profile: Profile;
  sessionId: string;
  admittedSourceSha: string;
  privateKeyPem: string;
  checkpoints: Checkpoints;
  native: QualifiedLegacyNativeProvider;
  send: (frame: Record<string, unknown>) => void;
  current: () => boolean;
  now?: () => Date;
  journalRoot?: string;
}) => {
  const now = input.now ?? (() => new Date());
  const approved = legacyClearanceProfile.parse(input.profile);
  const profileHash = legacyClearanceDigest(approved);
  const scopeHash = legacyClearanceDigest(input.scope);
  const assertCurrent = () => { if (!input.current()) throw new Error("LEGACY_CLEARANCE_SESSION_CLOSED"); };
  const checkProfile = () => {
    assertCurrent();
    if (approved[2] !== input.scope[2] || approved[3] !== input.scope[5] || approved[4] !== input.scope[6] ||
        approved[6] !== input.admittedSourceSha || Date.parse(approved[8]) > +now() || Date.parse(approved[9]) <= +now()) {
      throw new Error("CAPABILITY_BINDING");
    }
  };
  let capabilitySent = false;
  let requested = false;
  let busy = false;
  let pendingActivationDigest: string | undefined;
  let activatedInCurrentSession = false;

  const send = (frame: Record<string, unknown>) => {
    assertCurrent();
    if (frame.type !== "print_legacy_clearance_proof") wire(frame);
    input.send(frame);
  };

  const advertise = () => {
    if (capabilitySent || input.native === disabledLegacyNativeClearance) return;
    checkProfile();
    const [, , registration, agent, device, printer] = input.scope;
    const statement = legacyClearanceCapability.parse(["mscqr.print.legacy-clearance-capability.v1", registration,
      agent, device, printer, input.sessionId, profileHash, input.admittedSourceSha,
      randomBytes(32).toString("base64url"), now().toISOString()]);
    send({ type: "print_legacy_clearance_capability", statement,
      signature: signPrinterAgentPayload(input.privateKeyPem, recoveryWireBytes(statement).toString("utf8")) });
    capabilitySent = true;
  };

  const handle = async (frame: Record<string, unknown>) => {
    switch (frame.type) {
      case "print_legacy_clearance_capability_accepted": {
        checkProfile();
        if (!capabilitySent || requested || legacyClearanceDigest(capabilityAccepted.parse(frame).profile) !== profileHash) {
          throw new Error("CAPABILITY_BINDING");
        }
        requested = true;
        send({ type: "request_print_legacy_clearance", printJobId: input.scope[7] });
        return true;
      }
      case "print_legacy_clearance_challenge": {
        checkProfile();
        if (!requested || busy) throw new Error("UNSOLICITED_CLEARANCE_CHALLENGE");
        wire(frame);
        const { challenge, obligations } = challenged.parse(frame);
        const issued = Date.parse(challenge[8]);
        const expiry = Date.parse(challenge[9]);
        if (challenge[2] !== input.sessionId || legacyClearanceDigest(challenge[3]) !== scopeHash ||
            legacyClearanceDigest(obligations[1]) !== scopeHash || challenge[4] !== obligations[2] ||
            challenge[5] !== profileHash || challenge[6] !== legacyClearanceDigest(obligations) ||
            !(Date.parse(approved[8]) <= issued && issued <= +now() && +now() < expiry && expiry - issued <= 120000)) {
          throw new Error("CHALLENGE_BINDING");
        }
        busy = true;
        try {
          const barrierDigest = input.checkpoints.establish(challenge, now());
          const barrierEstablishedAt = now().toISOString();
          const journal = await readLegacyJournalCoverage(obligations, input.journalRoot);
          assertCurrent();
          if (+now() >= expiry) throw new Error("EXPIRED_CHALLENGE");
          input.checkpoints.startNative();
          const observation = await input.native({ profile: approved, challenge, obligations,
            verifyJournal: journal.verifyUnchanged, isSessionCurrent: input.current });
          await journal.verifyUnchanged();
          checkProfile();
          const proof = buildNativeLegacyProof({ challenge, obligations, profile: approved, coverage: journal.coverage,
            observation, barrierDigest, barrierEstablishedAt, privateKeyPem: input.privateKeyPem, now: now() });
          input.checkpoints.recordProof(proof.digest);
          send({ type: "print_legacy_clearance_proof", envelopeBase64url: proof.base64url });
        } finally { busy = false; }
        return true;
      }
      case "print_legacy_clearance_release": {
        checkProfile();
        if (!requested || busy) throw new Error("UNSOLICITED_CLEARANCE_RELEASE");
        wire(frame);
        const { release } = released.parse(frame);
        if (legacyClearanceDigest(release[2]) !== scopeHash || release[6] !== profileHash) throw new Error("RELEASE_BINDING");
        const checkpoint = input.checkpoints.recordRelease(release, now());
        const digest = legacyClearanceDigest(release);
        const statement = legacyClearanceActivation.parse(["mscqr.print.legacy-clearance-activation.v1",
          digest, input.scope[2], input.scope[5], input.sessionId, release[4], checkpoint.digest,
          randomBytes(32).toString("base64url"), now().toISOString()]);
        pendingActivationDigest = digest;
        send({ type: "activate_print_legacy_clearance", statement,
          signature: signPrinterAgentPayload(input.privateKeyPem, recoveryWireBytes(statement).toString("utf8")) });
        return true;
      }
      case "print_legacy_clearance_activated": {
        checkProfile();
        wire(frame);
        const { activation } = activated.parse(frame);
        if (!pendingActivationDigest || !Array.isArray(activation) || activation[1] !== pendingActivationDigest) {
          throw new Error("UNSOLICITED_CLEARANCE_ACTIVATION");
        }
        input.checkpoints.recordActivated(activation, input.sessionId);
        activatedInCurrentSession = true;
        pendingActivationDigest = undefined;
        return true;
      }
      default: return false;
    }
  };

  const activatedGeneration = () => {
    if (!activatedInCurrentSession) return undefined;
    try { checkProfile(); } catch { return undefined; }
    const { release, activated } = input.checkpoints.verify();
    if (!release || !activated || legacyClearanceDigest(release.value[1][2]) !== scopeHash ||
        release.value[1][6] !== profileHash) return undefined;
    return release.value[1][4];
  };
  return { advertise, handle, activatedGeneration };
};
