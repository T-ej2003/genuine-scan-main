import { createPublicKey, randomBytes } from "node:crypto";
import { z } from "zod";
import {
  boundedRecoveryActivation, boundedRecoveryCapability, boundedRecoveryChallenge, boundedRecoveryProfile,
  boundedRecoveryRelease, verifyBoundedRecoveryActivation, verifyBoundedRecoveryProof,
} from "../services/boundedPrintRecoveryWire";
import {
  legacyClearanceDigest, legacyClearanceGeneration, legacyClearanceObligations, legacyClearanceScope,
} from "../services/legacyPrintClearanceWire";
import { signPrinterAgentPayload } from "../services/printerAgentSigningService";
import { protectWindowsLegacyRecovery, windowsBoundedClearanceCheckpoints } from "./executionGenerationFence";
import { type BoundedHostDisposition } from "./boundedHostDisposition";
import { readLegacyJournalCoverage } from "./legacyClearanceJournal";

type Profile = z.infer<typeof boundedRecoveryProfile>;
type Scope = z.infer<typeof legacyClearanceScope>;
type Obligations = z.infer<typeof legacyClearanceObligations>;
type Readback = z.infer<typeof boundedRecoveryActivation>[10];

export type BoundedWindowsQualification = {
  profile: Profile;
  scope: Scope;
  admittedSourceSha: string;
  hostDispositions: (obligations: Obligations) => Promise<BoundedHostDisposition[]>;
};

const control = z.object({
  requestId: z.string().uuid(), scope: legacyClearanceScope, generation: legacyClearanceGeneration,
  profileSha256: z.string().regex(/^[a-f0-9]{64}$/),
}).strict();
const capability = z.object({ type: z.literal("print_legacy_clearance_capability_accepted"), profile: boundedRecoveryProfile }).strict();
const preparation = control.extend({ type: z.literal("print_legacy_clearance_operator_prepare") });
const verification = control.extend({ type: z.literal("print_legacy_clearance_operator_verify") });
const challenged = z.object({ type: z.literal("print_legacy_clearance_challenge"), challenge: boundedRecoveryChallenge,
  obligations: legacyClearanceObligations }).strict();
const released = z.object({ type: z.literal("print_legacy_clearance_release"), release: boundedRecoveryRelease }).strict();
const activated = z.object({ type: z.literal("print_legacy_clearance_activated"), activation: z.unknown() }).strict();

export const createBoundedClearanceSocket = (input: BoundedWindowsQualification & {
  sessionId: string;
  privateKeyPem: string;
  drain: () => Promise<void>;
  observeCleared: () => Promise<{ pausedAt: string; readyAt: string }>;
  observeReady: () => Promise<string>;
  current: () => boolean;
  send: (frame: Record<string, unknown>) => void;
  now?: () => Date;
}) => {
  const profile = boundedRecoveryProfile.parse(input.profile);
  const base = profile[1];
  const scope = legacyClearanceScope.parse(input.scope);
  const profileHash = legacyClearanceDigest(profile);
  const scopeHash = legacyClearanceDigest(scope);
  const deviceHash = legacyClearanceDigest(base[5]);
  const now = input.now ?? (() => new Date());
  const publicKeyPem = createPublicKey(input.privateKeyPem).export({ type: "spki", format: "pem" }).toString();
  const check = () => {
    if (!input.current() || base[2] !== scope[2] || base[3] !== scope[5] || base[4] !== scope[6] ||
        input.admittedSourceSha !== base[6] || +now() < Date.parse(base[8]) || +now() >= Date.parse(base[9])) {
      throw new Error("BOUNDED_CAPABILITY_BINDING");
    }
  };
  const send = (frame: Record<string, unknown>) => { check(); input.send(frame); };
  const observation = (at: string, paused: boolean): Readback => [at, paused, [0, 0, 0], 0, deviceHash];
  let advertised = false;
  let accepted = false;
  let prepared: z.infer<typeof control> | undefined;
  let requested = false;
  let busy = false;
  let pending: { challengeHash: string; readyAt: string } | undefined;
  let generation: string | undefined;

  const advertise = () => {
    if (advertised) return;
    const statement = boundedRecoveryCapability.parse(["mscqr.print.bounded-recovery-capability.v1",
      scope[2], scope[3], scope[4], scope[5], input.sessionId, profileHash, base[6], randomBytes(32).toString("base64url"), now().toISOString()]);
    send({ type: "print_legacy_clearance_capability", statement,
      signature: signPrinterAgentPayload(input.privateKeyPem, JSON.stringify(statement)) });
    advertised = true;
  };

  const handle = async (frame: Record<string, unknown>) => {
    check();
    if (busy) throw new Error("BOUNDED_FRAME_IN_PROGRESS");
    busy = true;
    try {
      switch (frame.type) {
        case "print_legacy_clearance_capability_accepted": {
          if (!advertised || accepted || legacyClearanceDigest(capability.parse(frame).profile) !== profileHash) {
            throw new Error("BOUNDED_CAPABILITY_BINDING");
          }
          accepted = true;
          return true;
        }
        case "print_legacy_clearance_operator_prepare": {
          const command = preparation.parse(frame);
          if (!accepted || prepared || legacyClearanceDigest(command.scope) !== scopeHash || command.profileSha256 !== profileHash) {
            throw new Error("BOUNDED_OPERATOR_BINDING");
          }
          protectWindowsLegacyRecovery(scope, command.generation, true);
          await input.drain();
          send({ type: "print_legacy_clearance_operator_prepared", requestId: command.requestId });
          prepared = command;
          return true;
        }
        case "print_legacy_clearance_operator_verify": {
          const command = verification.parse(frame);
          if (!prepared || requested || prepared.requestId !== command.requestId || prepared.generation !== command.generation ||
              profileHash !== command.profileSha256 || scopeHash !== legacyClearanceDigest(command.scope)) {
            throw new Error("BOUNDED_OPERATOR_BINDING");
          }
          send({ type: "request_print_legacy_clearance", printJobId: scope[7] });
          requested = true;
          return true;
        }
        case "print_legacy_clearance_challenge": {
          const { challenge, obligations } = challenged.parse(frame);
          const verifyChallenge = () => {
            check();
            if (!prepared || !requested || pending || generation || challenge[2] !== input.sessionId ||
                challenge[10] !== prepared.requestId || challenge[4] !== prepared.generation ||
                challenge[4] !== obligations[2] || challenge[5] !== profileHash ||
                legacyClearanceDigest(challenge[3]) !== scopeHash || legacyClearanceDigest(obligations[1]) !== scopeHash ||
                challenge[6] !== legacyClearanceDigest(obligations) || Date.parse(challenge[8]) < Date.parse(base[8]) ||
                Date.parse(challenge[8]) > +now() || +now() >= Date.parse(challenge[9]) ||
                Date.parse(challenge[9]) - Date.parse(challenge[8]) > 120_000) throw new Error("BOUNDED_CHALLENGE_BINDING");
          };
          verifyChallenge();
          const journal = await readLegacyJournalCoverage(obligations);
          const rows = await input.hostDispositions(obligations);
          if (rows.length !== obligations[3].length || rows.some((row, index) => {
            const attempt = obligations[3][index];
            return row[0] !== attempt[0] || row[1] !== attempt[1] || row[2] !== attempt[3] ||
              !["HOST_TRANSFER_COMPLETED", "HOST_CANCELLATION_DRAINED"].includes(row[3]) ||
              !/^[a-f0-9]{64}$/.test(row[4]) || !Number.isFinite(Date.parse(row[5])) ||
              Date.parse(row[5]) < Date.parse(attempt[6]) || Date.parse(row[5]) > +now();
          }) || new Set(rows.map(row => row[4])).size !== rows.length) throw new Error("BOUNDED_HOST_DISPOSITION_REQUIRED");
          verifyChallenge();
          const challengeHash = legacyClearanceDigest(challenge);
          const checkpoints = windowsBoundedClearanceCheckpoints(challengeHash);
          const fence = checkpoints.establish(challenge, now());
          const barrierAt = now().toISOString();
          checkpoints.startNative();
          await input.drain();
          const drainedAt = now().toISOString();
          await journal.verifyUnchanged();
          verifyChallenge();
          const observed = await input.observeCleared();
          verifyChallenge();
          await journal.verifyUnchanged();
          if (JSON.stringify(rows) !== JSON.stringify(await input.hostDispositions(obligations))) {
            throw new Error("BOUNDED_HOST_EVIDENCE_CHANGED");
          }
          const coverage = ["mscqr.print.bounded-recovery-journal.v1", challenge[6],
            journal.coverage[2].map(([item, attempt, , hash, reserved]) => [item, attempt, hash, reserved])];
          const coverageHash = legacyClearanceDigest(coverage);
          const hostAccounting = legacyClearanceDigest(["mscqr.local.windows-host-accounting.v1",
            scope, challenge[4], fence, drainedAt, rows]);
          const evidence = ["mscqr.print.bounded-recovery-evidence.v1", challengeHash, challenge[6], coverageHash,
            profileHash, challenge[10], challenge[4], fence, barrierAt, drainedAt, hostAccounting, rows,
            observation(observed.pausedAt, true), observation(observed.readyAt, false)];
          const proof = ["mscqr.print.bounded-recovery-proof.v1", challengeHash, challenge[6], coverageHash,
            legacyClearanceDigest(evidence), observed.readyAt];
          const bytes = Buffer.from(JSON.stringify([proof, coverage, evidence,
            signPrinterAgentPayload(input.privateKeyPem, JSON.stringify(proof))]), "utf8");
          const envelopeBase64url = bytes.toString("base64url");
          const validated = verifyBoundedRecoveryProof(envelopeBase64url, { profile, obligations, challenge, publicKeyPem,
            currentAgentSessionId: input.sessionId, operatorRequestId: challenge[10], now: now() });
          checkpoints.recordProof(validated.envelopeSha256);
          send({ type: "print_legacy_clearance_proof", envelopeBase64url });
          return true;
        }
        case "print_legacy_clearance_release": {
          const { release } = released.parse(frame);
          if (!requested || !prepared || pending || generation || scopeHash !== legacyClearanceDigest(release[2]) ||
              release[3] !== prepared.generation || release[6] !== profileHash) throw new Error("BOUNDED_RELEASE_BINDING");
          const checkpoints = windowsBoundedClearanceCheckpoints(release[5]);
          const checkpoint = checkpoints.recordRelease(release, now());
          const fence = checkpoints.verify().barrier.digest;
          await input.drain();
          check();
          const ready = observation(await input.observeReady(), false);
          const releaseHash = legacyClearanceDigest(release);
          const statement = boundedRecoveryActivation.parse(["mscqr.print.bounded-recovery-activation.v1", releaseHash, scope[2],
            scope[5], input.sessionId, release[4], checkpoint.digest, randomBytes(32).toString("base64url"), now().toISOString(), fence, ready]);
          const signature = signPrinterAgentPayload(input.privateKeyPem, JSON.stringify(statement));
          verifyBoundedRecoveryActivation(statement, signature, { release, currentAgentSessionId: input.sessionId,
            fenceSha256: fence, deviceSha256: deviceHash, publicKeyPem, now: now() });
          send({ type: "activate_print_legacy_clearance", statement, signature });
          pending = { challengeHash: release[5], readyAt: ready[0] };
          return true;
        }
        case "print_legacy_clearance_activated": {
          if (!pending || generation || +now() - Date.parse(pending.readyAt) > 30_000) {
            throw new Error("BOUNDED_UNSOLICITED_OR_STALE_ACTIVATION");
          }
          const checkpoint = windowsBoundedClearanceCheckpoints(pending.challengeHash);
          const ack = checkpoint.recordActivated(activated.parse(frame).activation, input.sessionId);
          generation = ack.value[1][3];
          return true;
        }
        default: return false;
      }
    } finally { busy = false; }
  };
  return {
    advertise, handle, close: async () => undefined,
    activatedGeneration: () => {
      if (!generation || !pending || !input.current()) return undefined;
      check();
      const checkpoints = windowsBoundedClearanceCheckpoints(pending.challengeHash);
      return checkpoints.allows(scope[2], scope[5], generation) ? generation : undefined;
    },
  };
};
