import { createHash, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import {
  legacyClearanceActivated, legacyClearanceChallenge, legacyClearanceDigest, legacyClearanceRelease,
} from "../services/legacyPrintClearanceWire";

export type StrictChallenge = ReturnType<typeof legacyClearanceChallenge.parse>;
type StrictRelease = ReturnType<typeof legacyClearanceRelease.parse>;
const sha = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const isolationSchema = z.tuple([digest, digest, z.string().datetime({ precision: 3 })]);
const proofSchema = z.tuple([digest, digest]);
const absent = (e: unknown) => (e as NodeJS.ErrnoException).code === "ENOENT";

export const legacyBarrierBinding = (challenge: StrictChallenge) => legacyClearanceDigest([challenge[3], challenge[4]]);

// The old stop marker stays fenced even after a legacy acknowledgement. It is
// never converted into a v1 release or removed by this implementation.
export const createClearanceCheckpoints = <
  C extends readonly [string, string, string, StrictChallenge[3], ...string[]],
  R extends readonly [string, string, StrictRelease[2], ...string[]],
  A extends readonly [string, string, string, string],
>(
  contracts: { challenge: z.ZodType<C>; release: z.ZodType<R>; activated: z.ZodType<A>; binding: (challenge: C) => string },
  directory: string,
  readStopBinding: () => string,
  persistStopBinding: (challenge: C) => void,
) => {
  const barrierSchema = z.tuple([contracts.challenge, digest]);
  const releaseSchema = z.tuple([digest, contracts.release]);
  const activatedSchema = z.tuple([digest, contracts.activated]);
  const read = <T>(name: string, schema: z.ZodType<T>) => {
    const filename = path.join(directory, name);
    let before: fs.Stats;
    try { before = fs.lstatSync(filename); }
    catch (error: unknown) { if (absent(error)) return null; throw error; }
    if (!before.isFile() || before.size > 64 * 1024) throw new Error("INVALID_CHECKPOINT");
    const fd = fs.openSync(filename, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0));
    try {
      const opened = fs.fstatSync(fd);
      const bytes = fs.readFileSync(fd);
      const after = fs.lstatSync(filename);
      if ([opened, after, fs.fstatSync(fd)].some(s => !s.isFile() || s.ino !== before.ino ||
          s.dev !== before.dev || s.size !== before.size || s.mtimeMs !== before.mtimeMs || s.ctimeMs !== before.ctimeMs) ||
          bytes.length !== before.size) throw new Error("CHANGED_CHECKPOINT");
      const value = schema.parse(JSON.parse(bytes.toString("utf8")));
      if (!bytes.equals(Buffer.from(JSON.stringify(value)))) throw new Error("NONCANONICAL_CHECKPOINT");
      return { filename, value, digest: sha(bytes) };
    } finally { fs.closeSync(fd); }
  };

  const syncDirectory = () => {
    if (process.platform === "win32") return;
    const fd = fs.openSync(directory, "r");
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  };

  const publish = <T>(name: string, schema: z.ZodType<T>, value: T, allowExisting = true) => {
    const expected = Buffer.from(JSON.stringify(schema.parse(value)));
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    if (!fs.lstatSync(directory).isDirectory()) throw new Error("INVALID_CHECKPOINT_DIRECTORY");
    const stage = path.join(directory, randomUUID() + ".part");
    const fd = fs.openSync(stage, "wx", 0o600);
    try {
      try { fs.writeFileSync(fd, expected); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      try { fs.linkSync(stage, path.join(directory, name)); }
      catch (error: unknown) { if (!allowExisting || (error as NodeJS.ErrnoException).code !== "EEXIST") throw error; }
      syncDirectory();
      const stored = read(name, schema);
      if (!stored || stored.digest !== sha(expected)) throw new Error("CHECKPOINT_CONFLICT");
      return stored;
    } finally { fs.unlinkSync(stage); syncDirectory(); }
  };

  const verify = () => {
    if (!fs.lstatSync(directory).isDirectory()) throw new Error("INVALID_CHECKPOINT_DIRECTORY");
    const names = fs.readdirSync(directory);
    if (names.some(name => !["barrier.json","native-start.json","proof.json","operator-isolation.json","release.json","activated.json"].includes(name))) {
      throw new Error("INTERRUPTED_OR_UNKNOWN_CHECKPOINT");
    }
    const barrier = read("barrier.json", barrierSchema);
    if (!barrier || barrier.value[1] !== contracts.binding(barrier.value[0]) || readStopBinding() !== barrier.value[1]) {
      throw new Error("MISSING_OR_CHANGED_BARRIER");
    }
    const started = read("native-start.json", digest);
    const proof = read("proof.json", proofSchema);
    const isolation = read("operator-isolation.json", isolationSchema);
    const release = read("release.json", releaseSchema);
    const activated = read("activated.json", activatedSchema);
    const challenge = barrier.value[0];
    if (started && started.value !== barrier.digest || proof && (!started || proof.value[0] !== started.digest) ||
        isolation && (!proof || isolation.value[0] !== proof.digest) ||
        release && (!proof || release.value[0] !== proof.digest || !releaseMatches(release.value[1], challenge, proof.value[1])) ||
        activated && (!release || activated.value[0] !== release.digest ||
          activated.value[1][1] !== legacyClearanceDigest(release.value[1]) || activated.value[1][3] !== release.value[1][4])) {
      throw new Error("CHECKPOINT_CHAIN_MISMATCH");
    }
    return { barrier, started, proof, isolation, release, activated };
  };

  function releaseMatches(release: R, challenge: C, proofDigest: string) {
    return legacyClearanceDigest(release[2]) === legacyClearanceDigest(challenge[3]) &&
      release[3] === challenge[4] && release[5] === legacyClearanceDigest(challenge) &&
      release[6] === challenge[5] && release[7] === challenge[6] && release[8] === proofDigest &&
      Date.parse(release[9]) >= Date.parse(challenge[8]) && Date.parse(release[9]) < Date.parse(challenge[9]);
  }

  return {
    verify,
    establish: (challenge: C, now = new Date()) => {
      if (!(Date.parse(challenge[8]) <= +now && +now < Date.parse(challenge[9]))) throw new Error("EXPIRED_CHALLENGE");
      persistStopBinding(challenge);
      const binding = contracts.binding(challenge);
      if (readStopBinding() !== binding) throw new Error("BARRIER_REOPEN_FAILED");
      publish("barrier.json", barrierSchema, [challenge, binding]);
      const state = verify();
      // A used challenge can recover its existing server release, but it
      // cannot run another native adapter action on the same checkpoint.
      if (state.started) throw new Error("NATIVE_CLEARANCE_ALREADY_STARTED");
      return state.barrier.digest;
    },
    startNative: () => {
      const { barrier, started } = verify();
      if (started) throw new Error("NATIVE_CLEARANCE_ALREADY_STARTED");
      return publish("native-start.json", digest, barrier.digest, false);
    },
    recordProof: (proofDigest: string) => {
      const { started } = verify();
      if (!started) throw new Error("NATIVE_CLEARANCE_NOT_STARTED");
      publish("proof.json", proofSchema, [started.digest, proofDigest]);
      return verify();
    },
    recordOperatorIsolation: (evidenceSha256: string, exclusiveFrom: string) => {
      const { proof } = verify();
      if (!proof) throw new Error("LEGACY_OPERATOR_PROOF_REQUIRED");
      publish("operator-isolation.json", isolationSchema, [proof.digest, evidenceSha256, exclusiveFrom]);
    },
    recordRelease: (value: unknown, now = new Date()) => {
      const { barrier, proof } = verify();
      const release = contracts.release.parse(value);
      if (!proof || !releaseMatches(release, barrier.value[0], proof.value[1]) || Date.parse(release[9]) > +now) {
        throw new Error("RELEASE_BINDING");
      }
      publish("release.json", releaseSchema, [proof.digest, release]);
      return verify().release!;
    },
    recordActivated: (value: unknown, session: string) => {
      const { release } = verify();
      const ack = contracts.activated.parse(value);
      if (!release || ack[1] !== legacyClearanceDigest(release.value[1]) || ack[2] !== session || ack[3] !== release.value[1][4]) {
        throw new Error("ACTIVATED_BINDING");
      }
      if (!verify().activated) publish("activated.json", activatedSchema, [release.digest, ack]);
      return verify().activated!;
    },
    allows: (registration: string, savedPrinter: string, generation: string) => {
      const { activated, release } = verify();
      return Boolean(activated && release && release.value[1][2][2] === registration &&
        release.value[1][2][5] === savedPrinter && release.value[1][4] === generation);
    },
  };
};


export const createLegacyClearanceCheckpoints = (
  directory: string, readStopBinding: () => string, persistStopBinding: (challenge: StrictChallenge) => void,
) => createClearanceCheckpoints({ challenge: legacyClearanceChallenge, release: legacyClearanceRelease,
  activated: legacyClearanceActivated, binding: legacyBarrierBinding }, directory, readStopBinding, persistStopBinding);
