import { createHash, createPublicKey } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open } from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { legacyClearanceDigest, legacyClearanceObligations, legacyClearanceScope } from "../services/legacyPrintClearanceWire";
import { verifyPrinterAgentPayloadSignature } from "../services/printerAgentSigningService";
import { dispatchReservationKey } from "./dispatchJournal";

const digest = z.string().regex(/^[a-f0-9]{64}$/);
const record = z.tuple([z.literal("mscqr.local.windows-host-disposition.v1"),
  legacyClearanceScope, z.string().uuid(), z.string().uuid(), digest,
  z.enum(["HOST_TRANSFER_COMPLETED", "HOST_CANCELLATION_DRAINED"]), digest, z.string().datetime({ precision: 3 }).refine(value => new Date(value).toISOString() === value),
]);
const envelope = z.tuple([record, z.string().regex(/^[A-Za-z0-9_-]{86}$/).refine(value => {
  const bytes = Buffer.from(value, "base64url");
  return bytes.length === 64 && bytes.toString("base64url") === value;
})]);
type Obligations = z.infer<typeof legacyClearanceObligations>;
type Observation = z.infer<typeof record>;
export type BoundedHostDisposition = [string, string, string, Observation[5], string, string];

const identity = (value: Awaited<ReturnType<typeof lstat>>) =>
  [value.dev, value.ino, value.nlink, value.size, value.mtimeMs, value.ctimeMs].join(":");

const readOriginal = async (filename: string) => {
  const before = await lstat(filename);
  if (!before.isFile() || before.nlink !== 1 || before.size > 16 * 1024) throw new Error("BOUNDED_HOST_EVIDENCE_UNSAFE");
  const file = await open(filename, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    const expected = identity(before);
    if (identity(await file.stat()) !== expected) throw new Error("BOUNDED_HOST_EVIDENCE_CHANGED");
    const bytes = await file.readFile();
    if (bytes.length !== before.size || identity(await file.stat()) !== expected || identity(await lstat(filename)) !== expected) {
      throw new Error("BOUNDED_HOST_EVIDENCE_CHANGED");
    }
    return bytes;
  } finally { await file.close(); }
};

// Read original signed records from an independently approved host-evidence
// collector. This code never promotes spool acceptance, queue absence, numeric
// job status, or operator input into a collector record.
export const readBoundedHostDispositions = async (
  directory: string, publicKeyPem: string, obligations: Obligations,
) => {
  if (!path.isAbsolute(directory) || !(await lstat(directory)).isDirectory() ||
      createPublicKey(publicKeyPem).asymmetricKeyType !== "ed25519") throw new Error("BOUNDED_HOST_COLLECTOR_NOT_QUALIFIED");
  const scope = obligations[1];
  const rows: BoundedHostDisposition[] = [];
  const originals: { filename: string; sha256: string }[] = [];
  for (const [item, attempt, , payloadHash, , , dispatched] of obligations[3]) {
    const filename = path.join(directory, dispatchReservationKey(scope[7], item, attempt) + ".json");
    const bytes = await readOriginal(filename);
    const [statement, signature] = envelope.parse(JSON.parse(bytes.toString("utf8")));
    const canonical = JSON.stringify(statement);
    if (!bytes.equals(Buffer.from(JSON.stringify([statement, signature]), "utf8")) ||
        legacyClearanceDigest(statement[1]) !== legacyClearanceDigest(scope) ||
        statement[2] !== item || statement[3] !== attempt || statement[4] !== payloadHash ||
        Date.parse(statement[7]) < Date.parse(dispatched) ||
        !verifyPrinterAgentPayloadSignature({ publicKeyPem, payload: canonical, signature })) {
      throw new Error("BOUNDED_HOST_EVIDENCE_BINDING");
    }
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    originals.push({ filename, sha256 });
    rows.push([item, attempt, payloadHash, statement[5], sha256, statement[7]]);
  }
  // One underlying native observation cannot cover multiple attempts.
  const nativeObservations = new Set<string>();
  for (const file of originals) {
    const bytes = await readOriginal(file.filename);
    const [statement] = envelope.parse(JSON.parse(bytes.toString("utf8")));
    if (createHash("sha256").update(bytes).digest("hex") !== file.sha256 || nativeObservations.has(statement[6])) {
      throw new Error("BOUNDED_HOST_EVIDENCE_CONFLICT");
    }
    nativeObservations.add(statement[6]);
  }
  return rows;
};
