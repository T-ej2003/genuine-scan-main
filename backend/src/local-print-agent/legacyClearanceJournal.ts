import { createHash } from "node:crypto";
import { promises as fs, constants } from "node:fs";
import path from "node:path";
import { dispatchJournalRoot, dispatchReservationKey } from "./dispatchJournal";
import { legacyClearanceDigest, legacyClearanceObligations } from "../services/legacyPrintClearanceWire";

type Obligations = ReturnType<typeof legacyClearanceObligations.parse>;
type JournalRow = [string, string, string, string, string];
export type LegacyJournalCoverage = ["mscqr.print.legacy-clearance-journal.v1", string, JournalRow[]];
const timestamp = (value: unknown): value is string => typeof value === "string" &&
  Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value;
const identity = (stat: Awaited<ReturnType<typeof fs.lstat>>) =>
  [stat.dev, stat.ino, stat.nlink, stat.size, stat.birthtimeMs, stat.mtimeMs, stat.ctimeMs].join(":");

const snapshot = async (name: string) => {
  const before = await fs.lstat(name);
  if (!before.isFile() || before.nlink !== 1 || before.size > 1_048_576) throw new Error("UNSAFE_JOURNAL_FILE");
  const file = await fs.open(name, constants.O_RDONLY | (constants.O_NOFOLLOW || 0));
  try {
    if (identity(await file.stat()) !== identity(before)) throw new Error("JOURNAL_CHANGED");
    const bytes = await file.readFile();
    const key = identity(before);
    if (bytes.length !== before.size || identity(await file.stat()) !== key ||
        identity(await fs.lstat(name)) !== key) throw new Error("JOURNAL_CHANGED");
    const record = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
    return { key, digest: createHash("sha256").update(bytes).digest("hex"), record };
  } finally {
    await file.close();
  }
};

const refuseExistingReceipt = async (root: string, file: string) => {
  try { await fs.lstat(path.join(root + ".completion-receipts-v1", file.replace(/\.json$/, ".receipt"))); }
  catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw error;
  }
  throw new Error("ORIGINAL_RECEIPT_REQUIRES_EXISTING_RECOVERY");
};

export const readLegacyJournalCoverage = async (input: unknown, root = path.resolve(dispatchJournalRoot())) => {
  const obligations = legacyClearanceObligations.parse(input);
  const [, scope, generation, attempts] = obligations;
  const directory = await fs.lstat(root);
  if (!directory.isDirectory() || !attempts.some(attempt => attempt[8] === null)) throw new Error("JOURNAL_COVERAGE");
  const files = attempts.map(([item, id]) => dispatchReservationKey(scope[7], item, id) + ".json");
  const expected = [...files].sort();
  const verifyDirectory = async () => {
    const current = await fs.lstat(root);
    if (!current.isDirectory() || identity(current) !== identity(directory) ||
        JSON.stringify((await fs.readdir(root)).sort()) !== JSON.stringify(expected)) {
      throw new Error("UNEXPECTED_OR_MISSING_JOURNAL");
    }
  };
  await verifyDirectory();

  const confirmations: { file: string; key: string; digest: string }[] = [];
  const rows: JournalRow[] = [];
  const refs = new Set<string>();
  const prefix = `winspool-id:${scope[6]}:`;
  let previous = "";
  for (let i = 0; i < attempts.length; i++) {
    const [item, attempt, , payload, originalGeneration, issued, dispatched, acked, ref] = attempts[i];
    const key = item + attempt;
    if (key <= previous || Date.parse(issued) > Date.parse(dispatched) || Date.parse(dispatched) > Date.parse(acked) ||
        (originalGeneration !== null && BigInt(originalGeneration) > BigInt(generation))) throw new Error("JOURNAL_COVERAGE");
    previous = key;
    if (ref) {
      if (!ref[0].startsWith(prefix) || !/^[1-9][0-9]{0,9}$/.test(ref[0].slice(prefix.length)) ||
          refs.has(ref[0])) throw new Error("SPOOL_COVERAGE");
      refs.add(ref[0]);
    }
    const file = files[i];
    await refuseExistingReceipt(root, file);
    const original = await snapshot(path.join(root, file));
    const r = original.record;
    if (r?.journalVersion !== 3 || r.state !== "ATTEMPT_RESERVED" || r.printJobId !== scope[7] ||
        r.printItemId !== item || r.attemptId !== attempt || r.printerId !== scope[6] || r.payloadHash !== payload ||
        !timestamp(r.reservedAt) || Date.parse(r.reservedAt) > Date.parse(dispatched)) throw new Error("JOURNAL_BINDING");
    confirmations.push({ file, key: original.key, digest: original.digest });
    rows.push([item, attempt, file, original.digest, r.reservedAt]);
  }

  const verifyUnchanged = async () => {
    await verifyDirectory();
    for (const expected of confirmations) {
      await refuseExistingReceipt(root, expected.file);
      const check = await snapshot(path.join(root, expected.file));
      if (check.key !== expected.key || check.digest !== expected.digest) throw new Error("JOURNAL_CHANGED");
    }
    await verifyDirectory();
  };
  await verifyUnchanged();
  const coverage: LegacyJournalCoverage = ["mscqr.print.legacy-clearance-journal.v1", legacyClearanceDigest(obligations), rows];
  return { coverage, verifyUnchanged };
};
