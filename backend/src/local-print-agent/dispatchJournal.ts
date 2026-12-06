import { createHash, randomUUID } from "crypto";
import { constants, promises as fs } from "fs";
import os from "os";
import path from "path";

export const dispatchJournalRoot = () => process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR || path.join(os.homedir(), ".mscqr", "dispatch-journal");
export const inspectDispatchJournal = async () => {
  const root = dispatchJournalRoot();
  let names: string[];
  try { names = (await fs.readdir(root)).sort(); }
  catch (error: unknown) {
    if (fileErrorCode(error) === "ENOENT") return { count: 0, sha256: createHash("sha256").update("[]").digest("hex"), entries: [] };
    throw error;
  }
  if (!(await fs.lstat(root)).isDirectory()) throw dispatchReconciliationError();
  if (names.length > 10_000) throw dispatchReconciliationError();
  let bytes = 0;
  const origins = new Map<string, { printerId?: string; gatewayId?: string }>();
  const entries: { name: string; sha256: string; printJobId: string; printItemId: string; attemptId: string | null; state: string; gatewayId?: string }[] = [];
  for (const name of names) {
    if (!/^[a-f0-9]{64}(\.gateway-attempt)?\.json$/.test(name)) throw dispatchReconciliationError();
    const file = path.join(root, name);
    const stat = await fs.lstat(file);
    if (!stat.isFile() || stat.size > 1_048_576 || (bytes += stat.size) > 1_073_741_824) throw dispatchReconciliationError();
    const content = await fs.readFile(file);
    const after = await fs.lstat(file);
    if (content.length !== stat.size || !after.isFile() || after.size !== stat.size ||
        after.mtimeMs !== stat.mtimeMs || after.ino !== stat.ino) throw dispatchReconciliationError();
    let record: any;
    try { record = JSON.parse(content.toString("utf8")); } catch { throw dispatchReconciliationError(); }
    if (![2, 3].includes(record?.journalVersion) ||
        !["ATTEMPT_RESERVED", "PREPARING", "PRE_DISPATCH_FAILURE", "PRE_DISPATCH_REPORTED"].includes(record?.state) ||
        typeof record.printJobId !== "string" || typeof record.printItemId !== "string" ||
        (record.journalVersion === 3 && typeof record.attemptId !== "string") ||
        name !== `${dispatchReservationKey(record.testJobId ? `diagnostic:${record.testJobId}` : record.printJobId,
          record.testJobId ? `diagnostic:${record.testJobId}` : record.printItemId,
          record.journalVersion === 3 ? record.attemptId : undefined)}${name.endsWith(".gateway-attempt.json") ? ".gateway-attempt" : ""}.json`)
      throw dispatchReconciliationError();
    origins.set(name, { printerId: record.printerId, gatewayId: record.gatewayId });
    entries.push({ name, sha256: createHash("sha256").update(content).digest("hex"),
      printJobId: record.printJobId, printItemId: record.printItemId,
      attemptId: typeof record.attemptId === "string" ? record.attemptId : null, state: record.state });
  }
  for (const entry of entries) {
    const origin = origins.get(entry.name)!;
    if (entry.name.endsWith(".gateway-attempt.json")) {
      if (typeof origin.gatewayId !== "string" || !origin.gatewayId) throw dispatchReconciliationError();
      entry.gatewayId = origin.gatewayId;
      continue;
    }
    const guard = origins.get(entry.name.replace(/\.json$/, ".gateway-attempt.json"));
    if (origin.gatewayId !== undefined &&
        (typeof origin.gatewayId !== "string" || origin.gatewayId !== origin.printerId ||
          guard?.gatewayId !== origin.gatewayId)) throw dispatchReconciliationError();
    if (guard && typeof guard.gatewayId === "string" && guard.gatewayId === origin.printerId)
      entry.gatewayId = guard.gatewayId;
  }
  return { count: entries.length, sha256: createHash("sha256").update(JSON.stringify(entries.map(({ name, sha256 }) => [name, sha256]))).digest("hex"), entries };
};
export const dispatchReservationKey = (job: string, item: string, attemptId?: string) =>
  createHash('sha256').update(JSON.stringify(attemptId ? ['v3',job,item,attemptId] : ['v2',job,item])).digest('hex');
export const legacyDispatchKey = (item: string) => createHash('sha256').update(item).digest('hex');
export const dispatchReconciliationError = () => Object.assign(new Error('Prior dispatch evidence requires reconciliation; automatic replay refused.'),{errorCode:'dispatch_reconciliation_required'});
const fileErrorCode = (error: unknown) => error && typeof error === 'object' && 'code' in error ? error.code : undefined;

const syncDirectory = async (directory: string) => {
  const handle = await fs.open(directory, 'r');
  try { await handle.sync(); } finally { await handle.close(); }
};

// Existing governed reissue moves a PrintItem into a newly authorized PrintJob.
// The authenticated server delivery binds both IDs. Retain old evidence while
// allowing that explicit reissue; a redelivery of the same job stays blocked.
// Older item-only markers are ambiguous and always fail closed. They are never
// deleted or inferred to authorize a replacement from mutable file contents.
export const priorDispatchExists = async (input: {printJobId:string;printItemId:string;attemptId?:string}) => {
  try {await fs.lstat(path.join(dispatchJournalRoot(),`${dispatchReservationKey(input.printJobId,input.printItemId)}.json`));return true;}
  catch(error:unknown){if(fileErrorCode(error)!=='ENOENT')throw dispatchReconciliationError();}
  if (input.attemptId) {
    try {await fs.lstat(path.join(dispatchJournalRoot(),`${dispatchReservationKey(input.printJobId,input.printItemId,input.attemptId)}.json`));return true;}
    catch(error:unknown){if(fileErrorCode(error)!=='ENOENT')throw dispatchReconciliationError();}
  }
  try {
    await fs.lstat(path.join(dispatchJournalRoot(),`${legacyDispatchKey(input.printItemId)}.json`));
    return true;
  } catch(error:unknown){if(fileErrorCode(error)==='ENOENT')return false;throw dispatchReconciliationError();}
};

// A reservation is deliberately never automatically removed, including when
// the process dies before it can establish whether the printer received bytes.
// Reissue must use a newly governed job, not delete this evidence.
export const reserveAutomaticDispatch = async (input: {
  printJobId: string; printItemId: string; printerId: string; payloadHash: string; attemptId?: string; gatewayId?: string;
}): Promise<boolean> => {
  if (!input.printJobId || !input.printItemId || !input.printerId || !input.payloadHash) {
    throw new Error("Automatic dispatch identity is incomplete.");
  }
  const root = dispatchJournalRoot();
  let rootExists = true;
  try { await fs.lstat(root); } catch (error: unknown) {
    if (fileErrorCode(error) !== 'ENOENT') throw error;
    rootExists = false;
  }
  await fs.mkdir(root, { recursive: true, mode: 0o700 });
  if (!rootExists && process.platform !== 'win32') {
    // mkdir may have created several ancestors. Persist each new name before
    // relying on a reservation file inside the new journal directory.
    let directory = root;
    while (path.dirname(directory) !== directory) {
      await syncDirectory(path.dirname(directory));
      directory = path.dirname(directory);
    }
  }
  if(await priorDispatchExists(input))return false;
  const key = dispatchReservationKey(input.printJobId,input.printItemId,input.attemptId);
  let handle;
  try {
    // POSIX synchronizes the new file and its parent directory below. Node 24
    // does not expose O_SYNC in fs.constants on Windows; keep exclusive create
    // and FlushFileBuffers via handle.sync there. Windows directory fsync is
    // unsupported, so a power-loss claim for its namespace is not inferred.
    handle = await fs.open(path.join(root, `${key}.json`),
      process.platform === 'win32' ? 'wx' :
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_SYNC, 0o600);
  } catch (error: unknown) {
    if (fileErrorCode(error) === "EEXIST") return false;
    throw error;
  }
  const durabilityErrors: unknown[] = [];
  try {
    await handle.writeFile(JSON.stringify({ ...input, journalVersion:input.attemptId ? 3 : 2, state: "ATTEMPT_RESERVED", reservedAt: new Date().toISOString() }));
    await handle.sync();
    if (process.platform !== 'win32') await syncDirectory(root);
  } catch (error) {
    durabilityErrors.push(error);
  }
  try { await handle.close(); } catch (error) { durabilityErrors.push(error); }
  if (durabilityErrors.length) {
    // Creation already succeeded. Failed write, sync or close may leave a
    // durable or partial marker; never convert it into a retryable failure.
    throw Object.assign(new Error("Dispatch reservation could not be verified; reconciliation required."), {
      errorCode: "dispatch_reconciliation_required",
      cause: durabilityErrors.length === 1 ? durabilityErrors[0] : new AggregateError(durabilityErrors),
    });
  }
  return true;
};

type ReceiptAttempt = {
  printJobId: string;
  printItemId: string;
  attemptId: string;
  printerId: string;
  payloadHash: string;
};

// The local format stores the agreed signed wire envelope verbatim. Keep this
// outbox beside the flat reservation journal so existing reservation scans
// retain their meaning. The runtime must scope delivery to the current backend
// and registered identity before calling the delivery adapter.
const completionReceiptRoot = () => `${path.resolve(dispatchJournalRoot())}.completion-receipts-v1`;
const maxReceiptBytes = 64 * 1024;
const sha256 = (value: Buffer) => createHash("sha256").update(value).digest("hex");

const readOutboxFile = async (file: string): Promise<Buffer | null> => {
  try {
    const stat = await fs.lstat(file);
    if (!stat.isFile() || stat.size > 2 * maxReceiptBytes) throw dispatchReconciliationError();
    const bytes = await fs.readFile(file);
    if (bytes.length !== stat.size) throw dispatchReconciliationError();
    return bytes;
  } catch (error: unknown) {
    if (fileErrorCode(error) === "ENOENT") return null;
    throw error;
  }
};

const publishOutboxFile = async (file: string, bytes: Buffer) => {
  const directory = path.dirname(file);
  const stage = path.join(directory, `${randomUUID()}.part`);
  const handle = await fs.open(stage, "wx", 0o600);
  try {
    try { await handle.writeFile(bytes); await handle.sync(); }
    finally { await handle.close(); }
    try { await fs.link(stage, file); }
    catch (error: unknown) {
      if (fileErrorCode(error) !== "EEXIST") throw error;
      if (!(await readOutboxFile(file))?.equals(bytes)) throw dispatchReconciliationError();
    }
    if (process.platform !== "win32") await syncDirectory(directory);
  } finally { await fs.unlink(stage).catch(() => undefined); }
};

export async function fenceDiagnosticDispatch(testJobId: string, printerId: string, payloadHash: string) {
  const identity = `diagnostic:${testJobId}`;
  const reservation = { printJobId: identity, printItemId: identity, printerId, payloadHash };
  if (await reserveAutomaticDispatch(reservation)) return;
  const key = dispatchReservationKey(identity, identity);
  const original = await readOutboxFile(path.join(dispatchJournalRoot(), `${key}.json`));
  if (!original) throw dispatchReconciliationError();
  const record = JSON.parse(original.toString("utf8"));
  if (record.journalVersion !== 2 || record.state !== "ATTEMPT_RESERVED" ||
      Object.entries(reservation).some(([field, value]) => record[field] !== value)) {
    throw dispatchReconciliationError();
  }
}

export const persistOriginalCompletionReceipt = async (attempt: ReceiptAttempt, deliveryScope: string, signedEnvelope: Buffer) => {
  if (!attempt.attemptId || !deliveryScope || !/^[a-f0-9]{64}$/.test(deliveryScope) ||
      signedEnvelope.length === 0 || signedEnvelope.length > maxReceiptBytes) throw dispatchReconciliationError();
  const envelope = Buffer.from(signedEnvelope);
  const key = dispatchReservationKey(attempt.printJobId, attempt.printItemId, attempt.attemptId);
  const original = await readOutboxFile(path.join(dispatchJournalRoot(), `${key}.json`));
  if (!original) throw dispatchReconciliationError();
  const reservation = JSON.parse(original.toString("utf8"));
  if (reservation.journalVersion !== 3 || reservation.state !== "ATTEMPT_RESERVED" ||
      Object.entries(attempt).some(([field, value]) => !value || reservation[field] !== value))
    throw dispatchReconciliationError();

  const directory = completionReceiptRoot();
  await fs.mkdir(directory, { mode: 0o700 }).catch(error => {
    if (fileErrorCode(error) !== "EEXIST") throw error;
  });
  if (!(await fs.lstat(directory)).isDirectory()) throw dispatchReconciliationError();
  if (process.platform !== "win32") await syncDirectory(path.dirname(directory));
  const digest = sha256(envelope);
  await publishOutboxFile(path.join(directory, `${key}.receipt`), Buffer.from(JSON.stringify({
    deliveryScope, digest, envelope: envelope.toString("base64"),
  })));
  return digest;
};

export const deliverPendingCompletionReceipts = async (
  deliveryScope: string,
  deliver: (signedEnvelope: Buffer) => Promise<{ committedReceiptDigest: string }>,
  maxDeliveries = Number.POSITIVE_INFINITY,
  preview = false,
) => {
  const directory = completionReceiptRoot();
  let entries: string[];
  try {
    if (!(await fs.lstat(directory)).isDirectory()) throw dispatchReconciliationError();
    entries = await fs.readdir(directory);
  } catch (error: unknown) {
    if (fileErrorCode(error) === "ENOENT") return 0;
    throw error;
  }
  if (process.platform !== "win32") await syncDirectory(directory);
  const errors: unknown[] = [];
  let deliveries = 0;
  for (const entry of entries.filter(name => /^[a-f0-9]{64}\.receipt$/.test(name)).sort()) {
    if (deliveries >= maxDeliveries) break;
    try {
      const file = path.join(directory, entry);
      const bytes = await readOutboxFile(file);
      if (!bytes) throw dispatchReconciliationError();
      const record = JSON.parse(bytes.toString("utf8"));
      if (record.deliveryScope !== deliveryScope) continue;
      const envelope = Buffer.from(record.envelope, "base64");
      if (!envelope.length || sha256(envelope) !== record.digest) throw dispatchReconciliationError();
      const acknowledgement = Buffer.from(record.digest);
      const ackFile = `${file}.ack`;
      const previous = await readOutboxFile(ackFile);
      if (previous) {
        if (!previous.equals(acknowledgement)) throw dispatchReconciliationError();
        continue;
      }
      deliveries++;
      if (preview) continue;
      const result = await deliver(envelope);
      if (result.committedReceiptDigest !== record.digest) throw dispatchReconciliationError();
      await publishOutboxFile(ackFile, acknowledgement);
    } catch (error: unknown) {
      errors.push(error);
    }
  }
  if (errors.length === 1) throw errors[0];
  if (errors.length) throw new AggregateError(errors, "Completion receipt delivery remains pending.");
  return deliveries;
};

export const hasPendingCompletionReceipt = async (deliveryScope: string) =>
  (await deliverPendingCompletionReceipts(deliveryScope, async () => { throw new Error("Receipt preview cannot deliver."); }, 1, true)) > 0;
