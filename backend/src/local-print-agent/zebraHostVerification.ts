import { createHash, randomBytes } from "crypto";

export type ZebraAttemptBinding = {
  registrationId: string;
  printJobId: string;
  printItemId: string;
  attemptId: string;
  payloadHash: string;
  completionCorrelation?: string;
};

export type ZebraExchange = (printerId: string, payload: Buffer) => Promise<Buffer>;

const sha256 = (value: Buffer | string) => createHash("sha256").update(value).digest("hex");
const verificationText = "AUTHENTICITY CHECK";
const existingField = `^FD${verificationText}^FS`;
const supportedCommands = new Set(["XA", "XZ", "PW", "LL", "LH", "CI", "FO", "GB", "GF",
  "FS", "FB", "A0", "FD", "BQ", "FX"]);

export const prepareZebraHostVerification = (approvedPayload: string, binding: ZebraAttemptBinding) => {
  if (!Object.values(binding).every(value => value.length > 0) || sha256(approvedPayload) !== binding.payloadHash) {
    throw new Error("Zebra completion observation requires a matching approved attempt and payload.");
  }
  const format = approvedPayload.trim();
  const commands = format.match(/\^[A-Z0-9]{2}/g) || [];
  if (format.includes("~") || /[^\x09\x0a\x0d\x20-\x7e]/.test(format) ||
      !format.startsWith("^XA") || !format.endsWith("^XZ") || format.split("^").length !== commands.length + 1 ||
      commands.filter(command => command === "^XA" || command === "^XZ").length !== 2 ||
      commands.some(command => !supportedCommands.has(command.slice(1))) ||
      format.split(existingField).length !== 2) {
    throw new Error("Approved label format is incompatible with Zebra host verification.");
  }

  // Only the existing visible text field is numbered. The attempt marker is
  // sent back in the response header and adds no printed content to the label.
  if (binding.completionCorrelation !== undefined && !/^[a-f0-9]{64}$/.test(binding.completionCorrelation)) {
    throw new Error("Invalid server Zebra completion correlation.");
  }
  const correlation = binding.completionCorrelation ?? sha256(JSON.stringify([binding.registrationId, binding.printJobId,
    binding.printItemId, binding.attemptId, binding.payloadHash, randomBytes(16).toString("hex")]));
  const header = `MSCQR[${correlation}:`;
  const payload = Buffer.from(format.replace(existingField, `^FN9999${existingField}`).slice(0, -3) +
    `^HV9999,${verificationText.length},${header},],L^FS^XZ`, "ascii");
  return {
    correlation,
    payload,
    expected: Buffer.from(`${header}${verificationText}]`, "ascii"),
    submittedPayloadHash: sha256(payload),
  };
};

export const observeZebraLabel = async (printerId: string, approvedPayload: string, binding: ZebraAttemptBinding,
  exchange: ZebraExchange) => {
  const verification = prepareZebraHostVerification(approvedPayload, binding);
  const response = await exchange(printerId, verification.payload);
  // A duplicate, prefix, old response or an incomplete read has an ambiguous
  // physical outcome. Never resubmit while trying to obtain a better reply.
  if (!response.equals(verification.expected)) {
    throw Object.assign(new Error("The Zebra reply did not exclusively match the original attempt."), {
      errorCode: "physical_outcome_unconfirmed",
    });
  }
  const responseHash = sha256(response);
  return {
    binding: { ...binding },
    correlation: verification.correlation,
    deviceJobRef: `zebra-hv:${verification.correlation}`,
    submittedPayloadHash: verification.submittedPayloadHash,
    evidenceDigest: sha256(JSON.stringify([binding.payloadHash, verification.submittedPayloadHash, responseHash])),
    responseHash,
    bytesWritten: verification.payload.length,
  };
};

export type ZebraCompletionObservation = Awaited<ReturnType<typeof observeZebraLabel>>;
