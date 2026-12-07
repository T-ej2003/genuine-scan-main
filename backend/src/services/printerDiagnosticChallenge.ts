import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes, randomInt } from "node:crypto";
import { buildKnownGoodDiagnosticZplPayload } from "../printing/printPayloadSafety";
import { getJwtSecretSet } from "../utils/secretConfig";

const digest = (payload: string) => createHash("sha256").update(payload).digest("hex");
const derive = (secret: string, purpose: string) =>
  createHmac("sha256", secret).update(`mscqr:printer-diagnostic:v1:${purpose}`).digest();
const mac = (secret: string, purpose: string, fields: string[]) =>
  createHmac("sha256", derive(secret, purpose)).update(JSON.stringify(fields)).digest("hex");
const byId = (id: string) => {
  const key = getJwtSecretSet().all.find(candidate => candidate.id === id);
  if (!key) throw new Error("DIAGNOSTIC_KEY_UNAVAILABLE");
  return key.value;
};

export const createDiagnosticChallenge = (scope: string[]) => {
  const code = randomInt(0, 1_000_000).toString().padStart(6, "0");
  const nonce = randomBytes(16).toString("hex");
  const payload = buildKnownGoodDiagnosticZplPayload()
    .replace("^FDDiagnostic 300dpi ZPL^FS", `^FDVerification code: ${code}^FS`)
    .replace("^XZ", `^FXmscqr-diagnostic-${nonce}^FS\n^XZ`);
  const payloadHash = digest(payload);
  const { id: verificationKeyId, value: secret } = getJwtSecretSet().current;
  const binding = JSON.stringify([...scope, payloadHash]);
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", derive(secret, "payload"), iv);
  cipher.setAAD(Buffer.from(binding));
  const bytes = Buffer.concat([cipher.update(payload, "utf8"), cipher.final()]);
  return {
    verificationMode: "OPERATOR_CHALLENGE",
    verificationKeyId,
    verificationBinding: binding,
    verifier: mac(secret, "verification", [binding, code]),
    sealedPayload: [iv, cipher.getAuthTag(), bytes].map(value => value.toString("base64url")).join("."),
    payloadHash,
  };
};

export const openDiagnosticPayload = (claim: {
  verificationKeyId: string;
  verificationBinding: string;
  sealedPayload: string;
  payloadHash: string;
}) => {
  const [iv, tag, bytes] = claim.sealedPayload.split(".").map(value => Buffer.from(value, "base64url"));
  const decipher = createDecipheriv("aes-256-gcm", derive(byId(claim.verificationKeyId), "payload"), iv);
  decipher.setAAD(Buffer.from(claim.verificationBinding));
  decipher.setAuthTag(tag);
  const payloadContent = Buffer.concat([decipher.update(bytes), decipher.final()]).toString("utf8");
  if (digest(payloadContent) !== claim.payloadHash) throw new Error("DIAGNOSTIC_PAYLOAD_MISMATCH");
  return payloadContent;
};

export const diagnosticAttempt = (input: {
  keyId: string; binding: string; code: string; actorId: string; idempotencyKey: string;
}) => {
  const secret = byId(input.keyId);
  return {
    candidate: mac(secret, "verification", [input.binding, input.code]),
    attemptKey: mac(secret, "request-key", [input.binding, input.actorId, input.idempotencyKey]),
    attemptFingerprint: mac(secret, "request-body", [input.binding, input.actorId, input.code]),
  };
};
