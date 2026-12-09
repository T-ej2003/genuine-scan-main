const assert = require("node:assert/strict");
const { test } = require("node:test");
const v = require("./fixtures/bounded-print-execution-recovery-v1.json");
const strict = require("./fixtures/legacy-print-execution-clearance-v1.json");
const bounded = require("../dist/services/boundedPrintRecoveryWire");
const { legacyClearanceDigest, verifyLegacyClearanceProof, legacyClearanceRelease } = require("../dist/services/legacyPrintClearanceWire");

const context = { ...v, now: new Date(v.now), currentAgentSessionId: v.challenge[2] };
const activation = { ...context, now: new Date(v.activation.statement[8]), fenceSha256: v.evidence[7],
  deviceSha256: legacyClearanceDigest(v.profile[1][5]) };

test("bounded canonical vectors bind the original registration, missing-reference attempt and successor", () => {
  assert.ok(v.obligations[3].some(attempt => attempt[8] === null));
  for (const vector of [v.capability, v.proof, v.activation]) {
    assert.equal(Buffer.from(JSON.stringify(vector.statement)).toString("hex"), vector.signingBytesHex);
  }
  const capability = { ...context, agentId: v.obligations[1][3], deviceFingerprint: v.obligations[1][4] };
  assert.deepEqual(bounded.verifyBoundedRecoveryCapability(v.capability.statement, v.capability.signature, capability), v.capability.statement);
  const proof = bounded.verifyBoundedRecoveryProof(v.proof.envelopeBase64url, context);
  assert.equal(proof.envelopeSha256, v.release[8]);
  assert.deepEqual(proof.coverage, v.journal);
  assert.deepEqual(bounded.boundedRecoveryRelease.parse(v.release), v.release);
  assert.deepEqual(bounded.verifyBoundedRecoveryActivation(v.activation.statement, v.activation.signature, activation), v.activation.statement);
  assert.deepEqual(bounded.boundedRecoveryActivated.parse(v.activated), v.activated);
});

for (const vector of v.negative) {
  test(`bounded evidence rejects ${vector.name}`, () => {
    assert.throws(() => bounded.verifyBoundedRecoveryProof(vector.envelopeBase64url, context));
  });
}

test("strict and bounded evidence and release are not interchangeable", () => {
  assert.throws(() => verifyLegacyClearanceProof(v.proof.envelopeBase64url, strict));
  assert.throws(() => bounded.verifyBoundedRecoveryProof(strict.proof.envelopeBase64url, context));
  assert.throws(() => legacyClearanceRelease.parse(v.release));
  assert.throws(() => bounded.boundedRecoveryRelease.parse(strict.release));
});

test("expired windows, reconnect and changed fences reject stale messages", () => {
  assert.throws(() => bounded.verifyBoundedRecoveryProof(v.proof.envelopeBase64url, { ...context, now: new Date(v.challenge[9]) }));
  assert.throws(() => bounded.verifyBoundedRecoveryProof(v.proof.envelopeBase64url, { ...context, currentAgentSessionId: v.release[1] }));
  assert.throws(() => bounded.verifyBoundedRecoveryActivation(v.activation.statement, v.activation.signature, { ...activation, fenceSha256: "0".repeat(64) }));
  assert.throws(() => bounded.verifyBoundedRecoveryActivation(v.activation.statement, v.activation.signature, { ...activation, currentAgentSessionId: v.release[1] }));
});
