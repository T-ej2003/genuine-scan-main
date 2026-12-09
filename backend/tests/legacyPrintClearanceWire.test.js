const assert = require("node:assert/strict");
const { test } = require("node:test");
const vectors = require("./fixtures/legacy-print-execution-clearance-v1.json");
const {
  legacyClearanceDigest, legacyClearanceRelease, legacyClearanceActivated,
  verifyLegacyClearanceCapability, verifyLegacyClearanceProof, verifyLegacyClearanceActivation,
} = require("../dist/services/legacyPrintClearanceWire");

const { profile, obligations, challenge, publicKeyPem } = vectors;
const currentAgentSessionId = challenge[2];
const context = { profile, obligations, challenge, currentAgentSessionId, publicKeyPem, now: new Date(vectors.now) };
const activationContext = { release: vectors.release, currentAgentSessionId, publicKeyPem, now: new Date(vectors.activation.statement[8]) };
const capabilityContext = { ...context, agentId: obligations[1][3], deviceFingerprint: obligations[1][4], admittedConnectorSourceSha: profile[6] };

test("legacy clearance vectors match canonical bytes, digests and registered signatures", () => {
  for (const vector of [vectors.capability, vectors.proof, vectors.activation]) {
    assert.equal(Buffer.from(JSON.stringify(vector.statement), "utf8").toString("hex"), vector.signingBytesHex);
  }
  const result = verifyLegacyClearanceProof(vectors.proof.envelopeBase64url, context);
  for (const [key, value] of Object.entries({ profile, obligations, challenge, journal: result.coverage,
    evidence: result.evidence, release: vectors.release })) {
    assert.equal(legacyClearanceDigest(value), vectors.digests[key]);
  }
  assert.equal(result.envelopeSha256, vectors.digests.proofEnvelope);
  assert.deepEqual(legacyClearanceRelease.parse(vectors.release), vectors.release);
  assert.deepEqual(legacyClearanceActivated.parse(vectors.activated), vectors.activated);
  assert.deepEqual(verifyLegacyClearanceCapability(vectors.capability.statement, vectors.capability.signature, capabilityContext), vectors.capability.statement);
  assert.deepEqual(verifyLegacyClearanceActivation(vectors.activation.statement, vectors.activation.signature, activationContext), vectors.activation.statement);
});

for (const vector of vectors.negative) {
  test(`legacy clearance rejects ${vector.name}`, () => {
    assert.throws(() => verifyLegacyClearanceProof(vector.envelopeBase64url, { ...context, now: new Date(vector.now) }),
      { message: vector.rejection });
  });
}

for (const vector of vectors.negativeActivation) {
  test(`legacy activation rejects ${vector.name}`, () => {
    assert.throws(() => verifyLegacyClearanceActivation(vector.statement, vector.signature, activationContext), { message: "ACTIVATION_BINDING" });
  });
}

test("a connector cannot negotiate qualification for an unapproved build", () => {
  assert.throws(() => verifyLegacyClearanceCapability(vectors.capability.statement, vectors.capability.signature,
    { ...capabilityContext, admittedConnectorSourceSha: "0".repeat(40) }), { message: "CAPABILITY_BINDING" });
});
