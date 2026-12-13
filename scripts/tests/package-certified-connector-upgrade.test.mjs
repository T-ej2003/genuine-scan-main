import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { createUpgradeCertification } from '../release/package-certified-connector-upgrade.mjs';
import { matchQualifiedCandidate, parseConnectorReleaseBinding } from '../release/stage-connector-bridge-candidate.mjs';

const digest = value => value.repeat(64);
const source = value => value.repeat(40);
const binding = {
  backendSourceSha: source('a'),
  signing: { runId: 11, artifactId: 12, sha256: digest('a') },
  qualification: [{ runId: 13, artifactId: 14, sha256: digest('b') }],
};
const predecessor = { version: '2026.12.6.1', runtimeSha256: digest('c'), installerSha256: digest('d'), signedRunId: 99 };
const candidate = { version: '2026.12.10.1', sources: [predecessor], certification: {
  targetSourceSha: source('b'), runtimeSha256: digest('e'), installerSha256: digest('f'),
  apiOrigin: 'https://mscqr.com', uiOrigin: 'https://mscqr.com',
  upgradeSources: [{ version: predecessor.version, runtimeSha256: predecessor.runtimeSha256 }],
} };
const passing = { result: 'PASS', originalRegistrationPreserved: true, configurationPreserved: true,
  journalAndReceiptsPreserved: true, uncertainWorkProtected: true, physicalSubmissions: 0 };
const fixture = () => ({
  scope: 'real-machine-certified-upgrade', applicationSourceSha: binding.backendSourceSha,
  target: { version: candidate.version, ...candidate.certification, signingRunId: 11, signingArtifactId: 12 },
  predecessor: { ...predecessor }, qualificationRunId: 13, qualificationArtifactId: 14,
  upgrade: { ...passing, installedRuntimeSha256: candidate.certification.runtimeSha256,
    authenticatedReconnect: true, evidenceSha256: digest('1'), backendAuditSha256: digest('2') },
  rollback: { ...passing, restoredRuntimeSha256: predecessor.runtimeSha256,
    evidenceSha256: digest('3'), backendAuditSha256: digest('4') },
});
const workflowSourceSha = source('c');

function reviewed(record, expectedDigest) {
  const bytes = Buffer.from(JSON.stringify(record));
  const reviewSha256 = expectedDigest ?? createHash('sha256').update(bytes).digest('hex');
  return createUpgradeCertification(bytes, reviewSha256, candidate, binding, workflowSourceSha);
}

test('binds the three source identities and emits only redacted acceptance hashes', () => {
  const record = fixture();
  record.upgrade.deviceId = 'test-device';
  const result = reviewed(record);
  assert.equal(result.applicationSourceSha, binding.backendSourceSha);
  assert.equal(result.workflowSourceSha, workflowSourceSha);
  assert.equal(result.targetSourceSha, candidate.certification.targetSourceSha);
  assert.deepEqual(result.sources, [predecessor]);
  assert.equal(result.realMachineAcceptance.sources[0].rollbackEvidenceSha256, digest('3'));
  assert.equal(JSON.stringify(result).includes('test-device'), false);
});

for (const [label, tamper] of [
  ['hosted qualification in place of real acceptance', r => { r.scope = 'upgrade-qualification-only'; }],
  ['wrong signed source', r => { r.target.targetSourceSha = workflowSourceSha; }],
  ['wrong installer artifact', r => { r.target.signingArtifactId = 15; }],
  ['wrong hosted qualification', r => { r.qualificationRunId = 50; }],
  ['changed application source', r => { r.applicationSourceSha = workflowSourceSha; }],
  ['missing rollback', r => { delete r.rollback; }],
  ['failed rollback', r => { r.rollback.result = 'FAIL'; }],
  ['incorrect rollback runtime', r => { r.rollback.restoredRuntimeSha256 = digest('5'); }],
  ['lost journal', r => { r.upgrade.journalAndReceiptsPreserved = false; }],
  ['duplicate evidence', r => { r.rollback.evidenceSha256 = r.upgrade.evidenceSha256; }],
]) test(`rejects ${label}`, () => {
  const record = fixture();
  tamper(record);
  assert.throws(() => reviewed(record));
});

test('rejects any byte change to the approved review', () => {
  assert.throws(() => reviewed(fixture(), digest('0')), assert.AssertionError);
});

test('uses the same release and review path for a future build and a different published predecessor', () => {
  const version = '2031.2.3.4';
  const futureBinding = parseConnectorReleaseBinding(JSON.stringify({ ...binding, connectorSourceSha: source('9') }));
  const prior = { ...predecessor, version: '2030.1.2.3' };
  const signed = { ...candidate.certification, version, sourceSha: futureBinding.connectorSourceSha,
    scope: 'production-origin-build-only', runId: String(futureBinding.signing.runId) };
  const proof = { scope: 'upgrade-qualification-only', targetSignedRunId: futureBinding.signing.runId,
    targetVersion: version, targetSourceSha: signed.sourceSha, targetInstallerSha256: signed.installerSha256,
    targetRuntimeSha256: signed.runtimeSha256, sources: [prior] };
  const future = matchQualifiedCandidate(signed, proof, signed.installerSha256);
  const review = fixture();
  review.target = { ...review.target, version, ...future.certification };
  review.predecessor = prior;
  const bytes = Buffer.from(JSON.stringify(review));
  const result = createUpgradeCertification(bytes, createHash('sha256').update(bytes).digest('hex'),
    future, futureBinding, workflowSourceSha);
  assert.equal(result.targetVersion, version);
  assert.deepEqual(result.sources, [prior]);
  assert.throws(() => matchQualifiedCandidate(signed, { ...proof, sources: [{ ...prior, version }] },
    signed.installerSha256), assert.AssertionError);
  assert.throws(() => parseConnectorReleaseBinding(JSON.stringify({ ...futureBinding, qualification: [futureBinding.signing] })),
    assert.AssertionError);
});
