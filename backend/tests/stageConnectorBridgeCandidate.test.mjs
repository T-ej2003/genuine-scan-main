import assert from 'node:assert/strict';
import test from 'node:test';
import { addUnpublishedCandidate } from '../../.github/workflows/connector-candidate/stage-connector-bridge-candidate.mjs';

const predecessor = { version: '2026.12.6.1', runtimeSha256: '1'.repeat(64), installerSha256: '2'.repeat(64), signedRunId: 10 };
const source = { version: '2026.12.10.1', sourceSha: 'a'.repeat(40), runtimeSha256: '3'.repeat(64),
  apiOrigin: 'https://mscqr.com', uiOrigin: 'https://mscqr.com', scope: 'production-origin-build-only', runId: '11' };
const proof = { scope: 'upgrade-qualification-only', targetVersion: source.version, targetSourceSha: source.sourceSha,
  targetSignedRunId: 11, targetInstallerSha256: '4'.repeat(64), targetRuntimeSha256: source.runtimeSha256, sources: [predecessor] };

const manifestFixture = () => ({ latestVersion: predecessor.version, releases: [
  { version: predecessor.version, publishedAt: '2026-12-06', platforms: { windows: { sha256: predecessor.installerSha256 } } },
] });
const current = { version: predecessor.version, sha256: predecessor.installerSha256 };

test('adds certification without changing the public predecessor, and restaging is idempotent', () => {
  const manifest = manifestFixture();
  const candidate = addUnpublishedCandidate(manifest, current, source, proof, proof.targetInstallerSha256);
  assert.deepEqual(manifest, { ...manifestFixture(), releases: [...manifestFixture().releases,
    { version: source.version, publishedAt: null, summary: 'Pending controlled upgrade acceptance', platforms: {}, certification: candidate.certification }] });
  assert.deepEqual(addUnpublishedCandidate(manifest, current, source, proof, proof.targetInstallerSha256), candidate);
  assert.equal(manifest.releases.length, 2);
});

test('rejects substitution across signing, qualification, production origin and current predecessor', () => {
  for (const [signed, qualified, publicRelease, digest] of [
    [source, { ...proof, targetSignedRunId: 12 }, current, proof.targetInstallerSha256],
    [source, { ...proof, targetSourceSha: 'b'.repeat(40) }, current, proof.targetInstallerSha256],
    [source, { ...proof, targetRuntimeSha256: '5'.repeat(64) }, current, proof.targetInstallerSha256],
    [source, proof, current, '6'.repeat(64)],
    [{ ...source, apiOrigin: 'https://127.0.0.1:18443' }, proof, current, proof.targetInstallerSha256],
    [source, proof, { ...current, sha256: '7'.repeat(64) }, proof.targetInstallerSha256],
    [source, { ...proof, sources: [] }, current, proof.targetInstallerSha256],
  ]) {
    const manifest = manifestFixture();
    assert.throws(() => addUnpublishedCandidate(manifest, publicRelease, signed, qualified, digest), assert.AssertionError);
    assert.deepEqual(manifest, manifestFixture());
  }
});

test('never replaces an existing downloadable target or conflicting candidate certification', () => {
  for (const record of [
    { publishedAt: '2026-12-10', platforms: {} },
    { publishedAt: null, platforms: { windows: {} } },
    { publishedAt: null, platforms: {}, certification: { installerSha256: '8'.repeat(64) } },
  ]) {
    const manifest = manifestFixture();
    manifest.releases.push({ version: source.version, ...record });
    assert.throws(() => addUnpublishedCandidate(manifest, current, source, proof, proof.targetInstallerSha256), assert.AssertionError);
  }
});
