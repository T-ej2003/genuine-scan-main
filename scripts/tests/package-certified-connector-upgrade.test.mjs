import assert from 'node:assert/strict';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { readQualifiedUpgrade } from '../release/stage-connector-bridge-candidate.mjs';
import { createUpgradeCertification } from '../release/package-certified-connector-upgrade.mjs';
const digest = value => value.repeat(64);
const source = value => value.repeat(40);
const binding = { backendSourceSha: source('a'), signing: { runId: 11, artifactId: 12, sha256: digest('a') },
  qualification: [{ runId: 13, artifactId: 14, sha256: digest('b') }] };
const predecessor = { version: '2026.12.6.1', runtimeSha256: digest('c'), installerSha256: digest('d'), signedRunId: 99 };
const candidate = { version: '2026.12.31.1', sources: [predecessor], certification: {
  targetSourceSha: source('b'), runtimeSha256: digest('e'), installerSha256: digest('f'),
  apiOrigin: 'https://mscqr.com', uiOrigin: 'https://mscqr.com',
} };
const fixture = () => [{
  sources: [predecessor], targetVersion: candidate.version, targetSourceSha: candidate.certification.targetSourceSha,
  targetSignedRunId: binding.signing.runId, targetInstallerSha256: digest('f'), targetRuntimeSha256: digest('e'),
  nativeAcceptance: { scope: 'windows-version-pair-v1', platform: 'win32', workflowSourceSha: source('d'),
    boundaryModel: 'signed-installers-native-processes;backend-simulated', physicalSubmissions: 0,
    sourceRuntimeSha256: digest('c'), sourceInstallerSha256: digest('d'),
    targetRuntimeSha256: digest('e'), targetInstallerSha256: digest('f'),
    upgradeEvidenceSha256: digest('1'), recoveryEvidenceSha256: digest('2'),
    checks: { signedRuntimesExecuted: true, nativeUpgrade: true, interruptedRecovery: true,
      identityPreserved: true, configurationPreserved: true, journalPreserved: true,
      uncertainWorkProtected: true, backendAuthorizationContracts: true, actualInstallerUpgrade: true, actualInstallerRecovery: true },
  },
}];
const certify = proofs => createUpgradeCertification(candidate, binding, source('c'), proofs);
test('certifies an artifact-bound pair without customer identity or manual acceptance', () => {
  const result = certify(fixture());
  assert.equal(result.scope, 'certified-upgrade');
  assert.deepEqual(result.sources, [predecessor]);
  assert.deepEqual(result.versionPairAcceptance[0].qualification, binding.qualification[0]);
  assert.equal(result.realMachineAcceptance, undefined);
});
for (const [name, tamper] of [
  ['old hosted-only evidence', p => { delete p[0].nativeAcceptance; }],
  ['wrong target signed source', p => { p[0].targetSourceSha = source('9'); }],
  ['wrong signing run', p => { p[0].targetSignedRunId++; }],
  ['wrong predecessor', p => { p[0].sources = [{ ...predecessor, version: '2026.1.1' }]; }],
  ['wrong installer', p => { p[0].nativeAcceptance.targetInstallerSha256 = digest('9'); }],
  ['wrong source runtime', p => { p[0].nativeAcceptance.sourceRuntimeSha256 = digest('9'); }],
  ['wrong target runtime', p => { p[0].nativeAcceptance.targetRuntimeSha256 = digest('9'); }],
  ['non-Windows simulation', p => { p[0].nativeAcceptance.platform = 'darwin'; }],
  ['missing interruption test', p => { delete p[0].nativeAcceptance.checks.interruptedRecovery; }],
  ['failed journal preservation', p => { p[0].nativeAcceptance.checks.journalPreserved = false; }],
  ['missing auth regression', p => { p[0].nativeAcceptance.checks.backendAuthorizationContracts = false; }],
  ['simulated installer upgrade', p => { p[0].nativeAcceptance.checks.actualInstallerUpgrade = false; }],
  ['missing native installer recovery', p => { delete p[0].nativeAcceptance.checks.actualInstallerRecovery; }],
  ['truthy flags', p => { p[0].nativeAcceptance.checks.nativeUpgrade = 'true'; }],
  ['physical dispatch', p => { p[0].nativeAcceptance.physicalSubmissions = 1; }],
  ['device-specific release approval', p => { p[0].nativeAcceptance.manufacturerId = 'customer'; }],
  ['duplicate recovery receipt', p => { p[0].nativeAcceptance.recoveryEvidenceSha256 = digest('1'); }],
]) test(`rejects ${name}`, () => {
  const proof = fixture(); tamper(proof); assert.throws(() => certify(proof));
});
test('requires an independent passing report for every supported predecessor', () => {
  assert.throws(() => certify([]), /every source/);
});

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
test('authenticates native receipt bytes, executed workflow and recovered runtime before packaging', () => {
  const proof = fixture()[0];
  const files = new Map();
  for (const [name, phase, field] of [
    ['upgrade', 'COMMITTED', 'upgradeEvidenceSha256'],
    ['recovery', 'RESTORATION_VERIFIED', 'recoveryEvidenceSha256'],
  ]) {
    const receipt = Buffer.from(JSON.stringify({ phase, actualInstaller: true, processesSimulated: false, physicalSubmissions: 0, installerExitCode: name === 'upgrade' ? 0 : 5,
      runtimeSha256: name === 'upgrade' ? digest('e') : digest('c'),
      sourceRuntimeSha256: digest('c'), targetRuntimeSha256: digest('e') }));
    files.set(`native-acceptance/${name}.json`, receipt);
    proof.nativeAcceptance[field] = sha(receipt);
  }
  files.set('upgrade-qualification.json', Buffer.from(JSON.stringify(proof)));
  const archive = { workflowSha: source('d'), read: name => {
    assert.ok(files.has(name), `Missing receipt: ${name}`); return files.get(name);
  } };
  assert.deepEqual(readQualifiedUpgrade(archive), proof);
  assert.throws(() => readQualifiedUpgrade({ ...archive, workflowSha: source('9') }));
  files.set('native-acceptance/recovery.json', Buffer.from('{}'));
  assert.throws(() => readQualifiedUpgrade(archive));
  proof.nativeAcceptance.recoveryEvidenceSha256 = sha(Buffer.from('{}'));
  files.set('upgrade-qualification.json', Buffer.from(JSON.stringify(proof)));
  assert.throws(() => readQualifiedUpgrade(archive), 'Rehashing a failed/foreign recovery cannot qualify it');
});

test('permanently rejects the defective historical upgrade target', () => {
  assert.throws(() => createUpgradeCertification({ ...candidate, version: '2026.12.10.1' }, binding, source('c'), fixture()), /permanently rejected/);
});
