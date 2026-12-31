import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { authenticateBridgeCandidate, matchQualifiedCandidate, parseConnectorReleaseBinding } from './stage-connector-bridge-candidate.mjs';
import { assertConnectorUpgradeTargetSupported, bindCertifiedUpgradeManifest, verifyUpgradeAcceptanceEvidence } from '../../backend/scripts/verify-fresh-install-distribution.mjs';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const read = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();

export function createUpgradeCertification(candidate, binding, workflowSourceSha, proofs) {
  assertConnectorUpgradeTargetSupported(candidate.version);
  assert.equal(proofs.length, candidate.sources.length, 'Native qualification is required for every source');
  assert.equal(binding.qualification.length, proofs.length);
  const sources = proofs.map((proof, index) => {
    const predecessor = candidate.sources[index];
    assert.deepEqual(proof.sources, [predecessor]);
    assert.equal(proof.targetVersion, candidate.version);
    assert.equal(proof.targetSourceSha, candidate.certification.targetSourceSha);
    assert.equal(proof.targetSignedRunId, binding.signing.runId);
    assert.equal(proof.targetInstallerSha256, candidate.certification.installerSha256);
    assert.equal(proof.targetRuntimeSha256, candidate.certification.runtimeSha256);
    const acceptance = proof.nativeAcceptance;
    verifyUpgradeAcceptanceEvidence(acceptance, predecessor, candidate.certification);
    return { ...acceptance, qualification: binding.qualification[index] };
  });
  return {
    scope: 'certified-upgrade',
    targetVersion: candidate.version,
    targetSourceSha: candidate.certification.targetSourceSha,
    targetInstallerSha256: candidate.certification.installerSha256,
    targetRuntimeSha256: candidate.certification.runtimeSha256,
    apiOrigin: candidate.certification.apiOrigin,
    uiOrigin: candidate.certification.uiOrigin,
    signing: binding.signing,
    qualification: binding.qualification,
    sources: candidate.sources,
    applicationSourceSha: binding.backendSourceSha,
    workflowSourceSha,
    versionPairAcceptance: sources,
  };
}

function packageUpgrade() {
  const { GITHUB_SHA: workflowSourceSha, GITHUB_REF, GITHUB_ACTOR, RUNNER_TEMP,
    CONNECTOR_RELEASE_BINDING } = process.env;
  assert.equal(GITHUB_REF, 'refs/heads/main');
  assert.equal(GITHUB_ACTOR, 'T-ej2003');
  assert.equal(git('rev-parse', 'HEAD'), workflowSourceSha);
  git('fetch', '--no-tags', 'origin', 'main');
  assert.equal(git('rev-parse', 'FETCH_HEAD'), workflowSourceSha);
  const binding = parseConnectorReleaseBinding(CONNECTOR_RELEASE_BINDING);
  const { source, proof, installerSha256, installerPath, signaturePath } = authenticateBridgeCandidate(binding, RUNNER_TEMP);
  const sourceRoot = path.join(RUNNER_TEMP, 'signed-connector-source');
  git('worktree', 'add', '--detach', sourceRoot, binding.connectorSourceSha);
  const releaseRoot = path.join(sourceRoot, 'backend/local-print-agent/releases');
  const manifestPath = path.join(releaseRoot, 'manifest.json');
  const manifest = read(manifestPath);
  const candidate = matchQualifiedCandidate(source, proof, installerSha256);
  const certification = createUpgradeCertification(candidate, binding, workflowSourceSha, proof);
  fs.writeFileSync(manifestPath, JSON.stringify(bindCertifiedUpgradeManifest(manifest, certification)));
  execFileSync(process.execPath, ['backend/local-print-agent/packaging/publish-windows-connector-release.mjs'], {
    cwd: sourceRoot, stdio: 'inherit', env: { ...process.env, CONNECTOR_RELEASE_VERSION: candidate.version,
      WINDOWS_CONNECTOR_FRESH_INSTALL_ONLY: 'false', WINDOWS_CONNECTOR_SIGNED_INSTALLER_PATH: installerPath,
      WINDOWS_CONNECTOR_SIGNATURE_REPORT_PATH: signaturePath,
      WINDOWS_CONNECTOR_CERTIFIED_UPGRADE_SOURCES: JSON.stringify(candidate.certification.upgradeSources) },
  });
  const output = path.join(RUNNER_TEMP, 'upgrade-distribution');
  fs.mkdirSync(output);
  fs.copyFileSync(manifestPath, path.join(output, 'manifest.json'));
  const installer = path.join(releaseRoot, candidate.version, 'windows', path.basename(installerPath));
  assert.equal(hash(fs.readFileSync(installer)), certification.targetInstallerSha256);
  fs.cpSync(path.join(releaseRoot, candidate.version), path.join(output, candidate.version), { recursive: true });
  fs.writeFileSync(path.join(output, 'upgrade-certification.json'), JSON.stringify(certification, null, 2)+'\n');
  fs.appendFileSync(process.env.GITHUB_OUTPUT, `version=${candidate.version}\n`);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) packageUpgrade();
