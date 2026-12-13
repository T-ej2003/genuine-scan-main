import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { authenticateBridgeCandidate, matchQualifiedCandidate, parseConnectorReleaseBinding } from './stage-connector-bridge-candidate.mjs';
import { bindCertifiedUpgradeManifest } from '../../backend/scripts/verify-fresh-install-distribution.mjs';

const digestPattern = /^[a-f0-9]{64}$/;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const read = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();

export function createUpgradeCertification(reviewBytes, reviewSha256, candidate, binding, workflowSourceSha) {
  assert.match(reviewSha256, digestPattern);
  assert.equal(hash(reviewBytes), reviewSha256);
  const review = JSON.parse(reviewBytes);
  assert.equal(review.scope, 'real-machine-certified-upgrade');
  assert.equal(review.applicationSourceSha, binding.backendSourceSha);
  assert.deepEqual(review.target, { version: candidate.version, ...candidate.certification,
    signingRunId: binding.signing.runId, signingArtifactId: binding.signing.artifactId });
  assert.deepEqual(review.predecessor, candidate.predecessor);
  assert.equal(review.qualificationRunId, binding.qualification.runId);
  assert.equal(review.qualificationArtifactId, binding.qualification.artifactId);
  assert.equal(review.upgrade.result, 'PASS');
  assert.equal(review.upgrade.installedRuntimeSha256, candidate.certification.runtimeSha256);
  assert.equal(review.upgrade.authenticatedReconnect, true);
  assert.equal(review.rollback.result, 'PASS');
  assert.equal(review.rollback.restoredRuntimeSha256, candidate.predecessor.runtimeSha256);
  for (const result of [review.upgrade, review.rollback]) {
    assert.equal(result.originalRegistrationPreserved, true);
    assert.equal(result.configurationPreserved, true);
    assert.equal(result.journalAndReceiptsPreserved, true);
    assert.equal(result.uncertainWorkProtected, true);
    assert.equal(result.physicalSubmissions, 0);
    assert.match(result.evidenceSha256, digestPattern);
    assert.match(result.backendAuditSha256, digestPattern);
  }
  assert.notEqual(review.upgrade.evidenceSha256, review.rollback.evidenceSha256);
  assert.notEqual(review.upgrade.backendAuditSha256, review.rollback.backendAuditSha256);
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
    sources: [candidate.predecessor],
    applicationSourceSha: binding.backendSourceSha,
    workflowSourceSha,
    realMachineAcceptance: {
      reviewSha256,
      upgradeEvidenceSha256: review.upgrade.evidenceSha256,
      upgradeBackendAuditSha256: review.upgrade.backendAuditSha256,
      rollbackEvidenceSha256: review.rollback.evidenceSha256,
      rollbackBackendAuditSha256: review.rollback.backendAuditSha256,
    },
  };
}

function packageUpgrade() {
  const { GITHUB_SHA: workflowSourceSha, GITHUB_REF, GITHUB_ACTOR, RUNNER_TEMP,
    CONNECTOR_RELEASE_BINDING, REVIEWED_ACCEPTANCE_BASE64, REVIEWED_ACCEPTANCE_SHA256 } = process.env;
  assert.equal(GITHUB_REF, 'refs/heads/main');
  assert.equal(GITHUB_ACTOR, 'T-ej2003');
  assert.equal(git('rev-parse', 'HEAD'), workflowSourceSha);
  git('fetch', '--no-tags', 'origin', 'main');
  assert.equal(git('rev-parse', 'FETCH_HEAD'), workflowSourceSha);
  assert.match(REVIEWED_ACCEPTANCE_BASE64 || '', /^[A-Za-z0-9+/]+={0,2}$/);
  assert.ok(REVIEWED_ACCEPTANCE_BASE64.length <= 16384);
  const reviewBytes = Buffer.from(REVIEWED_ACCEPTANCE_BASE64, 'base64');
  assert.equal(reviewBytes.toString('base64'), REVIEWED_ACCEPTANCE_BASE64);
  assert.equal(hash(reviewBytes), REVIEWED_ACCEPTANCE_SHA256);
  const binding = parseConnectorReleaseBinding(CONNECTOR_RELEASE_BINDING);
  const { source, proof, installerSha256, installerPath, signaturePath } = authenticateBridgeCandidate(binding, RUNNER_TEMP);
  const sourceRoot = path.join(RUNNER_TEMP, 'signed-connector-source');
  git('worktree', 'add', '--detach', sourceRoot, binding.connectorSourceSha);
  const releaseRoot = path.join(sourceRoot, 'backend/local-print-agent/releases');
  const manifestPath = path.join(releaseRoot, 'manifest.json');
  const manifest = read(manifestPath);
  const candidate = matchQualifiedCandidate(source, proof, installerSha256);
  const certification = createUpgradeCertification(reviewBytes, REVIEWED_ACCEPTANCE_SHA256, candidate, binding, workflowSourceSha);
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
