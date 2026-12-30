import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const repository = 'T-ej2003/genuine-scan-main';
const workflow = '.github/workflows/windows-connector-signed-release.yml';
const versionPattern = /^\d+\.\d+\.\d+(?:\.\d+)?$/;
const sha256Pattern = /^[a-f0-9]{64}$/;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const json = data => JSON.parse(data.toString('utf8').replace(/^\uFEFF/, ''));
const run = (command, args) => execFileSync(command, args, { maxBuffer: 256 * 1024 * 1024 });
const git = (...args) => run('git', args).toString().trim();

export function parseConnectorReleaseBinding(value) {
  const { backendSourceSha, connectorSourceSha, signing, qualification } = JSON.parse(value);
  for (const source of [backendSourceSha, connectorSourceSha]) assert.match(source, /^[a-f0-9]{40}$/);
  const qualifications = [qualification].flat();
  assert.ok(qualifications.length > 0, 'At least one hosted qualification is required');
  const artifacts = [signing, ...qualifications].map(({ runId, artifactId, sha256 }) => {
    for (const id of [runId, artifactId]) assert.ok(Number.isSafeInteger(id) && id > 0);
    assert.match(sha256, sha256Pattern);
    return { runId, artifactId, sha256 };
  });
  for (const key of ['runId', 'artifactId']) {
    assert.equal(new Set(artifacts.map(artifact => artifact[key])).size, artifacts.length);
  }
  const [signedArtifact, ...qualifiedArtifacts] = artifacts;
  return { backendSourceSha, connectorSourceSha, signing: signedArtifact, qualification: qualifiedArtifacts };
}

function fetchArchive(binding, firstParents, directory, label) {
  const api = endpoint => run('gh', ['api', '--hostname', 'github.com', `repos/${repository}/actions/${endpoint}`]);
  const artifact = json(api(`artifacts/${binding.artifactId}`));
  const workflowRun = json(api(`runs/${binding.runId}`));
  assert.equal(artifact.id, binding.artifactId);
  assert.equal(artifact.expired, false);
  assert.equal(artifact.digest, `sha256:${binding.sha256}`);
  assert.equal(artifact.workflow_run.id, binding.runId);
  assert.equal(artifact.workflow_run.head_sha, workflowRun.head_sha);
  assert.equal(workflowRun.id, binding.runId);
  assert.ok(firstParents.has(workflowRun.head_sha), 'Artifact workflow source is outside protected main first-parent history');
  assert.equal(workflowRun.head_branch, 'main');
  assert.equal(workflowRun.head_repository.full_name, repository);
  assert.equal(workflowRun.path, workflow);
  assert.equal(workflowRun.event, 'workflow_dispatch');
  assert.equal(workflowRun.conclusion, 'success');
  const bytes = api(`artifacts/${binding.artifactId}/zip`);
  assert.equal(sha(bytes), binding.sha256);
  const archive = path.join(directory, `${label}.zip`);
  fs.writeFileSync(archive, bytes);
  return { read: member => run('unzip', ['-p', archive, member]), name: artifact.name, workflowSha: workflowRun.head_sha };
}

export function matchQualifiedCandidate(source, proof, installerSha256) {
  const { version, sourceSha: targetSourceSha, runtimeSha256, apiOrigin, uiOrigin } = source;
  assert.match(version, versionPattern);
  assert.match(runtimeSha256, sha256Pattern);
  assert.match(installerSha256, sha256Pattern);
  assert.equal(apiOrigin, 'https://mscqr.com');
  assert.equal(uiOrigin, apiOrigin);
  assert.equal(source.scope, 'production-origin-build-only');
  const proofs = [proof].flat();
  assert.ok(proofs.length > 0, 'Hosted qualification is required');
  const sources = proofs.map(qualified => {
    assert.equal(qualified.scope, 'upgrade-qualification-only');
    assert.equal(qualified.targetSignedRunId, Number(source.runId));
    assert.equal(qualified.targetVersion, version);
    assert.equal(qualified.targetSourceSha, targetSourceSha);
    assert.equal(qualified.targetRuntimeSha256, runtimeSha256);
    assert.equal(qualified.targetInstallerSha256, installerSha256);
    const [predecessor, ...extra] = qualified.sources;
    assert.ok(predecessor && extra.length === 0, 'Each hosted qualification run must identify its single tested installation');
    assert.match(predecessor.version, versionPattern);
    assert.match(predecessor.runtimeSha256, sha256Pattern);
    assert.ok(Number.isSafeInteger(predecessor.signedRunId) && predecessor.signedRunId > 0);
    assert.match(predecessor.installerSha256, sha256Pattern);
    assert.ok(version.localeCompare(predecessor.version, 'en', { numeric: true }) > 0);
    return predecessor;
  });
  for (const key of ['version', 'runtimeSha256']) {
    assert.equal(new Set(sources.map(source => source[key])).size, sources.length, `Duplicate predecessor ${key}`);
  }
  return { version, sources, certification: { targetSourceSha, installerSha256, runtimeSha256, apiOrigin, uiOrigin,
    upgradeSources: sources.map(({ version, runtimeSha256 }) => ({ version, runtimeSha256 })) } };
}

export function addUnpublishedCandidate(manifest, current, source, proof, installerSha256) {
  const result = matchQualifiedCandidate(source, proof, installerSha256);
  const { version, sources, certification } = result;
  assert.equal(manifest.latestVersion, current.version);
  assert.ok(sources.some(source => source.version === current.version && source.installerSha256 === current.sha256),
    'Hosted qualification must cover the current production installer');
  const installed = manifest.releases.filter(release => release.version === current.version);
  assert.equal(installed.length, 1);
  assert.ok(installed[0].publishedAt);
  assert.equal(installed[0].platforms.windows.sha256, current.sha256);
  const records = manifest.releases.filter(release => release.version === version);
  assert.ok(records.length <= 1);
  const candidate = records[0] ?? { version, publishedAt: null, summary: 'Pending controlled upgrade acceptance', platforms: {} };
  assert.equal(candidate.publishedAt, null);
  assert.deepEqual(candidate.platforms, {});
  if (candidate.certification) {
    const { upgradeSources, ...target } = candidate.certification;
    const { upgradeSources: certifiedSources, ...certifiedTarget } = certification;
    assert.deepEqual(target, certifiedTarget);
    for (const existing of upgradeSources) {
      assert.deepEqual(certifiedSources.find(source => source.version === existing.version), existing);
    }
  }
  candidate.certification = certification;
  if (!records.length) manifest.releases.push(candidate);
  return result;
}

export function readQualifiedUpgrade(qualified) {
  const proof = json(qualified.read('upgrade-qualification.json'));
  if (proof.nativeAcceptance) {
    assert.equal(proof.nativeAcceptance.workflowSourceSha, qualified.workflowSha);
    for (const [name, field] of [['upgrade', 'upgradeEvidenceSha256'], ['recovery', 'recoveryEvidenceSha256']]) {
      const bytes = qualified.read(`native-acceptance/${name}.json`);
      assert.equal(sha(bytes), proof.nativeAcceptance[field]);
      const receipt = json(bytes);
      assert.equal(receipt.sourceRuntimeSha256, proof.nativeAcceptance.sourceRuntimeSha256);
      assert.equal(receipt.targetRuntimeSha256, proof.nativeAcceptance.targetRuntimeSha256);
      assert.equal(receipt.actualInstaller, true);
      assert.equal(receipt.processesSimulated, false);
      assert.equal(receipt.physicalSubmissions, 0);
      if (name === 'upgrade') assert.equal(receipt.installerExitCode, 0);
      else assert.notEqual(receipt.installerExitCode, 0);
      assert.equal(receipt.phase, name === 'upgrade' ? 'COMMITTED' : 'RESTORATION_VERIFIED');
      assert.equal(receipt.runtimeSha256.toLowerCase(), name === 'upgrade'
        ? proof.nativeAcceptance.targetRuntimeSha256 : proof.nativeAcceptance.sourceRuntimeSha256);
    }
  }
  return proof;
}

export function authenticateBridgeCandidate(contract, directory) {
  const firstParents = new Set(git('rev-list', '--first-parent', 'FETCH_HEAD').split('\n'));
  for (const source of [contract.backendSourceSha, contract.connectorSourceSha]) {
    assert.ok(firstParents.has(source), 'Release source is outside protected main first-parent history');
  }
  const signed = fetchArchive(contract.signing, firstParents, directory, 'bridge-signed');
  const source = json(signed.read('production-source.json'));
  assert.equal(source.sourceSha, contract.connectorSourceSha);
  assert.equal(source.workflowSha, signed.workflowSha);
  assert.equal(source.sourceTree, git('rev-parse', `${source.sourceSha}^{tree}`));
  assert.equal(source.runId, String(contract.signing.runId));
  assert.match(source.version, versionPattern);
  assert.equal(signed.name, `mscqr-windows-historical-production-candidate-${source.version}-${source.sourceSha}`);
  const installerName = `MSCQR-Connector-Windows-${source.version}.exe`;
  const installer = signed.read(installerName);
  const signatureBytes = signed.read('signature-report.json');
  const signature = json(signatureBytes);
  const signaturePath = path.join(directory, 'signature-report.json');
  fs.writeFileSync(signaturePath, signatureBytes);
  assert.equal(signature.artifactFilename, installerName);
  assert.equal(signature.status, 'Valid');
  assert.equal(signature.publisherName, 'L&D Health Ltd');
  assert.equal(signature.timestamped, true);
  const installerPath = path.join(directory, installerName);
  fs.writeFileSync(installerPath, installer);
  const attestations = json(run('gh', ['attestation', 'verify', installerPath, '--repo', repository,
    '--signer-workflow', `${repository}/${workflow}`, '--signer-digest', signed.workflowSha,
    '--source-digest', signed.workflowSha, '--source-ref', 'refs/heads/main', '--deny-self-hosted-runners',
    '--predicate-type', 'https://mscqr.com/attestations/windows-production-candidate/v1', '--format', 'json']));
  assert.ok(attestations.length > 0);
  for (const attestation of attestations) assert.deepEqual(attestation.verificationResult.statement.predicate, source);

  const proof = contract.qualification.map(binding => {
    const qualified = fetchArchive(binding, firstParents, directory, `bridge-qualification-${binding.artifactId}`);
    assert.equal(qualified.name, `mscqr-upgrade-qualification-${source.version}`);
    return readQualifiedUpgrade(qualified);
  });
  return { source, proof, installerSha256: sha(installer), installerPath, signaturePath };
}

function stage(contractPath, manifestPath, directory) {
  const contract = parseConnectorReleaseBinding(fs.readFileSync(contractPath, 'utf8'));
  assert.equal(process.env.RELEASE_SHA, contract.backendSourceSha);
  assert.equal(git('rev-parse', 'HEAD'), contract.backendSourceSha);
  const { source, proof, installerSha256 } = authenticateBridgeCandidate(contract, directory);
  const manifest = json(fs.readFileSync(manifestPath));
  const current = json(fs.readFileSync(path.join(directory, 'current-connector.json')));
  const result = addUnpublishedCandidate(manifest, current, source, proof, installerSha256);
  fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  fs.writeFileSync(path.join(directory, 'bridge-candidate.json'), JSON.stringify({ ...result, ...contract }));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) stage(...process.argv.slice(2));
