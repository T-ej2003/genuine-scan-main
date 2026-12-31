import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const sha256 = (file) => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
const read = (file) => JSON.parse(fs.readFileSync(file, "utf8"));

// This signed release cannot complete registry restoration after interruption.
export const assertConnectorUpgradeTargetSupported = (version) => {
  if (version === "2026.12.10.1") throw new Error("Connector 2026.12.10.1 is permanently rejected for upgrade publication.");
  return version;
};

export function bindCertifiedUpgradeManifest(manifest, certification) {
  const { targetVersion, targetSourceSha, targetInstallerSha256, targetRuntimeSha256, apiOrigin, uiOrigin, sources } = certification;
  assertConnectorUpgradeTargetSupported(targetVersion);
  assert.equal(manifest.latestVersion, targetVersion);
  const matches = manifest.releases.filter(release => release.version === targetVersion);
  assert.equal(matches.length, 1);
  const record = matches[0];
  assert.equal(record.publishedAt, null);
  assert.deepEqual(record.platforms, {});
  assert.match(targetSourceSha, /^[a-f0-9]{40}$/);
  for (const digest of [targetInstallerSha256, targetRuntimeSha256]) assert.match(digest, /^[a-f0-9]{64}$/);
  assert.equal(apiOrigin, 'https://mscqr.com');
  assert.equal(uiOrigin, apiOrigin);
  const metadata = { targetSourceSha, installerSha256: targetInstallerSha256, runtimeSha256: targetRuntimeSha256,
    apiOrigin, uiOrigin, upgradeSources: sources.map(({ version, runtimeSha256 }) => ({ version, runtimeSha256 })) };
  if (record.certification) {
    const { upgradeSources, ...target } = record.certification;
    const { upgradeSources: certifiedSources, ...certifiedTarget } = metadata;
    assert.deepEqual(target, certifiedTarget);
    for (const existing of upgradeSources) {
      assert.deepEqual(certifiedSources.find(source => source.version === existing.version), existing);
    }
  }
  return { ...manifest, releases: manifest.releases.map(release => release === record ? { ...record, certification: metadata } : release) };
}

export function verifyUpgradeAcceptanceEvidence(evidence, source, target) {
  assert.ok(evidence, 'Signed version-pair native Windows evidence is required');
  assert.equal(evidence.scope, 'windows-version-pair-v1');
  assert.equal(evidence.platform, 'win32');
  assert.equal(evidence.boundaryModel, 'signed-installers-native-processes;backend-simulated');
  assert.match(evidence.workflowSourceSha, /^[a-f0-9]{40}$/);
  assert.equal(evidence.sourceRuntimeSha256, source.runtimeSha256);
  assert.equal(evidence.sourceInstallerSha256, source.installerSha256);
  assert.equal(evidence.targetRuntimeSha256, target.runtimeSha256);
  assert.equal(evidence.targetInstallerSha256, target.installerSha256);
  assert.equal(evidence.physicalSubmissions, 0);
  for (const key of ['signedRuntimesExecuted', 'nativeUpgrade', 'interruptedRecovery',
    'identityPreserved', 'configurationPreserved', 'journalPreserved', 'uncertainWorkProtected',
    'backendAuthorizationContracts', 'actualInstallerUpgrade', 'actualInstallerRecovery']) assert.equal(evidence.checks[key], true, `Missing qualification: ${key}`);
  assert.match(evidence.upgradeEvidenceSha256, /^[a-f0-9]{64}$/);
  assert.match(evidence.recoveryEvidenceSha256, /^[a-f0-9]{64}$/);
  assert.notEqual(evidence.upgradeEvidenceSha256, evidence.recoveryEvidenceSha256);
  // The evidence format is artifact-level: no account, tenant, registration or device identifiers.
  assert.deepEqual(Object.keys(evidence).filter(key => key !== 'qualification').sort(), [
    'boundaryModel', 'checks', 'physicalSubmissions', 'platform', 'recoveryEvidenceSha256', 'scope',
    'sourceInstallerSha256', 'sourceRuntimeSha256', 'targetInstallerSha256', 'targetRuntimeSha256',
    'upgradeEvidenceSha256', 'workflowSourceSha',
  ]);
  assert.equal(Object.keys(evidence.checks).length, 10);
}

export function verifyFreshInstallDistribution(sourceRoot, distributionRoot, artifact, run, contract) {
  const upgrade = contract.scope === "certified-upgrade";
  if (upgrade) assertConnectorUpgradeTargetSupported(contract.version);
  const packagingSha = upgrade ? contract.workflowSourceSha : contract.sourceSha;
  assert.equal(artifact.id, contract.artifactId);
  assert.equal(artifact.name, `mscqr-${upgrade ? "upgrade" : "fresh-install"}-distribution-${contract.version}`);
  assert.equal(artifact.digest, contract.artifactDigest);
  assert.equal(artifact.expired, false);
  assert.equal(artifact.workflow_run?.id, contract.runId);
  assert.equal(artifact.workflow_run?.head_sha, packagingSha);
  assert.equal(run.id, contract.runId);
  assert.equal(run.repository?.full_name, contract.repository);
  assert.equal(run.workflow_id, contract.workflowId);
  assert.equal(run.path, ".github/workflows/windows-connector-signed-release.yml");
  assert.equal(run.event, "workflow_dispatch");
  assert.equal(run.head_branch, "main");
  assert.equal(run.head_sha, packagingSha);
  assert.equal(run.conclusion, "success");

  const base = read(path.join(sourceRoot, "manifest.json"));
  let certification;
  if (upgrade) {
    certification = read(path.join(distributionRoot, "upgrade-certification.json"));
    assert.equal(certification.scope, "certified-upgrade");
    assert.equal(certification.workflowSourceSha, packagingSha);
    assert.equal(certification.applicationSourceSha, contract.applicationSourceSha);
    assert.equal(certification.targetSourceSha, contract.connectorSourceSha);
    assert.equal(certification.targetVersion, contract.version);
    assert.equal(certification.targetInstallerSha256, contract.installerSha256);
    assert.deepEqual(certification.signing, contract.signing);
    assert.deepEqual(certification.qualification, contract.qualification);
    assert.equal(certification.sources.length, contract.qualification.length);
    assert.equal(certification.versionPairAcceptance.length, certification.sources.length);
    certification.versionPairAcceptance.forEach((evidence, index) => {
      assert.deepEqual(evidence.qualification, contract.qualification[index]);
      verifyUpgradeAcceptanceEvidence(evidence, certification.sources[index], {
        runtimeSha256: certification.targetRuntimeSha256, installerSha256: certification.targetInstallerSha256,
      });
    });
  }
  const source = upgrade ? bindCertifiedUpgradeManifest(base, certification) : base;
  const staged = read(path.join(distributionRoot, "manifest.json"));
  assert.equal(source.latestVersion, contract.version);
  assert.equal(staged.latestVersion, contract.version);
  assert.deepEqual({ ...staged, releases: undefined }, { ...source, releases: undefined });
  const pending = source.releases.find((release) => release.version === contract.version);
  const published = staged.releases.find((release) => release.version === contract.version);
  assert.ok(pending && published);
  assert.equal(pending.publishedAt, null);
  assert.deepEqual(pending.platforms, {});
  assert.ok(Number.isFinite(Date.parse(published.publishedAt)));
  const { capabilities, notes, ...publishedBase } = published;
  assert.deepEqual(
    { ...publishedBase, publishedAt: null, summary: pending.summary, platforms: {} },
    pending,
  );
  assert.deepEqual(capabilities, source.capabilities);
  if (!upgrade) {
    assert.match(published.summary, /new installations only/i);
    assert.match(notes.join(" "), /existing connector upgrades.*MSCQRAUTH/i);
  }
  assert.deepEqual(
    staged.releases.filter((release) => release.version !== contract.version),
    source.releases.filter((release) => release.version !== contract.version),
  );
  const windows = published.platforms?.windows;
  assert.equal(Object.keys(published.platforms).join(","), "windows");
  assert.equal(windows?.installationScope, upgrade ? "certified-upgrade" : "fresh-install-only");
  if (upgrade) {
    assert.ok(Array.isArray(certification.sources) && certification.sources.length > 0);
    assert.deepEqual(windows.certifiedUpgradeSources,
      certification.sources.map(({ version, runtimeSha256 }) => ({ version, runtimeSha256 })));
    for (const key of ["version", "runtimeSha256"]) {
      assert.equal(new Set(certification.sources.map(source => source[key])).size, certification.sources.length);
    }
    for (const source of certification.sources) {
      assert.match(source.runtimeSha256, /^[a-f0-9]{64}$/);
      assert.match(source.installerSha256, /^[a-f0-9]{64}$/);
      assert.ok(source.version.localeCompare(contract.version, "en", { numeric: true }) < 0);
      assert.ok(Number.isSafeInteger(source.signedRunId) && source.signedRunId > 0);
    }
  }
  assert.equal(windows?.signatureStatus, "signed");
  assert.equal(windows?.trustLevel, "production");
  assert.equal(windows?.artifactType, "windows-signed-installer");
  assert.equal(windows?.buildVersion, contract.version);
  assert.equal(windows?.sha256, contract.installerSha256);
  assert.equal(windows?.relativePath, `${contract.version}/windows/MSCQR-Connector-Windows-${contract.version}.exe`);
  const installer = path.join(distributionRoot, windows.relativePath);
  assert.equal(fs.statSync(installer).size, windows.bytes);
  assert.equal(sha256(installer), contract.installerSha256);
  if (contract.previousVersion) {
    const previous = source.releases.find((release) => release.version === contract.previousVersion)?.platforms?.windows;
    assert.equal(previous?.sha256, contract.previousSha256);
    assert.equal(sha256(path.join(sourceRoot, previous.relativePath)), contract.previousSha256);
  }
}

if (process.argv[1] === new URL(import.meta.url).pathname) {
  const [sourceRoot, distributionRoot, artifactFile, runFile, contractFile] = process.argv.slice(2);
  if (!contractFile) throw new Error("Exact connector distribution contract is required");
  verifyFreshInstallDistribution(sourceRoot, distributionRoot, read(artifactFile), read(runFile), read(contractFile));
}
