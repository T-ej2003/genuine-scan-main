const assert = require('node:assert/strict');
const { test } = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFileSync } = require('node:child_process');
const yaml = require('js-yaml');
const workflow = yaml.load(fs.readFileSync(path.resolve(__dirname, '../../.github/workflows/windows-connector-signed-release.yml'), 'utf8'));

test('candidate signing requires protected environment and cannot publish release files', () => {
  const job = workflow.jobs['build-sign-windows'];
  assert.equal(job.environment, 'production-signing');
  assert.equal(job.permissions.contents, 'read', 'installer execution must not receive a repository write token');
  assert.equal(job.permissions.contents, 'read', 'candidate token must not publish repository releases or commits');
  assert.equal(workflow.on.workflow_dispatch.inputs.execution_mode.default, 'build_verify_only');
  const blocker = job.steps.find(s => s.name === 'Block release while upgrade safety is incomplete');
  assert.equal(blocker.if, "github.event_name != 'workflow_dispatch' || inputs.execution_mode != 'build_verify_only'");
  assert.match(blocker.run, /throw /);
  assert(job.steps.indexOf(blocker) < job.steps.findIndex(s => s.name === 'Azure login'));
  const mutators = job.steps.filter(s => /git push|connector:windows:publish-signed/.test(s.run || ''));
  assert.equal(mutators.length, 2);
  for (const step of mutators) assert.match(step.if, /inputs.execution_mode == 'publish'/);
  const upload = job.steps.find(s => s.uses?.startsWith('actions/upload-artifact@'));
  assert.match(upload.with.name, /steps\.build_source\.outputs\.artifact_prefix/);
  assert.match(job.steps.find(step => step.id === 'build_source').run, /\$prefix = 'mscqr-windows-candidate'/);
  assert(!upload.with.path.includes('manifest.json'));
  const prepare=job.steps.find(step=>step.name==='Prepare unsigned Windows installer scaffold');
  assert.equal(prepare.run,'npm --prefix backend run connector:windows:prepare-signed-candidate');
  assert.equal(prepare.env.MSCQR_APPROVED_MAINTENANCE_API_ORIGIN, '${{ inputs.qualification_only && vars.MSCQR_APPROVED_QUALIFICATION_MAINTENANCE_API_ORIGIN || vars.MSCQR_APPROVED_MAINTENANCE_API_ORIGIN }}');
});

test('historical isolated candidates stay on protected first-parent history and outside publication', () => {
  const sign = workflow.jobs['build-sign-windows'];
  const pin = sign.steps.find(step => step.id === 'build_source');
  assert.match(pin.run, /'refs\/heads\/main'/);
  assert.match(pin.run, /git rev-list --first-parent \$env:GITHUB_SHA/);
  assert.match(pin.run, /git checkout --detach \$source/);
  assert.match(pin.run, /\$requested -cne \$approved/);
  assert.match(pin.run, /Assert-IsolatedOrigin \$env:REQUESTED_API \$env:ISOLATED_API/);
  assert.match(pin.run, /Assert-IsolatedOrigin \$env:REQUESTED_UI \$env:ISOLATED_UI/);
  assert.match(pin.run, /mscqr-windows-qualification-candidate/);
  assert.match(pin.run, /An alternate build source is supported for isolated qualification only/);
  const signingProof = sign.steps.find(step => step.id === 'qualification_proof');
  assert.match(signingProof.run, /sourceTree=.*HEAD\^\{tree\}/);
  assert.match(signingProof.run, /runtimeSha256=.*Get-FileHash/);
  assert(sign.steps.some(step => step.uses === 'actions/attest@v4' && step.with['predicate-path']));
  const verify = workflow.jobs['upgrade-qualification'].steps.find(step => step.id === 'target');
  for (const required of ['$targetSource -cnotin $firstParents', '$claim.sourceTree -ceq $tree',
    '$claim.runId -ceq [string]$item.runId', '$claim.apiOrigin -ceq $env:ISOLATED_API',
    '$claim.uiOrigin -ceq $env:ISOLATED_UI', '$claim.runtimeSha256 -ceq $env:TARGET_RUNTIME_SHA256',
    '--source-digest $run.head_sha', '--signer-workflow', 'Source version is not approved by the exact target']) {
    assert(verify.run.includes(required), required);
  }
  const fresh = workflow.jobs['fresh-install'].steps.find(step => step.id === 'candidate');
  assert.match(fresh.run, /mscqr-windows-candidate-/);
  assert(!fresh.run.includes('mscqr-windows-qualification-candidate-'));
});

test('fresh-install publication reuses only the attested signed candidate after a real clean-host install', () => {
  const signer = workflow.jobs['build-sign-windows'];
  const job = workflow.jobs['fresh-install'];
  assert.match(signer.if, /inputs.execution_mode == 'build_verify_only'/);
  assert(!signer.if.includes('publish_fresh_install'));
  assert.equal(job.environment, 'production-signing');
  assert.match(job.if, /certify_fresh_install/);
  assert.match(job.if, /publish_fresh_install/);
  const source = job.steps.find(step => step.name === 'Authenticate and download the existing signed candidate').run;
  for (const required of ['refs/heads/main', '$env:GITHUB_SHA', 'INPUT_SIGNED_CANDIDATE_RUN_ID',
    'INPUT_SIGNED_INSTALLER_SHA256', 'gh attestation verify', 'Get-AuthenticodeSignature',
    'gh run download', 'git rev-parse HEAD']) assert(source.includes(required));
  assert.match(source, /\$run\.head_branch -cne 'main'/);
  assert.match(source, /\$run\.head_sha -cne \$source/);
  assert.match(source, /\$matching.Count -ne 1/);
  assert.match(source, /\$run\.workflow_id -ne 273963817/);
  assert.match(source, /\.digest\.sha256 -ceq \$expected/);
  const install = job.steps.find(step => step.name === 'Certify first installation without maintenance authorization').run;
  assert(!/\$home\b/i.test(install), 'PowerShell HOME is a read-only automatic variable');
  assert.match(install, /Start-Process.*-PassThru/);
  assert(!/Start-Process.*-Wait/.test(install), 'installer wait must not include persistent descendants');
  assert.match(install, /\$setup\.WaitForExit\(120000\)/);
  assert.match(install, /Fresh installer process timed out after 120 seconds/);
  assert.match(install, /\/VERYSILENT/);
  assert.match(install, /\$setup[.]ExitCode/);
  assert.match(install, /install-result[.]json/);
  assert.match(install, /MSCQR Connector[.]vbs/);
  assert.match(install, /start-local-print-agent[.]cmd/);
  assert.match(install, /status[.]buildVersion/);
  assert(!install.includes('/MSCQRAUTH='));
  const publish = job.steps.find(step => step.name === 'Stage fresh-install-only release files for review');
  assert.equal(publish.if, "inputs.execution_mode == 'publish_fresh_install'");
  assert.equal(publish.env.WINDOWS_CONNECTOR_FRESH_INSTALL_ONLY, 'true');
  assert.match(publish.run, /refs\/heads\/main/);
  assert(!publish.run.includes('git push'));
  assert(job.steps.some(step => step.uses?.startsWith('actions/upload-artifact@') && step.if === "inputs.execution_mode == 'publish_fresh_install'"));
  assert(!job.steps.some(step => /azure login|sign staged|compile windows installer/i.test(step.name || '')));
});

test('upgrade qualification derives source digest without certifying publication', () => {
  const job = workflow.jobs['upgrade-qualification'];
  assert.equal(job.environment, 'production-signing');
  assert.equal(job.permissions.contents, 'read');
  assert.match(job.if, /inputs.execution_mode == 'qualify_upgrade'/);
  const authenticate = job.steps.find(step => step.name === 'Authenticate both signed installers').run;
  for (const required of ['gh attestation verify', 'Get-AuthenticodeSignature', 'git merge-base --is-ancestor',
    'SOURCE_SHA256', 'TARGET_SHA256', '$matching.Count -ne 1', 'offline-upgrade-compatibility.json',
    '$approvedSources -cnotcontains $env:SOURCE_VERSION']) assert(authenticate.includes(required));
  const policy = JSON.parse(fs.readFileSync(path.join(__dirname, '../../backend/local-print-agent/packaging/offline-upgrade-compatibility.json')));
  assert.deepEqual(policy.targets['2026.11.19.1'], ['2026.11.6.2']);
  assert(!policy.targets['2026.11.19.1'].includes('2026.10.29.1'));
  const source = job.steps.find(step => step.name === 'Verify signed source executable on disposable Windows host').run;
  assert.match(source, /Get-FileHash -LiteralPath \$runtime -Algorithm SHA256/);
  assert.match(source, /\$runtimeVersion -cne \$env:SOURCE_VERSION/);
  const tests = job.steps.find(step => step.name === 'Run offline upgrade and no-replay regression fixtures').run;
  for (const required of ['windowsConnectorTransaction', 'windowsConnectorJournalBackup', 'windowsConnectorCertifiedSource']) assert(tests.includes(required));
  assert(job.steps.findIndex(step => step.name === 'Run offline upgrade and no-replay regression fixtures') <
    job.steps.findIndex(step => step.name === 'Verify signed source executable on disposable Windows host'),
  'offline fixtures must run before the source installer starts its local connector');
  const stage = job.steps.find(step => step.name === 'Stage controlled upgrade qualification for review').run;
  assert.match(stage, /SOURCE_RUNTIME_SHA256/);
  assert.match(stage, /upgrade-qualification-only/);
  assert(!stage.includes('WINDOWS_CONNECTOR_CERTIFIED_UPGRADE_SOURCES'));
  assert(!stage.includes('git push'));
  assert(job.steps.some(step => step.uses?.startsWith('actions/upload-artifact@') && step.with.name.includes('mscqr-upgrade-qualification')));
  assert(!job.steps.some(step => step.uses?.startsWith('actions/upload-artifact@') && step.with.name.includes('mscqr-upgrade-distribution')));
});

test('signed source and a policy sibling share only the pinned parent', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mscqr-connector-lineage-'));
  const git = (...args) => execFileSync('git', args, { cwd: dir, encoding: 'utf8', env: {
    ...process.env, GIT_AUTHOR_NAME: 'Test', GIT_AUTHOR_EMAIL: 'test@example.invalid',
    GIT_COMMITTER_NAME: 'Test', GIT_COMMITTER_EMAIL: 'test@example.invalid',
  } }).trim();
  try {
    git('init', '-q', '-b', 'base');
    fs.writeFileSync(path.join(dir, 'signed.txt'), 'base');
    git('add', 'signed.txt'); git('commit', '-qm', 'base');
    const base = git('rev-parse', 'HEAD');
    git('switch', '-qc', 'signed');
    fs.writeFileSync(path.join(dir, 'signed.txt'), 'approved');
    git('commit', '-qam', 'signed');
    const source = git('rev-parse', 'HEAD');
    git('switch', '-qc', 'policy', base);
    fs.writeFileSync(path.join(dir, 'signed.txt'), 'approved');
    git('commit', '-qam', 'policy sibling');
    const accepts = () => git('rev-parse', `${source}^`) === base &&
      [source, base].includes(git('merge-base', source, 'HEAD')) &&
      git('diff', source, 'HEAD', '--', 'signed.txt') === '';
    assert(accepts(), 'legitimate sibling with identical signed source must pass');
    fs.writeFileSync(path.join(dir, 'signed.txt'), 'tampered');
    git('commit', '-qam', 'tamper');
    assert(!accepts(), 'changed installer source must fail');
    git('switch', '--orphan', 'unrelated');
    git('commit', '-qm', 'unrelated', '--allow-empty');
    assert.throws(() => git('merge-base', source, 'HEAD'), 'unrelated history must fail');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
