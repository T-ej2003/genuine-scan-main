const assert = require('node:assert/strict');
const { test } = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { execFileSync, spawnSync } = require('node:child_process');
const yaml = require('js-yaml');
const workflow = yaml.load(fs.readFileSync(path.resolve(__dirname, '../../.github/workflows/windows-connector-signed-release.yml'), 'utf8'));

test('PR native installer execution has read-only artifacts and no release authority', () => {
  const fixtures=yaml.load(fs.readFileSync('.github/workflows/windows-connector-repair-tests.yml','utf8'));
  const job=fixtures.jobs['signed-native-pair'];
  assert.deepEqual(job.permissions,{contents:'read',actions:'read'});
  assert.equal(job.environment,undefined);
  assert.equal(job.strategy['fail-fast'],false);
  assert.deepEqual(job.strategy.matrix.scenario,['sequential','upgrade-only']);
  assert.equal(job.steps.find(step=>step.uses?.startsWith('actions/checkout@')).with['persist-credentials'],false);
  assert.match(job.steps[0].run,/RUNTIME_RECOVERY_DEFECT_REQUIRES_NEW_SIGNED_BUILD/);
  assert.equal(job.env.TARGET_INSTALLER_SHA256,'6c8c50bc66dddf4d311ba751c0a6abc950ff4d7bcc21ab6384b772240abd37b5');
  const text=JSON.stringify(job);
  assert.doesNotMatch(text,/secrets\.|upload-artifact|id-token|production-signing|attest@/);
  const execute=job.steps.find(step=>step.name?.startsWith('Execute real installers'));
  assert.equal(execute.env,undefined,'Installer execution must not inherit the artifact reader token');
  assert.match(execute.run,/Invoke-MscqrQualificationScript \$nativeTest \$nativeArgs/);
  assert.match(execute.run,/finally.*CleanupOnly/);
  assert.match(execute.run,/pr-native-acceptance/);
  assert.match(execute.run,/matrix.scenario.*upgrade-only/);
  const runner=fs.readFileSync('backend/tests/windowsConnectorNativePair.test.ps1','utf8');
  assert.doesNotMatch(runner,/WriteAllText\(\$fence/);
  assert.match(runner,/Assert-MscqrPrivatePath \$fence/);
});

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
  assert.match(pin.run, /Candidate source inputs must match their signing scope/);
  const signingProof = sign.steps.find(step => step.id === 'qualification_proof');
  assert.match(signingProof.run, /sourceTree=.*HEAD\^\{tree\}/);
  assert.match(signingProof.run, /runtimeSha256=.*Get-FileHash/);
  assert(sign.steps.some(step => step.uses === 'actions/attest@v4' && step.with['predicate-path']));
  const verify = workflow.jobs['upgrade-qualification'].steps.find(step => step.id === 'target');
  for (const required of ['$targetSource -cnotin $firstParents', '$claim.sourceTree -ceq $tree',
    '$claim.runId -ceq [string]$item.runId', '$claim.apiOrigin -ceq $apiOrigin',
    '$claim.uiOrigin -ceq $uiOrigin', '$claim.runtimeSha256 -ceq $requestedTargetRuntime',
    '--source-digest $run.head_sha', '--signer-workflow', 'Ambiguous certified source runtime']) {
    assert(verify.run.includes(required), required);
  }
  const fresh = workflow.jobs['fresh-install'].steps.find(step => step.id === 'candidate');
  assert.match(fresh.run, /mscqr-windows-candidate-/);
  assert(!fresh.run.includes('mscqr-windows-qualification-candidate-'));
});

test('historical production candidates require exact protected source and origins without entering publication', (t) => {
  const pwsh = spawnSync('pwsh', ['-NoProfile', '-Command', '$PSVersionTable.PSVersion'], { encoding: 'utf8' });
  if (pwsh.error?.code === 'ENOENT') return t.skip('PowerShell is unavailable');
  assert.equal(pwsh.status, 0, pwsh.stderr);
  const sign = workflow.jobs['build-sign-windows'];
  const pin = sign.steps.find(step => step.id === 'build_source');
  const source = 'a'.repeat(40);
  const main = 'b'.repeat(40);
  const origin = 'https://mscqr.com';
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'historical-connector-source-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const script = path.join(dir, 'pin.ps1');
  fs.writeFileSync(script, String.raw`
$script:head = $env:GITHUB_SHA
function git {
  $global:LASTEXITCODE = 0
  switch ($args[0]) {
    'rev-parse' { $script:head }
    'rev-list' { $env:GITHUB_SHA; $env:ANCESTOR }
    'checkout' { $script:head = $args[2] }
  }
}
` + pin.run);
  for (const [label, overrides, allowed] of [
    ['exact source and production origins', {}, true],
    ['branch other than main', { GITHUB_REF: 'refs/heads/topic' }, false],
    ['source outside first-parent history', { PRODUCTION_SOURCE: 'c'.repeat(40) }, false],
    ['mixed origin modes', { QUALIFICATION_ONLY: 'true' }, false],
    ['mixed source inputs', { REQUESTED_SOURCE: source }, false],
    ['unapproved configured origin', { PRODUCTION_API: 'https://other.example' }, false],
    ['loopback backend', { REQUESTED_API: 'https://127.0.0.1:18443' }, false],
    ['different browser origin', { REQUESTED_UI: 'https://www.mscqr.com' }, false],
    ['publish', { MODE: 'publish' }, false],
  ]) {
    const output = path.join(dir, 'output');
    fs.rmSync(output, { force: true });
    const result = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-File', script], {
      encoding: 'utf8',
      env: { ...process.env, GITHUB_SHA: main, GITHUB_REF: 'refs/heads/main', GITHUB_OUTPUT: output,
        ANCESTOR: source, PRODUCTION_SOURCE: source, REQUESTED_SOURCE: '', QUALIFICATION_ONLY: 'false',
        MODE: 'build_verify_only', PRODUCTION_API: origin, REQUESTED_API: origin, REQUESTED_UI: origin, ...overrides },
    });
    assert.ifError(result.error);
    assert.equal(result.status === 0, allowed, label + result.stderr);
    if (allowed) {
      assert.deepEqual(fs.readFileSync(output, 'utf8').trim().split(/\r?\n/),
        [`source_sha=${source}`, 'artifact_prefix=mscqr-windows-historical-production-candidate']);
    } else {
      assert(!fs.existsSync(output), label);
    }
  }
  const proof = sign.steps.find(step => step.id === 'qualification_proof');
  assert.match(proof.run, /production-origin-build-only/);
  const attestation = sign.steps.find(step => step.with?.['predicate-type'] === 'https://mscqr.com/attestations/windows-production-candidate/v1');
  assert.equal(attestation.with['subject-path'], '${{ steps.qualification_proof.outputs.installer_path }}');
  assert(!JSON.stringify(workflow.jobs['fresh-install']).includes('mscqr-windows-historical-production-candidate'));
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
    'SOURCE_SHA256', 'TARGET_SHA256', '$matching.Count -ne 1', 'releases/manifest.json',
    '/api/public/connector/releases', 'upgradeSources', 'EXPECTED_SOURCE_RUNTIME_SHA256']) assert(authenticate.includes(required));
  assert.doesNotMatch(authenticate, /\b20\d{2}\.\d+\.\d+|offline-upgrade-compatibility/);
  const source = job.steps.find(step => step.name === 'Execute signed version-pair native Windows acceptance').run;
  assert.match(source, /windowsConnectorNativePair.test.ps1/);
  const nativeRunner = fs.readFileSync('backend/tests/windowsConnectorNativePair.test.ps1', 'utf8');
  assert.match(nativeRunner, /Get-AuthenticodeSignature/);
  assert.match(nativeRunner, /\$reported -cne \$Version/);
  assert.match(nativeRunner, /github-hosted/);
  const tests = job.steps.find(step => step.name === 'Run offline upgrade and no-replay regression fixtures').run;
  for (const required of ['windowsConnectorTransaction', 'windowsConnectorJournalBackup', 'windowsConnectorCertifiedSource']) assert(tests.includes(required));
  assert(job.steps.findIndex(step => step.name === 'Run offline upgrade and no-replay regression fixtures') <
    job.steps.findIndex(step => step.name === 'Execute signed version-pair native Windows acceptance'),
  'offline fixtures must run before the source installer starts its local connector');
  const stage = job.steps.find(step => step.name === 'Stage controlled upgrade qualification for review').run;
  assert.match(stage, /SOURCE_RUNTIME_SHA256/);
  assert.match(stage, /upgrade-qualification-only/);
  assert(!stage.includes('WINDOWS_CONNECTOR_CERTIFIED_UPGRADE_SOURCES'));
  assert(!stage.includes('git push'));
  assert(job.steps.some(step => step.uses?.startsWith('actions/upload-artifact@') && step.with.name.includes('mscqr-upgrade-qualification')));
  assert(!job.steps.some(step => step.uses?.startsWith('actions/upload-artifact@') && step.with.name.includes('mscqr-upgrade-distribution')));
});

test('upgrade evidence records only authenticated target runtime digests in both modes', (t) => {
  const probe = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-Command', 'exit 0']);
  if (probe.error?.code === 'ENOENT' && process.env.GITHUB_ACTIONS !== 'true') return t.skip('PowerShell unavailable');
  assert.ifError(probe.error);
  assert.equal(probe.status, 0);

  const job = workflow.jobs['upgrade-qualification'];
  const verify = job.steps.find(step => step.id === 'target');
  const stage = job.steps.find(step => step.name === 'Stage controlled upgrade qualification for review');
  assert.equal(stage.env.VERIFIED_TARGET_RUNTIME_SHA256, '${{ steps.target.outputs.target_runtime_sha256 }}');
  assert(!Object.values(stage.env).some(value => value.includes('inputs.signed_runtime_sha256')));
  const fixture = String.raw`
$ErrorActionPreference = 'Stop'
function git {
  $global:LASTEXITCODE = 0
  switch ($args[0]) {
    'rev-parse' { if ($args[1] -eq 'HEAD') { $env:GITHUB_SHA } else { 'tree' } }
    'rev-list' { $env:GITHUB_SHA }
    'show' {
      if ($args[1] -like '*version.ts') { 'LOCAL_PRINT_AGENT_SOURCE_VERSION = "' + $env:FIXTURE_TARGET_VERSION + '"' }
    }
  }
}
function Invoke-RestMethod {
  param($Uri,$TimeoutSec,$MaximumRedirection)
  if ($Uri -cne 'https://www.mscqr.com/api/public/connector/releases') { throw 'Unexpected catalogue' }
  @{success=$true;data=@{releases=@(@{version=$env:SOURCE_VERSION;publishedAt='2030-01-01';productionSignedAvailable=$true;
    platforms=@{windows=@{signatureStatus='signed';sha256=if($env:UNKNOWN_SOURCE){'f'*64}else{$env:SOURCE_SHA256}}}})}}
}
function gh {
  $global:LASTEXITCODE = 0
  $historical = [bool]$env:PRODUCTION_SOURCE
  if ($args[0] -eq 'api') {
    $id = if ($args[1] -match '/11(?:/|$)') { 11 } else { 22 }
    if ($args[1].EndsWith('/artifacts')) {
      $prefix = 'mscqr-windows-candidate'
      if ($id -eq 11) {
        if ($env:QUALIFICATION_ONLY -eq 'true' -or $env:CROSS_ORIGIN_PROOF) { $prefix = 'mscqr-windows-qualification-candidate' }
        elseif ($historical) { $prefix = 'mscqr-windows-historical-production-candidate' }
      }
      $version = if ($id -eq 11) { $env:FIXTURE_TARGET_VERSION } else { $env:SOURCE_VERSION }
      return @{ artifacts=@(@{ name="$prefix-$version-$env:GITHUB_SHA"; expired=$false; workflow_run=@{id=$id} }) } | ConvertTo-Json -Depth 5
    }
    return @{ repository=@{full_name=$env:GITHUB_REPOSITORY}; workflow_id=273963817; path='.github/workflows/windows-connector-signed-release.yml';
      event='workflow_dispatch'; conclusion='success'; head_branch='main'; head_sha=$env:GITHUB_SHA } | ConvertTo-Json
  }
  if ($args[0] -eq 'run') {
    '{"thumbprint":"fixture-thumbprint"}' | Set-Content (Join-Path $args[-1] 'signature-report.json')
    return
  }
  $subject = @(@{name=(Split-Path -Leaf $args[2]); digest=@{sha256=$env:TARGET_SHA256}})
  if ($args -contains '--predicate-type') {
    $scope = if ($historical) { 'production-origin-build-only' } else { 'upgrade-qualification-only' }
    $origin = if ($historical) { 'https://mscqr.com' } else { $env:ISOLATED_API }
    if ($env:WRONG_ATTESTED_ORIGIN) { $origin = $env:ISOLATED_API }
    $statement = @{ predicateType=$args[($args.IndexOf('--predicate-type') + 1)]; subject=$subject; predicate=@{
      scope=$scope; sourceSha=$env:GITHUB_SHA; sourceTree='tree'; workflowSha=$env:GITHUB_SHA;
      runId='11'; version=$env:FIXTURE_TARGET_VERSION; apiOrigin=$origin; uiOrigin=$origin; runtimeSha256=('b' * 64)
    } }
  } else {
    $statement = @{ predicateType='https://slsa.dev/provenance/v1'; subject=$subject; predicate=@{buildDefinition=@{
      externalParameters=@{workflow=@{repository="https://github.com/$env:GITHUB_REPOSITORY"; path='.github/workflows/windows-connector-signed-release.yml'}};
      resolvedDependencies=@(@{digest=@{gitCommit=$env:GITHUB_SHA}}) }} }
  }
  @{ verificationResult=@{statement=$statement} } | ConvertTo-Json -Depth 10
}
function Get-FileHash { param($LiteralPath,$Algorithm); @{Hash=$env:TARGET_SHA256} }
function Get-AuthenticodeSignature {
  param($LiteralPath)
  $cert = [pscustomobject]@{Thumbprint='fixture-thumbprint'}
  $cert | Add-Member ScriptMethod GetNameInfo { 'L&D Health Ltd' }
  @{Status='Valid'; TimeStamperCertificate=$true; SignerCertificate=$cert}
}
`;
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'mscqr-runtime-evidence-'));
  const sha = 'a'.repeat(40), installer = 'c'.repeat(64), runtime = 'b'.repeat(64), wrong = 'd'.repeat(64);
  try {
    for (const [label, isolated, supplied, expected, record, extraEnv] of [
      ['standard verified', false, runtime, runtime, true],
      ['future target without version-pair source changes', false, runtime, runtime, true, { FIXTURE_TARGET_VERSION: '2031.2.3.4' }],
      ['unsupported source installer digest', false, '', null, false, { UNKNOWN_SOURCE: 'true' }],
      ['same version', false, '', null, false, { FIXTURE_TARGET_VERSION: '2026.11.24.1' }],
      ['standard omitted input derives digest', false, '', runtime, true],
      ['standard malformed', false, 'invalid', null, true],
      ['standard conflicting', false, wrong, null, true],
      ['standard omitted without evidence', false, '', null, false],
      ['standard supplied without evidence', false, wrong, null, false],
      ['standard certificate for a different installer', false, runtime, null, 'wrong-installer'],
      ['isolated verified', true, runtime, runtime, false],
      ['isolated missing', true, '', null, false],
      ['isolated malformed', true, 'invalid', null, false],
      ['isolated conflicting', true, wrong, null, false],
      ['historical production attestation', false, '', runtime, false, { PRODUCTION_SOURCE: sha }],
      ['historical conflicting', false, wrong, null, false, { PRODUCTION_SOURCE: sha }],
      ['historical incorrect attested origin', false, '', null, false, { PRODUCTION_SOURCE: sha, WRONG_ATTESTED_ORIGIN: 'true' }],
      ['isolated artifact cannot serve as production target', false, '', null, false, { PRODUCTION_SOURCE: sha, CROSS_ORIGIN_PROOF: 'true' }],
    ]) {
      const dir = fs.mkdtempSync(path.join(root, 'case-'));
      fs.mkdirSync(path.join(dir, 'native-acceptance'));
      fs.writeFileSync(path.join(dir, 'native-acceptance/upgrade.json'), JSON.stringify({phase:'COMMITTED',actualInstaller:true,processesSimulated:false,physicalSubmissions:0,sourceRuntimeSha256:runtime,targetRuntimeSha256:runtime}));
      fs.writeFileSync(path.join(dir, 'native-acceptance/recovery.json'), JSON.stringify({phase:'RESTORATION_VERIFIED',actualInstaller:true,processesSimulated:false,physicalSubmissions:0,sourceRuntimeSha256:runtime,targetRuntimeSha256:runtime}));
      const releases = path.join(dir, 'backend/local-print-agent/releases');
      fs.mkdirSync(releases, { recursive: true });
      fs.writeFileSync(path.join(releases, 'manifest.json'), JSON.stringify({ releases: [{ version: extraEnv?.FIXTURE_TARGET_VERSION || '2026.11.29.3', ...(record && {
        certification: { targetSourceSha: sha, installerSha256: record === 'wrong-installer' ? wrong : installer, runtimeSha256: runtime },
      }) }] }));
      fs.writeFileSync(path.join(dir, 'qualify.ps1'), fixture + verify.run + String.raw`
$output = ConvertFrom-StringData (Get-Content $env:GITHUB_OUTPUT -Raw)
$env:VERIFIED_TARGET_RUNTIME_SHA256 = $output.target_runtime_sha256
$env:TARGET_SOURCE_SHA = $output.target_source_sha
$env:TARGET_VERSION = $output.target_version
` + stage.run);
      const output = spawnSync('pwsh', ['-NoProfile', '-NonInteractive', '-File', 'qualify.ps1'], {
        cwd: dir, encoding: 'utf8', env: {
          ...process.env, GITHUB_SHA: sha, GITHUB_REF: 'refs/heads/main', GITHUB_REPOSITORY: 'example/repository',
          GITHUB_OUTPUT: path.join(dir, 'outputs'), GITHUB_ENV: path.join(dir, 'env'), RUNNER_TEMP: dir,
          TARGET_RUN_ID: '11', SOURCE_RUN_ID: '22', TARGET_SHA256: installer, SOURCE_SHA256: installer,
          FIXTURE_TARGET_VERSION: '2026.11.29.3', SOURCE_VERSION: '2026.11.24.1', SOURCE_RUNTIME_SHA256: runtime, TARGET_SOURCE_SHA: isolated ? sha : '',
          ISOLATED_API: 'https://127.0.0.1:18443', ISOLATED_UI: 'https://127.0.0.1:18443',
          PRODUCTION_API: 'https://mscqr.com', PRODUCTION_SOURCE: '', REQUESTED_TARGET_RUNTIME_SHA256: supplied, QUALIFICATION_ONLY: String(isolated),
          ...extraEnv,
        },
      });
      assert.ifError(output.error);
      const evidence = path.join(dir, 'upgrade-qualification.json');
      if (expected === null) {
        assert.notEqual(output.status, 0, label);
        assert(!fs.existsSync(evidence), label);
        assert.match(output.stderr, /runtime digest|runtime SHA-256|approved source, runtime|installer provenance mismatch|signed published release|Unsupported source or target version/, label);
      } else {
        assert.equal(output.status, 0, label + ': ' + output.stderr);
        const result = JSON.parse(fs.readFileSync(evidence, 'utf8'));
        assert.equal(Object.hasOwn(result, 'targetRuntimeSha256'), expected !== undefined, label);
        assert.equal(result.targetRuntimeSha256, expected, label);
        assert.equal(result.targetVersion, extraEnv?.FIXTURE_TARGET_VERSION || '2026.11.29.3');
      }
    }
  } finally {
    fs.rmSync(root, { force: true, recursive: true });
  }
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

test('certified upgrade packaging is protected, read-only and separate from signing and qualification', () => {
  const inputs = workflow.on.workflow_dispatch.inputs;
  assert(inputs.execution_mode.options.includes('package_certified_upgrade'));
  const packaging = workflow.jobs['package-certified-upgrade'];
  assert.match(packaging.if, /github\.ref == 'refs\/heads\/main'/);
  assert.match(packaging.if, /inputs\.execution_mode == 'package_certified_upgrade'/);
  assert.equal(packaging.environment, 'production-signing');
  assert.deepEqual(packaging.permissions, { actions: 'read', attestations: 'read', contents: 'read' });
  assert.doesNotMatch(workflow.jobs['build-sign-windows'].if, /package_certified_upgrade/);
  assert.doesNotMatch(workflow.jobs['upgrade-qualification'].if, /package_certified_upgrade/);
  const stage = packaging.steps.find(step => step.id === 'package');
  assert.equal(stage.run, 'node scripts/release/package-certified-connector-upgrade.mjs');
  assert.equal(stage.env.CONNECTOR_RELEASE_BINDING, '${{ inputs.connector_release_binding }}');
  assert.equal(inputs.reviewed_upgrade_acceptance_sha256, undefined);
  assert.equal(inputs.reviewed_upgrade_acceptance_base64, undefined);
  const native = workflow.jobs['upgrade-qualification'].steps.find(step => step.name === 'Execute signed version-pair native Windows acceptance');
  assert.match(native.run, /windowsConnectorNativePair.test.ps1/);
  assert.match(native.run, /connectorMaintenanceAuthority.test.js/);
  assert.match(native.run, /connectorMaintenanceJournalEvidence.test.js/);
  const runner = fs.readFileSync('backend/tests/windowsConnectorNativePair.test.ps1', 'utf8');
  assert.match(runner, /Test-ActualInstallerPath/);
  assert.match(runner, /MSCQRRECOVER=1/);
  assert.match(runner, /Start-MscqrQualificationProcess \$TargetInstaller/);
  assert.match(runner, /actualInstaller=\$true;processesSimulated=\$false/);
  const staging = workflow.jobs['upgrade-qualification'].steps.find(step => step.name === 'Stage controlled upgrade qualification for review').run;
  assert.match(staging, /Actual installer evidence is required/);
  const upload = packaging.steps.find(step => step.uses?.startsWith('actions/upload-artifact@'));
  assert.equal(upload.with.name, 'mscqr-upgrade-distribution-${{ steps.package.outputs.version }}');
  assert.equal(upload.with.path, '${{ runner.temp }}/upgrade-distribution/');
});

test('native initialization restores authority before binding the final state without replacing identity', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'mscqr-native-state-'));
  try {
    const script = String.raw`
$ErrorActionPreference='Stop'
$state=Join-Path $env:MSCQR_NATIVE_STATE_FIXTURE 'state.json'
$original=[pscustomobject]@{agentId=[guid]::NewGuid().ToString();deviceFingerprint=[guid]::NewGuid().ToString();publicKeyPem='synthetic public key';privateKeyPem='synthetic private key';backendUrl=$null;selectedPrinterId=$null;calibrationProfiles=@{retained=$true}}
[IO.File]::WriteAllText($state,($original|ConvertTo-Json -Depth 30))
$identity=[pscustomobject]@{agentId=$original.agentId;deviceFingerprint=$original.deviceFingerprint;publicKeySha256=('a'*64)}
$binding=[pscustomobject]@{agentId='unset';deviceFingerprint='unset';stateSha256='unset'}
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Get-Location) 'backend/tests/windowsConnectorTransaction.test.ps1'),[ref]$null,[ref]$errors)
if($errors){throw 'Transaction fixture did not parse'}
$branch=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -eq '$nativePair' -and $n.Extent.Text.Contains('$stateValue.selectedPrinterId=')},$true))
if($branch.Count -ne 1){throw 'Native initialization branch is ambiguous'}
$nativePair=$true
. ([scriptblock]::Create($branch[0].Extent.Text))
$actual=Get-Content -LiteralPath $state -Raw|ConvertFrom-Json
if($actual.backendUrl -cne 'https://isolated.example.invalid' -or $actual.selectedPrinterId -cne 'synthetic-printer'){throw 'Initialized authority or printer missing'}
if($binding.stateSha256 -cne (Get-FileHash $state).Hash -or $binding.agentId -cne $original.agentId -or $binding.deviceFingerprint -cne $original.deviceFingerprint -or $binding.publicKeySha256 -cne $identity.publicKeySha256){throw 'Final serialized state binding mismatch'}
$original.backendUrl=$actual.backendUrl;$original.selectedPrinterId=$actual.selectedPrinterId
if(($actual|ConvertTo-Json -Depth 30) -cne ($original|ConvertTo-Json -Depth 30)){throw 'Initialization replaced retained identity or configuration'}
`;
    execFileSync('pwsh', ['-NoProfile', '-NonInteractive', '-Command', script], {
      env: { ...process.env, MSCQR_NATIVE_STATE_FIXTURE: directory }, stdio: 'pipe',
    });
    const nativeRunner = fs.readFileSync('backend/tests/windowsConnectorNativePair.test.ps1', 'utf8');
    assert.match(nativeRunner, /\$identity\.backendUrl='https:\/\/mscqr\.com'/);
    assert.match(nativeRunner, /Initialize-MscqrQualificationTls/);
    const qualification = fs.readFileSync('backend/tests/helpers/windowsConnectorQualification.ps1', 'utf8');
    assert.match(qualification, /127\.0\.0\.1 mscqr\.com www\.mscqr\.com/);
    assert.match(nativeRunner, /RESTORATION_VERIFIED/);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('native failure diagnostics retain safe categories and phases without private output', (t) => {
  const probe=spawnSync('pwsh',['-NoProfile','-Command','$PSVersionTable.PSVersion'],{encoding:'utf8'});
  if(probe.error?.code==='ENOENT')return t.skip('PowerShell is unavailable');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'native-diagnostic-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const child=path.join(dir,'child.ps1'), parent=path.join(dir,'parent.ps1');
  fs.writeFileSync(child, String.raw`param($Helper)
. $Helper
Invoke-MscqrQualificationStep fixture-recovery 10 {
  [Console]::WriteLine('MSCQR DIAG phase RESTORED')
  [Console]::WriteLine('MSCQR DIAG exit recovery 7')
  [Console]::WriteLine('MSCQR DIAG phase do-not-forward-private-fixture-data')
  [Console]::WriteLine('do-not-forward-private-fixture-data')
  throw 'RECOVERY_CONFIGURATION_MISMATCH'
}`);
  fs.writeFileSync(parent,String.raw`param($Helper,$Child)
. $Helper
try {Invoke-MscqrQualificationScript $Child @('-Helper',$Helper);throw 'Failure unexpectedly passed'}
catch {if($_.Exception.Message -notmatch '^Qualification failed at '){throw}}
`);
  const result=spawnSync('pwsh',['-NoProfile','-NonInteractive','-File',parent,
    '-Helper',path.resolve('backend/tests/helpers/windowsConnectorQualification.ps1'),'-Child',child],{encoding:'utf8'});
  assert.equal(result.status,0,result.stderr);
  assert.match(result.stdout,/MSCQR DIAG phase RESTORED/);
  assert.match(result.stdout,/MSCQR DIAG exit recovery 7/);
  assert.match(result.stdout,/MSCQR DIAG check RECOVERY_CONFIGURATION_MISMATCH/);
  assert.doesNotMatch(result.stdout,/do-not-forward-private-fixture-data/);
});

test('protected qualification retains the mandatory sequential native scenario',()=>{
  const run=workflow.jobs['upgrade-qualification'].steps.find(step=>step.name==='Execute signed version-pair native Windows acceptance').run;
  assert.doesNotMatch(run,/UpgradeOnly|matrix.scenario/);
  const runner=fs.readFileSync('backend/tests/windowsConnectorNativePair.test.ps1','utf8');
  assert.match(runner,/if\(!\$UpgradeOnly\) \{/);
  assert.match(runner,/if\(\$UpgradeOnly\)\{@\('upgrade'\)\}else\{@\('upgrade','recovery'\)\}/);
  assert.match(runner,/finally \{throw 'RECOVERY_PHASE_MISMATCH'\}/);
  assert.match(runner,/\$recovery.ExitCode -ne 7/);
});

test('native recovery phase and retained-file checks distinguish every protected field', (t) => {
  const probe=spawnSync('pwsh',['-NoProfile','-Command','$PSVersionTable.PSVersion'],{encoding:'utf8'});
  if(probe.error?.code==='ENOENT')return t.skip('PowerShell is unavailable');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'native-retained-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const script=path.join(dir,'probe.ps1');
  fs.writeFileSync(script,String.raw`param($Native,$Directory)
$ErrorActionPreference='Stop'
$ast=[Management.Automation.Language.Parser]::ParseFile($Native,[ref]$null,[ref]$null)
foreach($name in @('Read-NativeTransaction','Assert-NativeRetainedFiles')){
  $function=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
  . ([scriptblock]::Create($function.Extent.Text))
}
$transaction=Join-Path $Directory 'transaction.json'
try {Read-NativeTransaction $transaction;throw 'Missing transaction passed'}
catch {if($_.Exception.Message -cne 'TRANSACTION_MISSING'){throw}}
[IO.File]::WriteAllText($transaction,'invalid-json')
try {Read-NativeTransaction $transaction;throw 'Invalid transaction passed'}
catch {if($_.Exception.Message -cne 'TRANSACTION_INVALID'){throw}}
[IO.File]::WriteAllText($transaction,'{"phase":"do-not-forward-private-fixture-data"}')
$unknown=Read-NativeTransaction $transaction
[IO.File]::WriteAllText($transaction,'{"phase":"RESTORATION_VERIFIED"}')
if((Read-NativeTransaction $transaction).phase -cne 'RESTORATION_VERIFIED'){throw 'Valid phase failed'}
$files=@{};$before=@{}
foreach($kind in @('identity','configuration','startup','journal')){
  $files[$kind]=Join-Path $Directory ($kind+'.txt')
  [IO.File]::WriteAllText($files[$kind],'original')
  $before[$files[$kind]]=(Get-FileHash $files[$kind]).Hash
}
Assert-NativeRetainedFiles $before $files.identity $files.configuration $files.startup RECOVERY
foreach($stage in @('RECOVERY','UPGRADE')){
  foreach($kind in $files.Keys){
    [IO.File]::WriteAllText($files[$kind],'changed')
    try {Assert-NativeRetainedFiles $before $files.identity $files.configuration $files.startup $stage;throw 'Changed field passed'}
    catch {if($_.Exception.Message -cne ($stage+'_'+$kind.ToUpperInvariant()+'_MISMATCH')){throw}}
    [IO.File]::WriteAllText($files[$kind],'original')
  }
}
`);
  const result=spawnSync('pwsh',['-NoProfile','-NonInteractive','-File',script,
    '-Native',path.resolve('backend/tests/windowsConnectorNativePair.test.ps1'),'-Directory',dir],{encoding:'utf8'});
  assert.equal(result.status,0,result.stderr);
  for(const phase of ['MISSING','INVALID','UNKNOWN','RESTORATION_VERIFIED'])assert.match(result.stdout,new RegExp(`MSCQR DIAG phase ${phase}`));
  assert.doesNotMatch(result.stdout,/do-not-forward-private-fixture-data/);
});
