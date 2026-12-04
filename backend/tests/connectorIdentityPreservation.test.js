const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { generateKeyPairSync, randomUUID } = require('node:crypto');

(async () => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'mscqr-identity-test-'));
  const stateFile = path.join(root, 'state.json');
  process.env.PRINT_AGENT_STATE_FILE = stateFile;
  const { loadAgentState, saveAgentState } = require('../dist/local-print-agent/state');
  try {
    await assert.rejects(loadAgentState(), /Existing connector identity is missing/);
    await assert.rejects(fs.stat(stateFile), 'ordinary state access must not initialize identity');
    const first = await loadAgentState({ initialize: true });
    first.selectedPrinterId = 'synthetic-printer';
    first.calibrationProfiles = { 'synthetic-printer': { dpi: 300, offsetXmm: 1 } };
    first.unknownRecovery = { uncertainJob: 'synthetic-do-not-replay' };
    await saveAgentState(first);
    if (process.platform === 'win32') {
      const windows = process.env.SystemRoot || process.env.WINDIR;
      const shell = path.join(windows, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
      const ownerCheck = require('node:child_process').spawnSync(shell, ['-NoProfile', '-NonInteractive', '-Command',
        "$env:PSModulePath=[IO.Path]::Combine($PSHOME,'Modules'); $ErrorActionPreference='Stop'; " +
        '$acl=Get-Acl -LiteralPath $env:PRINT_AGENT_STATE_FILE; ' +
        'if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { exit 1 }'],
        { encoding: 'utf8', timeout: 10000 });
      assert.equal(ownerCheck.status, 0, 'a Windows state replacement must remain owned by the current user');
    }
    const restored = await loadAgentState();
    for (const key of ['agentId', 'deviceFingerprint', 'publicKeyPem', 'privateKeyPem', 'selectedPrinterId']) {
      assert.equal(restored[key], first[key], `preserved field ${key}`);
    }
    assert.equal(restored.calibrationProfiles['synthetic-printer'].dpi, 300);
    assert.deepEqual(restored.unknownRecovery, first.unknownRecovery);
    const {spawnSync}=require('node:child_process');
    const validate=()=>spawnSync(process.execPath,[path.resolve(__dirname,'../dist/local-print-agent/index.js'),'--validate-state'],{
      encoding:'utf8',env:{...process.env,PRINT_AGENT_STATE_FILE:stateFile,PRINT_AGENT_LOCK_DIR:path.join(root,'lock')}});
    const beforeValidation=await fs.readFile(stateFile,'utf8');
    const validation=validate();
    assert.equal(validation.status,0,validation.stderr);
    assert.equal(JSON.parse(validation.stdout).agentId,first.agentId);
    const { createUpgradeDeviceChallenge, verifyUpgradeDeviceChallenge } = require('../dist/services/connectorUpgradeDeviceProof');
    const { LOCAL_PRINT_AGENT_SOURCE_VERSION } = require('../dist/local-print-agent/version');
    const binding = { attemptId: randomUUID(), agentId: first.agentId,
      deviceFingerprint: first.deviceFingerprint, manufacturerId: 'manufacturer-test', tenantId: null,
      printerId: randomUUID(), registrationId: randomUUID(), sourceVersion: '2026.11.6.2',
      currentVersion: '2026.11.6.2', targetVersion: LOCAL_PRINT_AGENT_SOURCE_VERSION };
    const challenge = createUpgradeDeviceChallenge(binding);
    const signChallenge = (value) => spawnSync(process.execPath,
      [path.resolve(__dirname,'../dist/local-print-agent/index.js'),'--sign-upgrade-challenge'],
      { input: JSON.stringify(value), encoding:'utf8', timeout:5000,
        env:{...process.env,PRINT_AGENT_STATE_FILE:stateFile,PRINT_AGENT_LOCK_DIR:path.join(root,'lock')} });
    const signed = signChallenge(challenge);
    assert.equal(signed.status,0,signed.stderr);
    const proof = JSON.parse(signed.stdout);
    assert.equal(proof.challengeId,challenge.challengeId);
    verifyUpgradeDeviceChallenge({challenge,signature:proof.signature,publicKeyPem:first.publicKeyPem,binding});
    assert.equal(signed.stdout.includes(first.privateKeyPem),false);
    assert.notEqual(signChallenge({...challenge,targetVersion:'2026.11.6.3'}).status,0);
    assert.notEqual(signChallenge({...challenge,agentId:'wrong-device'}).status,0);
    assert.notEqual(signChallenge({...challenge,expiresAt:new Date(Date.now()-1000).toISOString()}).status,0);
    const originalEvidence=JSON.parse(validation.stdout);
    await fs.writeFile(stateFile,JSON.stringify(Object.fromEntries(Object.entries(JSON.parse(beforeValidation)).reverse())));
    const reorderedEvidence=JSON.parse(validate().stdout);
    assert.equal(reorderedEvidence.stateSemanticSha256,originalEvidence.stateSemanticSha256,'matching state semantics must not depend on JSON field order');
    assert.notEqual(reorderedEvidence.stateSha256,originalEvidence.stateSha256,'transaction still binds the exact original bytes');
    await fs.writeFile(stateFile,beforeValidation);
    assert.equal(await fs.readFile(stateFile,'utf8'),beforeValidation,'validation must not save or migrate state');
    await assert.rejects(fs.stat(path.join(root,'lock')),'validation must not compete with an installed runtime');
    const legacyRoot=path.join(root,'legacy-profile');
    const legacy=path.join(legacyRoot,'.authenticqr','local-print-agent-state.json');
    await fs.mkdir(path.dirname(legacy),{recursive:true});
    await fs.writeFile(legacy,beforeValidation);
    const legacyRun=spawnSync(process.execPath,['-e',`(async()=>{const s=require('./dist/local-print-agent/state');const v=await s.loadAgentState({initialize:false});await s.saveAgentState({...v});console.log(JSON.stringify(await s.inspectAgentState()));})().catch(()=>process.exitCode=1)`],{
      cwd:path.resolve(__dirname,'..'),encoding:'utf8',env:{...process.env,PRINT_AGENT_STATE_FILE:'',USERPROFILE:legacyRoot,HOME:legacyRoot}});
    assert.equal(legacyRun.status,0,legacyRun.stderr);
    assert.equal(JSON.parse(legacyRun.stdout).statePath,legacy);
    assert.equal(JSON.parse(await fs.readFile(legacy,'utf8')).privateKeyPem,first.privateKeyPem);
    await assert.rejects(fs.stat(path.join(legacyRoot,'.mscqr','local-print-agent-state.json')),'legacy persistence must not silently create a second identity location');
    const mismatched = { ...first, publicKeyPem: generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }).toString() };
    for (const bad of ['{interrupted', JSON.stringify({ agentId: first.agentId }), JSON.stringify(mismatched)]) {
      await fs.writeFile(stateFile, bad);
      await assert.rejects(loadAgentState());
      assert.equal(await fs.readFile(stateFile, 'utf8'), bad, 'unreadable identity must never be overwritten');
    }
    await fs.writeFile(stateFile,'{"privateKeyPem":"synthetic-sensitive-key-fragment');
    await assert.rejects(loadAgentState(),error=>!error.message.includes('synthetic-sensitive-key-fragment'),'malformed private JSON must not appear in an error');
    await fs.rm(stateFile);
    await assert.rejects(loadAgentState(), /Existing connector identity is missing/);
    const missingStart=spawnSync(process.execPath,[path.resolve(__dirname,'../dist/local-print-agent/index.js')],{
      encoding:'utf8',timeout:5000,env:{...process.env,PRINT_AGENT_STATE_FILE:stateFile,PRINT_AGENT_LOCK_DIR:path.join(root,'missing-lock'),PRINT_AGENT_PORT:'0'}});
    assert.equal(missingStart.status,1,'normal startup must fail before listening when configured identity disappears');
    await assert.rejects(fs.stat(stateFile),'normal startup must not generate a replacement identity');
    assert.notEqual(validate().status,0,'missing state must fail read-only validation');
    await assert.rejects(fs.stat(stateFile),'validation must not initialize a replacement identity');
    const initializeLockDir=path.join(root,'initialize-lock');
    await fs.mkdir(initializeLockDir);
    const initializeLock=path.join(initializeLockDir,'mscqr-local-print-agent.lock');
    await fs.writeFile(initializeLock,JSON.stringify({pid:process.pid}));
    const concurrentInitialize=spawnSync(process.execPath,[path.resolve(__dirname,'../dist/local-print-agent/index.js'),'--initialize-state'],{
      encoding:'utf8',timeout:5000,env:{...process.env,PRINT_AGENT_STATE_FILE:stateFile,PRINT_AGENT_LOCK_DIR:initializeLockDir}});
    assert.equal(concurrentInitialize.status,75,'explicit initialization must not run alongside an active connector');
    await assert.rejects(fs.stat(stateFile),'rejected concurrent initialization must not create identity');
    await fs.rm(initializeLock);
    const cliInitialize=spawnSync(process.execPath,[path.resolve(__dirname,'../dist/local-print-agent/index.js'),'--initialize-state'],{
      encoding:'utf8',timeout:5000,env:{...process.env,PRINT_AGENT_STATE_FILE:stateFile,PRINT_AGENT_LOCK_DIR:initializeLockDir}});
    assert.equal(cliInitialize.status,0,cliInitialize.stderr);
    assert.equal(JSON.parse(cliInitialize.stdout).ok,true,'explicit first-install mode validates the initialized identity');
    assert.notEqual(JSON.parse(cliInitialize.stdout).agentId,first.agentId,'explicit recovery does not silently reuse a missing identity');
    await fs.rm(stateFile);
    await fs.mkdir(stateFile);
    await assert.rejects(loadAgentState());
    assert((await fs.stat(stateFile)).isDirectory(), 'I/O errors must not replace state');
    console.log('Connector identity preservation tests passed');
  } finally { await fs.rm(root, { recursive: true, force: true }); }
})().catch(error => { console.error(error); process.exitCode = 1; });
