const assert=require('node:assert/strict');
const {test}=require('node:test');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {Readable}=require('node:stream');
const {generateKeyPairSync}=require('node:crypto');
const {createInstallerAuthority}=require('./helpers/connectorInstallerAuthority');
test('native installer authority is synthetic, exact-pair bound and one-use; never issues print work',async()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'mscqr-installer-authority-'));
  const keys=generateKeyPairSync('ed25519');
  const stateFile=path.join(root,'state.json');
  const identity={agentId:'synthetic-agent',deviceFingerprint:'synthetic-device',selectedPrinterId:'no-physical-printer',
    publicKeyPem:keys.publicKey.export({type:'spki',format:'pem'}).toString()};
  fs.writeFileSync(stateFile,JSON.stringify(identity));
  const config={tls:{},stateFile,sourceVersion:'2026.12.6.1',targetVersion:'2026.12.10.1',
    sourceRuntimeSha256:'a'.repeat(64),targetRuntimeSha256:'b'.repeat(64),targetInstallerSha256:'c'.repeat(64),
    interruptFile:path.join(root,'interrupt'),transactionFile:path.join(root,'transaction')};
  const fixture=createInstallerAuthority(config);
  const request=(url,input)=>new Promise((resolve,reject)=>{
    const req=Readable.from([Buffer.from(JSON.stringify(input))]);req.url=url;req.method='POST';
    const res={writeHead(status){this.status=status;},end(bytes){resolve({status:this.status,body:JSON.parse(bytes)});}};
    Promise.resolve(fixture.server.listeners('request')[0](req,res)).catch(reject);
  });
  try {
    const binding={agentId:identity.agentId,deviceFingerprint:identity.deviceFingerprint,
      sourceVersion:config.sourceVersion,targetVersion:config.targetVersion,sourceSha256:config.sourceRuntimeSha256,
      targetSha256:config.targetRuntimeSha256,installerSha256:config.targetInstallerSha256};
    const pairing={pairingId:'synthetic-attempt',secret:'private-fixture-secret',binding};
    assert.equal((await request('/api/connector-upgrade/pairing',{...pairing,binding:{...binding,targetSha256:'wrong'}})).status,403);
    assert.equal((await request('/api/connector-upgrade/pairing',pairing)).status,200);
    assert.equal((await request('/api/connector-upgrade/pairing/poll',{...pairing,secret:'wrong'})).status,403);
    const poll=await request('/api/connector-upgrade/pairing/poll',pairing);
    const auth={token:poll.body.token,binding:poll.body.binding};
    assert.equal((await request('/api/connector-upgrade/handoff',{...auth,action:'verify'})).status,403);
    assert.equal((await request('/api/connector-upgrade/handoff',{...auth,action:'consume'})).status,200);
    assert.equal((await request('/api/connector-upgrade/handoff',{...auth,action:'consume'})).status,403);
    assert.equal((await request('/api/connector-upgrade/handoff',{...auth,action:'verify',binding:{...auth.binding,manufacturerId:'other'}})).status,403);
    const release=await request('/api/connector-upgrade/handoff',{...auth,action:'release-status'});
    assert.equal(release.body.data.released,false,'No simulated release before native signed reconnect');
    assert.equal((await request('/api/printer-agent/print',auth)).status,403);
  } finally {await fixture.close();fs.rmSync(root,{recursive:true,force:true});}
});
