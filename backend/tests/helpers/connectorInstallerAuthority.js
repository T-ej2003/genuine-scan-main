// Disposable native-installer transport fixture. Never serves production identities or print work.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const https = require('node:https');
const { randomUUID, randomBytes } = require('node:crypto');
const { WebSocketServer } = require('ws');
const { buildPrinterAgentSessionPayload, verifyPrinterAgentPayloadSignature } = require('../../dist/services/printerAgentSigningService');

function createInstallerAuthority(config) {
  const identity = JSON.parse(fs.readFileSync(config.stateFile, 'utf8'));
  let pairing, targetConnected = false, consumed = false;
  const registrationId = randomUUID();
  const sessions = new Set();
  const server = https.createServer(config.tls, async (req, res) => {
    const send = (status, body) => {res.writeHead(status, {'content-type':'application/json'});res.end(JSON.stringify(body));};
    try {
      if (req.method === 'GET' && req.url === '/api/public/connector/releases') return send(200, {success:true,data:{releases:[{
        version:config.targetVersion, publishedAt:'2026-01-01T00:00:00Z', productionSignedAvailable:true,
        platforms:{windows:{installationScope:'certified-upgrade',sha256:config.targetInstallerSha256,
          certifiedUpgradeSources:[{version:config.sourceVersion,runtimeSha256:config.sourceRuntimeSha256}]}}
      }]}});
      const chunks=[]; let length=0;
      for await (const chunk of req) {length+=chunk.length; assert.ok(length<100000); chunks.push(chunk);}
      const input=JSON.parse(Buffer.concat(chunks).toString());
      assert.equal(req.method,'POST');
      if (req.url === '/api/connector-upgrade/pairing') {
        const b=input.binding;
        for (const [key,value] of Object.entries({agentId:identity.agentId,deviceFingerprint:identity.deviceFingerprint,
          sourceVersion:config.sourceVersion,targetVersion:config.targetVersion,sourceSha256:config.sourceRuntimeSha256,
          targetSha256:config.targetRuntimeSha256,installerSha256:config.targetInstallerSha256})) assert.equal(b[key],value);
        pairing={id:input.pairingId,secret:input.secret,token:randomBytes(32).toString('hex'),binding:{...b,
          attemptId:input.pairingId,manufacturerId:randomUUID(),tenantId:randomUUID(),printerId:randomUUID(),
          registrationId,fenceRequestId:randomUUID()}};
        consumed=false; targetConnected=false;
        return send(200,{success:true,pairingId:pairing.id});
      }
      assert.ok(pairing);
      if (req.url === '/api/connector-upgrade/pairing/poll') {
        assert.equal(input.pairingId,pairing.id); assert.equal(input.secret,pairing.secret);
        return send(200,{success:true,token:pairing.token,binding:pairing.binding});
      }
      assert.equal(req.url,'/api/connector-upgrade/handoff');
      assert.equal(input.token,pairing.token); assert.deepEqual(input.binding,pairing.binding);
      if (input.action === 'consume') {assert.equal(consumed,false);consumed=true;}
      else assert.ok(consumed);
      assert.ok(['consume','verify','release-status'].includes(input.action));
      // Hold the real signed installer after replacement, so a separate process can interrupt and recover it.
      if (input.action==='verify' && fs.existsSync(config.interruptFile) &&
          fs.existsSync(config.transactionFile) && ['ACTIVATED','VERIFIED'].includes(JSON.parse(fs.readFileSync(config.transactionFile)).phase)) {
        req.on('close',()=>res.destroy()); return;
      }
      if (input.action==='release-status') return send(200,{success:true,data:{released:targetConnected,
        dispatchFenced:!targetConnected,binding:pairing.binding}});
      send(200,{success:true,data:{authorized:true,dispatchFenced:true,binding:pairing.binding}});
    } catch {send(403,{success:false,error:'Disposable qualification binding rejected'});}
  });
  const sockets=new WebSocketServer({server,path:'/api/printer-agent/session'});
  sockets.on('connection',ws=>{
    sessions.add(ws);ws.on('close',()=>sessions.delete(ws));
    let sessionId;
    ws.on('message',raw=>{
      try {
        const frame=JSON.parse(String(raw));
        assert.ok(['hello','heartbeat'].includes(frame.type),'Print frames are not supported in qualification');
        assert.ok(Math.abs(Date.now()-Date.parse(frame.issuedAt))<120000);
        const payload=buildPrinterAgentSessionPayload({...frame,messageType:frame.type,
          agentId:identity.agentId,deviceFingerprint:identity.deviceFingerprint,
          selectedPrinterId:identity.selectedPrinterId,connectorVersion:frame.connectorVersion||config.targetVersion,
          registrationId:frame.type==='hello'?null:registrationId,sessionId:frame.type==='hello'?null:sessionId,
          messageSeq:frame.messageSeq||null,dispatchEvidenceVersion:frame.type==='hello'?frame.printerHealth?.dispatchEvidenceVersion:null});
        assert.ok(verifyPrinterAgentPayloadSignature({publicKeyPem:identity.publicKeyPem,payload,signature:frame.signature}));
        if(frame.type==='hello') {
          assert.equal(frame.agentId,identity.agentId);assert.equal(frame.selectedPrinterId,identity.selectedPrinterId);
          assert.equal(frame.connectorVersion,config.targetVersion);
          sessionId=randomUUID();targetConnected=true;
          ws.send(JSON.stringify({type:'session_ready',sessionId,registrationId}));
        }
      } catch {ws.close();}
    });
  });
  return {server,close:async()=>{for(const ws of sessions)ws.terminate();sockets.close();await new Promise(resolve=>server.close(resolve));}};
}
module.exports={createInstallerAuthority};
if(require.main===module) {
  assert.equal(process.platform,'win32');
  assert.equal(process.env.GITHUB_ACTIONS,'true');
  assert.equal(process.env.RUNNER_ENVIRONMENT,'github-hosted');
  const config=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
  config.tls={pfx:fs.readFileSync(config.pfxFile),passphrase:config.pfxPassphrase};
  const fixture=createInstallerAuthority(config);
  fixture.server.listen(443,'127.0.0.1',()=>fs.writeFileSync(config.readyFile,'ready'));
}
