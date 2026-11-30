const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { createHash, generateKeyPairSync } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const journalPath = require.resolve('../dist/local-print-agent/dispatchJournal');
const journal = require(journalPath);
const { signPrinterAgentPayload, verifyPrinterAgentPayloadSignature } = require('../dist/services/printerAgentSigningService');

test('receipt-only recovery preserves the original envelope through restart and lost acknowledgement', async () => {
  const fixture = await fs.mkdtemp(path.join(os.tmpdir(), 'mscqr-receipt-'));
  const oldJournal = process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR;
  process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR = path.join(fixture, 'dispatch');
  const scope = 'a'.repeat(64);
  const attempt = { printJobId: 'synthetic-job', printItemId: 'synthetic-item', attemptId: 'original',
    printerId: 'synthetic-printer', payloadHash: 'b'.repeat(64) };
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const payload = 'test-only synthetic receipt content';
  const signature = signPrinterAgentPayload(privateKey.export({ type: 'pkcs8', format: 'pem' }), payload);
  const envelope = Buffer.from(JSON.stringify({ payload, signature }));
  const digest = createHash('sha256').update(envelope).digest('hex');
  try {
    await assert.rejects(journal.persistOriginalCompletionReceipt(attempt, scope, envelope),
      { errorCode: 'dispatch_reconciliation_required' });
    assert.equal(await journal.reserveAutomaticDispatch(attempt), true);
    await journal.deliverPendingCompletionReceipts(scope, () => assert.fail('reservation alone yielded a receipt'));

    const originalProcess = spawnSync(process.execPath, ['-e', `
      require(${JSON.stringify(journalPath)}).persistOriginalCompletionReceipt(
        ${JSON.stringify(attempt)}, ${JSON.stringify(scope)}, Buffer.from(${JSON.stringify(envelope.toString('base64'))}, 'base64')
      ).catch(error => { console.error(error); process.exitCode = 1; });
    `], { encoding: 'utf8', env: process.env });
    assert.equal(originalProcess.status, 0, originalProcess.stderr);

    assert.equal(await journal.persistOriginalCompletionReceipt(attempt, scope, envelope), digest);
    await assert.rejects(journal.persistOriginalCompletionReceipt(attempt, scope, Buffer.from('conflicting evidence')),
      { errorCode: 'dispatch_reconciliation_required' });
    await assert.rejects(journal.persistOriginalCompletionReceipt({ ...attempt, payloadHash: 'unreserved' }, scope, envelope),
      { errorCode: 'dispatch_reconciliation_required' });
    await journal.deliverPendingCompletionReceipts('c'.repeat(64), () => assert.fail('receipt crossed delivery scope'));

    await assert.rejects(journal.deliverPendingCompletionReceipts(scope, async bytes => {
      assert.deepEqual(bytes, envelope);
      throw new Error('backend committed, acknowledgement lost');
    }), /acknowledgement lost/);
    await assert.rejects(journal.deliverPendingCompletionReceipts(scope, async () => ({ committedReceiptDigest: 'other' })),
      { errorCode: 'dispatch_reconciliation_required' });
    await journal.deliverPendingCompletionReceipts(scope, async bytes => {
      assert.deepEqual(bytes, envelope);
      assert.equal(verifyPrinterAgentPayloadSignature({ ...JSON.parse(bytes),
        publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }) }), true);
      return { committedReceiptDigest: digest };
    });
    await journal.deliverPendingCompletionReceipts(scope, () => assert.fail('durably acknowledged receipt was delivered'));
    assert.equal(await journal.reserveAutomaticDispatch(attempt), false);
    assert.equal((await journal.inspectDispatchJournal()).count, 1);
  } finally {
    if (oldJournal === undefined) delete process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR;
    else process.env.PRINT_AGENT_DISPATCH_JOURNAL_DIR = oldJournal;
    await fs.rm(fixture, { recursive: true, force: true });
  }
});
