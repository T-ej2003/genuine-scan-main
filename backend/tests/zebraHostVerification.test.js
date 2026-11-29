const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { test } = require('node:test');
const { observeZebraLabel, prepareZebraHostVerification } = require('../dist/local-print-agent/zebraHostVerification');
const { printLabel } = require('../dist/local-print-agent/render');
const { buildKnownGoodDiagnosticZplPayload } = require('../dist/printing/printPayloadSafety');

const payload = buildKnownGoodDiagnosticZplPayload().replace('Diagnostic 300dpi ZPL', 'AUTHENTICITY CHECK');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const attempt = { registrationId: 'registration', printJobId: 'job', printItemId: 'item', attemptId: 'original', payloadHash: sha256(payload) };

test('Zebra host verification binds one fresh response and the exact approved payload', async () => {
  const first = prepareZebraHostVerification(payload, attempt);
  const second = prepareZebraHostVerification(payload, attempt);
  assert.notEqual(first.correlation, second.correlation);
  const authoritative = 'a'.repeat(64);
  assert.equal(prepareZebraHostVerification(payload, { ...attempt, completionCorrelation: authoritative }).expected.toString(),
    `MSCQR[${authoritative}:AUTHENTICITY CHECK]`);
  assert.equal(first.payload.toString().replace('^FN9999', '').replace(/\^HV9999[^\^]+\^FS/, ''), payload);
  assert.equal(first.submittedPayloadHash, sha256(first.payload));
  assert.throws(() => prepareZebraHostVerification(payload, { ...attempt, payloadHash: 'wrong' }), /matching approved/);
  for (const extra of ['~JA', '^PQ2', '^fn1', '^XA^XZ']) {
    const changed = payload.replace('^XZ', `${extra}^XZ`);
    assert.throws(() => prepareZebraHostVerification(changed, { ...attempt, payloadHash: sha256(changed) }), /incompatible/);
  }

  let submits = 0;
  const observation = await observeZebraLabel('USB fixture', payload, attempt, async (printer, bytes) => {
    assert.equal(printer, 'USB fixture');
    submits++;
    const correlation = bytes.toString().match(/MSCQR\[([0-9a-f]{64}):/)[1];
    return Buffer.from(`MSCQR[${correlation}:AUTHENTICITY CHECK]`);
  });
  assert.equal(submits, 1);
  assert.deepEqual(observation.binding, attempt);
  assert.equal(observation.deviceJobRef, `zebra-hv:${observation.correlation}`);
  assert.equal(observation.evidenceDigest, sha256(JSON.stringify([attempt.payloadHash,
    observation.submittedPayloadHash, observation.responseHash])));

  const badReplies = [first.expected, Buffer.alloc(0), Buffer.from('truncated'), Buffer.concat([first.expected, first.expected])];
  for (const reply of badReplies) {
    let calls = 0;
    await assert.rejects(observeZebraLabel('USB fixture', payload, attempt, async () => { calls++; return reply; }),
      { errorCode: 'physical_outcome_unconfirmed' });
    assert.equal(calls, 1, 'an ambiguous outcome never triggers another submission');
  }
});

test('the normal Windows renderer delegates the single approved label to the selected bidirectional transport', {
  skip: process.platform !== 'win32',
}, async () => {
  const printer = 'ZDesigner ZT410-300dpi ZPL';
  const request = { code: 'synthetic', scanUrl: 'https://example.invalid/fixture', payloadContent: payload,
    payloadHash: attempt.payloadHash, payloadType: 'ZPL', labelLanguage: 'ZPL', copies: 1 };
  let sends = 0;
  const result = await printLabel({ printerId: printer, printerName: printer, printerLanguages: ['ZPL'], printerDpi: 300,
    request, zebra: { binding: attempt, exchange: async (name, bytes) => {
      assert.equal(name, printer);
      sends++;
      const [, token] = bytes.toString().match(/MSCQR\[([0-9a-f]{64}):/);
      return Buffer.from(`MSCQR[${token}:AUTHENTICITY CHECK]`);
    } } });
  assert.equal(sends, 1);
  assert.equal(result.printPath, 'windows-zebra-usb');
  assert.equal(result.jobRef, result.zebraObservation.deviceJobRef);
});
