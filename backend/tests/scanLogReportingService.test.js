const assert = require("node:assert/strict");
const { readScanLogs } = require("../dist/rls-waves/session-b/b03/repositoryFunctions");

(async () => {
  const requestId = "d9a73ebe-1915-4feb-baa7-cd0020a4d49f";
  const from = new Date("2026-03-28T08:00:00.000Z");
  const to = new Date("2026-03-28T09:00:00.000Z");
  const log = {
    id: "scan-1", archived: false,
    licensee: { id: "lic-1", name: "MSCQR Demo", prefix: "MSC" },
    qrCode: { id: "qr-1", code: "MSC0001", status: "SCANNED" },
  };
  const calls = [];
  let boundaryRuns = 0;
  const boundary = {
    requestId,
    run(operation) {
      boundaryRuns += 1;
      return operation({
        async $queryRaw(strings, ...values) {
          calls.push({ sql: strings.join("?").replace(/\s+/g, " ").trim(), values });
          return [{ result: { total: 21, logs: [log] } }];
        },
      });
    },
  };
  const result = await readScanLogs(boundary, {
    licenseeId: "lic-1", batchId: "batch-1", code: "MSC", status: "SCANNED",
    firstScan: true, from, to, limit: 10, offset: 20,
  });

  assert.equal(boundaryRuns, 1);
  assert.equal(calls.length, 1, "count and page must come from one scoped snapshot");
  assert.match(calls[0].sql, /^SELECT app_rls\.b03_list_scan_logs\(/);
  assert.match(calls[0].sql, /\?::timestamptz AT TIME ZONE 'UTC', \?::timestamptz AT TIME ZONE 'UTC'/);
  assert.deepEqual(calls[0].values, [
    "lic-1", "batch-1", "MSC", "SCANNED", true, from.toISOString(), to.toISOString(), 10, 20, requestId,
  ]);
  assert.deepEqual(result, { total: 21, logs: [log] });

  await readScanLogs(boundary, { limit: 100, offset: 0 });
  assert.deepEqual(calls[1].values, [null, null, null, null, null, null, null, 100, 0, requestId]);
  console.log("scan log reporting service tests passed");
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
