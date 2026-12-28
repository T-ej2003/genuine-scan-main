const assert = require("node:assert/strict");
const { QRStatus } = require("@prisma/client");
const { enrichBatchSummaries } = require("../dist/services/batchAllocationService");

const batchId = "40000000-0000-4000-8000-000000000701";
const licenseeId = "40000000-0000-4000-8000-000000000201";
const boundary = {
  databaseSessionCapability: "B".repeat(43), purpose: "batch-operational-read",
  requestId: "40000000-0000-4000-8000-000000000702",
  auditId: "40000000-0000-4000-8000-000000000703",
  requestedLicenseeId: licenseeId, routeSurface: "GET /api/qr/batches",
  focusBatchId: null, scopeFingerprint: "a".repeat(32),
};
const batch = {
  id: batchId, name: "Source", licenseeId, manufacturerId: null, parentBatchId: null, rootBatchId: null,
  startCode: "L0011", endCode: "L0150", totalCodes: 140, lifecycleState: "CODES_GENERATED",
  printedAt: null, releasedAt: null,
};

(async () => {
  let fallbackCalls = 0;
  let rollupCount = 150;
  const db = { async $queryRaw(strings, ...values) {
    const sql = strings.join("?");
    assert(values.includes(licenseeId), "every summary read keeps the authorized tenant selector");
    if (sql.includes("batch_inventory_rollups")) return [{ batch_id: batchId,
      dormant: rollupCount, active: 0, allocated: 0, activated: 0,
      printed: 0, redeemed: 0, blocked: 0, scanned: 0 }];
    if (sql.includes("batch_unassigned_ranges")) return [{ batch_id: batchId, start_code: "L0011", end_code: "L0150" }];
    if (sql.includes("batch_reservable_qr_summaries")) return [];
    if (sql.includes("batch_status_fallback")) {
      fallbackCalls += 1;
      return [{ batch_id: batchId, status: QRStatus.DORMANT, count: batch._count?.qrCodes ?? batch.totalCodes }];
    }
    throw new Error(`Unexpected summary query: ${sql}`);
  } };

  const [reconciled] = await enrichBatchSummaries([batch], db, boundary);
  assert.equal(reconciled.unassignedRemainingCodes, 140);
  assert.equal(fallbackCalls, 1);
  rollupCount = 140;
  await enrichBatchSummaries([batch], db, boundary);
  assert.equal(fallbackCalls, 1, "matching rollups avoid extra QR status reads");
  batch._count = { qrCodes: 130 };
  rollupCount = 130;
  const [allocated] = await enrichBatchSummaries([batch], db, boundary);
  assert.equal(allocated.unassignedRemainingCodes, 130);
  assert.equal(fallbackCalls, 1, "parent allocation does not make a correct live rollup stale");
  rollupCount = 129;
  await enrichBatchSummaries([batch], db, boundary);
  assert.equal(fallbackCalls, 2, "a true mismatch still checks live QR status");

  const projection = { statusCounts: allocated.inventoryCounts, startCode: "L0011", endCode: "L0150" };
  const noQuery = { async $queryRaw() { assert.fail("complete parent should need no enrichment"); } };
  const projected = { ...batch, parentInventory: projection };
  assert.deepEqual(await enrichBatchSummaries([projected], noQuery, boundary), [allocated]);
  for (const invalid of [
    { ...projection, endCode: null },
    { ...projection, statusCounts: { dormant: 130 } },
    { ...projection, statusCounts: { ...projection.statusCounts, dormant: 129 } },
  ]) {
    assert.deepEqual(await enrichBatchSummaries([{ ...batch, parentInventory: invalid }], db, boundary), [allocated]);
  }
  assert.equal(fallbackCalls, 5);
  const exhausted = { statusCounts: { ...projection.statusCounts, dormant: 0, blocked: 130 }, startCode: null, endCode: null };
  const [empty] = await enrichBatchSummaries([{ ...batch, parentInventory: exhausted }], noQuery, boundary);
  assert.equal(empty.unassignedRemainingCodes, 0);
  assert.equal(empty.inventoryCounts.blocked, 130);

  const parent = { ...batch, _count: { qrCodes: 140 } };
  const childId = "40000000-0000-4000-8000-000000000704";
  const child = { ...batch, id: childId, manufacturerId: "40000000-0000-4000-8000-000000000705", totalCodes: 1, _count: { qrCodes: 1 } };
  const calls = [];
  const rollupCalls = [];
  let childRollup = 1;
  let childStatusCounts;
  const mixedDb = { async $queryRaw(strings, ...values) {
    const sql = strings.join("?");
    if (sql.includes("batch_inventory_rollups")) {
      const scopedIds = [batchId, childId].filter(id => values.at(-1).values.includes(id));
      rollupCalls.push(scopedIds);
      return scopedIds.map((id) => ({
        batch_id: id, dormant: id === batchId ? 140 : 0, active: 0, allocated: id === childId ? childRollup : 0,
        activated: 0, printed: 0, redeemed: 0, blocked: 0, scanned: 0,
      }));
    }
    if (sql.includes("batch_unassigned_ranges")) {
      calls.push(["parent", values]);
      return [{ batch_id: batchId, start_code: "L0011", end_code: "L0150" }];
    }
    if (sql.includes("batch_reservable_qr_summaries")) {
      calls.push(["child", values]);
      return [{ batch_id: childId, count: 1, start_code: "L0151", end_code: "L0151", status_counts: childStatusCounts }];
    }
    if (sql.includes("batch_status_fallback")) {
      calls.push(["fallback", values]);
      return [{ batch_id: childId, status: QRStatus.ALLOCATED, count: 1 }];
    }
    throw new Error(`Unexpected summary query: ${sql}`);
  } };
  const [parentSummary, childSummary] = await enrichBatchSummaries([parent, child], mixedDb, boundary);
  assert.equal(parentSummary.unassignedRemainingCodes, 140);
  assert.equal(childSummary.printableCodes, 1);
  assert.equal(calls.length, 2);
  assert(JSON.stringify(calls[0][1]).includes(batchId) && !JSON.stringify(calls[0][1]).includes(childId));
  assert(JSON.stringify(calls[1][1]).includes(childId) && !JSON.stringify(calls[1][1]).includes(batchId));
  childRollup = 0;
  childStatusCounts = { dormant: 0, active: 0, activated: 0, allocated: 1, printed: 0, redeemed: 0, blocked: 0, scanned: 0 };
  calls.length = 0;
  const [, liveChild] = await enrichBatchSummaries([parent, child], mixedDb, boundary);
  assert.deepEqual(liveChild.inventoryCounts, childStatusCounts);
  assert.deepEqual(calls.map(([operation]) => operation), ["parent", "child"], "use child status counts already computed by print accounting");

  calls.length = 0;
  rollupCalls.length = 0;
  const [, inlineChild] = await enrichBatchSummaries([parent, {
    ...child,
    reservableSummary: { count: 1, startCode: "L0151", endCode: "L0151", statusCounts: childStatusCounts },
  }], mixedDb, boundary);
  assert.deepEqual(inlineChild.inventoryCounts, childStatusCounts);
  assert.equal(inlineChild.printableCodes, 1);
  assert.equal(Object.hasOwn(inlineChild, "reservableSummary"), false);
  assert.deepEqual(calls.map(([operation]) => operation), ["parent"], "the same scoped child accounting is used only once");
  assert.deepEqual(rollupCalls, [[batchId]], "only batches without complete inline inventory require rollups");

  calls.length = 0;
  rollupCalls.length = 0;
  const [childOnly] = await enrichBatchSummaries([{
    ...child,
    reservableSummary: { count: 1, startCode: "L0151", endCode: "L0151", statusCounts: childStatusCounts },
  }], mixedDb, boundary);
  assert.deepEqual(childOnly.inventoryCounts, childStatusCounts);
  assert.deepEqual(rollupCalls, [], "a manufacturer-only page with complete inventory skips the rollup query");
  assert.deepEqual(calls, []);

  rollupCalls.length = 0;
  const [incompleteInline] = await enrichBatchSummaries([{
    ...child,
    reservableSummary: { count: 1, startCode: "L0151", endCode: "L0151", statusCounts: { ...childStatusCounts, allocated: 0 } },
  }], mixedDb, boundary);
  assert.deepEqual(incompleteInline.inventoryCounts, childStatusCounts);
  assert.deepEqual(rollupCalls, [[childId]]);
  assert.deepEqual(calls.map(([operation]) => operation), ["fallback"]);

  for (const statusCounts of [undefined, { ...childStatusCounts, allocated: 0 }]) {
    childStatusCounts = statusCounts;
    calls.length = 0;
    const [, fallbackChild] = await enrichBatchSummaries([parent, child], mixedDb, boundary);
    assert.equal(fallbackChild.inventoryCounts.allocated, 1);
    assert.deepEqual(calls.map(([operation]) => operation), ["parent", "child", "fallback"], "preserve fallback for older or incomplete projections");
  }
  console.log("Stale batch rollup fallback passed");
})().catch((error) => { console.error(error); process.exitCode = 1; });
