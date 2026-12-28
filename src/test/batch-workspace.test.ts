import { describe, expect, it } from "vitest";

import { buildLicenseeOverviewRows, aggregateBatchPrintAccounting, buildStableBatchOverviewRows, type BatchWorkspaceRow } from "@/lib/batch-workspace";

describe("buildStableBatchOverviewRows", () => {
  it("reconciles a source across batch pages when given the complete allocation-map rows", () => {
    const source: BatchWorkspaceRow = {
      id: "source", name: "Source", licenseeId: "tenant", batchKind: "RECEIVED_PARENT",
      startCode: "L0011", endCode: "L0150", totalCodes: 140,
      unassignedRemainingCodes: 140, printedAt: null, createdAt: "2026-03-01T00:00:00Z",
    };
    const child: BatchWorkspaceRow = {
      id: "child", name: "Factory allocation", licenseeId: "tenant", manufacturerId: "factory",
      batchKind: "MANUFACTURER_CHILD", parentBatchId: "source", rootBatchId: "source",
      startCode: "L0001", endCode: "L0010", totalCodes: 10, printableCodes: 10,
      printedAt: null, createdAt: "2026-03-02T00:00:00Z",
    };

    expect(buildStableBatchOverviewRows([source])[0].originalTotalCodes).toBe(140);
    const [complete] = buildStableBatchOverviewRows([source, child]);
    expect(complete.originalTotalCodes).toBe(150);
    expect(complete.remainingUnassignedCodes).toBe(140);
    expect(complete.assignedCodes).toBe(10);
    expect(complete.pendingPrintableCodes).toBe(10);
  });

  it("collapses source and allocated rows into one stable source-batch row", () => {
    const rows: BatchWorkspaceRow[] = [
      {
        id: "source-1",
        name: "Received AADS0001",
        licenseeId: "lic-1",
        batchKind: "RECEIVED_PARENT",
        startCode: "AADS0000001601",
        endCode: "AADS0000001700",
        totalCodes: 40,
        createdAt: "2026-03-03T10:00:00.000Z",
        updatedAt: "2026-03-06T10:00:00.000Z",
        printedAt: null,
        unassignedRemainingCodes: 40,
        remainingStartCode: "AADS0000001601",
        remainingEndCode: "AADS0000001700",
        licensee: { id: "lic-1", name: "sad", prefix: "AADS" },
      },
      {
        id: "alloc-1",
        name: "Received AADS0001 -> Factory A",
        licenseeId: "lic-1",
        manufacturerId: "manu-1",
        batchKind: "MANUFACTURER_CHILD",
        parentBatchId: "source-1",
        rootBatchId: "source-1",
        startCode: "AADS0000001501",
        endCode: "AADS0000001600",
        totalCodes: 100,
        createdAt: "2026-03-06T09:00:00.000Z",
        updatedAt: "2026-03-06T09:00:00.000Z",
        printedAt: null,
        printableCodes: 57,
        printedCodes: 43,
        redeemedCodes: 0,
        blockedCodes: 0,
        manufacturer: { id: "manu-1", name: "Factory A", email: "a@example.com" },
        licensee: { id: "lic-1", name: "sad", prefix: "AADS" },
      },
      {
        id: "alloc-2",
        name: "Received AADS0001 -> Factory B",
        licenseeId: "lic-1",
        manufacturerId: "manu-2",
        batchKind: "MANUFACTURER_CHILD",
        parentBatchId: "source-1",
        rootBatchId: "source-1",
        startCode: "AADS0000001401",
        endCode: "AADS0000001500",
        totalCodes: 100,
        createdAt: "2026-03-05T09:00:00.000Z",
        updatedAt: "2026-03-05T09:00:00.000Z",
        printedAt: null,
        printableCodes: 10,
        printedCodes: 90,
        redeemedCodes: 2,
        blockedCodes: 1,
        manufacturer: { id: "manu-2", name: "Factory B", email: "b@example.com" },
        licensee: { id: "lic-1", name: "sad", prefix: "AADS" },
      },
    ];

    const [group] = buildStableBatchOverviewRows(rows);
    expect(group).toBeTruthy();
    expect(group.sourceBatchId).toBe("source-1");
    expect(group.originalTotalCodes).toBe(240);
    expect(group.remainingUnassignedCodes).toBe(40);
    expect(group.assignedCodes).toBe(200);
    expect(group.pendingPrintableCodes).toBe(67);
    expect(group.printedCodes).toBe(133);
    expect(group.redeemedCodes).toBe(2);
    expect(group.blockedCodes).toBe(1);
    expect(group.manufacturerCount).toBe(2);
    expect(group.sourceOriginalRangeStart).toBe("AADS0000001401");
    expect(group.sourceOriginalRangeEnd).toBe("AADS0000001700");
    expect(group.manufacturerOperational.remainingLabelCount).toBe(67);
    expect(group.manufacturerOperational.remainingPrintableRangeStart).toBe("AADS0000001401");
    expect(group.manufacturerOperational.remainingPrintableRangeEnd).toBe("AADS0000001600");
    expect(group.manufacturerOperational.nextPrintableLabelCode).toBe("AADS0000001401");
    expect(group.manufacturerSummary[0].manufacturerName).toBe("Factory A");
  });
});

describe("manufacturer workspace print accounting", () => {
  const available = {
    totalAllocated: 6, available: 6, confirmedPrinted: 0, reservedInProgress: 0,
    awaitingRecovery: 0, retiredBlocked: 0, needsReconciliation: 0,
    scanned: 0, redeemed: 0, complete: true,
  };
  const first: BatchWorkspaceRow = {
    id: "factory-first", name: "First allocation", licenseeId: "tenant", manufacturerId: "factory",
    batchKind: "MANUFACTURER_CHILD", parentBatchId: "source", rootBatchId: "source",
    startCode: "L0001", endCode: "L0006", totalCodes: 6, printableCodes: 6,
    printedAt: null, createdAt: "2026-03-02T00:00:00Z",
    printAccounting: { ...available, activePrintRun: false },
  };
  const second: BatchWorkspaceRow = {
    ...first, id: "factory-second", startCode: "L0007", endCode: "L0012", printableCodes: 0,
    printAccounting: {
      ...available, available: 0, confirmedPrinted: 2, reservedInProgress: 1,
      awaitingRecovery: 2, retiredBlocked: 1, scanned: 1, redeemed: 1, activePrintRun: true,
    },
  };
  const group = (...rows: BatchWorkspaceRow[]) => buildStableBatchOverviewRows(rows)[0];

  it("preserves one allocation and reconciles every bucket across disjoint children of the same source", () => {
    expect(aggregateBatchPrintAccounting(group(first).allocations)).toEqual(available);
    const workspace = group(first, second);
    expect(workspace.manufacturerOperational).toMatchObject({
      originalAssignedRangeStart: "L0001", originalAssignedRangeEnd: "L0012",
    });
    const grouped = aggregateBatchPrintAccounting(workspace.allocations);
    expect(grouped).toEqual({
      totalAllocated: 12, available: 6, confirmedPrinted: 2, reservedInProgress: 1,
      awaitingRecovery: 2, retiredBlocked: 1, needsReconciliation: 0,
      scanned: 1, redeemed: 1, complete: true,
    });
    expect(grouped!.totalAllocated).toBe(grouped!.available + grouped!.confirmedPrinted +
      grouped!.reservedInProgress + grouped!.awaitingRecovery + grouped!.retiredBlocked +
      grouped!.needsReconciliation);
  });

  it("keeps unknown accounting explicit and propagates reconciliation from a child", () => {
    expect(aggregateBatchPrintAccounting(group(first, { ...second, printAccounting: undefined }).allocations)).toBeUndefined();
    const incomplete = {
      ...second,
      printAccounting: { ...second.printAccounting!, awaitingRecovery: 1, needsReconciliation: 1, complete: false },
    };
    expect(aggregateBatchPrintAccounting(group(first, incomplete).allocations)).toMatchObject({
      totalAllocated: 12, awaitingRecovery: 1, needsReconciliation: 1, complete: false,
    });
  });
});

it("groups Licensee assignments without inferring printing outcomes from quantities", () => {
  const source: BatchWorkspaceRow = { id: "root", name: "Stock", licenseeId: "tenant", manufacturerId: null,
    batchKind: "RECEIVED_PARENT", totalCodes: 20, unassignedRemainingCodes: 20,
    printedAt: null, createdAt: "2026-01-01", startCode: "21", endCode: "40" };
  const child: BatchWorkspaceRow = { ...source, id: "child", parentBatchId: source.id, manufacturerId: "factory",
    batchKind: "MANUFACTURER_CHILD", manufacturer: { id: "factory", name: "Factory", email: "factory@example.invalid" },
    startCode: "01", endCode: "10", totalCodes: 10, unassignedRemainingCodes: undefined };
  const second = { ...child, id: "second", startCode: "11", endCode: "20" };
  for (const page of [[], [source], [child, second], [source, child, second],
    [{ ...source, totalCodes: 0, unassignedRemainingCodes: 0 }, child, second]]) {
    const overview = buildLicenseeOverviewRows(page);
    const detail = buildStableBatchOverviewRows(page.map(row => ({ ...row, printableCodes: 3, printedCodes: 5, redeemedCodes: 2 })));
    expect(overview).toHaveLength(detail.length);
    for (const [index, group] of overview.entries()) {
      expect(detail[index]).toMatchObject(group);
      expect(group).not.toHaveProperty("pendingPrintableCodes");
      for (const allocation of [...group.allocations, ...group.manufacturerSummary]) {
        expect(allocation).not.toHaveProperty("printableCodes");
        expect(allocation).not.toHaveProperty("printedCodes");
      }
    }
  }
});
