import type { BatchPrintAccountingDTO } from "../../shared/contracts/runtime/batches";

export type BatchWorkspaceRow = {
  printAccounting?: BatchPrintAccountingDTO;
  id: string;
  name: string;
  licenseeId: string;
  manufacturerId?: string | null;
  batchKind?: "RECEIVED_PARENT" | "MANUFACTURER_CHILD";
  parentBatchId?: string | null;
  rootBatchId?: string | null;
  startCode: string;
  endCode: string;
  totalCodes: number;
  printedAt: string | null;
  createdAt: string;
  updatedAt?: string;
  licensee?: { id: string; name: string; prefix: string } | null;
  manufacturer?: { id: string; name: string; email: string } | null;
  availableCodes?: number;
  unassignedRemainingCodes?: number;
  assignedCodes?: number;
  printableCodes?: number;
  printedCodes?: number;
  redeemedCodes?: number;
  blockedCodes?: number;
  remainingStartCode?: string | null;
  remainingEndCode?: string | null;
};

export type BatchWorkspaceAllocation = {
  printAccounting?: BatchPrintAccountingDTO;
  batchId: string;
  batchName: string;
  manufacturerId: string;
  manufacturerName: string;
  manufacturerEmail?: string | null;
  allocatedCodes: number;
  printableCodes: number;
  printedCodes: number;
  redeemedCodes: number;
  blockedCodes: number;
  createdAt: string;
  batchRangeStart: string;
  batchRangeEnd: string;
  currentRangeStart?: string | null;
  currentRangeEnd?: string | null;
};

type WorkspacePrintAccounting = Omit<BatchPrintAccountingDTO, "activePrintRun">;

export function aggregateBatchPrintAccounting(allocations: BatchWorkspaceAllocation[]): WorkspacePrintAccounting | undefined {
  let total: WorkspacePrintAccounting | undefined;
  for (const { printAccounting } of allocations) {
    if (!printAccounting) return undefined;
    const { activePrintRun: _activePrintRun, ...accounting } = printAccounting;
    total = total ? {
      totalAllocated: total.totalAllocated + accounting.totalAllocated,
      available: total.available + accounting.available,
      reservedInProgress: total.reservedInProgress + accounting.reservedInProgress,
      confirmedPrinted: total.confirmedPrinted + accounting.confirmedPrinted,
      awaitingRecovery: total.awaitingRecovery + accounting.awaitingRecovery,
      retiredBlocked: total.retiredBlocked + accounting.retiredBlocked,
      needsReconciliation: total.needsReconciliation + accounting.needsReconciliation,
      scanned: total.scanned + accounting.scanned,
      redeemed: total.redeemed + accounting.redeemed,
      complete: total.complete && accounting.complete,
    } : accounting;
  }
  return total;
}

export type ManufacturerOperationalSnapshot = {
  assignedLabelCount: number;
  confirmedPrintedCount: number;
  scannedCount: number;
  blockedCount: number;
  remainingLabelCount: number;
  originalAssignedRangeStart: string | null;
  originalAssignedRangeEnd: string | null;
  remainingPrintableRangeStart: string | null;
  remainingPrintableRangeEnd: string | null;
  nextPrintableLabelCode: string | null;
};

export type StableBatchOverviewRow = {
  sourceBatchId: string;
  focusBatchId: string;
  sourceBatchName: string;
  sourceBatchRow: BatchWorkspaceRow | null;
  licensee?: { id: string; name: string; prefix: string } | null;
  sourceCreatedAt: string;
  sourceUpdatedAt: string;
  sourceOriginalRangeStart: string;
  sourceOriginalRangeEnd: string;
  originalTotalCodes: number;
  remainingUnassignedCodes: number;
  remainingRangeStart?: string | null;
  remainingRangeEnd?: string | null;
  assignedCodes: number;
  pendingPrintableCodes: number;
  printedCodes: number;
  redeemedCodes: number;
  blockedCodes: number;
  manufacturerCount: number;
  manufacturerOperational: ManufacturerOperationalSnapshot;
  allocations: BatchWorkspaceAllocation[];
  manufacturerSummary: BatchWorkspaceAllocation[];
  printedAt?: string | null;
};

type Assignment = Pick<BatchWorkspaceAllocation, "batchId" | "batchName" | "manufacturerId" |
  "manufacturerName" | "manufacturerEmail" | "allocatedCodes" | "createdAt" | "batchRangeStart" | "batchRangeEnd">;

type BatchWorkspaceGroup = Omit<StableBatchOverviewRow, "allocations" | "manufacturerSummary" |
  "manufacturerOperational" | "pendingPrintableCodes" | "printedCodes" | "redeemedCodes" |
  "blockedCodes" | "manufacturerCount" | "sourceOriginalRangeStart" | "sourceOriginalRangeEnd"> & {
  sourceOriginalRangeStart: string | null;
  sourceOriginalRangeEnd: string | null;
  children: BatchWorkspaceRow[];
  latestTouchedAt: string;
};

const compareCode = (left?: string | null, right?: string | null) => {
  const a = String(left || "").trim();
  const b = String(right || "").trim();
  if (!a && !b) return 0;
  if (!a) return 1;
  if (!b) return -1;
  return a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" });
};

const minCode = (current: string | null, next?: string | null) => {
  const value = String(next || "").trim();
  if (!value) return current;
  if (!current) return value;
  return compareCode(current, value) <= 0 ? current : value;
};

const maxCode = (current: string | null, next?: string | null) => {
  const value = String(next || "").trim();
  if (!value) return current;
  if (!current) return value;
  return compareCode(current, value) >= 0 ? current : value;
};

const asNumber = (value: unknown) => {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : 0;
};

const batchSourceKey = (row: BatchWorkspaceRow) => String(row.rootBatchId || row.parentBatchId || row.id).trim();

const buildManufacturerOperationalSnapshot = (allocations: BatchWorkspaceAllocation[]): ManufacturerOperationalSnapshot => {
  const assignedLabelCount = allocations.reduce((sum, allocation) => sum + allocation.allocatedCodes, 0);
  const confirmedPrintedCount = allocations.reduce((sum, allocation) => sum + allocation.printedCodes, 0);
  const scannedCount = allocations.reduce((sum, allocation) => sum + allocation.redeemedCodes, 0);
  const blockedCount = allocations.reduce((sum, allocation) => sum + allocation.blockedCodes, 0);
  const remainingLabelCount = allocations.reduce((sum, allocation) => sum + allocation.printableCodes, 0);
  const remainingAllocations = allocations.filter((allocation) => allocation.printableCodes > 0);
  const originalAssignedRangeStart = allocations.reduce<string | null>(
    (current, allocation) => minCode(current, allocation.batchRangeStart),
    null
  );
  const originalAssignedRangeEnd = allocations.reduce<string | null>(
    (current, allocation) => maxCode(current, allocation.batchRangeEnd),
    null
  );
  const remainingPrintableRangeStart = remainingAllocations.reduce<string | null>(
    (current, allocation) => minCode(current, allocation.currentRangeStart || allocation.batchRangeStart),
    null
  );
  const remainingPrintableRangeEnd = remainingAllocations.reduce<string | null>(
    (current, allocation) => maxCode(current, allocation.currentRangeEnd || allocation.batchRangeEnd),
    null
  );

  return {
    assignedLabelCount,
    confirmedPrintedCount,
    scannedCount,
    blockedCount,
    remainingLabelCount,
    originalAssignedRangeStart,
    originalAssignedRangeEnd,
    remainingPrintableRangeStart,
    remainingPrintableRangeEnd,
    nextPrintableLabelCode: remainingPrintableRangeStart,
  };
};

const groupBatches = (rows: BatchWorkspaceRow[]) => {
  const groups = new Map<string, BatchWorkspaceGroup>();

  for (const row of rows) {
    const groupKey = batchSourceKey(row);
    const current: BatchWorkspaceGroup =
      groups.get(groupKey) ||
      {
        sourceBatchId: groupKey,
        focusBatchId: row.id,
        sourceBatchName: row.name,
        sourceBatchRow: null,
        licensee: row.licensee,
        sourceCreatedAt: row.createdAt,
        sourceUpdatedAt: row.updatedAt || row.createdAt,
        sourceOriginalRangeStart: null,
        sourceOriginalRangeEnd: null,
        originalTotalCodes: 0,
        remainingUnassignedCodes: 0,
        remainingRangeStart: null,
        remainingRangeEnd: null,
        assignedCodes: 0,
        children: [],
        latestTouchedAt: row.updatedAt || row.createdAt,
        printedAt: null,
      };

    current.licensee = current.licensee || row.licensee;
    current.originalTotalCodes += asNumber(row.totalCodes);
    current.sourceOriginalRangeStart = minCode(current.sourceOriginalRangeStart, row.startCode);
    current.sourceOriginalRangeEnd = maxCode(current.sourceOriginalRangeEnd, row.endCode);

    const rowTouchedAt = row.updatedAt || row.createdAt;
    if (new Date(rowTouchedAt).getTime() >= new Date(current.latestTouchedAt).getTime()) {
      current.latestTouchedAt = rowTouchedAt;
      current.focusBatchId = row.id;
    }

    if (!row.manufacturerId || row.batchKind !== "MANUFACTURER_CHILD") {
      current.sourceBatchRow = row;
      current.sourceBatchName = row.name;
      current.sourceCreatedAt = row.createdAt;
      current.sourceUpdatedAt = row.updatedAt || row.createdAt;
      current.remainingUnassignedCodes = asNumber(row.unassignedRemainingCodes ?? row.availableCodes ?? row.totalCodes);
      current.remainingRangeStart = row.remainingStartCode || null;
      current.remainingRangeEnd = row.remainingEndCode || null;
      current.printedAt = row.printedAt;
    } else {
      current.children.push(row);
      current.assignedCodes += asNumber(row.totalCodes);
    }

    groups.set(groupKey, current);
  }

  return Array.from(groups.values())
    .map((group) => ({
      sourceBatchId: group.sourceBatchId,
      focusBatchId: group.sourceBatchRow?.id || group.focusBatchId,
      sourceBatchName: group.sourceBatchName,
      sourceBatchRow: group.sourceBatchRow,
      licensee: group.licensee,
      sourceCreatedAt: group.sourceCreatedAt,
      sourceUpdatedAt: group.sourceUpdatedAt,
      sourceOriginalRangeStart: group.sourceOriginalRangeStart || group.sourceBatchRow?.startCode || "—",
      sourceOriginalRangeEnd: group.sourceOriginalRangeEnd || group.sourceBatchRow?.endCode || "—",
      originalTotalCodes: group.originalTotalCodes,
      remainingUnassignedCodes: group.remainingUnassignedCodes,
      remainingRangeStart: group.remainingRangeStart,
      remainingRangeEnd: group.remainingRangeEnd,
      assignedCodes: group.assignedCodes,
      children: group.children,
      printedAt: group.printedAt,
    }))
    .sort((left, right) => new Date(right.sourceUpdatedAt).getTime() - new Date(left.sourceUpdatedAt).getTime());
};

const assignment = (row: BatchWorkspaceRow): Assignment => ({
  batchId: row.id,
  batchName: row.name,
  manufacturerId: String(row.manufacturer?.id || row.manufacturerId || "").trim(),
  manufacturerName: row.manufacturer?.name || "Assigned manufacturer",
  manufacturerEmail: row.manufacturer?.email || null,
  allocatedCodes: asNumber(row.totalCodes),
  createdAt: row.createdAt,
  batchRangeStart: row.startCode,
  batchRangeEnd: row.endCode,
});

const newest = (a: Assignment, b: Assignment) => Date.parse(b.createdAt) - Date.parse(a.createdAt);
const largest = (a: Assignment, b: Assignment) =>
  b.allocatedCodes - a.allocatedCodes || a.manufacturerName.localeCompare(b.manufacturerName);

function summarizeManufacturers<T extends Assignment>(allocations: T[], mergePrint?: (previous: T, next: T) => void) {
  const summary = new Map<string, T>();
  for (const item of allocations) {
    const key = item.manufacturerId || item.batchId;
    const previous = summary.get(key);
    if (!previous) {
      summary.set(key, { ...item });
      continue;
    }
    previous.allocatedCodes += item.allocatedCodes;
    mergePrint?.(previous, item);
    if (Date.parse(item.createdAt) > Date.parse(previous.createdAt)) previous.createdAt = item.createdAt;
  }
  return [...summary.values()].sort(largest);
}

// Preserve the original first assignment per manufacturer for search, before sorting by date.
export const buildLicenseeOverviewRows = (rows: BatchWorkspaceRow[]) =>
  groupBatches(rows).map(({ children, ...group }) => {
    const allocations = children.map(assignment);
    const manufacturerSummary = summarizeManufacturers(allocations);
    return { ...group, allocations: allocations.sort(newest), manufacturerSummary };
  });

export type BatchListGroup = ReturnType<typeof buildLicenseeOverviewRows>[number] | StableBatchOverviewRow;

export const buildStableBatchOverviewRows = (rows: BatchWorkspaceRow[]): StableBatchOverviewRow[] =>
  groupBatches(rows).map(({ children, ...group }) => {
    const allocations = children.map((row) => {
      const allocation: BatchWorkspaceAllocation = {
        ...assignment(row),
        printAccounting: row.printAccounting,
        printableCodes: asNumber(row.printableCodes ?? row.availableCodes),
        printedCodes: asNumber(row.printedCodes),
        redeemedCodes: asNumber(row.redeemedCodes),
        blockedCodes: asNumber(row.blockedCodes),
        currentRangeStart: row.remainingStartCode || null,
        currentRangeEnd: row.remainingEndCode || null,
      };
      return allocation;
    });
    const manufacturerSummary = summarizeManufacturers(allocations, (existing, allocation) => {
      existing.printableCodes += allocation.printableCodes;
      existing.printedCodes += allocation.printedCodes;
      existing.redeemedCodes += allocation.redeemedCodes;
      existing.blockedCodes += allocation.blockedCodes;
      existing.currentRangeStart = minCode(existing.currentRangeStart || null, allocation.currentRangeStart || allocation.batchRangeStart);
      existing.currentRangeEnd = maxCode(existing.currentRangeEnd || null, allocation.currentRangeEnd || allocation.batchRangeEnd);
    });
    const snapshot = buildManufacturerOperationalSnapshot(allocations);
    return {
      ...group, manufacturerOperational: snapshot, manufacturerCount: manufacturerSummary.length,
      pendingPrintableCodes: snapshot.remainingLabelCount, printedCodes: snapshot.confirmedPrintedCount,
      redeemedCodes: snapshot.scannedCount, blockedCodes: snapshot.blockedCount,
      allocations: allocations.sort(newest), manufacturerSummary,
    };
  });
