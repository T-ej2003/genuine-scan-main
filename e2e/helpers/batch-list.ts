import type { Route } from "@playwright/test";
import { batchOverviewArraySchema } from "../../shared/contracts/runtime/batches";

export function batchListForRequest(route: Route, rows: Record<string, unknown>[]) {
  if (new URL(route.request().url()).searchParams.get("view") !== "overview") return rows;
  return batchOverviewArraySchema.parse(rows.map(row => {
    if (row.batchKind === "RECEIVED_PARENT") return { ...row, manufacturerId: null };
    const { id, name, licenseeId, manufacturerId, parentBatchId, rootBatchId, startCode, endCode,
      totalCodes, printedAt, createdAt, updatedAt, licensee, manufacturer, batchKind } = row;
    return { id, name, licenseeId, manufacturerId, parentBatchId, rootBatchId, startCode, endCode,
      totalCodes, printedAt, createdAt, updatedAt, licensee, manufacturer, batchKind, printDetail: "deferred" };
  }));
}
