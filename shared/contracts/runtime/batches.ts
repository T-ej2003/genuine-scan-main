import { z } from "zod";

import { licenseeSummarySchema, manufacturerSummarySchema, userSummarySchema } from "./common";

export const batchPrintAccountingSchema = z.object({
  totalAllocated: z.number().int().nonnegative(),
  available: z.number().int().nonnegative(),
  reservedInProgress: z.number().int().nonnegative(),
  confirmedPrinted: z.number().int().nonnegative(),
  awaitingRecovery: z.number().int().nonnegative(),
  retiredBlocked: z.number().int().nonnegative(),
  needsReconciliation: z.number().int().nonnegative(),
  scanned: z.number().int().nonnegative(),
  redeemed: z.number().int().nonnegative(),
  activePrintRun: z.boolean(),
  complete: z.boolean(),
});
export type BatchPrintAccountingDTO = z.infer<typeof batchPrintAccountingSchema>;

export const batchSchema = z
  .object({
    id: z.string(),
    name: z.string(),
    licenseeId: z.string(),
    manufacturerId: z.string().nullable().optional(),
    batchKind: z.enum(["RECEIVED_PARENT", "MANUFACTURER_CHILD"]).optional(),
    parentBatchId: z.string().nullable().optional(),
    rootBatchId: z.string().nullable().optional(),
    startCode: z.string(),
    endCode: z.string(),
    totalCodes: z.number(),
    printedAt: z.string().nullable(),
    createdAt: z.string(),
    updatedAt: z.string().optional(),
    licensee: licenseeSummarySchema.pick({ id: true, name: true, prefix: true }).nullable().optional(),
    manufacturer: manufacturerSummarySchema.pick({ id: true, name: true, email: true }).nullable().optional(),
    _count: z.object({ qrCodes: z.number() }).optional(),
    availableCodes: z.number().optional(),
    unassignedRemainingCodes: z.number().optional(),
    assignedCodes: z.number().optional(),
    printableCodes: z.number().optional(),
    printAccounting: batchPrintAccountingSchema.optional(),
    printedCodes: z.number().optional(),
    redeemedCodes: z.number().optional(),
    blockedCodes: z.number().optional(),
    remainingStartCode: z.string().nullable().optional(),
    remainingEndCode: z.string().nullable().optional(),
  })
  .passthrough();

export const batchArraySchema = z.array(batchSchema.extend({ printDetail: z.never().optional() }));

// Deferred children carry assignment metadata only. Reject invented availability and partial print counts.
export const batchOverviewArraySchema = z.array(z.discriminatedUnion("batchKind", [
  batchSchema.extend({
    batchKind: z.literal("RECEIVED_PARENT"),
    manufacturerId: z.null(),
    unassignedRemainingCodes: z.number().int().nonnegative(),
  }),
  batchSchema.pick({
    id: true, name: true, licenseeId: true, parentBatchId: true, rootBatchId: true,
    startCode: true, endCode: true, totalCodes: true, printedAt: true,
    createdAt: true, updatedAt: true, licensee: true, manufacturer: true,
  }).extend({
    batchKind: z.literal("MANUFACTURER_CHILD"),
    manufacturerId: z.string().min(1),
    printDetail: z.literal("deferred"),
  }).strict(),
]));

export const manufacturerOptionSchema = z
  .object({
    id: z.string(),
    name: z.string(),
    email: z.string(),
    isActive: z.boolean(),
  })
  .passthrough();

export const manufacturerOptionArraySchema = z.array(manufacturerOptionSchema);

export const batchTraceEventSchema = z
  .object({
    id: z.string(),
    eventType: z.enum(["COMMISSIONED", "ASSIGNED", "PRINTED", "REDEEMED", "BLOCKED"]).optional(),
    action: z.string().optional(),
    sourceAction: z.string().nullable().optional(),
    createdAt: z.string(),
    details: z.unknown().optional(),
    user: userSummarySchema.nullable().optional(),
    manufacturer: manufacturerSummarySchema.pick({ id: true, name: true, email: true }).nullable().optional(),
    qrCode: z
      .object({
        id: z.string(),
        code: z.string().nullable().optional(),
      })
      .nullable()
      .optional(),
    userId: z.string().nullable().optional(),
  })
  .passthrough();

export const batchTraceEventArraySchema = z.array(batchTraceEventSchema);

export const batchAllocationMapSchema = z
  .object({
    sourceBatchId: z.string(),
    focusBatchId: z.string(),
    sourceBatch: z.unknown().nullable(),
    selectedBatch: z.unknown().nullable(),
    allocations: z.array(z.unknown()),
    totals: z.object({
      totalDistributedCodes: z.number(),
      sourceRemainingCodes: z.number(),
      pendingPrintableCodes: z.number(),
      printedCodes: z.number(),
    }),
  })
  .passthrough();

export type BatchDTO = z.infer<typeof batchSchema>;
export type ManufacturerDTO = z.infer<typeof manufacturerOptionSchema>;
export type BatchTraceEventDTO = z.infer<typeof batchTraceEventSchema>;
export type BatchAllocationMapDTO = z.infer<typeof batchAllocationMapSchema>;
