import { z } from "zod";
import {
  printerCapabilityDiscoverySchema,
  printerProfileSchema,
  printerProfileSnapshotSchema,
  printPipelineStateSchema,
} from "./printer-profiles";

export const printerCapabilitySummarySchema = z
  .object({
    transports: z.array(z.string()),
    protocols: z.array(z.string()),
    languages: z.array(z.string()),
    supportsRaster: z.boolean(),
    supportsPdf: z.boolean(),
    dpiOptions: z.array(z.number()),
    mediaSizes: z.array(z.string()),
  })
  .passthrough();

export const localPrinterSchema = z
  .object({
    printerId: z.string(),
    printerName: z.string(),
    model: z.string().nullable().optional(),
    connection: z.string().nullable().optional(),
    online: z.boolean().optional(),
    isDefault: z.boolean().optional(),
    protocols: z.array(z.string()).optional(),
    languages: z.array(z.string()).optional(),
    mediaSizes: z.array(z.string()).optional(),
    dpi: z.number().nullable().optional(),
  })
  .passthrough();

export const localPrinterArraySchema = z.array(localPrinterSchema);

export const diagnosticVerificationSchema = z.object({
  diagnosticId: z.string().uuid(),
  printerId: z.string(),
  status: z.enum(["READY_TO_TEST", "WAITING_FOR_ACK", "AWAITING_OPERATOR", "ATTEMPTS_EXHAUSTED", "EXPIRED",
    "OPERATOR_VERIFIED", "RECOVERY_REQUIRED", "RECOVERY_REQUESTED", "UNKNOWN"]),
  dispatchExpiresAt: z.string().datetime({ offset: true }),
  verificationExpiresAt: z.string().datetime({ offset: true }).nullable(),
  recoveryEligibleAt: z.string().datetime({ offset: true }).nullable(),
  settledIntentId: z.string().uuid().nullable().optional(),
  attemptsRemaining: z.number().int().min(0).max(5).nullable(),
  verifiedAt: z.string().datetime({ offset: true }).nullable(),
});
export type DiagnosticVerificationDTO = z.infer<typeof diagnosticVerificationSchema>;

export const printerConnectionStatusSchema = z
  .object({
    connected: z.boolean(),
    trusted: z.boolean(),
    compatibilityMode: z.boolean(),
    degraded: z.boolean().optional(),
    compatibilityReason: z.string().nullable().optional(),
    eligibleForPrinting: z.boolean(),
    diagnosticVerification: diagnosticVerificationSchema.nullable().optional(),
    diagnosticRecoveryRequired: z.boolean().optional(),
    diagnosticRecoveryId: z.string().uuid().nullable().optional(),
    diagnosticRecoveryRequested: z.boolean().optional(),
    connectionClass: z.enum(["TRUSTED", "COMPATIBILITY", "BLOCKED"]).optional(),
    trustMode: z.enum(["SIGNED_ATTESTATION", "STRICT_MTLS"]).optional(),
    securePrinterSession: z.boolean().optional(),
    freshHelperHeartbeat: z.boolean().optional(),
    helperConnection: z.boolean().optional(),
    eligiblePrinter: z.boolean().optional(),
    signedAttestation: z
      .object({
        required: z.boolean(),
        present: z.boolean(),
        signatureValid: z.boolean(),
        fresh: z.boolean(),
        issuedAt: z.string().nullable().optional(),
      })
      .passthrough()
      .optional(),
    missingFields: z.array(z.string()).optional(),
    recoveryAction: z.string().nullable().optional(),
    stale: z.boolean(),
    requiredForPrinting: z.boolean(),
    trustStatus: z.string().optional(),
    trustReason: z.string().nullable().optional(),
    lastHeartbeatAt: z.string().nullable(),
    ageSeconds: z.number().nullable(),
    registrationId: z.string().nullable().optional(),
    agentId: z.string().nullable().optional(),
    deviceFingerprint: z.string().nullable().optional(),
    mtlsFingerprint: z.string().nullable().optional(),
    printerName: z.string().nullable().optional(),
    printerId: z.string().nullable().optional(),
    selectedPrinterId: z.string().nullable().optional(),
    selectedPrinterName: z.string().nullable().optional(),
    deviceName: z.string().nullable().optional(),
    agentVersion: z.string().nullable().optional(),
    buildVersion: z.string().nullable().optional(),
    persistentSessionRequired: z.boolean().optional(),
    persistentSessionCapable: z.boolean().optional(),
    persistentSessionMinimumBuildVersion: z.string().nullable().optional(),
    persistentSessionUpdateRequired: z.boolean().optional(),
    capabilitySummary: printerCapabilitySummarySchema.nullable().optional(),
    printers: localPrinterArraySchema.optional(),
    calibrationProfile: z.record(z.string(), z.unknown()).nullable().optional(),
    error: z.string().nullable().optional(),
  })
  .passthrough();

export const registeredPrinterSchema = z
  .object({
    id: z.string(),
    name: z.string(),
    vendor: z.string().nullable().optional(),
    model: z.string().nullable().optional(),
    connectionType: z.enum(["LOCAL_AGENT", "NETWORK_DIRECT", "NETWORK_IPP"]),
    commandLanguage: z.string().nullable().optional(),
    ipAddress: z.string().nullable().optional(),
    host: z.string().nullable().optional(),
    port: z.number().nullable().optional(),
    resourcePath: z.string().nullable().optional(),
    tlsEnabled: z.boolean().nullable().optional(),
    printerUri: z.string().nullable().optional(),
    deliveryMode: z.enum(["DIRECT", "SITE_GATEWAY"]).optional(),
    nativePrinterId: z.string().nullable().optional(),
    printerRegistrationId: z.string().nullable().optional(),
    diagnosticVerification: diagnosticVerificationSchema.nullable().optional(),
    diagnosticRecovery: z.object({
      diagnosticId: z.string().uuid(),
      expiresAt: z.string().datetime({ offset: true }),
    }).nullable().optional(),
    virtualQueue: z.boolean().optional(),
    isActive: z.boolean(),
    isDefault: z.boolean().optional(),
    registryStatus: z
      .object({
        state: z.enum(["READY", "ATTENTION", "OFFLINE", "BLOCKED"]),
        summary: z.string(),
        detail: z.string().nullable().optional(),
      })
      .nullable()
      .optional(),
    printerProfile: printerProfileSchema.nullable().optional(),
    latestDiscoverySnapshot: printerProfileSnapshotSchema.nullable().optional(),
    capabilityDiscovery: printerCapabilityDiscoverySchema.nullable().optional(),
  })
  .passthrough();

export const registeredPrinterArraySchema = z.array(registeredPrinterSchema);

export const printJobSessionSchema = z
  .object({
    id: z.string().optional(),
    status: z.string().optional(),
    requestedRange: z
      .object({ startCode: z.string().nullable().optional(), endCode: z.string().nullable().optional(), count: z.number().optional() })
      .nullable()
      .optional(),
    confirmedRange: z
      .object({ startCode: z.string().nullable().optional(), endCode: z.string().nullable().optional(), count: z.number().optional() })
      .nullable()
      .optional(),
    pendingRange: z
      .object({ startCode: z.string().nullable().optional(), endCode: z.string().nullable().optional(), count: z.number().optional() })
      .nullable()
      .optional(),
    recoveryRange: z
      .object({ startCode: z.string().nullable().optional(), endCode: z.string().nullable().optional(), count: z.number().optional() })
      .nullable()
      .optional(),
    remainingToPrint: z.number().optional(),
    confirmedItems: z.number().optional(),
    frozenItems: z.number().optional(),
    stoppedItems: z.number().optional(),
    failedItems: z.number().optional(),
    awaitingConfirmationCount: z.number().optional(),
    pendingUnconfirmedItems: z.number().optional(),
    nextPrintableIndex: z.string().nullable().optional(),
    recoveryNeeded: z.boolean().optional(),
    counts: z.record(z.string(), z.number()).optional(),
  })
  .passthrough();

export const printRunSummarySchema = z.object({
  jobId: z.string(),
  jobNumber: z.string().nullable(),
  batchId: z.string(),
  requestedCount: z.number(),
  confirmedCount: z.number().nullable(),
  pendingCount: z.number().nullable(),
  failedCount: z.number().nullable(),
  uncertainCount: z.number().nullable(),
  cancelledOrRetiredCount: z.number().nullable(),
  cancelledCount: z.number().nullable().optional(),
  retiredCount: z.number().nullable().optional(),
  serialRange: z.object({
    startCode: z.string().nullable(),
    endCode: z.string().nullable(),
    kind: z.enum(["singleton", "contiguous", "sparse"]).optional(),
  }),
  printer: z.object({ id: z.string(), name: z.string().nullable() }).nullable(),
  operator: z.object({ id: z.string(), name: z.string().nullable() }).nullable(),
  operationalStatus: z.string(),
  executionSafety: z.enum(["VERIFIED", "VERIFICATION_PENDING", "ACTIVATION_PENDING", "BOUNDED_ACTIVATED", "TERMINAL_RECONCILED"]).nullable().optional(),
  recoveryReason: z.string().nullable(),
  allowedActions: z.array(z.enum(["pause", "resume", "stop", "abandon", "requestReissue"])),
  complete: z.boolean(),
});
export type PrintRunSummaryDTO = z.infer<typeof printRunSummarySchema>;

export const printJobSchema = z
  .object({
    id: z.string(),
    jobNumber: z.string().nullable().optional(),
    status: z.enum(["PENDING", "SENT", "PAUSED", "CONFIRMED", "PARTIALLY_COMPLETED", "FAILED", "CANCELLED", "STOPPED"]),
    pipelineState: printPipelineStateSchema.optional(),
    printMode: z.enum(["LOCAL_AGENT", "NETWORK_DIRECT", "NETWORK_IPP"]),
    quantity: z.number(),
    itemCount: z.number().nullable().optional(),
    rangeStart: z.string().nullable().optional(),
    rangeEnd: z.string().nullable().optional(),
    reprintOfJobId: z.string().nullable().optional(),
    reprintReason: z.string().nullable().optional(),
    failureReason: z.string().nullable().optional(),
    confirmationFailureReason: z.string().nullable().optional(),
    awaitingConfirmation: z.boolean().optional(),
    confirmationMode: z.string().nullable().optional(),
    dispatchReferenceSummary: z
      .object({
        awaitingCount: z.number().optional(),
        outstandingJobRefs: z.array(z.string()).optional(),
      })
      .nullable()
      .optional(),
    createdAt: z.string(),
    updatedAt: z.string().optional(),
    sentAt: z.string().nullable().optional(),
    confirmedAt: z.string().nullable().optional(),
    completedAt: z.string().nullable().optional(),
    batch: z
      .object({
        id: z.string().optional(),
        name: z.string().nullable().optional(),
        licenseeId: z.string().nullable().optional(),
      })
      .nullable()
      .optional(),
    printer: z
      .object({
        id: z.string().optional(),
        name: z.string().nullable().optional(),
        connectionType: z.string().nullable().optional(),
      })
      .nullable()
      .optional(),
    session: printJobSessionSchema.nullable().optional(),
    runSummary: printRunSummarySchema.nullable().optional(),
    priorJobRecoveryRequired: z.boolean().optional(),
    recoveryQualification: z.enum(["ELIGIBLE", "INELIGIBLE", "UNKNOWN"]).optional(),
    receiptRecoveryQualification: z.enum(["ELIGIBLE", "INELIGIBLE", "UNKNOWN"]).optional(),
    recoveryRequests: z.array(z.object({ id: z.string(), status: z.string(), targetApproverRole: z.string().nullable() })).optional(),
    protectedCount: z.number().nullable().optional(),
    legacyClearanceConfigured: z.boolean().optional(),
    operatorRecovery: z.object({
      procedure: z.string().optional(),
      requestId: z.string().uuid().optional(),
      phase: z.enum(["UNAVAILABLE", "AVAILABLE", "PREPARING", "AWAITING_OPERATOR", "VERIFYING", "ACTIVATING", "ACTIVATED", "FAILED"]),
    }).optional(),
    missingExecutionReferenceCount: z.number().nullable().optional(),
    reissueReasonCode: z.enum(["BATCH_NOT_ELIGIBLE", "EXECUTION_UNRESOLVED", "ORIGINAL_IDENTITIES_NOT_PROVEN_REUSABLE", "REQUEST_ALREADY_EXISTS"]).nullable().optional(),
  })
  .passthrough();

export const printJobArraySchema = z.array(printJobSchema);

export const dashboardNotificationSchema = z
  .object({
    id: z.string(),
    type: z.string().nullable().optional(),
    title: z.string().nullable().optional(),
    body: z.string().nullable().optional(),
    createdAt: z.string().nullable().optional(),
    readAt: z.string().nullable().optional(),
    data: z.unknown().optional(),
    incidentId: z.string().nullable().optional(),
  })
  .passthrough();

export const dashboardNotificationArraySchema = z.array(dashboardNotificationSchema);

export type PrinterCapabilitySummaryDTO = z.infer<typeof printerCapabilitySummarySchema>;
export type LocalPrinterDTO = z.infer<typeof localPrinterSchema>;
export type PrinterConnectionStatusDTO = z.infer<typeof printerConnectionStatusSchema>;
export type RegisteredPrinterDTO = z.infer<typeof registeredPrinterSchema>;
export type PrintJobSessionDTO = z.infer<typeof printJobSessionSchema>;
export type PrintJobDTO = z.infer<typeof printJobSchema>;
export type DashboardNotificationDTO = z.infer<typeof dashboardNotificationSchema>;
