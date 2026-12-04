import {
  controlPrintingJob,
  readPrintingProjection,
} from "../rls-waves/session-c/c02/printingLifecycleRepository";
import type { PrintJobScope } from "./printJobScopeService";
import { bumpCacheNamespaceVersion } from "./versionedCacheService";
import { logger } from "../utils/logger";

const MIN_REASON_LENGTH = 8;

export const validatePrintOperationReason = (reason: string) => {
  const trimmed = String(reason || "").replace(/\s+/g, " ").trim();
  if (trimmed.length < MIN_REASON_LENGTH) {
    throw Object.assign(new Error("A clear reason is required."), { statusCode: 400 });
  }
  return trimmed.slice(0, 500);
};

type Boundary = { capability: string; requestId: string };

const control = async (params: {
  printJobId: string;
  scope: PrintJobScope;
  boundary: Boundary;
  operation: "PAUSE" | "RESUME" | "STOP" | "RETIRE_UNCERTAIN";
  reason?: string;
}) => {
  const result = await controlPrintingJob({
    capability: params.boundary.capability,
    requestId: params.boundary.requestId,
    jobId: params.printJobId,
    operation: params.operation,
    reason: params.reason || null,
  });
  // A committed control must retire cached pre-transition views before the browser reloads.
  await bumpCacheNamespaceVersion("print-jobs").catch(() => {
    logger.warn("Print-control cache invalidation failed", { printJobId: params.printJobId, operation: params.operation });
  });
  const view = await readPrintingProjection({
    capability: params.boundary.capability,
    requestId: params.boundary.requestId,
    operation: "JOB",
    subjectId: params.printJobId,
  });
  return { view, idempotent: result.idempotent === true };
};

export const pausePrintJob = (params: {
  printJobId: string;
  scope: PrintJobScope;
  boundary: Boundary;
  reason: string;
}) => control({ ...params, operation: "PAUSE", reason: validatePrintOperationReason(params.reason) });

export const resumePrintJob = (params: {
  printJobId: string;
  scope: PrintJobScope;
  boundary: Boundary;
}) => control({ ...params, operation: "RESUME" });
export const stopPrintJob = (params: {
  printJobId: string;
  scope: PrintJobScope;
  boundary: Boundary;
  reason: string;
}) => control({ ...params, operation: "STOP", reason: validatePrintOperationReason(params.reason) });

export const retireUncertainPrintJob = (params: {
  printJobId: string;
  scope: PrintJobScope;
  boundary: Boundary;
  reason: string;
  evidenceSha256: string;
}) => control({ ...params, operation: "RETIRE_UNCERTAIN",
  reason: `sha256:${params.evidenceSha256} ${validatePrintOperationReason(params.reason).slice(0, 428)}` });
