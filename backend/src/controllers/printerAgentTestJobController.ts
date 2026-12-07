import { diagnosticAttempt } from "../services/printerDiagnosticChallenge";
import { extractIdempotencyKey } from "../services/idempotencyService";
import { publishPrinterConnectionChangeForUser } from "../services/printerConnectionService";
import { randomUUID } from "crypto";
import { Request, Response } from "express";
import { PrinterConnectionType, Prisma, UserRole, type Printer } from "@prisma/client";
import { z } from "zod";
import type { AuthRequest } from "../middleware/auth";
import { mutatePrintingTestLabelJob } from "../rls-waves/session-c/c02/printingLifecycleRepository";

import {
  localAgentTestAckSchema,
  localAgentTestFailSchema,
} from "../services/localAgentAckProtocolService";
import {
  acknowledgeGatewayPrinterTestJob,
  acknowledgeLocalAgentPrinterTestJob,
  confirmGatewayPrinterTestJob,
  confirmLocalAgentPrinterTestJob as confirmLocalAgentPrinterTestJobState,
  failGatewayPrinterTestJob,
  failLocalAgentPrinterTestJob as failLocalAgentPrinterTestJobState,
} from "../services/printerTestLabelService";
import { verifyLocalAgentRequest } from "../services/localAgentRequestAuthService";
import { localAgentErrorResponse } from "./printerAgentJobController";

const diagnosticUnknownSchema = z.object({ recoveryDiagnosticId: z.string().uuid() }).strict();
const pendingDiagnosticSchema = z.object({
  pendingLocalAgentTestLabel: z.object({
    testJobId: z.string().uuid(),
    expiresAt: z.string().datetime({ offset: true }),
    status: z.enum(["CLAIMED", "ACKED", "FAILED"]),
    claimedAt: z.string().min(1),
  }),
});

export const projectDiagnosticRecovery = (printer: Pick<Printer, "connectionType" | "metadata">) => {
  if (printer.connectionType !== PrinterConnectionType.LOCAL_AGENT) return null;
  const parsed = pendingDiagnosticSchema.safeParse(printer.metadata);
  if (!parsed.success) return null;
  const { testJobId, expiresAt } = parsed.data.pendingLocalAgentTestLabel;
  return { diagnosticId: testJobId, expiresAt };
};

export const requestDiagnosticUnknown = async (req: AuthRequest, res: Response, printerId: string) => {
  if (req.user?.role !== UserRole.MANUFACTURER_ADMIN) {
    return res.status(403).json({ success: false, error: "Access denied" });
  }
  const parsed = diagnosticUnknownSchema.safeParse(req.body);
  const requestId = String((req as AuthRequest & { requestId?: string }).requestId || "").trim();
  if (!parsed.success) return res.status(400).json({ success: false, error: "Choose the original printer test." });
  try {
    const result = await mutatePrintingTestLabelJob({
      capability: String(req.databaseSessionCapability || "").trim(), requestId,
      operation: "REQUEST_UNKNOWN", printerId, job: { testJobId: parsed.data.recoveryDiagnosticId },
    });
    return res.status(result.status === "UNKNOWN" ? 200 : 202).json({ success: true, data: result });
  } catch (error: unknown) {
    const known = error instanceof Prisma.PrismaClientKnownRequestError ? error : null;
    const sqlState = known?.meta?.code;
    if (sqlState === "42501" || sqlState === "P0002") {
      return res.status(403).json({ success: false, error: "Access denied" });
    }
    if (sqlState === "55000") {
      return res.status(409).json({ success: false, error: "This printer test cannot be closed yet. Refresh its status and try again." });
    }
    console.error("Printer diagnostic recovery request failed", { requestId, code: known?.code });
    return res.status(500).json({ success: false, error: "Could not request printer test recovery." });
  }
};

const verifyDiagnosticSchema = z.object({
  diagnosticId: z.string().uuid(),
  verificationCode: z.string().regex(/^[0-9]{6}$/),
  readableLabelConfirmed: z.literal(true),
}).strict();

const verificationErrors = {
  DIAGNOSTIC_NOT_ACKNOWLEDGED: [409, "Wait for the connector to acknowledge the test."],
  DIAGNOSTIC_STATE_CHANGED: [409, "The original printer test is no longer available for verification."],
  IDEMPOTENCY_CONFLICT: [409, "This verification request was already used."],
  DIAGNOSTIC_VERIFICATION_EXPIRED: [410, "The verification window has expired."],
  DIAGNOSTIC_VERIFICATION_INCORRECT: [422, "The code did not match. Check the printed label and try again."],
  DIAGNOSTIC_VERIFICATION_ATTEMPTS_EXHAUSTED: [429, "No verification attempts remain for this label."],
} as const;

export const verifyPrinterDiagnostic = async (req: AuthRequest, res: Response) => {
  if (req.user?.role !== UserRole.MANUFACTURER_ADMIN) {
    return res.status(403).json({ success: false, error: "Access denied" });
  }
  const parsed = verifyDiagnosticSchema.safeParse(req.body);
  const printerId = z.string().uuid().safeParse(req.params.printerId);
  const idempotencyKey = extractIdempotencyKey(req.headers) ||
    (typeof req.headers["idempotency-key"] === "string" ? req.headers["idempotency-key"].trim() : null);
  if (!parsed.success || !printerId.success || !idempotencyKey || idempotencyKey.length > 160) {
    return res.status(400).json({ success: false, code: "INVALID_DIAGNOSTIC_VERIFICATION_REQUEST",
      error: "Enter the six-digit code and confirm that the test label is readable." });
  }

  const { diagnosticId, verificationCode } = parsed.data;
  const boundary = { capability: req.databaseSessionCapability,
    requestId: String((req as AuthRequest & { requestId?: string }).requestId || ""), printerId: printerId.data };
  try {
    const context = await mutatePrintingTestLabelJob({ ...boundary, operation: "OPERATOR_CONTEXT", job: { testJobId: diagnosticId } });
    const result = context?.binding && context?.keyId
      ? await mutatePrintingTestLabelJob({ ...boundary, operation: "OPERATOR_VERIFY", job: {
        testJobId: diagnosticId, binding: context.binding,
        ...diagnosticAttempt({ keyId: context.keyId, binding: context.binding, code: verificationCode,
          actorId: req.user.userId, idempotencyKey }),
      } })
      : { status: "DIAGNOSTIC_STATE_CHANGED" };
    if (result?.status === "OPERATOR_VERIFIED") {
      publishPrinterConnectionChangeForUser(req.user.userId);
      return res.json({ success: true, data: {
        diagnosticId, status: "OPERATOR_VERIFIED", evidenceType: "OPERATOR_ATTESTED", verifiedAt: result.verifiedAt,
      } });
    }
    const code = String(result?.status || "");
    if (Object.hasOwn(verificationErrors, code)) {
      const [status, error] = verificationErrors[code as keyof typeof verificationErrors];
      if (status === 422 || status === 429) publishPrinterConnectionChangeForUser(req.user.userId);
      return res.status(status).json({ success: false, code, error, data: {
        ...(typeof result.attemptsRemaining === "number" ? { attemptsRemaining: result.attemptsRemaining } : {}),
        ...(typeof result.recoveryEligibleAt === "string" ? { recoveryEligibleAt: result.recoveryEligibleAt } : {}),
      } });
    }
  } catch (error: unknown) {
    if (error instanceof Prisma.PrismaClientKnownRequestError &&
        (error.meta?.code === "42501" || error.meta?.code === "P0002")) {
      return res.status(403).json({ success: false, error: "Access denied" });
    }
    console.error("Diagnostic verification failed", { requestId: boundary.requestId });
  }
  return res.status(500).json({ success: false, error: "Could not verify the printer test." });
};

const connectorBoundary = (req: Request, parsed: any, registration: any) => ({
  registrationId: String(registration.id),
  agentId: parsed.agentId,
  deviceFingerprint: parsed.deviceFingerprint,
  nonce: parsed.nonce,
  issuedAt: parsed.issuedAt,
  requestId: String((req as Request & { requestId?: string }).requestId || randomUUID()),
});

export const ackLocalAgentPrinterTestJob = async (req: Request, res: Response) => {
  try {
    const parsed = localAgentTestAckSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid local agent test ACK payload" });
    }

    const registration = await verifyLocalAgentRequest(parsed.data, "ack");
    const acknowledged =
      (await acknowledgeLocalAgentPrinterTestJob({
        printerId: parsed.data.printerId,
        testJobId: parsed.data.testJobId,
        metadata: {
          payloadHash: String(parsed.data.payloadHash || "").trim() || null,
          bytesWritten: parsed.data.bytesWritten || null,
          deviceJobRef: String(parsed.data.deviceJobRef || "").trim() || null,
          payloadType: String(parsed.data.payloadType || "").trim() || null,
          agentMetadata: parsed.data.agentMetadata || null,
        },
        connectorBoundary: connectorBoundary(req, parsed.data, registration),
      })) ||
      acknowledgeGatewayPrinterTestJob({
        printerId: parsed.data.printerId,
        testJobId: parsed.data.testJobId,
        metadata: {
          payloadHash: String(parsed.data.payloadHash || "").trim() || null,
          bytesWritten: parsed.data.bytesWritten || null,
          deviceJobRef: String(parsed.data.deviceJobRef || "").trim() || null,
          payloadType: String(parsed.data.payloadType || "").trim() || null,
          agentMetadata: parsed.data.agentMetadata || null,
        },
      });
    if (!acknowledged) return res.status(404).json({ success: false, error: "Printer test job not found." });
    return res.json({ success: true, data: { testJobId: parsed.data.testJobId, acknowledged: true } });
  } catch (error: any) {
    console.error("ackLocalAgentPrinterTestJob error:", error);
    return localAgentErrorResponse(res, error);
  }
};

export const confirmLocalAgentPrinterTestJob = async (req: Request, res: Response) => {
  try {
    const parsed = localAgentTestAckSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid local agent test confirm payload" });
    }

    const registration = await verifyLocalAgentRequest(parsed.data, "confirm");
    const confirmed =
      (await confirmLocalAgentPrinterTestJobState({
        printerId: parsed.data.printerId,
        testJobId: parsed.data.testJobId,
        payloadType: parsed.data.payloadType as any,
        deviceJobRef: String(parsed.data.deviceJobRef || "").trim() || null,
        confirmationMode: "LOCAL_QUEUE",
        metadata: {
          payloadHash: String(parsed.data.payloadHash || "").trim() || null,
          bytesWritten: parsed.data.bytesWritten || null,
          agentMetadata: parsed.data.agentMetadata || null,
        },
        connectorBoundary: connectorBoundary(req, parsed.data, registration),
      })) ||
      confirmGatewayPrinterTestJob({
        printerId: parsed.data.printerId,
        testJobId: parsed.data.testJobId,
        payloadType: parsed.data.payloadType as any,
        deviceJobRef: String(parsed.data.deviceJobRef || "").trim() || null,
        confirmationMode: "LOCAL_QUEUE",
        metadata: {
          payloadHash: String(parsed.data.payloadHash || "").trim() || null,
          bytesWritten: parsed.data.bytesWritten || null,
          agentMetadata: parsed.data.agentMetadata || null,
        },
      });
    if (!confirmed) return res.status(404).json({ success: false, error: "Printer test job not found." });
    return res.json({ success: true, data: { testJobId: parsed.data.testJobId, confirmed: true } });
  } catch (error: any) {
    console.error("confirmLocalAgentPrinterTestJob error:", error);
    return localAgentErrorResponse(res, error);
  }
};

export const failLocalAgentPrinterTestJob = async (req: Request, res: Response) => {
  try {
    const parsed = localAgentTestFailSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({ success: false, error: parsed.error.issues[0]?.message || "Invalid local agent test failure payload" });
    }

    const registration = await verifyLocalAgentRequest(parsed.data, "fail");
    const failed =
      (await failLocalAgentPrinterTestJobState({
        printerId: parsed.data.printerId,
        testJobId: parsed.data.testJobId,
        reason: parsed.data.reason,
        connectorBoundary: connectorBoundary(req, parsed.data, registration),
      })) ||
      failGatewayPrinterTestJob({
        printerId: parsed.data.printerId,
        testJobId: parsed.data.testJobId,
        reason: parsed.data.reason,
      });
    if (!failed) return res.status(404).json({ success: false, error: "Printer test job not found." });
    return res.json({ success: true, data: { testJobId: parsed.data.testJobId, failed: true } });
  } catch (error: any) {
    console.error("failLocalAgentPrinterTestJob error:", error);
    return localAgentErrorResponse(res, error);
  }
};
