import { Response } from "express";
import { z } from "zod";
import type { AuthRequest } from "../../middleware/auth";
import { hashToken } from "../../services/qrTokenService";
import { operatePrintingRetirement } from "../../rls-waves/session-c/c02/printingLifecycleRepository";

const routeParams = z.object({ id: z.string().uuid() });
const decision = z.object({
  action: z.enum(["REQUEST", "APPROVE", "REJECT"]),
  itemId: z.string().uuid(),
  reason: z.string().trim().min(8).max(500),
}).strict();
const observation = z.object({
  action: z.literal("OBSERVE"),
  itemId: z.string().uuid(),
  attemptId: z.string().uuid(),
  observationId: z.string().uuid(),
  outcome: z.enum(["PRINTED_READABLE", "PARTIAL_OR_DAMAGED", "NOT_PRINTED", "UNKNOWN"]),
  qrScan: z.string().trim().max(8192).optional(),
  evidence: z.string().trim().min(8).max(500),
}).strict();
const mutationBody = z.union([decision, observation]);

function readScanToken(value: string | undefined): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    const [token, duplicate] = url.searchParams.getAll("t");
    if (!["https:", "http:"].includes(url.protocol) || !url.pathname.endsWith("/scan") ||
      !token || duplicate !== undefined || !/^[A-Za-z0-9._-]+$/.test(token)) return null;
    return token;
  } catch {
    return null;
  }
}

export const manufacturerPrintRetirement = async (req: AuthRequest, res: Response) => {
  res.set("Cache-Control", "no-store");
  const params = routeParams.safeParse(req.params);
  const query = z.object({ cursor: z.string().uuid().optional() }).strict().safeParse(req.query);
  const body = req.method === "POST" ? mutationBody.safeParse(req.body) : null;
  if (!params.success || !query.success || body?.success === false) {
    return res.status(400).json({ success: false, error: "Select a label and enter a reason of at least eight characters." });
  }

  const input = body?.data;
  let reason = input && input.action !== "OBSERVE" ? input.reason : undefined;
  if (input?.action === "OBSERVE") {
    const { outcome, qrScan, evidence, attemptId, observationId } = input;
    const token = readScanToken(qrScan);
    if (/[?&]t=/.test(evidence) || (outcome === "PRINTED_READABLE" ? !token || evidence.includes(token) : qrScan !== undefined)) {
      return res.status(400).json({ success: false, error: "Scan the original QR for a readable label. Keep the scan out of the inspection notes." });
    }
    reason = JSON.stringify({ outcome, evidence, attemptId, observationId, tokenHash: token ? hashToken(token) : null });
  }

  try {
    const data = await operatePrintingRetirement({
      capability: String(req.databaseSessionCapability || ""),
      requestId: String((req as AuthRequest & { requestId?: string }).requestId || ""),
      jobId: params.data.id,
      operation: body?.data.action ?? "LIST",
      itemId: body?.data.itemId ?? query.data.cursor,
      reason,
    });
    return res.json({ success: true, data });
  } catch (error) {
    const message = error instanceof Error ? error.message : "";
    if (/PRINTING_BOUNDARY_DENIED|AUTH_SESSION_CAPABILITY_DENIED/.test(message)) {
      return res.status(403).json({ success: false, error: "Access denied" });
    }
    if (/PRINT_OBSERVATION_QR_MISMATCH/.test(message)) {
      return res.status(409).json({ success: false, error: "The scan does not match this original label." });
    }
    if (/INVALID_STATE_TRANSITION|PHYSICAL_OUTCOME_UNCONFIRMED/.test(message)) {
      return res.status(409).json({ success: false, error: "The label or its approval changed. Verify the current print run before trying again." });
    }
    console.error("manufacturerPrintRetirement error", { name: error instanceof Error ? error.name : "UnknownError" });
    return res.status(500).json({ success: false, error: "Retirement information could not be processed." });
  }
};
