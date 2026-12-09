import { UserRole } from "@prisma/client";
import type { Response } from "express";
import { z } from "zod";
import type { AuthRequest } from "../../middleware/auth";
import { readPrintingProjection } from "../../rls-waves/session-c/c02/printingLifecycleRepository";
import { actOnLegacyOperatorWindow } from "../../services/legacyPrintClearanceService";
import { ensurePrintOperationsUser, printJobIdParamSchema } from "./shared";

export const operateLegacyPrinterRecovery = async (req: AuthRequest, res: Response) => {
  const user = ensurePrintOperationsUser(req, res);
  if (!user) return;
  if (user.role !== UserRole.MANUFACTURER_ADMIN) return res.status(403).json({ success: false, error: "Access denied" });
  const params = printJobIdParamSchema.safeParse(req.params);
  const body = z.object({ acknowledgement: z.string().uuid().optional() }).strict().safeParse(req.body || {});
  if (!params.success || !body.success) return res.status(400).json({ success: false, error: "Invalid recovery request." });
  try {
    const jobId = params.data.id;
    const rows = await readPrintingProjection({ capability: String(req.databaseSessionCapability || ""),
      requestId: String((req as AuthRequest & { requestId?: string }).requestId || ""), operation: "JOB_LIST", subjectId: null,
      options: { recovery: true, jobId, limit: 1 } });
    const row = Array.isArray(rows) && rows.find(candidate => candidate.id === jobId && candidate.recoveryProjectionVersion === 1);
    const licenseeId = row && row.batch?.licenseeId;
    if (!row || !licenseeId || row.status !== "STOPPED" ||
        row.printMode !== "LOCAL_AGENT" || !row.recoveryPrinterId || !row.recoveryRegistrationId ||
        !(Number(row.missingExecutionReferenceCount) > 0)) {
      return res.status(409).json({ success: false, error: "Same-printer recovery is unavailable for this run." });
    }
    const data = await actOnLegacyOperatorWindow({ manufacturerId: user.userId, licenseeId, jobId,
      registrationId: row.recoveryRegistrationId, printerId: row.recoveryPrinterId }, body.data.acknowledgement);
    return res.json({ success: true, data });
  } catch {
    return res.status(409).json({ success: false, error: "The recovery window is unavailable. Reconnect the qualified connector and refresh this run." });
  }
};
