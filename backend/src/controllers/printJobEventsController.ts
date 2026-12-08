import { Response } from "express";

import { AuthRequest } from "../middleware/auth";
import { readPrintingProjection } from "../rls-waves/session-c/c02/printingLifecycleRepository";
import { canUserReceivePrintJobEvent, onPrintJobRealtimeEvent } from "../services/printJobRealtimeService";
import { writeSseRealtimeEnvelope } from "../utils/realtime";

export const printJobEvents = async (req: AuthRequest, res: Response) => {
  try {
    if (!req.user) return res.status(401).json({ success: false, error: "Not authenticated" });
    const printJobId = String(req.params.id || "").trim();
    if (!printJobId) return res.status(400).json({ success: false, error: "Invalid print job id" });

    const recovery = req.query.recovery === "true";
    if (recovery && req.user.role !== "MANUFACTURER_ADMIN") return res.status(403).end();
    const initial = await readPrintingProjection({
      capability: String(req.databaseSessionCapability || ""),
      requestId: String((req as AuthRequest & { requestId?: string }).requestId || ""),
      operation: recovery ? "JOB_LIST" : "JOB",
      subjectId: recovery ? null : printJobId,
      options: recovery ? { recovery: true, jobId: printJobId, limit: 1 } : undefined,
    });
    if (!initial || (recovery && (!Array.isArray(initial) || initial[0]?.recoveryProjectionVersion !== 1))) return res.status(404).json({ success: false, error: "Print job not found" });

    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();

    writeSseRealtimeEnvelope(res, {
      channel: "printJob",
      type: "snapshot",
      payload: {
        reason: "initial",
        printJobId,
        ...(recovery ? {} : { view: initial }),
        serverTime: new Date().toISOString(),
      },
    });

    const keepAlive = setInterval(() => {
      writeSseRealtimeEnvelope(res, {
        channel: "printJob",
        type: "keepalive",
        payload: {
          printJobId,
          serverTime: new Date().toISOString(),
        },
      });
    }, 25_000);

    const off = onPrintJobRealtimeEvent((event) => {
      if (event.printJobId !== printJobId) return;
      if (!canUserReceivePrintJobEvent(req, event)) return;
      writeSseRealtimeEnvelope(res, {
        channel: "printJob",
        type: event.type,
        payload: {
          ...(!recovery ? { reason: event.reason } : {}),
          printJobId,
          ...(!recovery && event.view ? { view: event.view } : {}),
          ...(!recovery && event.patch ? { patch: event.patch } : {}),
          serverTime: event.occurredAt,
        },
        occurredAt: event.occurredAt,
      });
    });

    req.on("close", () => {
      clearInterval(keepAlive);
      off();
      res.end();
    });
  } catch (error) {
    console.error("printJobEvents error:", error);
    return res.status(500).end();
  }
};
