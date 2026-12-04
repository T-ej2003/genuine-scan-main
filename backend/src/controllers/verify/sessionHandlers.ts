import { Response } from "express";
import { CustomerVerificationEntryMethod, Prisma } from "@prisma/client";
import { z } from "zod";

import { CustomerVerifyRequest } from "../../middleware/customerVerifyAuth";
import { readCustomerVerifyCsrfCookie, setCustomerVerifyCsrfCookie } from "../../services/customerVerifyCookieService";
import {
  createCustomerVerificationSession,
  getCustomerVerificationSession,
  revealCustomerVerificationSession,
  saveCustomerTrustIntake,
} from "../../services/customerVerificationSessionService";

const startSessionSchema = z
  .object({
    decisionId: z.string().trim().min(8).max(128).optional(),
    sessionStartToken: z.string().trim().min(16).max(512).optional(),
    entryMethod: z.nativeEnum(CustomerVerificationEntryMethod),
  })
  .strict()
  .refine((value) => Boolean(value.decisionId || value.sessionStartToken), {
    message: "Verification session token is required",
    path: ["sessionStartToken"],
  });

const sessionParamsSchema = z
  .object({
    id: z.string().trim().min(8).max(128),
  })
  .strict();

const intakeSchema = z
  .object({
    purchaseChannel: z.enum(["online", "offline", "gifted", "unknown"]),
    sourceCategory: z.enum(["marketplace", "direct_brand", "retail_store", "reseller", "gift", "unknown"]).optional().nullable(),
    platformName: z.string().trim().max(160).optional().nullable(),
    sellerName: z.string().trim().max(160).optional().nullable(),
    listingUrl: z.string().trim().max(1000).optional().nullable(),
    orderReference: z.string().trim().max(160).optional().nullable(),
    storeName: z.string().trim().max(160).optional().nullable(),
    purchaseCity: z.string().trim().max(120).optional().nullable(),
    purchaseCountry: z.string().trim().max(120).optional().nullable(),
    purchaseDate: z.string().trim().max(64).optional().nullable(),
    packagingState: z.enum(["sealed", "opened", "damaged", "unsure"]).optional().nullable(),
    packagingConcern: z.enum(["none", "minor", "major", "unsure"]).optional().nullable(),
    scanReason: z.enum(["routine_check", "new_seller", "pricing_concern", "packaging_concern", "authenticity_concern"]),
    ownershipIntent: z.enum(["verify_only", "claim_ownership", "report_concern", "contact_support"]),
    notes: z.string().trim().max(2000).optional().nullable(),
  })
  .strict();

const requireCustomerIdentity = (req: CustomerVerifyRequest, res: Response) => {
  if (!req.customer?.userId || !req.customer?.email) {
    res.status(401).json({
      success: false,
      error: "Customer authentication required",
    });
    return null;
  }

  return {
    userId: req.customer.userId,
    email: req.customer.email,
  };
};

const getErrorMessage = (error: unknown) => (error instanceof Error ? error.message : String(error || ""));

const resolveSessionErrorStatus = (error: unknown) => {
  const message = getErrorMessage(error).toLowerCase();
  if (/not found/.test(message)) return 404;
  if (/authentication required/.test(message)) return 401;
  if (/belongs to a different signed-in customer/.test(message)) return 403;
  if (/continuity check|required|expired|no longer current|failed/.test(message)) return 400;
  return 500;
};

export const startCustomerVerificationSession = async (req: CustomerVerifyRequest, res: Response) => {
  try {
    const parsed = startSessionSchema.safeParse(req.body || {});
    if (!parsed.success) {
      return res.status(400).json({
        success: false,
        error: parsed.error.issues[0]?.message || "Invalid verification session request",
      });
    }

    const sessionStartToken = parsed.data.sessionStartToken || parsed.data.decisionId || null;
    if (!sessionStartToken) {
      return res.status(400).json({
        success: false,
        error: "Verification session token is invalid or expired",
      });
    }

    const session = await createCustomerVerificationSession({
      sessionStartToken,
      entryMethod: parsed.data.entryMethod,
      customerCapability: req.customerDatabaseCapability || null,
    });

    if (!req.customer && !readCustomerVerifyCsrfCookie(req)) {
      const proofLifetime = Math.max(0, Date.parse(session.proofBindingExpiresAt) - Date.now());
      setCustomerVerifyCsrfCookie(res, proofLifetime);
    }
    res.setHeader("Cache-Control", "no-store");
    return res.status(201).json({
      success: true,
      data: session,
    });
  } catch (error) {
    return res.status(resolveSessionErrorStatus(error)).json({
      success: false,
      error: getErrorMessage(error) || "Could not start verification session",
    });
  }
};

export const getCustomerVerificationSessionState = async (req: CustomerVerifyRequest, res: Response) => {
  try {
    const parsed = sessionParamsSchema.safeParse(req.params || {});
    if (!parsed.success) {
      return res.status(400).json({
        success: false,
        error: parsed.error.issues[0]?.message || "Invalid session id",
      });
    }

    const session = await getCustomerVerificationSession({
      sessionId: parsed.data.id,
      customerCapability: req.customerDatabaseCapability || null,
      proofToken: req.get("x-verification-session-proof") || null,
    });

    if (!session) {
      return res.status(404).json({
        success: false,
        error: "Verification session not found",
      });
    }

    return res.json({
      success: true,
      data: session,
    });
  } catch (error) {
    return res.status(resolveSessionErrorStatus(error)).json({
      success: false,
      error: getErrorMessage(error) || "Could not load verification session",
    });
  }
};

export const submitCustomerVerificationIntake = async (req: CustomerVerifyRequest, res: Response) => {
  try {
    const params = sessionParamsSchema.safeParse(req.params || {});
    const parsed = intakeSchema.safeParse(req.body || {});
    if (!params.success || !parsed.success) {
      const error = !params.success ? params.error.issues[0] : !parsed.success ? parsed.error.issues[0] : undefined;
      return res.status(400).json({
        success: false,
        error: error?.message || "Invalid verification intake",
      });
    }

    const customer = requireCustomerIdentity(req, res);
    if (!customer) return;

    await saveCustomerTrustIntake({
      sessionId: params.data.id,
      intake: {
        ...parsed.data,
        purchaseDate: parsed.data.purchaseDate || null,
        answers: parsed.data as Record<string, unknown>,
      },
      customer,
      customerCapability: req.customerDatabaseCapability || "",
      proofToken: req.get("x-verification-session-proof") || null,
    });

    return res.json({
      success: true,
      data: {
        intakeSaved: true,
      },
    });
  } catch (error) {
    if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === "P2010") {
      const detail = String(error.meta?.message || "");
      if (error.meta?.code === "42501" && /^ERROR: PUBLIC_VERIFICATION_SESSION_INVALID\s*$/.test(detail)) {
        return res.status(403).json({ success: false, error: "Verification session proof is invalid or expired" });
      }
      if (error.meta?.code === "22023" && /^ERROR: PUBLIC_VERIFICATION_INTAKE_INVALID\s*$/.test(detail)) {
        return res.status(400).json({ success: false, error: "Invalid verification intake" });
      }
      console.error("Verification intake database failure", {
        requestId: res.getHeader("x-request-id"),
        sqlState: error.meta?.code,
        boundary: /\b(CustomerAuthSession|CustomerTrustIntake|CustomerVerificationSession)\b/.exec(detail)?.[1],
      });
      return res.status(500).json({ success: false, error: "Could not save verification intake" });
    }
    const status = resolveSessionErrorStatus(error);
    return res.status(status).json({
      success: false,
      error: status === 500 ? "Could not save verification intake" : getErrorMessage(error),
    });
  }
};

export const revealCustomerVerificationResult = async (req: CustomerVerifyRequest, res: Response) => {
  try {
    const params = sessionParamsSchema.safeParse(req.params || {});
    if (!params.success) {
      return res.status(400).json({
        success: false,
        error: params.error.issues[0]?.message || "Invalid session id",
      });
    }

    const customer = requireCustomerIdentity(req, res);
    if (!customer) return;

    const reveal = await revealCustomerVerificationSession({
      sessionId: params.data.id,
      customer,
      customerCapability: req.customerDatabaseCapability || "",
      proofToken: req.get("x-verification-session-proof") || null,
    });

    return res.json({
      success: true,
      data: reveal,
    });
  } catch (error) {
    return res.status(resolveSessionErrorStatus(error)).json({
      success: false,
      error: getErrorMessage(error) || "Could not reveal verification result",
    });
  }
};
