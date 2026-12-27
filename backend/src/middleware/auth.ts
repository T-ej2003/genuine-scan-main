import { Request, Response, NextFunction } from "express";
import { randomUUID } from "crypto";
import { performance } from "node:perf_hooks";
import { logger } from "../utils/logger";
import { isValidRequestId } from "../utils/requestId";
import { AuthenticatedSessionClaims } from "../types";
import { UserRole } from "@prisma/client";
import { ACCESS_TOKEN_COOKIE, AUTHENTICATED_SESSION_CAPABILITY_COOKIE, verifyAccessToken, verifyMfaBootstrapToken } from "../services/auth/tokenService";
import { openCookieToken } from "../services/auth/cookieTokenProtectionService";
import {
  isLicenseeAdminRole,
  isManufacturerRole, isRetiredManufacturerRole,
  isPlatformRole,
  resolveManufacturerSessionScope,
} from "../services/manufacturerScopeService";
import { isDisabledUserRecord } from "../services/accessControlService";
import { getRequestCookies, readCookie } from "../utils/cookies";
import {
  getAdminStepUpWindowMinutes,
  getPasswordReauthWindowMinutes,
  isAdminMfaRequiredRole,
} from "../services/auth/authService";
import { clearAuthCookies } from "../controllers/authControllerShared";
import {
  isCanonicalAuthDenial,
  withCanonicalAuthClaims,
  withDatabaseAuthenticatedSession,
} from "../rls-waves/session-b/b01/canonicalAuthContext";
import {
  loadAuthenticatedActor,
  isRecentMfaDenial,
  RecentMfaDenial,
  requireRecentMfaSession,
} from "../rls-waves/session-b/b01/authenticatedSecurityRepository";

export interface AuthRequest extends Request {
  user?: AuthenticatedSessionClaims;
  authMode?: "bearer" | "cookie";
  databaseSessionCapability?: string | null;
  diagnosticRequestId?: string;
  sseTokenExpiresAtMs?: number;
}

export const DATABASE_SESSION_CAPABILITY_HEADER = "x-database-session-capability";

const getBearerToken = (req: Request) => {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith("Bearer ")) return null;
  return authHeader.split(" ")[1] || null;
};

const getCookieAccessToken = (req: Request) => {
  const token = readCookie(req, ACCESS_TOKEN_COOKIE) || "";
  return token ? openCookieToken(token, "auth.access") : null;
};

export const getDatabaseSessionCapability = (req: Request, bearer: string | null) => {
  const headerToken = bearer ? String(req.get(DATABASE_SESSION_CAPABILITY_HEADER) || "").trim() : "";
  const token = headerToken || readCookie(req, AUTHENTICATED_SESSION_CAPABILITY_COOKIE) || "";
  return token ? openCookieToken(token, "auth.database-session") : null;
};

const requestIdFor = (req: Request) =>
  String((req as Request & { requestId?: string }).requestId || req.get("x-request-id") || randomUUID());

const isExpiredAuthTransaction = (error: unknown) =>
  error !== null && typeof error === "object" && "code" in error && error.code === "P2028";

const authTemporarilyUnavailable = (res: Response) =>
  res.status(503).json({ success: false, error: "Authentication is temporarily unavailable." });

const recordSseAuthDenial = (req: Request, reason: "missing_token" | "token_validation_failed" | "session_validation_failed", credentialSource: "none" | "cookie" | "header" | "query") => {
  const path = String(req.path || req.originalUrl || "").split("?", 1)[0];
  const route = path === "/events/dashboard" || path === "/api/events/dashboard"
    ? "GET /api/events/dashboard"
    : path === "/manufacturer/printer-agent/events" || path === "/api/manufacturer/printer-agent/events"
      ? "GET /api/manufacturer/printer-agent/events"
      : null;
  const requestId = (req as Request & { requestId?: unknown }).requestId;
  const diagnosticRequestId = (req as Request & { diagnosticRequestId?: unknown }).diagnosticRequestId;
  if (!route || !isValidRequestId(diagnosticRequestId)) return;
  try {
    logger.warn(JSON.stringify({ event: "sse_auth_rejected", diagnosticRequestId, ...(isValidRequestId(requestId) ? { requestId } : {}), route, reason, credentialSource }));
  } catch {
    // Rejection telemetry must never change the authentication response.
  }
};

export async function hydrateTenantIfNeeded(
  payload: AuthenticatedSessionClaims,
  databaseSessionCapability: string | null,
  requestId: string = randomUUID()
): Promise<AuthenticatedSessionClaims> {
  if (!payload?.userId || !payload?.role) return payload;
  if (isRetiredManufacturerRole(payload.role) || !databaseSessionCapability) throw new Error("AUTH_SESSION_CAPABILITY_DENIED");

  const { user: u, manufacturerScope, canonicalAssurance } = await withDatabaseAuthenticatedSession(
    payload,
    { capability: databaseSessionCapability, requestId, purpose: "auth-session-hydration" },
    async (tx, context) => {
      const hydrationStartedAt = performance.now();
      let actorLoadMs: number | null = null;
      let manufacturerScopeMs: number | null = null;
      try {
        const actorStartedAt = performance.now();
        let user;
        try {
          user = await loadAuthenticatedActor(tx);
        } finally {
          actorLoadMs = performance.now() - actorStartedAt;
        }
        if (user.id !== context.userId || user.role !== context.role || user.role !== payload.role) throw new Error("Authenticated actor changed");
        let scope = null;
        if (isManufacturerRole(user.role)) {
          const scopeStartedAt = performance.now();
          try {
            scope = await resolveManufacturerSessionScope({
              manufacturerId: user.id,
              legacyLicenseeId: user.licenseeId,
              legacyOrgId: user.orgId,
              requestedLicenseeId: context.licenseeId,
              requestedOrgId: context.organizationId,
              requestedScopeVersion: payload.scopeVersion,
            }, tx);
          } finally {
            manufacturerScopeMs = performance.now() - scopeStartedAt;
          }
        }
        return {
          user,
          manufacturerScope: scope,
          canonicalAssurance: context.authAssurance,
        };
      } finally {
        const hydrationMs = performance.now() - hydrationStartedAt;
        if (isValidRequestId(requestId) && hydrationMs >= 250) {
          const rounded = (value: number | null) => value === null ? null : Math.round(value * 10) / 10;
          try {
            logger.info(JSON.stringify({
              event: "auth_hydration_timing",
              requestId,
              hydrationMs: rounded(hydrationMs),
              actorLoadMs: rounded(actorLoadMs),
              manufacturerScopeMs: rounded(manufacturerScopeMs),
            }));
          } catch {
            // Diagnostics must not change authentication outcomes.
          }
        }
      }
    }
  );

  if (!u || isDisabledUserRecord(u)) {
    throw new Error("Account is disabled");
  }
  const hydratedPayload: AuthenticatedSessionClaims = {
    ...payload,
    sessionStage:
      payload.sessionStage === "MFA_BOOTSTRAP" && canonicalAssurance === "password-verified"
        ? "MFA_BOOTSTRAP"
        : "ACTIVE",
    authAssurance:
      canonicalAssurance === "mfa-verified" || canonicalAssurance === "step-up-verified"
        ? "ADMIN_MFA"
        : "PASSWORD",
  };

  const effectiveRole = u.role;
  const databaseLicenseeId = String(u.licenseeId || "").trim() || null;
  const databaseOrgId = String(u.orgId || "").trim() || null;
  const tokenLicenseeId = String(payload.licenseeId || "").trim() || null;
  const tokenOrgId = String(payload.orgId || "").trim() || null;

  if (isPlatformRole(effectiveRole)) {
    return { ...hydratedPayload, email: u.email || payload.email, role: effectiveRole, licenseeId: null, orgId: null, scopeVersion: null, linkedLicenseeIds: [] };
  }

  if (isLicenseeAdminRole(effectiveRole)) {
    if (!databaseLicenseeId || !databaseOrgId) throw new Error("Account tenant scope is unavailable");
    if ((tokenLicenseeId && tokenLicenseeId !== databaseLicenseeId) || (tokenOrgId && tokenOrgId !== databaseOrgId)) {
      throw new Error("Account tenant scope changed");
    }
    return {
      ...hydratedPayload,
      email: u.email || payload.email,
      role: effectiveRole,
      licenseeId: databaseLicenseeId,
      orgId: databaseOrgId,
      scopeVersion: null,
      linkedLicenseeIds: [],
    };
  }

  if (isManufacturerRole(effectiveRole)) {
    const selected = manufacturerScope?.selectedLicensee || null;
    return {
      ...hydratedPayload,
      email: u.email || payload.email,
      role: effectiveRole,
      licenseeId: selected?.id || null,
      orgId: selected?.orgId || null,
      scopeVersion: selected?.scopeVersion || null,
      linkedLicenseeIds: manufacturerScope?.linkedLicenseeIds || [],
    };
  }

  return {
    ...hydratedPayload,
    email: u.email || payload.email,
    role: effectiveRole,
    licenseeId: databaseLicenseeId,
    orgId: databaseOrgId,
    scopeVersion: null,
    linkedLicenseeIds: [],
  };
}

const parseAnySessionToken = async (token: string, capability: string | null, requestId: string): Promise<AuthenticatedSessionClaims> => {
  let decoded: AuthenticatedSessionClaims;
  try {
    decoded = verifyAccessToken(token);
  } catch {
    const bootstrap = verifyMfaBootstrapToken(token);
    decoded = {
      userId: bootstrap.userId,
      email: bootstrap.email,
      role: bootstrap.role,
      licenseeId: bootstrap.licenseeId ?? null,
      orgId: bootstrap.orgId ?? null,
      scopeVersion: bootstrap.scopeVersion ?? null,
      linkedLicenseeIds: bootstrap.linkedLicenseeIds ?? null,
      sessionStage: "MFA_BOOTSTRAP",
      authAssurance: "PASSWORD",
      authenticatedAt: null,
      mfaVerifiedAt: null,
      sessionId: bootstrap.sessionId,
    };
  }
  return hydrateTenantIfNeeded(decoded, capability, requestId);
};

const allowSseQueryToken = () => {
  if (String(process.env.AUTH_SSE_QUERY_TOKEN_ENABLED || "").trim().toLowerCase() === "true") return true;
  return process.env.NODE_ENV !== "production";
};

export const authenticate = async (req: AuthRequest, res: Response, next: NextFunction) => {
  const bearer = getBearerToken(req);
  const cookieToken = bearer ? null : getCookieAccessToken(req);
  const token = bearer || cookieToken;
  if (!token) return res.status(401).json({ success: false, error: "No token provided" });

  try {
    const decoded = verifyAccessToken(token);
    req.databaseSessionCapability = getDatabaseSessionCapability(req, bearer);
    req.user = await hydrateTenantIfNeeded(decoded, req.databaseSessionCapability, requestIdFor(req));
    req.authMode = bearer ? "bearer" : "cookie";
    return next();
  } catch (error) {
    if (isExpiredAuthTransaction(error)) return authTemporarilyUnavailable(res);
    return res.status(401).json({ success: false, error: "Invalid or expired token" });
  }
};

export const authenticateAnySession = async (req: AuthRequest, res: Response, next: NextFunction) => {
  const bearer = getBearerToken(req);
  const cookieToken = bearer ? null : getCookieAccessToken(req);
  const token = bearer || cookieToken;
  if (!token) return res.status(401).json({ success: false, error: "No token provided" });

  try {
    req.databaseSessionCapability = getDatabaseSessionCapability(req, bearer);
    req.user = await parseAnySessionToken(token, req.databaseSessionCapability, requestIdFor(req));
    req.authMode = bearer ? "bearer" : "cookie";
    return next();
  } catch (error) {
    if (isExpiredAuthTransaction(error)) return authTemporarilyUnavailable(res);
    return res.status(401).json({ success: false, error: "Invalid or expired token" });
  }
};

export const optionalAuth = async (req: AuthRequest, _res: Response, next: NextFunction) => {
  const bearer = getBearerToken(req);
  const cookieToken = bearer ? null : getCookieAccessToken(req);
  const token = bearer || cookieToken;
  if (!token) return next();

  try {
    const decoded = verifyAccessToken(token);
    req.databaseSessionCapability = getDatabaseSessionCapability(req, bearer);
    req.user = await hydrateTenantIfNeeded(decoded, req.databaseSessionCapability, requestIdFor(req));
    req.authMode = bearer ? "bearer" : "cookie";
  } catch {
    // ignore
  }
  return next();
};

/**
 * SSE auth supports:
 * - ?token= (temporary compatibility only when explicitly enabled or outside production)
 * - Authorization: Bearer (normal)
 * - Cookie access token (preferred; avoids putting tokens in URLs)
 */
export const authenticateSSE = async (req: AuthRequest, res: Response, next: NextFunction) => {
  const queryToken = allowSseQueryToken() ? (req.query.token as string | undefined) || "" : "";
  const headerToken = getBearerToken(req) || "";
  const cookiePresent = !queryToken && !headerToken && Object.hasOwn(getRequestCookies(req), ACCESS_TOKEN_COOKIE);
  const cookieToken = cookiePresent ? getCookieAccessToken(req) || "" : "";
  const token = queryToken || headerToken || cookieToken;
  const credentialSource = queryToken ? "query" : headerToken ? "header" : cookiePresent ? "cookie" : "none";

  if (!token) {
    recordSseAuthDenial(req, cookiePresent ? "token_validation_failed" : "missing_token", credentialSource);
    return res.status(401).json({ success: false, error: "No token provided" });
  }

  let stage: "token" | "session" = "token";
  try {
    const decoded = verifyAccessToken(token);
    stage = "session";
    const expiresAt = Number((decoded as typeof decoded & { exp?: number }).exp) * 1000;
    if (!Number.isSafeInteger(expiresAt) || expiresAt <= Date.now()) throw new Error("INVALID_SSE_TOKEN_EXPIRY");
    req.sseTokenExpiresAtMs = expiresAt;
    req.databaseSessionCapability = getDatabaseSessionCapability(req, headerToken || queryToken || null);
    req.user = await hydrateTenantIfNeeded(decoded, req.databaseSessionCapability, requestIdFor(req));
    req.authMode = queryToken ? "bearer" : headerToken ? "bearer" : "cookie";
    return next();
  } catch (error) {
    if (isExpiredAuthTransaction(error)) return authTemporarilyUnavailable(res);
    recordSseAuthDenial(req, stage === "token" ? "token_validation_failed" : "session_validation_failed", credentialSource);
    return res.status(401).json({ success: false, error: "Invalid or expired token" });
  }
};

export const stepUpRequired = (
  res: Response,
  input: {
    message: string;
    method: "ADMIN_MFA" | "PASSWORD_REAUTH";
  }
) =>
  res.status(428).json({
    success: false,
    error: input.message,
    code: "STEP_UP_REQUIRED",
    data: {
      stepUpRequired: true,
      stepUpMethod: input.method,
    },
  });

const requireRecentPasswordAuth = (
  req: AuthRequest, res: Response, next: NextFunction
): Response | void => {
  if (isRetiredManufacturerRole(req.user?.role)) {
    return res.status(403).json({ success: false, error: "Access denied" });
  }
  if (req.user?.sessionStage !== "ACTIVE") {
    return stepUpRequired(res, {
      message: "A fresh password confirmation is required before continuing.",
      method: "PASSWORD_REAUTH",
    });
  }

  const authenticatedAt = req.user.authenticatedAt ? new Date(req.user.authenticatedAt) : null;
  if (!authenticatedAt || Number.isNaN(authenticatedAt.getTime())) {
    return stepUpRequired(res, {
      message: "A fresh password confirmation is required before continuing.",
      method: "PASSWORD_REAUTH",
    });
  }

  const maxAgeMs = getPasswordReauthWindowMinutes() * 60_000;
  if (Date.now() - authenticatedAt.getTime() > maxAgeMs) {
    return stepUpRequired(res, {
      message: "Your password confirmation is no longer fresh enough for this action. Confirm your password to continue.",
      method: "PASSWORD_REAUTH",
    });
  }

  return next();
};

export const requireRecentAdminMfa = async (req: AuthRequest, res: Response, next: NextFunction): Promise<Response | void> => {
  if (!req.user) {
    return res.status(401).json({ success: false, error: "Authentication required" });
  }

  if (!isAdminMfaRequiredRole(req.user.role)) {
    return requireRecentPasswordAuth(req, res, next);
  }

  if (req.user.sessionStage !== "ACTIVE") {
    return stepUpRequired(res, {
      message: "MFA verification is required before continuing.",
      method: "ADMIN_MFA",
    });
  }

  const maxAgeMinutes = getAdminStepUpWindowMinutes();
  try {
    await withDatabaseAuthenticatedSession(
      req.user,
      {
        capability: String(req.databaseSessionCapability || ""),
        requestId: requestIdFor(req),
        purpose: "auth-recent-admin-mfa",
      },
      (tx, context) => {
        if (context.authAssurance !== "mfa-verified" && context.authAssurance !== "step-up-verified") {
          throw new RecentMfaDenial();
        }
        return requireRecentMfaSession({
          sessionId: req.user!.sessionId || "",
          checkedAt: new Date(),
          maxAgeMinutes,
        }, tx);
      }
    );
  } catch (error) {
    if (isCanonicalAuthDenial(error)) {
      clearAuthCookies(res);
      return res.status(401).json({ success: false, error: "Not authenticated" });
    }
    if (isRecentMfaDenial(error)) {
      return stepUpRequired(res, {
        message: "Your MFA verification is no longer fresh enough for this action. Confirm your authenticator code to continue.",
        method: "ADMIN_MFA",
      });
    }
    return next(error);
  }

  return next();
};

export const requireRecentAdminMfaForSetup = (req: AuthRequest, res: Response, next: NextFunction) =>
  req.user?.sessionStage === "MFA_BOOTSTRAP" ? next() : requireRecentAdminMfa(req, res, next);

export const requireRecentSensitiveAuth = (
  req: AuthRequest, res: Response, next: NextFunction
): Response | void | Promise<Response | void> => {
  if (!req.user) {
    return res.status(401).json({ success: false, error: "Authentication required" });
  }

  if (isAdminMfaRequiredRole(req.user.role)) {
    return requireRecentAdminMfa(req, res, next);
  }
  return requireRecentPasswordAuth(req, res, next);
};
