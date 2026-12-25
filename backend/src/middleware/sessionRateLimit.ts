import type { Request, Response } from "express";
import { ACCESS_TOKEN_COOKIE } from "../services/auth/tokenService";
import { readCookie } from "../utils/cookies";
import {
  buildPublicActorRateLimitKey,
  composeRequestResolvers,
  createPublicActorRateLimiter,
  createPublicIpRateLimiter,
  createSharedRateLimiter,
  fromAuthorizationBearer,
  fromParamFields,
} from "./publicRateLimit";
import { createRateLimitJsonHandler } from "../observability/rateLimitMetrics";

// Admission only. A bounded IP gate must precede this opaque fingerprint.
export const browserCredential = composeRequestResolvers(
  fromAuthorizationBearer, req => readCookie(req, ACCESS_TOKEN_COOKIE),
);

const windowMs = 15 * 60_000;
const message = "Too many session actions. Please wait before retrying.";
type Action = "refresh" | "logout";

// Same 100-session shared network as /me. One ordinary action and one retry
// or workspace change per access lifetime. Bound short bursts separately.
export const sessionSourceLimits = (action: Action) => [
  createPublicIpRateLimiter({ scope: `account.${action}:burst`, windowMs: 60_000, max: 50, message }),
  createPublicIpRateLimiter({ scope: `account.${action}:ip`, windowMs, max: 200, message }),
];

export class SessionLimitExceeded extends Error {
  respond(req: Request, res: Response) {
    return createRateLimitJsonHandler(this.message, message)(req, res);
  }
}

// Only the verified database claim or authenticated logout context can supply
// these keys. Never use the presented cookie, request body or unverified JWT.
const identities = new WeakMap<Request, { userId: string; session: string }>();
const budget = (scope: string, perSession: boolean) => createSharedRateLimiter({
  windowMs,
  max: perSession ? 6 : 12,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator(req) {
    const identity = identities.get(req);
    if (!identity) throw new Error("Missing verified session identity");
    return buildPublicActorRateLimitKey(req, scope, () => identity.userId,
      perSession ? () => identity.session : undefined);
  },
  // Settle the database transaction before writing any rejection.
  handler: (_req, _res, next) => next(new SessionLimitExceeded(scope)),
});

const budgets = {
  refresh: [budget("account.security:actor", false), budget("account.refresh:session", true)],
  logout: [budget("account.logout:actor", false), budget("account.logout:session", true)],
};

export async function checkSessionBudget(
  req: Request, res: Response, action: Action, userId: string, session: string
) {
  if (!userId || !session) throw new Error("Missing verified session identity");
  identities.set(req, { userId, session });
  try {
    for (const limit of budgets[action]) {
      await new Promise<void>((resolve, reject) => {
        limit(req, res, error => error ? reject(error) : resolve());
      });
    }
  } finally {
    identities.delete(req);
  }
}

export const batchSourceLimiter = createPublicIpRateLimiter({
  scope: "qr.batch-read:ip",
  windowMs: 10 * 60_000,
  max: 300, // 25 accounts, three list/map pairs and one retry per read.
  message: "Too many QR read requests. Please wait before retrying.",
});
export const batchCredentialLimiter = createPublicActorRateLimiter({
  scope: "qr.read:pre-auth",
  windowMs: 10 * 60_000,
  max: 70,
  actorResolver: browserCredential,
  resourceResolver: fromParamFields("id", "licenseeId"),
  message: "Too many QR read requests. Please wait before retrying.",
});

// Bound the source before considering any opaque credential. Only authenticate
// establishes the actor for the independent support and protected write limits.
export const reportSourceLimiter = createPublicIpRateLimiter({
  scope: "support.report:ip",
  windowMs: 10 * 60_000,
  max: 50, // One report and one retry for each of the 25 shared-IP login cohort.
  message: "Too many support requests. Please wait before retrying.",
});
export const reportCredentialLimiter = createPublicActorRateLimiter({
  scope: "support.report:pre-auth",
  windowMs: 10 * 60_000,
  max: 20,
  actorResolver: browserCredential,
  message: "Too many support requests. Please wait before retrying.",
});
