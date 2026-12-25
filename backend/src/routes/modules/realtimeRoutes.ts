import { browserCredential } from "../../middleware/sessionRateLimit";
import { Router, type Request, type RequestHandler } from "express";

import { authenticate, authenticateSSE, requireRecentSensitiveAuth } from "../../middleware/auth";
import { enforceTenantIsolation } from "../../middleware/tenantIsolation";
import { getDashboardAttentionQueue, getDashboardStats } from "../../controllers/dashboardController";
import { dashboardEvents } from "../../controllers/eventsController";
import { listNotifications, readAllNotifications, readNotification } from "../../controllers/notificationController";
import { notificationEvents } from "../../controllers/notificationEventsController";
import { getPrinterConnectionStatus, printerConnectionEvents, reportPrinterHeartbeat } from "../../controllers/printerAgentController";
import { requireCsrf } from "../../middleware/csrf";
import { requireManufacturer } from "../../middleware/rbac";
import {
  buildPublicActorRateLimitKey,
  composeRequestResolvers,
  createPublicActorRateLimiter,
  createPublicIpRateLimiter,
  createSharedRateLimiter,
  fromAuthorizationBearer,
  fromUserAgent,
} from "../../middleware/publicRateLimit";
import { createRateLimitJsonHandler } from "../../observability/rateLimitMetrics";

type RateLimitActorRequest = Request & {
  user?: {
    userId?: string | null;
  };
};

const resolveAuthenticatedActor = (req: Request) => (req as RateLimitActorRequest).user?.userId || null;

const dashboardReadRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 60,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => buildPublicActorRateLimitKey(req, "realtime.dashboard-read", resolveAuthenticatedActor),
  handler: createRateLimitJsonHandler("realtime.dashboard-read", "Too many dashboard refreshes. Please wait before retrying."),
});

const dashboardReadPreAuthRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 80,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) =>
    buildPublicActorRateLimitKey(req, "realtime.dashboard-read:pre-auth", composeRequestResolvers(fromAuthorizationBearer, fromUserAgent)),
  handler: createRateLimitJsonHandler("realtime.dashboard-read:pre-auth", "Too many dashboard refreshes. Please wait before retrying."),
});

const dashboardStreamRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => buildPublicActorRateLimitKey(req, "realtime.dashboard-stream", resolveAuthenticatedActor),
  handler: createRateLimitJsonHandler("realtime.dashboard-stream", "Too many dashboard event stream requests. Please wait before retrying."),
});

const dashboardStreamPreAuthRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) =>
    buildPublicActorRateLimitKey(req, "realtime.dashboard-stream:pre-auth", composeRequestResolvers(fromAuthorizationBearer, fromUserAgent)),
  handler: createRateLimitJsonHandler("realtime.dashboard-stream:pre-auth", "Too many dashboard event stream requests. Please wait before retrying."),
});

const notificationReadRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 90,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) =>
    buildPublicActorRateLimitKey(req, "realtime.notifications-read", resolveAuthenticatedActor),
  handler: createRateLimitJsonHandler("realtime.notifications-read", "Too many notification reads. Please wait before retrying."),
});

const notificationReadPreAuthRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 110,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) =>
    buildPublicActorRateLimitKey(req, "realtime.notifications-read:pre-auth", composeRequestResolvers(fromAuthorizationBearer, fromUserAgent)),
  handler: createRateLimitJsonHandler("realtime.notifications-read:pre-auth", "Too many notification reads. Please wait before retrying."),
});

const notificationMutationRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 40,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) =>
    buildPublicActorRateLimitKey(req, "realtime.notifications-mutation", resolveAuthenticatedActor),
  handler: createRateLimitJsonHandler("realtime.notifications-mutation", "Too many notification updates. Please wait before retrying."),
});

const notificationMutationPreAuthRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 50,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) =>
    buildPublicActorRateLimitKey(req, "realtime.notifications-mutation:pre-auth", composeRequestResolvers(fromAuthorizationBearer, fromUserAgent)),
  handler: createRateLimitJsonHandler("realtime.notifications-mutation:pre-auth", "Too many notification updates. Please wait before retrying."),
});

const printerAgentReadRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 40,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => buildPublicActorRateLimitKey(req, "printer-agent.status", resolveAuthenticatedActor),
  handler: createRateLimitJsonHandler("printer-agent.status", "Too many printer status requests. Please wait before retrying."),
});

const printerAgentReadPreAuthRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 55,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) =>
    buildPublicActorRateLimitKey(req, "printer-agent.status:pre-auth", browserCredential),
  handler: createRateLimitJsonHandler("printer-agent.status:pre-auth", "Too many printer status requests. Please wait before retrying."),
});

const printerAgentStreamRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 15,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => buildPublicActorRateLimitKey(req, "printer-agent.events", resolveAuthenticatedActor),
  handler: createRateLimitJsonHandler("printer-agent.events", "Too many printer event stream requests. Please wait before retrying."),
});

const printerAgentStreamPreAuthRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 24,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) =>
    buildPublicActorRateLimitKey(req, "printer-agent.events:pre-auth", composeRequestResolvers(fromAuthorizationBearer, fromUserAgent)),
  handler: createRateLimitJsonHandler("printer-agent.events:pre-auth", "Too many printer event stream requests. Please wait before retrying."),
});

const printerAgentHeartbeatRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 40,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) =>
    buildPublicActorRateLimitKey(req, "printer-agent.heartbeat", resolveAuthenticatedActor),
  handler: createRateLimitJsonHandler("printer-agent.heartbeat", "Too many printer heartbeat requests. Please wait before retrying."),
});

const printerAgentHeartbeatPreAuthRouteLimiter: RequestHandler = createSharedRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 55,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) =>
    buildPublicActorRateLimitKey(req, "printer-agent.heartbeat:pre-auth", composeRequestResolvers(fromAuthorizationBearer, fromUserAgent)),
  handler: createRateLimitJsonHandler("printer-agent.heartbeat:pre-auth", "Too many printer heartbeat requests. Please wait before retrying."),
});

const dashboardReadIpLimiter: RequestHandler = createPublicIpRateLimiter({
  scope: "realtime.dashboard-read:ip",
  windowMs: 5 * 60 * 1000,
  max: 120,
  message: "Too many dashboard refreshes. Please wait before retrying.",
});

const dashboardReadActorLimiter: RequestHandler = createPublicActorRateLimiter({
  scope: "realtime.dashboard-read:actor",
  windowMs: 5 * 60 * 1000,
  max: 60,
  message: "Too many dashboard refreshes. Please wait before retrying.",
  actorResolver: resolveAuthenticatedActor,
});

const dashboardStreamIpLimiter: RequestHandler = createPublicIpRateLimiter({
  scope: "realtime.dashboard-stream:ip",
  windowMs: 5 * 60 * 1000,
  max: 60,
  message: "Too many dashboard event stream requests. Please wait before retrying.",
});

const dashboardStreamActorLimiter: RequestHandler = createPublicActorRateLimiter({
  scope: "realtime.dashboard-stream:actor",
  windowMs: 5 * 60 * 1000,
  max: 20,
  message: "Too many dashboard event stream requests. Please wait before retrying.",
  actorResolver: resolveAuthenticatedActor,
});

const notificationReadIpLimiter: RequestHandler = createPublicIpRateLimiter({
  scope: "realtime.notifications-read:ip",
  windowMs: 5 * 60 * 1000,
  max: 180,
  message: "Too many notification reads. Please wait before retrying.",
});

const notificationReadActorLimiter: RequestHandler = createPublicActorRateLimiter({
  scope: "realtime.notifications-read:actor",
  windowMs: 5 * 60 * 1000,
  max: 90,
  message: "Too many notification reads. Please wait before retrying.",
  actorResolver: resolveAuthenticatedActor,
});

const notificationMutationIpLimiter: RequestHandler = createPublicIpRateLimiter({
  scope: "realtime.notifications-mutation:ip",
  windowMs: 5 * 60 * 1000,
  max: 120,
  message: "Too many notification updates. Please wait before retrying.",
});

const notificationMutationActorLimiter: RequestHandler = createPublicActorRateLimiter({
  scope: "realtime.notifications-mutation:actor",
  windowMs: 5 * 60 * 1000,
  max: 60,
  message: "Too many notification updates. Please wait before retrying.",
  actorResolver: resolveAuthenticatedActor,
});

const printerAgentHeartbeatIpLimiter: RequestHandler = createPublicIpRateLimiter({
  scope: "printer-agent.heartbeat:ip",
  windowMs: 5 * 60 * 1000,
  max: 120,
  message: "Too many printer heartbeat requests. Please wait before retrying.",
});

const printerAgentHeartbeatActorLimiter: RequestHandler = createPublicActorRateLimiter({
  scope: "printer-agent.heartbeat:actor",
  windowMs: 5 * 60 * 1000,
  max: 60,
  message: "Too many printer heartbeat requests. Please wait before retrying.",
  actorResolver: resolveAuthenticatedActor,
});

const printerAgentReadIpLimiter: RequestHandler = createPublicIpRateLimiter({
  scope: "printer-agent.status:ip",
  windowMs: 5 * 60 * 1000,
  max: 120,
  message: "Too many printer status requests. Please wait before retrying.",
});

const printerAgentReadActorLimiter: RequestHandler = createPublicActorRateLimiter({
  scope: "printer-agent.status:actor",
  windowMs: 5 * 60 * 1000,
  max: 60,
  message: "Too many printer status requests. Please wait before retrying.",
  actorResolver: resolveAuthenticatedActor,
});

const printerAgentStreamIpLimiter: RequestHandler = createPublicIpRateLimiter({
  scope: "printer-agent.events:ip",
  windowMs: 5 * 60 * 1000,
  max: 60,
  message: "Too many printer event stream requests. Please wait before retrying.",
});

const printerAgentStreamActorLimiter: RequestHandler = createPublicActorRateLimiter({
  scope: "printer-agent.events:actor",
  windowMs: 5 * 60 * 1000,
  max: 20,
  message: "Too many printer event stream requests. Please wait before retrying.",
  actorResolver: resolveAuthenticatedActor,
});

export const createRealtimeReadRoutes = () => {
  const router = Router();

  router.get(
    "/dashboard/stats",
    dashboardReadPreAuthRouteLimiter,
    authenticate,
    enforceTenantIsolation,
    dashboardReadRouteLimiter,
    dashboardReadIpLimiter,
    dashboardReadActorLimiter,
    getDashboardStats
  );
  router.get(
    "/dashboard/attention-queue",
    dashboardReadPreAuthRouteLimiter,
    authenticate,
    enforceTenantIsolation,
    dashboardReadRouteLimiter,
    dashboardReadIpLimiter,
    dashboardReadActorLimiter,
    getDashboardAttentionQueue
  );
  router.get(
    "/events/dashboard",
    dashboardStreamPreAuthRouteLimiter,
    authenticateSSE,
    enforceTenantIsolation,
    dashboardStreamRouteLimiter,
    dashboardStreamIpLimiter,
    dashboardStreamActorLimiter,
    dashboardEvents
  );
  router.get(
    "/events/notifications",
    notificationReadPreAuthRouteLimiter,
    authenticateSSE,
    notificationReadRouteLimiter,
    notificationReadIpLimiter,
    notificationReadActorLimiter,
    notificationEvents
  );
  router.get(
    "/notifications",
    notificationReadPreAuthRouteLimiter,
    authenticate,
    notificationReadRouteLimiter,
    notificationReadIpLimiter,
    notificationReadActorLimiter,
    listNotifications
  );
  router.get(
    "/manufacturer/printer-agent/status",
    printerAgentReadIpLimiter,
    printerAgentReadPreAuthRouteLimiter,
    authenticate,
    requireManufacturer,
    enforceTenantIsolation,
    printerAgentReadRouteLimiter,
    printerAgentReadActorLimiter,
    getPrinterConnectionStatus
  );
  router.get(
    "/manufacturer/printer-agent/events",
    printerAgentStreamPreAuthRouteLimiter,
    authenticateSSE,
    requireManufacturer,
    enforceTenantIsolation,
    printerAgentStreamRouteLimiter,
    printerAgentStreamIpLimiter,
    printerAgentStreamActorLimiter,
    printerConnectionEvents
  );

  return router;
};

export const createRealtimeMutationRoutes = () => {
  const router = Router();

  router.post(
    "/notifications/read-all",
    notificationMutationPreAuthRouteLimiter,
    authenticate,
    notificationMutationRouteLimiter,
    notificationMutationIpLimiter,
    notificationMutationActorLimiter,
    requireCsrf,
    readAllNotifications
  );
  router.post(
    "/notifications/:id/read",
    notificationMutationPreAuthRouteLimiter,
    authenticate,
    notificationMutationRouteLimiter,
    notificationMutationIpLimiter,
    notificationMutationActorLimiter,
    requireCsrf,
    readNotification
  );
  router.post(
    "/manufacturer/printer-agent/heartbeat",
    printerAgentHeartbeatPreAuthRouteLimiter,
    authenticate,
    requireManufacturer,
    requireRecentSensitiveAuth,
    enforceTenantIsolation,
    printerAgentHeartbeatRouteLimiter,
    printerAgentHeartbeatIpLimiter,
    printerAgentHeartbeatActorLimiter,
    requireCsrf,
    reportPrinterHeartbeat
  );

  return router;
};

export {
  dashboardReadRouteLimiter,
  dashboardStreamRouteLimiter,
  notificationReadRouteLimiter,
  notificationMutationRouteLimiter,
  printerAgentReadRouteLimiter,
  printerAgentReadPreAuthRouteLimiter,
  printerAgentStreamRouteLimiter,
  printerAgentHeartbeatRouteLimiter,
};
