const assert = require("assert");
const express = require("express");
const { closeRedisConnections } = require("../dist/services/redisService");

process.env.PUBLIC_VERIFY_RATE_LIMIT_PER_MIN = "3";

const {
  loginIpLimiter,
  loginActorLimiter,
  sessionReadIpLimiter,
  sessionReadPreAuthRouteLimiter,
  secureSessionPreAuthRouteLimiter,
  mfaPreAuthRouteLimiter,
} = require("../dist/routes/modules/authRoutes");
const {
  auditLogsReadPreAuthRouteLimiter,
  auditLogsExportPreAuthRouteLimiter,
} = require("../dist/routes/auditRoutes");
const {
  governanceReadPreAuthRouteLimiter,
  governanceExportPreAuthRouteLimiter,
} = require("../dist/routes/modules/governanceRoutes");
const {
  batchCredentialLimiter,
  reportSourceLimiter,
  reportCredentialLimiter,
  auditPackageExportPreAuthRouteLimiter,
  licenseeReadPreAuthRouteLimiter,
  verifySessionMutationPreAuthRouteLimiter,
  verifyCodeIpLimiter,
  verifyCodeActorLimiter,
  verifyClaimRouteLimiter,
  verifyClaimIpLimiter,
  verifyClaimActorLimiter,
  gatewayJobRouteLimiter,
  gatewayJobIpLimiter,
  gatewayJobActorLimiter,
  printLifecycleRouteLimiter,
  printMutationPreAuthRouteLimiter,
  printMutationRouteLimiter,
  printMutationIpLimiter,
  printMutationActorLimiter,
} = require("../dist/routes/index");

const startServer = (app) =>
  new Promise((resolve) => {
    const server = app.listen(0, "127.0.0.1", () => {
      const address = server.address();
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${address.port}`,
      });
    });
  });

const stopServer = (server) =>
  new Promise((resolve, reject) => {
    server.close((error) => {
      if (error) reject(error);
      else resolve();
    });
  });

const assertRateLimitAfter = async ({
  app,
  path,
  method = "POST",
  body,
  headers,
  allowed,
  description,
}) => {
  const { server, baseUrl } = await startServer(app);
  try {
    for (let index = 0; index < allowed; index += 1) {
      const response = await fetch(`${baseUrl}${path}`, {
        method,
        headers: {
          ...(body ? { "content-type": "application/json" } : {}),
          ...(headers || {}),
        },
        body: body ? JSON.stringify(body) : undefined,
      });

      assert.strictEqual(response.status, 200, `${description} should allow request ${index + 1}`);
    }

    const limited = await fetch(`${baseUrl}${path}`, {
      method,
      headers: {
        ...(body ? { "content-type": "application/json" } : {}),
        ...(headers || {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });

    assert.strictEqual(limited.status, 429, `${description} should rate-limit the ${allowed + 1}th request`);
    assert(
      Number(limited.headers.get("retry-after") || "0") > 0,
      `${description} should include a standard Retry-After header`
    );
    const limitedPayload = await limited.json();
    assert.strictEqual(limitedPayload.code, "RATE_LIMITED", `${description} should use the standard rate-limit error code`);
    assert(
      Number(limitedPayload.retryAfterSec || 0) > 0,
      `${description} should include a retryAfterSec body field`
    );
  } finally {
    await stopServer(server);
  }
};

const assertAllowedFor = async ({
  app,
  path,
  method = "POST",
  body,
  headers,
  count,
  description,
}) => {
  const { server, baseUrl } = await startServer(app);
  try {
    for (let index = 0; index < count; index += 1) {
      const response = await fetch(`${baseUrl}${path}`, {
        method,
        headers: {
          ...(body ? { "content-type": "application/json" } : {}),
          ...(headers || {}),
        },
        body: body ? JSON.stringify(body) : undefined,
      });

      assert.strictEqual(response.status, 200, `${description} should allow request ${index + 1}`);
    }
  } finally {
    await stopServer(server);
  }
};

const loginApp = express();
loginApp.use(express.json());
loginApp.post("/auth/login", loginIpLimiter, loginActorLimiter, (_req, res) => res.status(200).json({ success: true }));

const sessionReadApp = express();
sessionReadApp.get("/auth/me", sessionReadIpLimiter, sessionReadPreAuthRouteLimiter, (_req, res) => res.status(200).json({ success: true }));
sessionReadApp.get("/auth/mfa/status", sessionReadIpLimiter, sessionReadPreAuthRouteLimiter, (_req, res) => res.status(200).json({ success: true }));

const sessionReadIpCapApp = express();
sessionReadIpCapApp.use((req, _res, next) => {
  Object.defineProperty(req, "ip", { value: "198.51.100.90", configurable: true });
  next();
});
sessionReadIpCapApp.get("/auth/me", sessionReadIpLimiter, (_req, res) => res.status(200).json({ success: true }));

const verifyCodeApp = express();
verifyCodeApp.get("/verify/:code", verifyCodeIpLimiter, verifyCodeActorLimiter, (_req, res) => res.status(200).json({ success: true }));

const verifyClaimApp = express();
verifyClaimApp.use(express.json());
verifyClaimApp.post(
  "/verify/session/:id/claim",
  verifyClaimRouteLimiter,
  verifyClaimIpLimiter,
  verifyClaimActorLimiter,
  (_req, res) => res.status(200).json({ success: true })
);

const gatewayJobApp = express();
gatewayJobApp.use(express.json());
gatewayJobApp.post(
  "/print-gateway/direct/claim",
  gatewayJobRouteLimiter,
  gatewayJobIpLimiter,
  gatewayJobActorLimiter,
  (_req, res) => res.status(200).json({ success: true })
);

const printLifecycleApp = express();
printLifecycleApp.use(express.json());
printLifecycleApp.post(
  "/printer-agent/local/confirm",
  printLifecycleRouteLimiter,
  (_req, res) => res.status(200).json({ success: true })
);

const printMutationApp = express();
printMutationApp.use(express.json());
printMutationApp.post(
  "/manufacturer/print-jobs",
  printMutationRouteLimiter,
  printMutationIpLimiter,
  printMutationActorLimiter,
  (_req, res) => res.status(200).json({ success: true })
);

const printMutationPreAuthApp = express();
printMutationPreAuthApp.post(
  "/manufacturer/printers/:id/test",
  printMutationPreAuthRouteLimiter,
  (_req, res) => res.status(200).json({ success: true })
);

const auditReadApp = express();
auditReadApp.get("/audit/logs", auditLogsReadPreAuthRouteLimiter, (_req, res) => res.status(200).json({ success: true }));

const auditExportApp = express();
auditExportApp.get("/audit/logs/export", auditLogsExportPreAuthRouteLimiter, (_req, res) => res.status(200).json({ success: true }));

const governanceReadApp = express();
governanceReadApp.get("/governance/feature-flags", governanceReadPreAuthRouteLimiter, (_req, res) => res.status(200).json({ success: true }));

const governanceExportApp = express();
governanceExportApp.get("/governance/compliance/report", governanceExportPreAuthRouteLimiter, (_req, res) => res.status(200).json({ success: true }));

const licenseeReadApp = express();
licenseeReadApp.get("/licensees", licenseeReadPreAuthRouteLimiter, (_req, res) => res.status(200).json({ success: true }));

const auditPackageExportApp = express();
auditPackageExportApp.get("/audit/export/batches/abc/package", auditPackageExportPreAuthRouteLimiter, (_req, res) => res.status(200).json({ success: true }));

const secureSessionApp = express();
secureSessionApp.post("/auth/sessions/revoke-all", secureSessionPreAuthRouteLimiter, (_req, res) => res.status(200).json({ success: true }));

const mfaMutationApp = express();
mfaMutationApp.post("/auth/mfa/backup-codes/rotate", mfaPreAuthRouteLimiter, (_req, res) => res.status(200).json({ success: true }));

const verifySessionMutationApp = express();
verifySessionMutationApp.post("/verify/session/abc/intake", verifySessionMutationPreAuthRouteLimiter, (_req, res) => res.status(200).json({ success: true }));

(async () => {
  await assertRateLimitAfter({
    app: sessionReadApp,
    path: "/auth/me",
    method: "GET",
    headers: { cookie: "aq_access=synthetic-session-a" },
    allowed: 70,
    description: "authenticated session-read pre-auth bucket",
  });
  await assertAllowedFor({
    app: sessionReadApp,
    path: "/auth/mfa/status",
    method: "GET",
    headers: { cookie: "aq_access=synthetic-session-b" },
    count: 20,
    description: "independent session-read identity",
  });
  const sessionReadServer = await startServer(sessionReadApp);
  try {
    const sharedBucket = await fetch(`${sessionReadServer.baseUrl}/auth/mfa/status?tenant=other`, {
      headers: { cookie: "aq_access=synthetic-session-a", "user-agent": "rotated-agent" },
    });
    assert.strictEqual(sharedBucket.status, 429, "changing route, tenant hint, or user agent must not reset one session bucket");
    const concurrent = await Promise.all(Array.from({ length: 20 }, () => fetch(`${sessionReadServer.baseUrl}/auth/me`, {
      headers: { cookie: "aq_access=synthetic-session-c" },
    })));
    assert(concurrent.every((response) => response.status === 200), "normal concurrent reads must remain within the existing session budget");
  } finally {
    await stopServer(sessionReadServer.server);
  }
  await assertRateLimitAfter({
    app: sessionReadIpCapApp,
    path: "/auth/me",
    method: "GET",
    allowed: 6000,
    description: "session-read trusted client IP ceiling",
  });
  await assertRateLimitAfter({
    app: loginApp,
    path: "/auth/login",
    body: { email: "limit@example.com" },
    allowed: 10,
    description: "auth login",
  });

  await assertRateLimitAfter({
    app: verifyCodeApp,
    path: "/verify/AADS00000020171?device=device-a",
    method: "GET",
    allowed: 20,
    description: "public verify code lookup",
  });

  await assertRateLimitAfter({
    app: verifyClaimApp,
    path: "/verify/session/60000000-0000-4000-8000-000000000501/claim",
    body: { token: "ownership-transfer-token" },
    allowed: 12,
    description: "ownership-sensitive claim flow",
  });

  await assertRateLimitAfter({
    app: gatewayJobApp,
    path: "/print-gateway/direct/claim",
    headers: { "x-printer-gateway-id": "gateway-1" },
    body: { gatewayId: "gateway-1" },
    allowed: 90,
    description: "gateway job claim",
  });

  await assertAllowedFor({
    app: printLifecycleApp,
    path: "/printer-agent/local/confirm",
    headers: { "x-printer-gateway-id": "gateway-1" },
    body: { gatewayId: "gateway-1" },
    count: 300,
    description: "normal bulk print lifecycle flow",
  });

  await assertRateLimitAfter({
    app: printMutationApp,
    path: "/manufacturer/print-jobs",
    body: { printerId: "printer-1" },
    allowed: 40,
    description: "manufacturer print mutation",
  });

  await assertRateLimitAfter({
    app: printMutationPreAuthApp,
    path: "/manufacturer/printers/printer-a/test",
    allowed: 40,
    description: "manufacturer print mutation pre-auth route family",
  });
  await assertAllowedFor({
    app: printMutationPreAuthApp,
    path: "/manufacturer/printers/printer-b/test",
    count: 1,
    description: "unrelated printer mutation resource",
  });

  await assertRateLimitAfter({
    app: auditReadApp,
    path: "/audit/logs",
    method: "GET",
    allowed: 45,
    description: "audit read route family",
  });

  await assertAllowedFor({
    app: auditReadApp,
    path: "/audit/logs",
    method: "GET",
    headers: { cookie: "aq_access=independent-audit-reader" },
    count: 1,
    description: "cookie reader after the anonymous audit budget is exhausted",
  });

  const shared = express();
  shared.use(require("../dist/routes/auditRoutes").createAuditReadRoutes());
  shared.use(require("../dist/routes/modules/realtimeRoutes").createRealtimeReadRoutes());
  const readServer = await startServer(shared);
  try {
    for (const [route, limit] of [["/logs", 60], ["/dashboard/stats", 120]]) {
      for (let i = 0; i <= limit; i++) {
        const response = await fetch(readServer.baseUrl + route, { headers: { cookie: "aq_access=invalid-" + i } });
        await response.arrayBuffer();
        assert.equal(response.status, i < limit ? 401 : 429, route + " must reject invalid cookies and cap IP churn at " + limit);
      }
    }
  } finally {
    await stopServer(readServer.server);
  }

  await assertRateLimitAfter({
    app: auditExportApp,
    path: "/audit/logs/export",
    method: "GET",
    allowed: 18,
    description: "audit export route family",
  });

  await assertRateLimitAfter({
    app: governanceReadApp,
    path: "/governance/feature-flags",
    method: "GET",
    allowed: 40,
    description: "governance read route family",
  });

  await assertRateLimitAfter({
    app: governanceExportApp,
    path: "/governance/compliance/report",
    method: "GET",
    allowed: 16,
    description: "governance export route family",
  });

  await assertRateLimitAfter({
    app: licenseeReadApp,
    path: "/licensees",
    method: "GET",
    allowed: 48,
    description: "licensee protected read route family",
  });

  await assertRateLimitAfter({
    app: auditPackageExportApp,
    path: "/audit/export/batches/abc/package",
    method: "GET",
    allowed: 14,
    description: "audit package export route family",
  });

  const { printerAgentReadPreAuthRouteLimiter } = require("../dist/routes/modules/realtimeRoutes");
  for (const [limit, allowed] of [[batchCredentialLimiter, 70], [printerAgentReadPreAuthRouteLimiter, 55]]) {
    const reads = express();
    reads.get("/read", limit, (_req, res) => res.sendStatus(200));
    const client = await startServer(reads);
    try {
      const read = id => fetch(client.baseUrl + "/read", { headers: { cookie: "aq_access=opaque-" + id } });
      for (let i = 0; i < allowed; i++) assert.equal((await read(0)).status, 200);
      assert.equal((await read(0)).status, 429);
      assert.equal((await read(1)).status, 200);
    } finally {
      await stopServer(client.server);
    }
  }

  const reports = express();
  reports.post("/support/reports", reportSourceLimiter, reportCredentialLimiter, (_req, res) => res.sendStatus(200));
  const { server, baseUrl } = await startServer(reports);
  try {
    const submit = id => fetch(baseUrl + "/support/reports", {
      method: "POST", headers: { cookie: "aq_access=opaque-" + id },
    });
    for (let i = 0; i < 25; i++) assert.equal((await submit(i)).status, 200);
    for (let i = 1; i < 20; i++) assert.equal((await submit(0)).status, 200);
    assert.equal((await (await submit(0)).json()).scope, "support.report:pre-auth");
    for (let i = 45; i < 50; i++) assert.equal((await submit(i)).status, 200);
    assert.equal((await (await submit(50)).json()).scope, "support.report:ip");
  } finally {
    await stopServer(server);
  }

  await assertRateLimitAfter({
    app: secureSessionApp,
    path: "/auth/sessions/revoke-all",
    allowed: 24,
    description: "secure session pre-auth route family",
  });

  await assertRateLimitAfter({
    app: mfaMutationApp,
    path: "/auth/mfa/backup-codes/rotate",
    allowed: 18,
    description: "MFA pre-auth route family",
  });

  await assertRateLimitAfter({
    app: verifySessionMutationApp,
    path: "/verify/session/abc/intake",
    allowed: 20,
    description: "verify session mutation pre-auth route family",
  });

  console.log("rate limit enforcement tests passed");
})().finally(closeRedisConnections).catch((error) => {
  console.error(error);
  process.exit(1);
});
