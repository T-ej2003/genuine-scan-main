const assert = require("assert");
const fs = require("fs");
const path = require("path");

const repoRoot = path.resolve(__dirname, "..");

const readNormalized = (relativePath) =>
  fs
    .readFileSync(path.join(repoRoot, relativePath), "utf8")
    .replace(/\s+/g, " ")
    .trim();

const indexSource = readNormalized("src/index.ts");
const appSource = readNormalized("src/app.ts");
const authRoutesSource = readNormalized("src/routes/modules/authRoutes.ts");
const authSecurityControllerSource = readNormalized("src/controllers/authAdminSecurityController.ts");
const authClaimsContextSource = readNormalized("src/services/auth/authClaimsRlsContext.ts");
const routesSource = readNormalized("src/routes/index.ts");
const realtimeRoutesSource = readNormalized("src/routes/modules/realtimeRoutes.ts");
const governanceRoutesSource = readNormalized("src/routes/modules/governanceRoutes.ts");
const auditRoutesSource = readNormalized("src/routes/auditRoutes.ts");
const authControllerSharedSource = readNormalized("src/controllers/authControllerShared.ts");
const { buildPublicActorRateLimitKey, buildPublicIpRateLimitKey, fromBodyFields } = require("../dist/middleware/publicRateLimit");

assert(!indexSource.includes("app.use(cookieParser())"), "app root should not mount cookie parsing globally");
assert(!appSource.includes("app.use(cookieParser())"), "app root should not mount cookie parsing globally");
assert(!authRoutesSource.includes("router.use(cookieParser());"), "auth routes should not hide cookie parsing behind router.use");
assert(!routesSource.includes("cookiePublicRouter.use(cookieParser());"), "cookie-aware verify routes should not hide cookie parsing behind router.use");
assert(!routesSource.includes("protectedRouter.use(cookieParser());"), "protected routes should not hide cookie parsing behind router.use");
assert(!authRoutesSource.includes("const createJsonRateLimitHandler"), "auth routes should use shared rate-limit telemetry handlers");
assert(!realtimeRoutesSource.includes("const createJsonRateLimitHandler"), "realtime routes should use shared rate-limit telemetry handlers");
assert(!governanceRoutesSource.includes("const createJsonRateLimitHandler"), "governance routes should use shared rate-limit telemetry handlers");
assert(!auditRoutesSource.includes("const createJsonRateLimitHandler"), "audit routes should use shared rate-limit telemetry handlers");
assert(!routesSource.includes("const createJsonRateLimitHandler"), "main routes should use shared rate-limit telemetry handlers");
const orderedAppMounts = [
  'scope: "connector.maintenance-evidence:pre-parse"',
  'express.json({ limit: "10mb", inflate: false })',
  'app.use(express.urlencoded({ extended: false, limit: "1mb" }))',
  'app.use(express.json({ limit: "1mb" }))',
  'logger.warn("Request body rejected"',
  'app.use(sanitizeRequestInput)',
  'app.use("/api", routes)',
].map(marker => appSource.indexOf(marker));
assert(
  orderedAppMounts.every((position, index) => position >= 0 && (index === 0 || position > orderedAppMounts[index - 1])),
  "maintenance rate limiting and parser bounds must precede typed parser errors, sanitization and routing"
);

[
  "...loginLimiters",
  "...inviteAcceptanceLimiters",
  "...verifyEmailLimiters",
  "...forgotPasswordLimiters",
].forEach((pattern) => {
  assert(!authRoutesSource.includes(pattern), `auth routes should not use spread-applied limiter bundle ${pattern}`);
});

assert(
  auditRoutesSource.includes('"/logs/export", auditLogsExportPreAuthRouteLimiter, authenticate, requireAuditViewer, requireRecentAdminMfa, enforceTenantIsolation,'),
  "audit CSV export must require the approved platform-admin MFA ceiling before tenant isolation"
);
assert(
  auditRoutesSource.includes('"/logs", auditReadIpLimiter, auditLogsReadPreAuthRouteLimiter, authenticate, requireAuditViewer, requireRecentAdminMfa, enforceTenantIsolation,'),
  "audit log reads must require the approved MFA ceiling before tenant isolation"
);
assert(
  auditRoutesSource.includes('"/stream", auditStreamPreAuthRouteLimiter, authenticateSSE, requireAuditViewer, requireRecentAdminMfa, enforceTenantIsolation,'),
  "audit stream connections must require the role-aware recent-authentication boundary before tenant isolation"
);
assert(routesSource.includes('const printRecoveryReadIpLimiter = createPublicIpRateLimiter({ scope: "print.recovery.read:ip",'),
  "recovery reads must use a credential-independent limiter");
const recoveryIpKey = (ip, bearer) => buildPublicIpRateLimitKey({ ip, headers: { authorization: bearer } }, "print.recovery.read:ip");
assert.equal(recoveryIpKey("192.0.2.1", "Bearer changed"), recoveryIpKey("192.0.2.1", "Bearer original"));
assert.notEqual(recoveryIpKey("192.0.2.1", "Bearer original"), recoveryIpKey("192.0.2.2", "Bearer original"));
for (const route of ["/manufacturer/batches/:batchId/history", "/manufacturer/print-jobs/:id/retirement"]) {
  assert(
    routesSource.includes(`"${route}", printRecoveryReadIpLimiter, authenticate, requireOpsUser, printReadRouteLimiter, protectedReadRouteLimiter, enforceTenantIsolation,`),
    `${route} must rate-limit before authorization and retain protected actor and tenant limits`
  );
}
assert(
  routesSource.includes('"/incidents/evidence-files/:fileName", incidentExportPreAuthRouteLimiter, authenticate, requireAnyAdmin, incidentExportRouteLimiter, protectedReadRouteLimiter, requireRecentAdminMfa, enforceTenantIsolation,'),
  "incident evidence downloads must require role-aware recent authentication"
);
assert(
  routesSource.includes('"/incidents/:id/export-pdf", incidentExportPreAuthRouteLimiter, authenticate, requireAnyAdmin, incidentExportRouteLimiter, protectedReadRouteLimiter, requireRecentAdminMfa, enforceTenantIsolation,'),
  "incident PDF exports must require role-aware recent authentication"
);

[
  "...verifyCodeLimiters",
  "...verifyOtpRequestLimiters",
  "...verifyOtpVerifyLimiters",
  "...connectorManifestLimiters",
  "...connectorDownloadLimiters",
  "...supportTicketTrackLimiters",
  "...telemetryLimiters",
  "...cspReportLimiters",
  "...publicStatusLimiters",
  "...gatewayHeartbeatLimiters",
  "...gatewayJobLimiters",
  "...printMutationLimiters",
  "...exportLimiters",
].forEach((pattern) => {
  assert(!routesSource.includes(pattern), `main routes should not use spread-applied limiter bundle ${pattern}`);
});

assert(!auditRoutesSource.includes("...auditExportLimiters"), "audit routes should not use spread-applied audit export limiters");

assert(authRoutesSource.includes("const sessionReadPreAuthRouteLimiter = createSharedRateLimiter("), "auth routes should define a shared pre-auth session limiter");
assert(authRoutesSource.includes('router.get("/auth/me", sessionReadIpLimiter, sessionReadPreAuthRouteLimiter, authenticateAnySession, sessionReadRouteLimiter, me);'), "auth/me must limit requests before session hydration");
assert(authRoutesSource.includes('router.get("/auth/mfa/status", sessionReadIpLimiter, sessionReadPreAuthRouteLimiter, authenticateAnySession, sessionReadRouteLimiter, getAdminMfaStatusController);'), "MFA status must limit requests before session hydration");
assert(authRoutesSource.includes("const secureSessionPreAuthRouteLimiter = createSharedRateLimiter("), "auth routes should define a shared pre-auth secure-session limiter");
assert(authRoutesSource.includes("const mfaPreAuthRouteLimiter = createSharedRateLimiter("), "auth routes should define a shared pre-auth MFA limiter");
assert(authRoutesSource.includes("const adminInvitePreAuthRouteLimiter = createSharedRateLimiter("), "auth routes should define a shared pre-auth invite limiter");
assert(auditRoutesSource.includes('buildPublicActorRateLimitKey(req, "audit.logs-read:pre-auth", browserCredential)'),
  "audit read admission must separate cookie sessions on shared networks");
for (const scope of ["realtime.dashboard-read", "realtime.dashboard-stream", "realtime.notifications-read", "printer-agent.events"]) {
  assert(realtimeRoutesSource.includes(`buildPublicActorRateLimitKey(req, "${scope}:pre-auth", browserCredential)`),
    `${scope} must separate cookie sessions sharing a browser version`);
}
assert(realtimeRoutesSource.includes("const dashboardReadPreAuthRouteLimiter: RequestHandler = createSharedRateLimiter("), "realtime routes should define a shared pre-auth dashboard read limiter");
assert(realtimeRoutesSource.includes("const printerAgentHeartbeatPreAuthRouteLimiter: RequestHandler = createSharedRateLimiter("), "realtime routes should define a shared pre-auth printer heartbeat limiter");
assert(governanceRoutesSource.includes("const governanceReadPreAuthRouteLimiter: RequestHandler = createSharedRateLimiter("), "governance routes should define a shared pre-auth governance read limiter");
assert(governanceRoutesSource.includes("const governanceApprovalMutationPreAuthRouteLimiter: RequestHandler = createSharedRateLimiter("), "governance routes should define a shared pre-auth approval limiter");
assert(auditRoutesSource.includes("const auditLogsReadPreAuthRouteLimiter: RequestHandler = createSharedRateLimiter("), "audit routes should define a shared pre-auth audit read limiter");
assert(auditRoutesSource.includes("const auditFraudReportsRespondPreAuthRouteLimiter: RequestHandler = createSharedRateLimiter("), "audit routes should define a shared pre-auth audit fraud mutation limiter");

[
  'router.get("/auth/sessions", sessionReadPreAuthRouteLimiter, authenticate, sessionReadRouteLimiter, listSessions);',
  'router.post("/auth/sessions/revoke-all", secureSessionPreAuthRouteLimiter, authenticate, secureSessionRouteLimiter, secureSessionIpLimiter, secureSessionActorLimiter, requireCsrf, revokeAllSessionsController);',
  'router.post("/auth/mfa/backup-codes/rotate", mfaPreAuthRouteLimiter, authenticate, requireRecentAdminMfa, mfaRouteLimiter, requireMfaPolicyRole, mfaMutationIpLimiter, mfaMutationActorLimiter, requireCsrf, rotateAdminMfaBackupCodesController);',
  'router.post("/auth/mfa/setup/begin", mfaPreAuthRouteLimiter, authenticateAnySession, requireMfaPolicyRole, requireRecentAdminMfaForSetup, mfaRouteLimiter, mfaMutationIpLimiter, mfaMutationActorLimiter, requireCsrf, beginAdminMfaSetupController);',
  'router.post("/auth/mfa/setup/confirm", mfaPreAuthRouteLimiter, authenticateAnySession, requireMfaPolicyRole, requireRecentAdminMfaForSetup, mfaRouteLimiter, mfaMutationIpLimiter, mfaMutationActorLimiter, requireCsrf, confirmAdminMfaSetupController);',
  'router.post("/auth/invite", adminInvitePreAuthRouteLimiter, authenticate, requireAdministrationMutator, requireRecentAdminMfa, adminInviteRouteLimiter, adminInviteIpLimiter, adminInviteActorLimiter, requireCsrf, invite);',
].forEach((pattern) => {
  assert(authRoutesSource.includes(pattern), `auth route contract missing: ${pattern}`);
});

for (const route of authRoutesSource.matchAll(/router\.(?:post|delete)\("\/auth\/mfa\/(?:setup|challenge|step-up|backup-codes|disable|webauthn)[^\n]+/g)) {
  assert(route[0].includes("requireMfaPolicyRole"), `MFA-factor route must retain its role-policy guard: ${route[0]}`);
}
assert.match(authRoutesSource, /isTemporaryPasswordOnlyRole\(role\)/);
assert(authRoutesSource.includes('export const inviteActivationActorResolver = fromBodyFields("challengeId");'));
assert(authRoutesSource.includes('router.post("/auth/invite-activation/verify", inviteAcceptanceIpLimiter, inviteActivationActorLimiter,'));
assert(authRoutesSource.includes('router.post("/auth/invite-activation/resend", inviteAcceptanceIpLimiter, inviteActivationActorLimiter,'));
assert(authRoutesSource.includes('router.post("/auth/accept-invite", inviteAcceptanceIpLimiter, inviteAcceptanceActorLimiter,'));

const activationActor = fromBodyFields("challengeId");
const activationKey = (challengeId, ip = "192.0.2.1") => buildPublicActorRateLimitKey({
  body: challengeId === undefined ? {} : { challengeId }, ip, socket: {},
}, "auth.invite-activation:actor", activationActor);
assert.equal(activationKey("00000000-0000-4000-8000-000000000001"), activationKey("00000000-0000-4000-8000-000000000001"));
assert.notEqual(activationKey("00000000-0000-4000-8000-000000000001"), activationKey("00000000-0000-4000-8000-000000000002"));
assert.notEqual(activationKey(undefined, "192.0.2.1"), activationKey(undefined, "192.0.2.2"), "missing challenge IDs must remain IP-bounded");
assert(authControllerSharedSource.includes("challengeId: z.string().uuid()"), "malformed challenge IDs must be rejected before activation processing");

assert.strictEqual(
  authClaimsContextSource.includes('mode: "FIRST_ENROLLMENT"') && authClaimsContextSource.includes('mode: "REPLACEMENT"'),
  true,
  "atomic claim-bound TOTP operations must use explicit enrollment and replacement modes"
);
assert(!authSecurityControllerSource.includes("console.error"), "auth security controllers must not serialize raw WebAuthn errors");

[
  '"/dashboard/stats", dashboardReadIpLimiter, dashboardReadPreAuthRouteLimiter, authenticate,',
  '"/dashboard/attention-queue", dashboardReadIpLimiter, dashboardReadPreAuthRouteLimiter, authenticate,',
  '"/events/dashboard", dashboardStreamIpLimiter, dashboardStreamPreAuthRouteLimiter, authenticateSSE, enforceTenantIsolation, dashboardStreamRouteLimiter, dashboardStreamActorLimiter, dashboardEvents',
  '"/events/notifications", notificationReadIpLimiter, notificationReadPreAuthRouteLimiter, authenticateSSE,',
  '"/notifications", notificationReadIpLimiter, notificationReadPreAuthRouteLimiter, authenticate,',
  '"/notifications/read-all", notificationMutationPreAuthRouteLimiter, authenticate, notificationMutationRouteLimiter,',
  '"/manufacturer/printer-agent/status", printerAgentReadIpLimiter, printerAgentReadPreAuthRouteLimiter, authenticate, requireManufacturer, enforceTenantIsolation, printerAgentReadRouteLimiter, printerAgentReadActorLimiter,',
  '"/manufacturer/printer-agent/events", printerAgentStreamIpLimiter, printerAgentStreamPreAuthRouteLimiter, authenticateSSE,',
  '"/manufacturer/printer-agent/heartbeat", printerAgentHeartbeatPreAuthRouteLimiter, authenticate,',
].forEach((pattern) => {
  assert(realtimeRoutesSource.includes(pattern), `realtime route contract missing: ${pattern}`);
});

[
  '"/governance/feature-flags", governanceReadPreAuthRouteLimiter, authenticate,',
  '"/governance/compliance/report", governanceExportPreAuthRouteLimiter, authenticate,',
  '"/governance/feature-flags", governanceMutationPreAuthRouteLimiter, authenticate,',
  '"/governance/approvals/:id/approve", governanceApprovalMutationPreAuthRouteLimiter, authenticate,',
  '"/governance/approvals/:id/reject", governanceApprovalMutationPreAuthRouteLimiter, authenticate,',
].forEach((pattern) => {
  assert(governanceRoutesSource.includes(pattern), `governance route contract missing: ${pattern}`);
});

[
  '"/logs", auditReadIpLimiter, auditLogsReadPreAuthRouteLimiter, authenticate,',
  '"/logs/export", auditLogsExportPreAuthRouteLimiter, authenticate,',
  '"/stream", auditStreamPreAuthRouteLimiter, authenticateSSE, requireAuditViewer, requireRecentAdminMfa,',
  '"/fraud-reports", auditFraudReportsReadPreAuthRouteLimiter, authenticate,',
  '"/fraud-reports/:id/respond", auditFraudReportsRespondPreAuthRouteLimiter, authenticate,',
].forEach((pattern) => {
  assert(auditRoutesSource.includes(pattern), `audit route contract missing: ${pattern}`);
});

[
  '"/verify/session/:id/intake", verifySessionMutationPreAuthRouteLimiter, requireCustomerVerifyAuth, verifyCustomerCookieRouteLimiter,',
  '"/verify/session/:id/reveal", verifySessionMutationPreAuthRouteLimiter, requireCustomerVerifyAuth, verifyCustomerCookieRouteLimiter,',
  '"/verify/auth/session", verifySessionPreAuthRouteLimiter, optionalCustomerVerifyAuth,',
  '"/verify/auth/logout", verifyCustomerCookiePreAuthRouteLimiter, optionalCustomerVerifyAuth, verifyCustomerCookieRouteLimiter,',
  '"/verify/auth/passkey/register/begin", verifyCustomerCookiePreAuthRouteLimiter, requireCustomerVerifyAuth,',
  '"/verify/auth/passkey/assertion/begin", verifyCustomerMutationPreAuthRouteLimiter, optionalCustomerVerifyAuth,',
  '"/verify/session/:id/claim", verifyClaimPreAuthRouteLimiter, optionalCustomerVerifyAuth,',
  '"/telemetry/route-transition", telemetryMutationPreAuthRouteLimiter, optionalAuth,',
  '"/telemetry/csp-report", cspTelemetryPreAuthRouteLimiter, optionalAuth,',
  '"/internal/release", internalReleasePreAuthRouteLimiter, authenticate, requirePlatformAdmin,',
  '"/security/abuse/rate-limits", securityOpsReadPreAuthRouteLimiter, authenticate, requirePlatformAdmin,',
  '"/security/abuse/rate-limits/alerts", securityOpsReadPreAuthRouteLimiter, authenticate, requirePlatformAdmin,',
  '"/licensees/export", licenseeExportPreAuthRouteLimiter, authenticate, requirePlatformAdmin,',
  '"/licensees", licenseeReadPreAuthRouteLimiter, authenticate, requireTenantDirectoryReader,',
  '"/licensees", licenseeMutationPreAuthRouteLimiter, authenticate, requirePlatformAdmin,',
  '"/users", adminDirectoryMutationPreAuthRouteLimiter, authenticate, requireAdministrationMutator,',
  '"/manufacturers", adminDirectoryReadPreAuthRouteLimiter, authenticate, requireAnyAdmin,',
  '"/qr/codes/export", qrExportPreAuthRouteLimiter, authenticate, requirePlatformAdmin,',
  '"/qr/requests", qrRequestReadPreAuthRouteLimiter, authenticate, requireAnyAdmin,',
  '"/trace/timeline", policyReadPreAuthRouteLimiter, authenticate,',
  '"/support/tickets", supportReadPreAuthRouteLimiter, authenticate, requirePlatformAdmin,',
  '"/incidents", incidentReadPreAuthRouteLimiter, authenticate, requireAnyAdmin,',
  '"/ir/incidents", irReadPreAuthRouteLimiter, authenticate, requirePlatformAdmin,',
  '"/account/profile", accountMutationPreAuthRouteLimiter, authenticate, accountMutationRouteLimiter,',
  '"/manufacturer/print-jobs", printMutationPreAuthRouteLimiter, authenticate, requireManufacturer,',
  '"/manufacturer/printers", printMutationPreAuthRouteLimiter, authenticate, requireOpsUser,',
  '"/manufacturer/printers/:id", printMutationPreAuthRouteLimiter, authenticate, requireOpsUser,',
  '"/manufacturer/printers/:id/test", printMutationPreAuthRouteLimiter, authenticate, requireOpsUser,',
  '"/manufacturer/printers/:id/test-label", printMutationPreAuthRouteLimiter, authenticate, requireOpsUser,',
  '"/manufacturer/printers/:id/discover", printMutationPreAuthRouteLimiter, authenticate, requireOpsUser,',
  '"/manufacturer/print-jobs/:id/direct-print/tokens", printMutationPreAuthRouteLimiter, authenticate, requireManufacturer,',
  '"/manufacturer/print-jobs/:id/confirm", printMutationPreAuthRouteLimiter, authenticate, requireManufacturer,',
  '"/manufacturer/print-jobs/:id/sample-scan", printMutationPreAuthRouteLimiter, authenticate, requireManufacturer,',
].forEach((pattern) => {
  assert(routesSource.includes(pattern), `main route contract missing: ${pattern}`);
});

console.log("route security contract tests passed");

const { gzipSync } = require('node:zlib');
const { createBackendApp } = require('../dist/app');
const server = createBackendApp().listen(0, '127.0.0.1', async () => {
  try {
    const url = `http://127.0.0.1:${server.address().port}/api/manufacturer/printers/00000000-0000-0000-0000-000000000000/maintenance/evidence`;
    const body = JSON.stringify({ checkpoint: { statement: 'a'.repeat(1_100_000), signature: 'x' } });
    const raw = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body });
    const compressed = await fetch(url, { method: 'POST',
      headers: { 'content-type': 'application/json', 'content-encoding': 'gzip' }, body: gzipSync(body) });
    assert.strictEqual(raw.status, 401, 'large unauthenticated evidence must reach authentication, not a generic parser error');
    assert.strictEqual(compressed.status, 415, 'compressed evidence must be rejected before inflation');
    const postInstall = await fetch(url.replace('/maintenance/evidence', '/maintenance/postinstall'), {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token: 'a'.repeat(64) }) });
    assert.strictEqual(postInstall.status, 401, 'post-install release evidence must require manufacturer authentication');

    // Identical user agents cannot pool cookies. Invalid credentials still
    // fail authentication and rotating them cannot evade the IP ceiling.
    const stream = async (credential) => {
      const result = await fetch(new URL('/api/events/dashboard', url), {
        headers: { cookie: 'aq_access=' + credential, 'user-agent': 'shared-factory' },
      });
      await result.arrayBuffer();
      return result.status;
    };
    for (let i = 0; i < 30; i++) assert.equal(await stream('invalid-a'), 401);
    assert.equal(await stream('invalid-a'), 429);
    for (let i = 0; i < 29; i++) assert.equal(await stream('other-' + i), 401);
    assert.equal(await stream('another'), 429);
  } catch (error) { console.error(error); process.exitCode = 1; }
  finally { server.close(); }
});
