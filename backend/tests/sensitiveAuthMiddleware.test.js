const assert = require("assert");
const path = require("path");
const { UserRole } = require("@prisma/client");

const distRoot = path.resolve(__dirname, "../dist");

const mockModule = (relativePath, exportsValue) => {
  const resolved = require.resolve(path.join(distRoot, relativePath));
  require.cache[resolved] = {
    id: resolved,
    filename: resolved,
    loaded: true,
    exports: exportsValue,
  };
};

mockModule("config/database.js", {
  __esModule: true,
  default: {
    user: {
      findUnique: async () => null,
    },
  },
});

mockModule("services/auth/tokenService.js", {
  ACCESS_TOKEN_COOKIE: "aq_access",
  verifyAccessToken: () => {
    throw new Error("not used");
  },
  verifyMfaBootstrapToken: () => {
    throw new Error("not used");
  },
});

mockModule("services/manufacturerScopeService.js", {
  ...require("../dist/services/manufacturerScopeService"),
  resolveManufacturerSessionScope: async () => ({ selectedLicensee: null, linkedLicensees: [], linkedLicenseeIds: [] }),
});

mockModule("services/auth/authService.js", {
  isAdminMfaRequiredRole: (role) =>
    role === UserRole.SUPER_ADMIN ||
    role === UserRole.PLATFORM_SUPER_ADMIN ||
    role === UserRole.ORG_ADMIN,
  getSensitiveActionStepUpMethod: (role) =>
    role === UserRole.SUPER_ADMIN ||
    role === UserRole.PLATFORM_SUPER_ADMIN ||
    role === UserRole.ORG_ADMIN
      ? "ADMIN_MFA"
      : "PASSWORD_REAUTH",
  getAdminStepUpWindowMinutes: () => 30,
  getPasswordReauthWindowMinutes: () => 30,
});

class RecentMfaDenial extends Error {}
mockModule("controllers/authControllerShared.js", {
  clearAuthCookies: (res) => { res.cleared = true; },
});
mockModule("rls-waves/session-b/b01/canonicalAuthContext.js", {
  isCanonicalAuthDenial: () => false,
  withCanonicalAuthClaims: (claims, _input, callback) => callback({}, {
    authAssurance: claims.databaseMfaFresh ? "mfa-verified" : "password-verified",
  }),
  withDatabaseAuthenticatedSession: (claims, _input, callback) => callback({}, {
    authAssurance: claims.databaseMfaFresh ? "mfa-verified" : "password-verified",
  }),
});
mockModule("rls-waves/session-b/b01/authenticatedSecurityRepository.js", {
  isRecentMfaDenial: (error) => error instanceof RecentMfaDenial,
  loadAuthenticatedActor: async () => ({}),
  RecentMfaDenial,
  requireRecentMfaSession: async () => ({ verifiedAt: new Date() }),
});

const { requireRecentAdminMfa, requireRecentAdminMfaForSetup, requireRecentSensitiveAuth } = require("../dist/middleware/auth");

const runMiddleware = (user, middleware = requireRecentSensitiveAuth) =>
  new Promise((resolve) => {
    const req = { user, requestId: "request-1", databaseSessionCapability: "test-capability", get: () => null };
    const res = {
      statusCode: 200,
      body: null,
      status(code) {
        this.statusCode = code;
        return this;
      },
      json(payload) {
        this.body = payload;
        resolve({ next: false, statusCode: this.statusCode, payload });
        return this;
      },
    };

    middleware(req, res, () => resolve({ next: true, statusCode: 200, payload: null }));
  });

const run = async () => {
  for (const middleware of [requireRecentAdminMfa, requireRecentSensitiveAuth]) {
    for (const role of [UserRole.MANUFACTURER, UserRole.MANUFACTURER_USER]) {
      const retired = await runMiddleware({
        userId: "legacy", role, sessionStage: "ACTIVE", authenticatedAt: new Date().toISOString(),
      }, middleware);
      assert.strictEqual(retired.statusCode, 403);
    }
    for (const role of [UserRole.LICENSEE_ADMIN, UserRole.MANUFACTURER_ADMIN]) {
      const stale = await runMiddleware({
        userId: `${role}-user`, role, sessionStage: "ACTIVE",
        authenticatedAt: new Date(Date.now() - 45 * 60_000).toISOString(),
      }, middleware);
      assert.strictEqual(stale.statusCode, 428, `${role} stale password session must be denied`);
      assert.strictEqual(stale.payload.data.stepUpMethod, "PASSWORD_REAUTH");

      const fresh = await runMiddleware({
        userId: `${role}-user`, role, sessionStage: "ACTIVE",
        authenticatedAt: new Date(Date.now() - 5 * 60_000).toISOString(),
      }, middleware);
      assert.strictEqual(fresh.next, true, `${role} fresh password session must satisfy the assurance gate`);
    }
  }

  for (const role of [UserRole.SUPER_ADMIN, UserRole.PLATFORM_SUPER_ADMIN, UserRole.ORG_ADMIN]) {
    const passwordOnly = await runMiddleware({
      userId: `${role}-user`, role, sessionStage: "ACTIVE",
      authenticatedAt: new Date().toISOString(), databaseMfaFresh: false,
    });
    assert.strictEqual(passwordOnly.statusCode, 428, `${role} password-only session must be denied`);
    assert.strictEqual(passwordOnly.payload.data.stepUpMethod, "ADMIN_MFA");

    const recentMfa = await runMiddleware({
      userId: `${role}-user`, role, sessionStage: "ACTIVE",
      authenticatedAt: new Date().toISOString(), databaseMfaFresh: true,
    });
    assert.strictEqual(recentMfa.next, true, `${role} recent MFA must satisfy the assurance gate`);
  }

  const bootstrapSetupAllowed = await runMiddleware({
    userId: "admin-1",
    role: UserRole.SUPER_ADMIN,
    sessionStage: "MFA_BOOTSTRAP",
  }, requireRecentAdminMfaForSetup);
  assert.strictEqual(bootstrapSetupAllowed.next, true, "MFA bootstrap must remain able to perform true first enrollment");

  const staleActiveReplacementBlocked = await runMiddleware({
    userId: "admin-1",
    role: UserRole.SUPER_ADMIN,
    sessionStage: "ACTIVE",
    mfaVerifiedAt: new Date().toISOString(),
    databaseMfaFresh: false,
  }, requireRecentAdminMfaForSetup);
  assert.strictEqual(staleActiveReplacementBlocked.next, false);
  assert.strictEqual(staleActiveReplacementBlocked.statusCode, 428);

  const recentActiveReplacementAllowed = await runMiddleware({
    userId: "admin-1",
    role: UserRole.SUPER_ADMIN,
    sessionStage: "ACTIVE",
    mfaVerifiedAt: new Date(Date.now() - 45 * 60_000).toISOString(),
    databaseMfaFresh: true,
  }, requireRecentAdminMfaForSetup);
  assert.strictEqual(recentActiveReplacementAllowed.next, true, "recent admin MFA must allow active-session replacement");

  console.log("sensitive auth middleware tests passed");
};

run().catch((error) => {
  console.error(error);
  process.exit(1);
});
