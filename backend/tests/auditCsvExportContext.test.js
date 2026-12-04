const assert = require("assert");
const { UserRole } = require("@prisma/client");

process.env.NODE_ENV = "test";

const { readAuditCsvExport, AuditCsvExportAccessError } = require("../dist/services/auditCsvExportService");
const { buildAuditLogsCsv } = require("../dist/services/auditExportRedactionService");
const { validateCanonicalDbContext } = require("../dist/lib/canonicalDbContext");

const tenantActor = (overrides = {}) => ({
  userId: "user-a",
  sessionId: "session-a",
  email: "admin-a@example.test",
  role: UserRole.LICENSEE_ADMIN,
  licenseeId: "licensee-a",
  orgId: "org-a",
  linkedLicenseeIds: [],
  sessionStage: "ACTIVE",
  authAssurance: "PASSWORD",
  ...overrides,
});

const platformActor = (overrides = {}) =>
  tenantActor({
    userId: "platform-admin",
    role: UserRole.PLATFORM_SUPER_ADMIN,
    licenseeId: null,
    orgId: null,
    authAssurance: "ADMIN_MFA",
    mfaVerifiedAt: new Date().toISOString(),
    ...overrides,
  });

const fakeRunner = (actor = tenantActor()) => {
  const authAssurance = actor.authAssurance === "ADMIN_MFA" ? "mfa-verified" : "password-verified";
  const events = [];
  const calls = { auditFind: [], auditCreate: [], contextValues: [] };
  const tx = {
    $executeRaw: async (strings, ...values) => {
      const sql = strings.join("?");
      if (/set_config\('app\.purpose'/.test(sql)) {
        events.push("context");
        calls.contextValues.push(values);
      } else {
        throw new Error("Unexpected write during CSV export");
      }
      return 1;
    },
    $queryRaw: async (query, ...params) => {
      const sql = query.sql || query.join("?");
      const values = Array.isArray(query) ? params : query.values;
      if (sql.includes("app_auth.require_authenticated_session")) {
        events.push("verify-capability");
        return [{ userId: actor.userId, sessionId: actor.sessionId }];
      }
      if (sql.includes("app_rls.revalidate_authenticated_actor")) {
        events.push("revalidate-actor");
        return [{ userId: actor.userId, role: actor.role, organizationId: actor.orgId,
          licenseeId: actor.licenseeId, manufacturerId: null, authAssurance }];
      }
      if (sql.includes("app_rls.c02_read_audit_csv")) {
        events.push("audit-read");
        calls.auditFind.push({ sql, values });
        return [{ createdAt: new Date("2026-07-16T10:00:00.000Z"), action: "BATCH_VIEW",
          entityType: "Batch", entityId: "batch-a", userId: "user-a", licenseeId: "licensee-a", userName: "Tenant Admin" }];
      }
      if (sql.includes("app_rls.enqueue_audit_log_outbox")) {
        events.push("audit-outbox");
        calls.auditCreate.push({ values });
        return [{ id: "audit-outbox-a" }];
      }
      if (sql.includes("transaction_timestamp")) {
        events.push("audit-clock");
        return [{ createdAt: new Date("2026-07-16T10:00:01.000Z") }];
      }
      throw new Error("Unexpected protected query");
    },
  };
  return {
    calls,
    events,
    runner: {
      $transaction: async (callback) => {
        events.push("transaction-begin");
        const result = await callback(tx);
        events.push("transaction-end");
        return result;
      },
    },
  };
};

const capability = "a".repeat(43);
const tenantRequestId = "00000000-0000-4000-8000-000000000001";
const platformRequestId = "00000000-0000-4000-8000-000000000002";

const expectDenied = async (user, filters, message) => {
  const fake = fakeRunner();
  await assert.rejects(
    readAuditCsvExport(
      { user, capability, filters: { limit: 50, ...filters }, requestId: "request-denied" },
      { transactionRunner: fake.runner }
    ),
    (error) => error instanceof AuditCsvExportAccessError && error.message.includes(message)
  );
  assert.deepStrictEqual(fake.events, [], "denied requests must fail before a transaction or protected query");
};

(async () => {
  const tenant = fakeRunner();
  const tenantResult = await readAuditCsvExport(
    { user: tenantActor(), capability, filters: { limit: 50 }, requestId: tenantRequestId },
    { transactionRunner: tenant.runner }
  );
  assert.deepStrictEqual(tenant.events, [
    "transaction-begin", "verify-capability", "revalidate-actor", "context", "audit-read",
    "audit-clock", "audit-outbox", "transaction-end",
  ]);
  assert.deepStrictEqual(tenant.calls.auditFind[0].values, [null, null, null, 50]);
  assert(tenant.calls.contextValues[0].includes("licensee-a"));
  assert(tenant.calls.contextValues[0].includes("tenant-audit-csv-export"));
  assert(tenant.calls.auditCreate[0].values.includes("user-a"));
  assert.strictEqual(tenantResult.userMap.get("user-a").email, "", "User email is not selected for audit CSV export");

  const admin = platformActor();
  const platform = fakeRunner(admin);
  await readAuditCsvExport({
    user: admin, capability, requestId: platformRequestId,
    filters: { limit: 25, licenseeId: "licensee-b", purpose: "incident IR-204 export",
      entityType: "Batch", action: "BATCH_VIEW" },
  }, { transactionRunner: platform.runner });
  assert.deepStrictEqual(platform.calls.auditFind[0].values, ["Batch", null, "BATCH_VIEW", 25]);
  assert(platform.calls.contextValues[0].includes("licensee-b"));
  assert(platform.calls.contextValues[0].includes("mfa-verified"));
  assert(platform.calls.contextValues[0].includes("platform-audit-csv-export"));
  const audit = JSON.parse(platform.calls.auditCreate[0].values[0]);
  assert.strictEqual(audit.details.purpose, "incident IR-204 export");
  assert.strictEqual(audit.details.purposeCode, "platform-audit-csv-export");

  await expectDenied(tenantActor(), { licenseeId: "licensee-b" }, "Access denied");
  await expectDenied(tenantActor({ licenseeId: null }), {}, "tenant scope");
  await expectDenied(tenantActor({ licenseeId: " " }), {}, "tenant scope");
  await expectDenied(tenantActor({ role: "AUTHENTICATED_USER" }), {}, "Insufficient permissions");
  await expectDenied(platformActor({ authAssurance: "PASSWORD" }), { licenseeId: "licensee-a", purpose: "review" }, "MFA");
  await expectDenied(platformActor({ mfaVerifiedAt: "2020-01-01T00:00:00.000Z" }), { licenseeId: "licensee-a", purpose: "review" }, "MFA");
  await expectDenied(platformActor(), { licenseeId: "licensee-a" }, "purpose");
  await expectDenied(platformActor(), { purpose: "review" }, "bounded licensee scope");
  await expectDenied(tenantActor({ userId: "" }), {}, "actor context");

  assert.throws(
    () =>
      validateCanonicalDbContext({
        userId: "user-a",
        role: "LICENSEE_ADMIN",
        licenseeId: "",
        authAssurance: "password-verified",
        requestId: "request-a",
        purpose: "audit export",
      }),
    /app\.licensee_id/,
    "blank optional scope must be rejected rather than becoming wildcard scope"
  );
  assert.throws(
    () =>
      validateCanonicalDbContext({
        userId: "user-a",
        role: "LICENSEE_ADMIN",
        authAssurance: "unknown",
        requestId: "request-a",
        purpose: "audit export",
      }),
    /unsupported app\.auth_assurance/
  );

  const csv = buildAuditLogsCsv(
    [
      {
        createdAt: "2026-07-16T10:00:00.000Z",
        action: "EXPORT",
        entityType: "AuditLog",
        details: { passwordHash: "hash-value", nested: { refreshToken: "token-value", safe: "retained" } },
      },
    ],
    new Map(),
    true
  );
  assert.doesNotMatch(csv, /hash-value|token-value/);
  assert.match(csv, /\[REDACTED\]/);
  assert.match(csv, /retained/);

  console.log("audit CSV export context tests passed");
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
