const assert = require("assert");
const fs = require("fs");
const path = require("path");
const { UserRole } = require("@prisma/client");

process.env.NODE_ENV = "test";

const { withCanonicalDbContext } = require("../dist/lib/canonicalDbContext");
const { auditLogQuerySchema } = require("../dist/controllers/auditController");
const {
  AuditLogQueryAccessError,
  buildAuditLogBoundary,
  queryAuditLogs,
} = require("../dist/services/auditLogQueryService");

const ids = {
  tenant: "11111111-1111-4111-8111-111111111111",
  foreignTenant: "22222222-2222-4222-8222-222222222222",
  org: "33333333-3333-4333-8333-333333333333",
  foreignOrg: "44444444-4444-4444-8444-444444444444",
  tenantAdmin: "55555555-5555-4555-8555-555555555555",
  manufacturer: "66666666-6666-4666-8666-666666666666",
  platform: "77777777-7777-4777-8777-777777777777",
};

const actor = (overrides = {}) => ({
  userId: ids.tenantAdmin,
  email: "admin@example.test",
  role: UserRole.LICENSEE_ADMIN,
  licenseeId: ids.tenant,
  orgId: ids.org,
  linkedLicenseeIds: [],
  sessionStage: "ACTIVE",
  authAssurance: "ADMIN_MFA",
  mfaVerifiedAt: new Date().toISOString(),
  ...overrides,
});

const filters = (overrides = {}) => ({ limit: 50, offset: 0, ...overrides });

const fakeRunner = () => {
  const events = [];
  const calls = { find: [], count: [], users: [], create: [], details: [], contextValues: [] };
  let contextInstalled = false;
  const requireContext = () => assert(contextInstalled, "protected query attempted before canonical context installation");
  const tx = {
    $executeRaw: async (strings, ...values) => {
      const sql = strings.join("?");
      if (sql === "SET LOCAL enable_sort = off") {
        requireContext();
        events.push("ordered-page");
      }
      if (/set_config\('app\.purpose'/.test(sql)) {
        events.push("context");
        calls.contextValues.push(values);
        contextInstalled = true;
      }
      return 1;
    },
    $queryRaw: async (query, ...values) => {
      requireContext();
      const sql = Array.isArray(query) ? query.join("?") : query.sql;
      const queryValues = Array.isArray(query) ? values : query.values;
      if (/transaction_timestamp/.test(sql)) {
        events.push("audit-clock");
        return [{ createdAt: new Date("2026-07-16T10:00:01.000Z") }];
      }
      if (/app_rls\.enqueue_audit_log_outbox/.test(sql)) {
        events.push("audit-outbox");
        calls.create.push({ values: queryValues });
        return [{ id: "audit-outbox-a" }];
      }
      events.push("platform-details");
      calls.details.push({ strings: query, values: queryValues });
      return [{ id: "audit-a", ipAddress: "192.0.2.1", userAgent: "Test Browser", userId: ids.tenantAdmin, userName: "Tenant Admin" }];
    },
    auditLog: {
      findMany: async (args) => {
        requireContext();
        events.push("audit-list");
        calls.find.push(args);
        return [{
          id: "audit-a",
          userId: ids.tenantAdmin,
          orgId: ids.org,
          licenseeId: ids.tenant,
          action: "BATCH_VIEW",
          entityType: "Batch",
          entityId: "batch-a",
          details: {
            safe: "retained",
            accessToken: "token-secret",
            before: [{ sessionCookie: "cookie-secret", nested: { signingKey: "signing-secret" } }],
          },
          ipAddress: "192.0.2.1",
          userAgent: "Test Browser",
          createdAt: new Date("2026-07-16T10:00:00.000Z"),
        }];
      },
      count: async (args) => {
        requireContext();
        events.push("audit-count");
        calls.count.push(args);
        return 1;
      },
    },
    user: {
      findMany: async (args) => {
        requireContext();
        events.push("user-enrichment");
        calls.users.push(args);
        return [{ id: ids.tenantAdmin, name: "Tenant Admin" }];
      },
    },
  };
  return {
    calls,
    events,
    tx,
    runner: {
      $transaction: async (callback, options) => {
        calls.transactionOptions = options;
        events.push("transaction-begin");
        const result = await callback(tx);
        events.push("transaction-end");
        contextInstalled = false;
        return result;
      },
    },
  };
};

const read = async (user, input, requestId = "00000000-0000-4000-8000-0000000000a1") => {
  const fake = fakeRunner();
  const boundary = buildAuditLogBoundary(user, input, requestId);
  let serialized = false;
  const result = await withCanonicalDbContext(
    fake.runner,
    boundary.context,
    async (tx) => {
      const value = await queryAuditLogs(tx, input, boundary);
      assert.strictEqual(serialized, false);
      return value;
    },
    { isolationLevel: "RepeatableRead" }
  );
  serialized = true;
  return { fake, result, boundary };
};

const denied = (user, input, message, requestId = "request-denied") => {
  assert.throws(
    () => buildAuditLogBoundary(user, input, requestId),
    (error) => error instanceof AuditLogQueryAccessError && error.message.includes(message)
  );
};

(async () => {
  const recent = await read(actor(), filters({ view: "recent", limit: 5, purpose: "dashboard-activity-review" }));
  assert.deepEqual(recent.fake.events.slice(1, 4), ["context", "ordered-page", "audit-list"]);
  assert.equal(recent.fake.calls.count.length, 0);
  assert.deepEqual(recent.fake.calls.find[0].orderBy, [{ createdAt: "desc" }, { id: "desc" }]);
  const filtered = await read(actor(), filters({ view: "recent", limit: 5, userId: ids.tenantAdmin }));
  assert(!filtered.fake.events.includes("ordered-page"));
  const tenant = await read(actor(), filters({ action: "BATCH_VIEW", entityType: "Batch", entityId: "batch-a", userId: ids.tenantAdmin }));
  assert.deepStrictEqual(tenant.fake.events, [
    "transaction-begin",
    "context",
    "audit-list",
    "audit-count",
    "user-enrichment",
    "audit-clock",
    "audit-outbox",
    "transaction-end",
  ]);
  assert.strictEqual(tenant.fake.calls.find[0].where, tenant.fake.calls.count[0].where, "count and list must share one scope object");
  assert.strictEqual(tenant.fake.calls.transactionOptions.isolationLevel, "RepeatableRead", "count and list must share one repeatable-read snapshot");
  assert.deepStrictEqual(tenant.fake.calls.find[0].orderBy, [{ createdAt: "desc" }, { id: "desc" }]);
  assert.strictEqual(tenant.fake.calls.contextValues[0][3], ids.tenant);
  assert.strictEqual(tenant.fake.calls.contextValues[0][5], "mfa-verified");
  assert.strictEqual(tenant.result.total, 1);
  assert.strictEqual(tenant.result.logs[0].ipAddress, null);
  assert.strictEqual(tenant.result.logs[0].userAgent, null);
  assert.deepStrictEqual(tenant.result.logs[0].user, { id: ids.tenantAdmin, name: "Tenant Admin", email: "" });
  assert(!("ipHash" in tenant.fake.calls.find[0].select));
  assert.deepStrictEqual(tenant.fake.calls.users[0].select, { id: true, name: true });
  assert.doesNotMatch(JSON.stringify(tenant.result), /token-secret|cookie-secret|signing-secret/);
  assert.match(JSON.stringify(tenant.result), /retained/);
  assert.strictEqual(tenant.fake.calls.create[0].values[3], "00000000-0000-4000-8000-0000000000a1");
  assert.deepStrictEqual(JSON.parse(tenant.fake.calls.create[0].values[0]).details.filters.entityId, "batch-a");
  assert.strictEqual(JSON.parse(tenant.fake.calls.create[0].values[0]).details.filters.entityIds, null);

  const parsedBulk = auditLogQuerySchema.parse({ entityType: "Batch", entityIds: `${ids.tenantAdmin},${ids.manufacturer},${ids.tenantAdmin}` });
  const bulk = await read(actor(), filters(parsedBulk));
  assert(bulk.fake.calls.find[0].where.AND.some((clause) => clause.licenseeId === ids.tenant));
  assert(bulk.fake.calls.find[0].where.AND.some((clause) => clause.entityType === "Batch"));
  assert(bulk.fake.calls.find[0].where.AND.some((clause) => JSON.stringify(clause.entityId) === JSON.stringify({ in: parsedBulk.entityIds })));
  assert.deepStrictEqual(JSON.parse(bulk.fake.calls.create[0].values[0]).details.filters.entityIds, parsedBulk.entityIds);
  assert.strictEqual(JSON.parse(bulk.fake.calls.create[0].values[0]).details.filters.entityId, null);
  assert.strictEqual(parsedBulk.entityIds.length, 2, "duplicate IDs must not enlarge the queried or recorded set");
  const crossTenantId = auditLogQuerySchema.parse({ entityType: "Batch", entityIds: ids.foreignTenant });
  const crossTenant = await read(actor(), filters(crossTenantId));
  assert(crossTenant.fake.calls.find[0].where.AND.some((clause) => clause.licenseeId === ids.tenant));
  assert.deepStrictEqual(JSON.parse(crossTenant.fake.calls.create[0].values[0]).details.filters.entityIds, [ids.foreignTenant]);

  const manufacturer = await read(
    actor({ userId: ids.manufacturer, role: UserRole.MANUFACTURER_ADMIN, linkedLicenseeIds: [ids.tenant] }),
    filters({ licenseeId: ids.tenant, manufacturerId: ids.manufacturer, entityIds: [ids.tenantAdmin] })
  );
  assert(manufacturer.fake.calls.find[0].where.AND.some((clause) => clause.userId === ids.manufacturer));
  assert(manufacturer.fake.calls.find[0].where.AND.some((clause) => JSON.stringify(clause.entityId) === JSON.stringify({ in: [ids.tenantAdmin] })));
  assert.strictEqual(manufacturer.fake.calls.contextValues[0][4], ids.manufacturer);

  const platform = await read(
    actor({ userId: ids.platform, role: UserRole.PLATFORM_SUPER_ADMIN, licenseeId: null, orgId: null }),
    filters({
      licenseeId: ids.tenant,
      purpose: "review incident IR-42",
      from: "2026-07-01T00:00:00.000Z",
      to: "2026-07-16T00:00:00.000Z",
      action: "BATCH_VIEW",
      entityType: "Batch",
      entityId: "batch-a",
      userId: ids.tenantAdmin,
    })
  );
  assert.strictEqual(platform.fake.calls.contextValues[0][7], "platform-audit-log-read");
  assert.strictEqual(platform.result.logs[0].ipAddress, "192.0.2.1");
  assert.strictEqual(JSON.parse(platform.fake.calls.create[0].values[0]).details.purpose, "review incident IR-42");
  assert.strictEqual(platform.fake.calls.details.length, 1);
  assert.strictEqual(platform.fake.calls.users.length, 0, "platform name/network projection must stay behind the exact function");
  assert.strictEqual(platform.fake.calls.find[0].select.ipAddress, undefined);
  assert.strictEqual(platform.fake.calls.find[0].select.userAgent, undefined);
  assert(platform.fake.calls.find[0].where.AND.some((clause) => clause.createdAt));

  denied(actor(), filters({ licenseeId: ids.foreignTenant }), "licensee");
  denied(actor(), filters({ organizationId: ids.foreignOrg }), "organization");
  denied(actor({ userId: ids.manufacturer, role: UserRole.MANUFACTURER_ADMIN }), filters({ manufacturerId: ids.platform }), "manufacturer");
  denied(actor({ licenseeId: null }), filters(), "tenant scope");
  denied(actor({ licenseeId: " " }), filters(), "tenant scope");
  denied(actor({ role: "AUTHENTICATED_USER" }), filters(), "permissions");
  denied(actor({ userId: ids.platform, role: UserRole.PLATFORM_SUPER_ADMIN, licenseeId: null, authAssurance: "PASSWORD" }), filters({ licenseeId: ids.tenant, purpose: "review" }), "MFA");
  denied(actor({ userId: ids.platform, role: UserRole.PLATFORM_SUPER_ADMIN, licenseeId: null, authAssurance: "unsupported" }), filters({ licenseeId: ids.tenant, purpose: "review" }), "MFA");
  denied(actor({ userId: ids.platform, role: UserRole.PLATFORM_SUPER_ADMIN, licenseeId: null }), filters({ licenseeId: ids.tenant }), "purpose");
  denied(actor({ userId: ids.platform, role: UserRole.PLATFORM_SUPER_ADMIN, licenseeId: null }), filters({ purpose: "review" }), "bounded licensee");
  denied(actor({ userId: "" }), filters(), "actor context");
  denied(actor(), filters(), "actor context", "");
  denied(actor(), filters({ from: "2026-07-01T00:00:00.000Z" }), "both from and to");
  denied(actor(), filters({ from: "2026-01-01T00:00:00.000Z", to: "2026-07-16T00:00:00.000Z" }), "90 days");
  denied(actor(), filters({ cursor: "invalid", offset: 1 }), "cannot be combined");

  const mismatch = fakeRunner();
  const mismatchFilters = filters({ licenseeId: ids.foreignTenant });
  const boundary = buildAuditLogBoundary(actor(), filters(), "request-mismatch");
  await assert.rejects(
    withCanonicalDbContext(mismatch.runner, boundary.context, (tx) => queryAuditLogs(tx, mismatchFilters, boundary)),
    /scope does not match/
  );
  assert.deepStrictEqual(mismatch.events, ["transaction-begin", "context"]);

  const beforeContext = fakeRunner();
  await assert.rejects(queryAuditLogs(beforeContext.tx, filters(), boundary), /before canonical context installation/);

  assert.strictEqual(auditLogQuerySchema.safeParse({ organizationId: ids.foreignOrg, unknownScope: ids.tenant }).success, false);
  assert.strictEqual(auditLogQuerySchema.safeParse({ licenseeId: "not-a-uuid" }).success, false);
  assert.strictEqual(auditLogQuerySchema.safeParse({ entityIds: "not-a-uuid" }).success, false);
  assert.strictEqual(auditLogQuerySchema.safeParse({ entityIds: "" }).success, false);
  assert.strictEqual(auditLogQuerySchema.safeParse({ entityType: "QRCode", entityIds: ids.tenantAdmin }).success, false);
  assert.strictEqual(auditLogQuerySchema.safeParse({ entityId: ids.tenantAdmin, entityIds: ids.manufacturer }).success, false);
  assert.strictEqual(auditLogQuerySchema.safeParse({ entityType: "Batch", entityIds: Array(100).fill(ids.tenantAdmin).join(",") }).success, true);
  assert.strictEqual(auditLogQuerySchema.safeParse({ entityIds: Array(101).fill(ids.tenantAdmin).join(",") }).success, false);

  const root = path.resolve(__dirname, "..");
  const serviceSource = fs.readFileSync(path.join(root, "src/services/auditLogQueryService.ts"), "utf8");
  const controllerSource = fs.readFileSync(path.join(root, "src/controllers/auditController.ts"), "utf8");
  const routeSource = fs.readFileSync(path.join(root, "src/routes/auditRoutes.ts"), "utf8");
  assert(!serviceSource.includes('from "../config/database"'), "query service must not import the global Prisma client");
  const controllerBody = controllerSource.match(/export const getLogs[\s\S]*?export const exportLogsCsv/)?.[0] || "";
  assert(!/prisma\.(?:auditLog|user)\./.test(controllerBody), "controller must not execute protected global-client queries");
  assert.match(controllerBody, /withDatabaseAuthenticatedSelection\(/);
  assert.match(controllerBody, /capability:\s*String\(req\.databaseSessionCapability/);
  assert.match(controllerBody, /TransactionIsolationLevel\.RepeatableRead/);
  assert.match(routeSource, /"\/logs",[\s\S]{0,250}requireAuditViewer,[\s\S]{0,100}requireRecentAdminMfa,/);

  console.log("audit log query context tests passed");
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
