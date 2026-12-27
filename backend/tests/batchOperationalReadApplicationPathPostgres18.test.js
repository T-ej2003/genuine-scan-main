const assert = require("node:assert/strict");
const { createHash, randomUUID } = require("node:crypto");
const { Prisma, PrismaClient } = require("@prisma/client");

const enabled = process.env.MSCQR_BATCH_OPERATIONAL_POSTGRES18_TEST === "true";
const confirmed = process.env.MSCQR_BATCH_OPERATIONAL_POSTGRES18_CONFIRM ===
  "MSCQR_RUN_LOCAL_BATCH_OPERATIONAL_POSTGRES18_TEST";

const ids = {
  orgA: "10000000-0000-4000-8000-000000000101",
  orgB: "10000000-0000-4000-8000-000000000102",
  licenseeA: "10000000-0000-4000-8000-000000000201",
  licenseeB: "10000000-0000-4000-8000-000000000202",
  tenantA: "10000000-0000-4000-8000-000000000301",
  manufacturerA: "10000000-0000-4000-8000-000000000302",
  manufacturerB: "10000000-0000-4000-8000-000000000303",
  platformA: "00000000-0000-4000-8000-000000000307",
  source: "10000000-0000-4000-8000-000000000401",
  childA: "10000000-0000-4000-8000-000000000402",
  childB: "10000000-0000-4000-8000-000000000403",
  foreign: "10000000-0000-4000-8000-000000000404",
};

const workflowIds = [
  "workflow-internal-backend-src-services-batch-allocation-service-ts-build-count-maps",
  "workflow-internal-backend-src-services-batch-allocation-service-ts-get-batch-allocation-map",
  "workflow-internal-backend-src-services-batch-allocation-service-ts-read-batches",
  "workflow-internal-backend-src-services-batch-allocation-service-ts-read-rollups",
  "workflow-internal-backend-src-services-batch-allocation-service-ts-read-total",
  "workflow-internal-backend-src-services-batch-allocation-service-ts-read-unassigned-ranges",
  "workflow-internal-backend-src-services-print-reservation-service-ts-list-reservable-qr-code-summaries",
];

const safeUrl = (raw, expectedUser) => {
  const parsed = new URL(String(raw || ""));
  const database = decodeURIComponent(parsed.pathname.slice(1));
  assert(["postgres:", "postgresql:"].includes(parsed.protocol));
  assert(["127.0.0.1", "localhost", "::1"].includes(parsed.hostname));
  if (expectedUser === "mscqr_rls_cert_admin" && decodeURIComponent(parsed.username) === "postgres") {
    const maintenance = new URL(String(process.env.MSCQR_FULL_RLS_CERTIFICATION_ADMIN_URL || ""));
    assert.equal(parsed.host, maintenance.host);
    assert.equal(parsed.username, maintenance.username);
    assert.match(decodeURIComponent(maintenance.pathname.slice(1)), /full_rls|disposable/i);
  } else assert.equal(decodeURIComponent(parsed.username), expectedUser);
  assert.match(database, /^mscqr_full_rls_cert_[a-z0-9_]+_final$/);
  assert(!/(staging|prod|production|amazonaws|rds)/i.test(raw));
};

const tenantClaims = (overrides = {}) => ({
  userId: ids.tenantA,
  email: "batch-tenant-a@example.invalid",
  role: "LICENSEE_ADMIN",
  orgId: ids.orgA,
  licenseeId: ids.licenseeA,
  linkedLicenseeIds: [],
  sessionId: "batch-operational-tenant",
  sessionStage: "ACTIVE",
  authAssurance: "PASSWORD",
  authenticatedAt: new Date(),
  mfaVerifiedAt: null,
  ...overrides,
});
const manufacturerClaims = (overrides = {}) => ({
  userId: ids.manufacturerA,
  email: "batch-manufacturer-a@example.invalid",
  role: "MANUFACTURER_ADMIN",
  orgId: null,
  licenseeId: null,
  linkedLicenseeIds: [ids.licenseeA, ids.licenseeB],
  sessionId: "batch-operational-manufacturer",
  sessionStage: "ACTIVE",
  authAssurance: "PASSWORD",
  authenticatedAt: new Date(),
  mfaVerifiedAt: null,
  ...overrides,
});
const platformClaims = (overrides = {}) => ({
  userId: ids.platformA,
  email: "platform-a@example.invalid",
  role: "PLATFORM_SUPER_ADMIN",
  orgId: null,
  licenseeId: null,
  linkedLicenseeIds: [],
  sessionId: "batch-operational-platform",
  sessionStage: "ACTIVE",
  authAssurance: "ADMIN_MFA",
  authenticatedAt: new Date(),
  mfaVerifiedAt: new Date(),
  ...overrides,
});
const capability = (value) => createHash("sha256").update(`batch-operational:${value}`).digest("base64url").slice(0, 43);
const capabilities = {
  tenant: capability("tenant"),
  manufacturer: capability("manufacturer"),
  platform: capability("platform"),
};
const capabilityFor = (user) => user.role === "PLATFORM_SUPER_ADMIN"
  ? capabilities.platform
  : user.role?.includes("MANUFACTURER") ? capabilities.manufacturer : capabilities.tenant;

const invoke = async (controller, { user, requestId, query = {}, params = {}, originalUrl, databaseSessionCapability }) => {
  const response = { status: 200, body: null };
  const req = { user, requestId, query, params, originalUrl, databaseSessionCapability: databaseSessionCapability || capabilityFor(user) };
  const res = {
    status(code) { response.status = code; return this; },
    json(payload) { response.body = payload; return this; },
  };
  await controller(req, res);
  return response;
};

const expectSuccess = (response, label) => {
  assert.equal(response.status, 200, `${label} status`);
  assert.equal(response.body?.success, true, `${label} success`);
  return response.body;
};

const main = async () => {
  if (!enabled) {
    console.log("batch operational reads PostgreSQL 18 application-path proof skipped");
    return;
  }
  assert(confirmed, "Set MSCQR_BATCH_OPERATIONAL_POSTGRES18_CONFIRM=MSCQR_RUN_LOCAL_BATCH_OPERATIONAL_POSTGRES18_TEST");
  safeUrl(process.env.DATABASE_URL, "mscqr_rls_cert_app");
  safeUrl(process.env.MSCQR_BATCH_OPERATIONAL_BOOTSTRAP_URL, "mscqr_rls_cert_admin");

  process.env.NODE_ENV = "test";
  delete process.env.REDIS_URL;
  delete process.env.REDIS_HOST;
  const databaseModule = require("../dist/config/database");
  const prisma = databaseModule.default || databaseModule;
  const bootstrap = new PrismaClient({ datasourceUrl: process.env.MSCQR_BATCH_OPERATIONAL_BOOTSTRAP_URL });
  const { getBatches, getBatchAllocationMap } = require("../dist/controllers/qrController");
  const successfulRequestIds = [];
  const success = (requestId) => { successfulRequestIds.push(requestId); return requestId; };

  try {
    const [{ major }] = await prisma.$queryRawUnsafe("SELECT current_setting('server_version_num')::int / 10000 AS major");
    assert.equal(major, 18);
    const batchFunctions = await bootstrap.$queryRawUnsafe(`
      SELECT proname, proconfig FROM pg_catalog.pg_proc WHERE oid IN (
        'app_rls.batch_operational_rows(text,text,text,text,text,integer,integer)'::regprocedure,
        'app_rls.batch_reservable_qr_summaries(text,text,text,text,text,text[])'::regprocedure
      )
    `);
    assert.equal(batchFunctions.length, 2);
    for (const { proname, proconfig } of batchFunctions) {
      assert(proconfig?.includes("jit=off"), `${proname} must avoid per-request RLS JIT compilation`);
    }

    const createdAt = ["2026-07-01T10:00:00.000Z", "2026-07-01T11:00:00.000Z", "2026-07-01T12:00:00.000Z"]
      .map((value) => new Date(value));
    await bootstrap.$transaction(async (tx) => {
      await tx.organization.createMany({ data: [
        { id: ids.orgA, name: "Batch Operational Org A" },
        { id: ids.orgB, name: "Batch Operational Org B" },
      ] });
      await tx.licensee.createMany({ data: [
        { id: ids.licenseeA, orgId: ids.orgA, name: "Batch Operational Licensee A", prefix: "BORLA" },
        { id: ids.licenseeB, orgId: ids.orgB, name: "Batch Operational Licensee B", prefix: "BORLB" },
      ] });
      await tx.user.createMany({ data: [
        { id: ids.tenantA, email: "batch-tenant-a@example.invalid", name: "Batch Tenant A", role: "LICENSEE_ADMIN", orgId: ids.orgA, licenseeId: ids.licenseeA },
        { id: ids.manufacturerA, email: "batch-manufacturer-a@example.invalid", name: "Batch Manufacturer A", role: "MANUFACTURER_ADMIN", orgId: ids.orgA, licenseeId: ids.licenseeA },
        { id: ids.manufacturerB, email: "batch-manufacturer-b@example.invalid", name: "Batch Manufacturer B", role: "MANUFACTURER_ADMIN" },
      ] });
      await tx.manufacturerLicenseeLink.createMany({ data: [
        { manufacturerId: ids.manufacturerA, licenseeId: ids.licenseeA, isPrimary: true },
        { manufacturerId: ids.manufacturerA, licenseeId: ids.licenseeB, isPrimary: false },
      ] });
      await tx.batch.create({ data: {
        id: ids.source, name: "Source A", licenseeId: ids.licenseeA, startCode: "SRC-001", endCode: "SRC-003",
        totalCodes: 3, createdAt: createdAt[0], updatedAt: createdAt[0],
      } });
      await tx.batch.createMany({ data: [
        {
          id: ids.childA, name: "Child A", licenseeId: ids.licenseeA, manufacturerId: ids.manufacturerA,
          parentBatchId: ids.source, rootBatchId: ids.source, startCode: "CHA-001", endCode: "CHA-002",
          totalCodes: 2, lifecycleState: "CODES_GENERATED", createdAt: createdAt[1], updatedAt: createdAt[1],
        },
        {
          id: ids.childB, name: "Child B", licenseeId: ids.licenseeA, manufacturerId: ids.manufacturerB,
          parentBatchId: ids.source, rootBatchId: ids.source, startCode: "CHB-001", endCode: "CHB-002",
          totalCodes: 2, lifecycleState: "PRINT_CONFIRMED", createdAt: createdAt[2], updatedAt: createdAt[2],
        },
        {
          id: ids.foreign, name: "Foreign B", licenseeId: ids.licenseeB, manufacturerId: ids.manufacturerA,
          startCode: "FRN-001", endCode: "FRN-001", totalCodes: 1,
          createdAt: new Date("2026-07-01T13:00:00.000Z"), updatedAt: new Date("2026-07-01T13:00:00.000Z"),
        },
      ] });
      await tx.qRCode.createMany({ data: [
        { id: "10000000-0000-4000-8000-000000000501", code: "BOR-SRC-001", displayCode: "SRC-001", licenseeId: ids.licenseeA, batchId: ids.source, status: "DORMANT" },
        { id: "10000000-0000-4000-8000-000000000502", code: "BOR-SRC-002", displayCode: "SRC-002", licenseeId: ids.licenseeA, batchId: ids.source, status: "ACTIVE" },
        { id: "10000000-0000-4000-8000-000000000503", code: "BOR-CHA-001", displayCode: "CHA-001", licenseeId: ids.licenseeA, batchId: ids.childA, status: "ALLOCATED" },
        { id: "10000000-0000-4000-8000-000000000504", code: "BOR-CHA-002", displayCode: "CHA-002", licenseeId: ids.licenseeA, batchId: ids.childA, status: "ALLOCATED" },
        { id: "10000000-0000-4000-8000-000000000505", code: "BOR-CHB-001", displayCode: "CHB-001", licenseeId: ids.licenseeA, batchId: ids.childB, status: "PRINTED" },
        { id: "10000000-0000-4000-8000-000000000506", code: "BOR-CHB-002", displayCode: "CHB-002", licenseeId: ids.licenseeA, batchId: ids.childB, status: "REDEEMED" },
        { id: "10000000-0000-4000-8000-000000000507", code: "BOR-FRN-001", displayCode: "FRN-001", licenseeId: ids.licenseeB, batchId: ids.foreign, status: "ACTIVE" },
      ] });
      await tx.inventoryStatusRollup.createMany({ data: [
        { batchId: ids.source, licenseeId: ids.licenseeA, totalCodes: 2, dormant: 1, active: 1 },
        { batchId: ids.childA, licenseeId: ids.licenseeA, manufacturerId: ids.manufacturerA, totalCodes: 2, allocated: 2 },
        { batchId: ids.childB, licenseeId: ids.licenseeA, manufacturerId: ids.manufacturerA, totalCodes: 2, printed: 1, redeemed: 1 },
        { batchId: ids.foreign, licenseeId: ids.licenseeB, manufacturerId: ids.manufacturerA, totalCodes: 1, active: 1 },
      ] });
    });
    const sessionExpiry = new Date(Date.now() + 60 * 60_000);
    await bootstrap.refreshToken.createMany({ data: [
      [ids.tenantA, ids.orgA, "PASSWORD", capabilities.tenant],
      [ids.manufacturerA, ids.orgA, "PASSWORD", capabilities.manufacturer],
      [ids.platformA, null, "ADMIN_MFA", capabilities.platform],
    ].map(([userId, orgId, assurance, capability], index) => ({
      id: `10000000-0000-4000-9000-00000000003${index + 1}`,
      userId, orgId, tokenHash: createHash("sha256").update(`batch-refresh-${userId}`).digest("hex"),
      expiresAt: sessionExpiry, sessionCapabilityHash: createHash("sha256").update(capability).digest("hex"),
      sessionCapabilityHashVersion: "sha256-v1", sessionCapabilityAssurance: assurance,
      sessionCapabilityExpiresAt: sessionExpiry,
    })) });
    await bootstrap.$executeRawUnsafe("ANALYZE");

    const tenantPage = expectSuccess(await invoke(getBatches, {
      user: tenantClaims(), requestId: success("batch-pg-tenant-page"), query: { limit: "2", offset: "0" },
      originalUrl: "/api/qr/batches",
    }), "tenant page");
    assert.deepEqual(tenantPage.data.map((row) => row.id), [ids.childB, ids.childA], "updatedAt/createdAt business ordering is preserved");
    assert.deepEqual(tenantPage.meta, { total: 3, limit: 2, offset: 0 }, "pagination and scoped total are preserved");
    assert.deepEqual(tenantPage.data[1].inventoryCounts, {
      dormant: 0, active: 0, activated: 0, allocated: 2, printed: 0, redeemed: 0, blocked: 0, scanned: 0,
    });
    assert.equal(tenantPage.data[1].manufacturer.email, "batch-manufacturer-a@example.invalid");
    assert.equal(tenantPage.data[1].licensee.prefix, "BORLA");
    assert.equal(tenantPage.data[1]._count.qrCodes, 2);
    assert.equal(tenantPage.data[1].printableCodes, 2);
    assert.equal(tenantPage.data[1].remainingStartCode, "CHA-001");
    assert.equal(tenantPage.data[1].remainingEndCode, "CHA-002");

    const tenantTail = expectSuccess(await invoke(getBatches, {
      user: tenantClaims(), requestId: success("batch-pg-tenant-tail"), query: { limit: "2", offset: "2" },
      originalUrl: "/api/qr/batches",
    }), "tenant tail");
    assert.deepEqual(tenantTail.data.map((row) => row.id), [ids.source]);
    assert.equal(tenantTail.data[0].unassignedRemainingCodes, 2);
    assert.equal(tenantTail.data[0].remainingStartCode, "SRC-001");
    assert.equal(tenantTail.data[0].remainingEndCode, "SRC-002");

    const overview = async (offset, limit = 2) => expectSuccess(await invoke(getBatches, {
      user: tenantClaims(), requestId: success("batch-pg-overview-" + offset),
      query: { view: "overview", limit: String(limit), offset: String(offset) }, originalUrl: "/api/qr/batches",
    }), "licensee overview");
    const first = await overview(0);
    assert.deepEqual(first.meta, tenantPage.meta);
    assert.deepEqual(first.data.map(row => row.id), tenantPage.data.map(row => row.id));
    for (const [i, row] of first.data.entries()) {
      assert.equal(row.printDetail, "deferred");
      for (const key of ["_count", "printReadiness", "printAccounting", "printableCodes", "availableCodes", "inventoryCounts"])
        assert(!Object.hasOwn(row, key), key);
      for (const key of Object.keys(row).filter(key => key !== "printDetail"))
        assert.deepEqual(row[key], tenantPage.data[i][key], key);
    }
    assert.deepEqual(await overview(2), tenantTail);
    assert.deepEqual((await overview(1, 2)).data, [first.data[1], tenantTail.data[0]]);
    const emptyPage = await overview(3);
    assert.deepEqual(emptyPage.data, []);
    assert.equal(emptyPage.meta.total, 3);

    const manufacturerAll = expectSuccess(await invoke(getBatches, {
      user: manufacturerClaims(), requestId: success("batch-pg-manufacturer-all"), originalUrl: "/api/qr/batches",
    }), "manufacturer all");
    assert.deepEqual(manufacturerAll.data.map((row) => row.id), [ids.foreign, ids.childA]);
    assert.equal(manufacturerAll.meta.total, 2);

    const manufacturerSelected = expectSuccess(await invoke(getBatches, {
      user: manufacturerClaims(), requestId: success("batch-pg-manufacturer-selected"), query: { licenseeId: ids.licenseeA },
      originalUrl: "/api/qr/batches",
    }), "manufacturer selected");
    assert.deepEqual(manufacturerSelected.data.map((row) => row.id), [ids.childA]);
    assert.equal(manufacturerSelected.meta.total, 1);
    assert.deepEqual(manufacturerSelected.data[0].printAccounting, {
      totalAllocated: 2, available: 2, reservedInProgress: 0, confirmedPrinted: 0,
      awaitingRecovery: 0, retiredBlocked: 0, needsReconciliation: 0,
      scanned: 0, redeemed: 0, activePrintRun: false, complete: true,
    });

    // The home organization differs from the selected linked brand. Validate
    // both memberships without returning the home brand's inventory.
    const secondary = () => ({
      user: manufacturerClaims(), query: { licenseeId: ids.licenseeB }, originalUrl: "/api/qr/batches",
    });
    const selectedB = expectSuccess(await invoke(getBatches, {
      ...secondary(), requestId: success("batch-pg-secondary"),
    }), "manufacturer secondary");
    assert.deepEqual(selectedB.data.map(row => row.id), [ids.foreign]);
    assert.equal(selectedB.meta.total, 1);
    const backToA = expectSuccess(await invoke(getBatches, {
      user: manufacturerClaims(), query: { licenseeId: ids.licenseeA }, requestId: success("batch-pg-return-home"),
      originalUrl: "/api/qr/batches",
    }), "manufacturer home");
    assert.deepEqual(backToA, manufacturerSelected);
    const linkB = { manufacturerId: ids.manufacturerA, licenseeId: ids.licenseeB };
    await bootstrap.manufacturerLicenseeLink.delete({ where: { manufacturerId_licenseeId: linkB } });
    assert.equal((await invoke(getBatches, { ...secondary(), requestId: "batch-pg-secondary-revoked" })).status, 404);
    await bootstrap.manufacturerLicenseeLink.create({ data: { ...linkB, isPrimary: false } });

    const platformSelected = expectSuccess(await invoke(getBatches, {
      user: platformClaims(), requestId: success("batch-pg-platform-selected"), query: { licenseeId: ids.licenseeA },
      originalUrl: "/api/qr/batches",
    }), "platform selected");
    assert.deepEqual(platformSelected.data.map((row) => row.id), [ids.childB, ids.childA, ids.source]);
    assert.equal(platformSelected.meta.total, 3);

    for (const [user, expected] of [[manufacturerClaims(), manufacturerSelected], [platformClaims(), platformSelected]]) {
      const response = expectSuccess(await invoke(getBatches, {
        user, requestId: success("batch-pg-view-" + user.role), query: { licenseeId: ids.licenseeA, view: "overview" },
        originalUrl: "/api/qr/batches",
      }), "other roles retain detailed list");
      assert.deepEqual(response, expected);
    }

    const allocation = expectSuccess(await invoke(getBatchAllocationMap, {
      user: tenantClaims(), requestId: success("batch-pg-tenant-allocation"), params: { id: ids.childA },
      originalUrl: `/api/qr/batches/${ids.childA}/allocation-map`,
    }), "tenant allocation map").data;
    assert.equal(allocation.sourceBatchId, ids.source);
    assert.equal(allocation.focusBatchId, ids.childA);
    assert.equal(allocation.sourceBatch.id, ids.source);
    assert.equal(allocation.selectedBatch.id, ids.childA);
    assert.equal(Object.hasOwn(allocation.selectedBatch, "parentBatch"), false, "allocation response schema stays unchanged");
    assert.equal(Object.hasOwn(allocation.selectedBatch, "rootBatch"), false, "allocation response schema stays unchanged");
    assert.deepEqual(allocation.allocations.map((row) => row.id), [ids.childA, ids.childB], "lineage ordering is preserved");
    assert.equal(allocation.allocations[1].manufacturer.email, "batch-manufacturer-b@example.invalid",
      "lineage preserves sibling manufacturer projection without granting direct User access");
    assert.deepEqual(allocation.totals, {
      totalDistributedCodes: 4,
      sourceRemainingCodes: 2,
      pendingPrintableCodes: 2,
      printedCodes: 2,
    });
    for (const [label, user, query] of [
      ["manufacturer", manufacturerClaims(), { licenseeId: ids.licenseeA }],
      ["platform", platformClaims(), { licenseeId: ids.licenseeA }],
    ]) {
      const body = expectSuccess(await invoke(getBatchAllocationMap, {
        user, requestId: success(`batch-pg-${label}-allocation`), query, params: { id: ids.childA },
        originalUrl: `/api/qr/batches/${ids.childA}/allocation-map`,
      }), `${label} allocation map`);
      assert.deepEqual(body.data.allocations.map((row) => row.id), [ids.childA, ids.childB]);
    }

    const denied = [
      ["batch-pg-overview-foreign", getBatches, { user: tenantClaims(), query: { view: "overview", licenseeId: ids.licenseeB }, originalUrl: "/api/qr/batches" }],
      ["batch-pg-foreign-scope", getBatches, { user: tenantClaims(), query: { licenseeId: ids.licenseeB }, originalUrl: "/api/qr/batches" }],
      ["batch-pg-foreign-focus", getBatchAllocationMap, { user: tenantClaims(), params: { id: ids.foreign }, originalUrl: `/api/qr/batches/${ids.foreign}/allocation-map` }],
      ["batch-pg-missing-platform-selector", getBatches, { user: platformClaims(), originalUrl: "/api/qr/batches" }],
      ["batch-pg-weak-platform", getBatches, { user: platformClaims({ authAssurance: "PASSWORD", mfaVerifiedAt: null }), query: { licenseeId: ids.licenseeA }, originalUrl: "/api/qr/batches" }],
      ["batch-pg-forged-actor", getBatches, { user: manufacturerClaims({ userId: ids.tenantA, email: "batch-tenant-a@example.invalid" }), query: { licenseeId: ids.licenseeA }, originalUrl: "/api/qr/batches" }],
      ["", getBatches, { user: tenantClaims(), originalUrl: "/api/qr/batches" }],
      ["batch request with spaces", getBatches, { user: tenantClaims(), originalUrl: "/api/qr/batches" }],
    ];
    for (const [requestId, controller, request] of denied) {
      const response = await invoke(controller, { ...request, requestId });
      assert.equal(response.status, 404, `${requestId || "blank request id"} fails closed`);
      assert.equal(response.body?.success, false);
    }

    await bootstrap.user.update({ where: { id: ids.tenantA }, data: { isActive: false } });
    assert.equal((await invoke(getBatches, {
      user: tenantClaims(), requestId: "batch-pg-inactive-actor", originalUrl: "/api/qr/batches",
    })).status, 404);
    await bootstrap.user.update({ where: { id: ids.tenantA }, data: { isActive: true } });

    await bootstrap.refreshToken.update({
      where: { id: "10000000-0000-4000-9000-000000000031" },
      data: { sessionCapabilityExpiresAt: new Date(Date.now() - 1_000) },
    });
    assert.equal((await invoke(getBatches, {
      user: tenantClaims(), requestId: "batch-pg-expired-capability", originalUrl: "/api/qr/batches",
    })).status, 404, "capability expiry is checked on the next statement");
    await bootstrap.refreshToken.update({
      where: { id: "10000000-0000-4000-9000-000000000031" },
      data: { sessionCapabilityExpiresAt: sessionExpiry },
    });

    const tenantSession = { id: "10000000-0000-4000-9000-000000000031" };
    await bootstrap.refreshToken.update({
      where: tenantSession, data: { sessionCapabilityRevokedAt: new Date() },
    });
    assert.equal((await invoke(getBatches, {
      user: tenantClaims(), requestId: "batch-pg-revoked-session", originalUrl: "/api/qr/batches",
    })).status, 404);
    assert.equal((await invoke(getBatches, {
      user: tenantClaims(), query: { view: "overview" }, requestId: "batch-pg-overview-revoked", originalUrl: "/api/qr/batches",
    })).status, 404);
    await bootstrap.refreshToken.update({
      where: tenantSession, data: { sessionCapabilityRevokedAt: null },
    });

    await prisma.$transaction(async (tx) => {
      await tx.$executeRawUnsafe("SET LOCAL plan_cache_mode=force_generic_plan");
      await tx.$executeRawUnsafe(`PREPARE batch_scope_review(text,text,text,text) AS
        SELECT scope_fingerprint FROM app_rls.batch_operational_scope(
          $1,'batch-operational-read',$2,$3,$4,'GET /api/qr/batches',NULL)`);
      try {
        const tenant = await tx.$queryRawUnsafe(`EXECUTE batch_scope_review(
          '${capabilities.tenant}','batch-pg-plan-tenant',gen_random_uuid()::text,'${ids.licenseeA}')`);
        const manufacturer = await tx.$queryRawUnsafe(`EXECUTE batch_scope_review(
          '${capabilities.manufacturer}','batch-pg-plan-manufacturer',gen_random_uuid()::text,NULL)`);
        assert.equal(tenant.length, 1);
        assert.equal(manufacturer.length, 1);
        assert.notEqual(tenant[0].scope_fingerprint, manufacturer[0].scope_fingerprint);
      } finally {
        await tx.$executeRawUnsafe("DEALLOCATE batch_scope_review");
      }
    });

    await bootstrap.manufacturerLicenseeLink.delete({
      where: { manufacturerId_licenseeId: { manufacturerId: ids.manufacturerA, licenseeId: ids.licenseeA } },
    });
    assert.equal((await invoke(getBatches, {
      user: manufacturerClaims(), requestId: "batch-pg-stale-membership", query: { licenseeId: ids.licenseeA },
      originalUrl: "/api/qr/batches",
    })).status, 404);
    assert.equal((await invoke(getBatches, { ...secondary(), requestId: "batch-pg-home-revoked" })).status, 404);
    await bootstrap.manufacturerLicenseeLink.create({
      data: { manufacturerId: ids.manufacturerA, licenseeId: ids.licenseeA, isPrimary: true },
    });

    await assert.rejects(prisma.$queryRawUnsafe(
      `SELECT * FROM app_rls.batch_operational_scope('${"Z".repeat(43)}','batch-operational-read','batch-pg-missing-capability','10000000-0000-4000-8000-000000009001',NULL,'GET /api/qr/batches',NULL)`
    ), /AUTH_SESSION_CAPABILITY_DENIED/i, "missing database capability fails closed");
    await assert.rejects(prisma.$transaction(async (tx) => {
      await tx.$executeRawUnsafe(`SELECT set_config('app.user_id','malformed',true),set_config('app.role','LICENSEE_ADMIN',true),set_config('app.organization_id','${ids.orgA}',true),set_config('app.licensee_id','${ids.licenseeA}',true),set_config('app.manufacturer_id','',true),set_config('app.auth_assurance','password-verified',true),set_config('app.request_id','batch-pg-malformed-context',true),set_config('app.purpose','batch-operational-read',true)`);
      return tx.$queryRawUnsafe(`SELECT * FROM app_rls.batch_operational_scope('${"Z".repeat(43)}','batch-operational-read','batch-pg-malformed-context','10000000-0000-4000-8000-000000009002',NULL,'GET /api/qr/batches',NULL)`);
    }), /AUTH_SESSION_CAPABILITY_DENIED/i, "malformed database context cannot replace capability authority");
    await assert.rejects(prisma.$transaction(async (tx) => {
      await tx.$executeRawUnsafe(`SELECT app_rls.install_actor_context('${ids.tenantA}','LICENSEE_ADMIN','${ids.orgA}','${ids.licenseeA}','','password-verified','batch-pg-wrong-purpose','wrong-purpose')`);
    }), /permission denied/i, "generic installer remains inaccessible");

    const privileges = await bootstrap.$queryRawUnsafe(`SELECT
      has_function_privilege('mscqr_rls_cert_app','app_rls.batch_operational_scope(text,text,text,text,text,text,text)','EXECUTE') AS scope_wrapper,
      has_function_privilege('mscqr_rls_cert_app','app_rls.batch_operational_rows(text,text,text,text,text,text,text,text,integer,integer)','EXECUTE') AS rows_wrapper,
      has_function_privilege('mscqr_rls_cert_app','app_rls.batch_operational_scope(text,text,text,text)','EXECUTE') AS legacy_wrapper,
      has_function_privilege('mscqr_rls_cert_app','app_rls.batch_scope_fingerprint(text,text,text)','EXECUTE') AS fingerprint_helper,
      has_function_privilege('mscqr_rls_cert_app','app_rls.batch_operational_batch_allowed(text,text)','EXECUTE') AS allowed_helper,
      has_function_privilege('mscqr_rls_cert_app','app_rls.authorize_batch_operational_read(text,text,text,text)','EXECUTE') AS authorize_helper`);
    assert.deepEqual(privileges[0], {
      scope_wrapper: true, rows_wrapper: true, legacy_wrapper: false, fingerprint_helper: false, allowed_helper: false, authorize_helper: false,
    });
    await assert.rejects(prisma.$queryRawUnsafe("SELECT app_rls.batch_scope_fingerprint(NULL,'GET /api/qr/batches',NULL)"), /permission denied/i);
    await assert.rejects(prisma.$queryRawUnsafe('SELECT "passwordHash" FROM public."User"'), /permission denied/i);
    await assert.rejects(prisma.$queryRawUnsafe('SELECT "id" FROM public."PrintItem"'), /permission denied/i);

    const concurrent = await Promise.all([
      invoke(getBatches, { user: tenantClaims(), requestId: success("batch-pg-concurrent-tenant"),
        originalUrl: "/api/qr/batches" }),
      invoke(getBatches, { user: manufacturerClaims(), requestId: success("batch-pg-concurrent-manufacturer"),
        originalUrl: "/api/qr/batches" }),
    ]);
    assert(!expectSuccess(concurrent[0], "concurrent tenant read").data.some(row => row.id === ids.foreign));
    assert.deepEqual(expectSuccess(concurrent[1], "concurrent manufacturer read").data.map(row => row.id), [ids.foreign, ids.childA]);

    const unrelatedId = randomUUID();
    await bootstrap.batch.create({ data: {
      id: unrelatedId, name: "Separate allocation family", licenseeId: ids.licenseeA, manufacturerId: ids.manufacturerA,
      startCode: "BOR-UNRELATED", endCode: "BOR-UNRELATED", totalCodes: 1,
    } });
    const readReservable = (batchIds, auditId, requestId, focusBatchId = null, wrongFingerprint = false) =>
      prisma.$transaction(async (tx) => {
        const route = focusBatchId ? "GET /api/qr/batches/:id/allocation-map" : "GET /api/qr/batches";
        const candidates = batchIds === null ? Prisma.sql`NULL::text[]`
          : batchIds.length ? Prisma.sql`ARRAY[${Prisma.join(batchIds)}]::text[]` : Prisma.sql`ARRAY[]::text[]`;
        const [{ scope_fingerprint: scope }] = await tx.$queryRaw`
          SELECT scope_fingerprint FROM app_rls.batch_operational_scope(
            ${capabilities.manufacturer}, 'batch-operational-read', ${requestId}, ${auditId},
            ${ids.licenseeA}, ${route}, ${focusBatchId})`;
        return tx.$queryRaw`
          SELECT batch_id FROM app_rls.batch_reservable_qr_summaries(
            ${capabilities.manufacturer}, 'batch-operational-read', ${requestId}, ${auditId},
            ${ids.licenseeA}, ${route}, ${focusBatchId}, ${wrongFingerprint ? "0".repeat(32) : scope}, ${candidates})`;
      });
    try {
      const owned = await readReservable([ids.childA, unrelatedId], randomUUID(), success("batch-pg-guard-owned"));
      assert.deepEqual(owned.map(({ batch_id }) => batch_id).sort(), [ids.childA, unrelatedId].sort());
      const family = await readReservable([ids.source, ids.childA, ids.childB], randomUUID(), success("batch-pg-guard-family"), ids.childA);
      assert.deepEqual(family.map(({ batch_id }) => batch_id).sort(), [ids.source, ids.childA, ids.childB]);
      const deniedArrays = [
        { label: "foreign-tenant", batchIds: [ids.childA, ids.foreign] },
        { label: "unowned-parent", batchIds: [ids.childA, ids.source] },
        { label: "unowned-sibling", batchIds: [ids.childA, ids.childB] },
        { label: "other-family", batchIds: [ids.childA, unrelatedId], focus: ids.childA },
        { label: "duplicate", batchIds: [ids.childA, ids.childA] },
        { label: "empty", batchIds: [] },
        { label: "null-array", batchIds: null },
        { label: "null-member", batchIds: [ids.childA, null] },
        { label: "malformed", batchIds: [ids.childA, "invalid"] },
        { label: "missing", batchIds: [ids.childA, randomUUID()] },
        { label: "fingerprint", batchIds: [ids.childA], wrongFingerprint: true },
      ];
      for (const { label, batchIds, focus, wrongFingerprint } of deniedArrays) {
        const auditId = randomUUID();
        await assert.rejects(readReservable(batchIds, auditId, `batch-pg-guard-${label}`, focus, wrongFingerprint),
          /batch operational access denied/i, `${label} must fail closed`);
        assert.equal(await bootstrap.auditLog.findUnique({ where: { id: auditId } }), null,
          `${label} must roll back success attribution`);
      }
    } finally {
      await bootstrap.batch.delete({ where: { id: unrelatedId } });
    }

    const auditRows = await bootstrap.auditLog.findMany({
      where: { action: "BATCH_OPERATIONAL_READ" },
      select: { userId: true, orgId: true, licenseeId: true, entityId: true, details: true },
    });
    for (const requestId of successfulRequestIds) {
      const rows = auditRows.filter((row) => row.details?.requestId === requestId);
      assert.equal(rows.length, 1, `${requestId} has one atomic immutable attribution`);
      assert.deepEqual(rows[0].details?.workflowIds, workflowIds, `${requestId} covers the complete shared call path`);
    }
    for (const requestId of [
      "batch-pg-overview-foreign", "batch-pg-overview-revoked", "batch-pg-foreign-scope", "batch-pg-foreign-focus", "batch-pg-missing-platform-selector",
      "batch-pg-weak-platform", "batch-pg-forged-actor",
      "batch request with spaces", "batch-pg-inactive-actor", "batch-pg-expired-capability", "batch-pg-revoked-session", "batch-pg-stale-membership",
      "batch-pg-malformed-context", "batch-pg-wrong-purpose", "batch-pg-secondary-revoked", "batch-pg-home-revoked",
    ]) {
      assert(!auditRows.some((row) => row.details?.requestId === requestId), `${requestId} denial must not commit success attribution`);
    }
    assert(auditRows.filter(row => row.details?.requestId === "batch-pg-secondary")
      .every(row => row.orgId === ids.orgB && row.licenseeId === ids.licenseeB && row.userId === ids.manufacturerA));
    assert(auditRows.filter((row) => row.details?.requestId === "batch-pg-manufacturer-selected")
      .every((row) => row.orgId === ids.orgA && row.licenseeId === ids.licenseeA));

    // One item is associated with each QR even after multiple dispatch attempts.
    await bootstrap.$transaction(async (tx) => {
      const job = await tx.printJob.create({ data: {
        batchId: ids.childA, manufacturerId: ids.manufacturerA, quantity: 2,
        status: "PAUSED", pipelineState: "NEEDS_OPERATOR_ACTION",
      } });
      const session = await tx.printSession.create({ data: {
        printJobId: job.id, batchId: ids.childA, manufacturerId: ids.manufacturerA,
        status: "PAUSED", totalItems: 2,
      } });
      const qrRows = await tx.qRCode.findMany({ where: { batchId: ids.childA }, orderBy: { code: "asc" } });
      const [confirmed, uncertain] = qrRows;
      await tx.qRCode.update({ where: { id: confirmed.id }, data: { status: "PRINTED", printJobId: job.id } });
      await tx.qRCode.update({ where: { id: uncertain.id }, data: { status: "ACTIVATED", printJobId: job.id } });
      await tx.printItem.createMany({ data: [
        { printSessionId: session.id, qrCodeId: confirmed.id, code: confirmed.code,
          state: "PRINT_CONFIRMED", printConfirmedAt: new Date(), attemptCount: 3 },
        { printSessionId: session.id, qrCodeId: uncertain.id, code: uncertain.code,
          state: "AGENT_ACKED", pipelineState: "NEEDS_OPERATOR_ACTION", agentAckedAt: new Date(), attemptCount: 2 },
      ] });
    });
    const partial = expectSuccess(await invoke(getBatches, {
      user: manufacturerClaims(), requestId: "batch-pg-partial-accounting", query: { licenseeId: ids.licenseeA },
      originalUrl: "/api/qr/batches",
    }), "manufacturer partial").data[0];
    assert.deepEqual(partial.printAccounting, {
      totalAllocated: 2, available: 0, reservedInProgress: 0, confirmedPrinted: 1,
      awaitingRecovery: 1, retiredBlocked: 0, needsReconciliation: 0, scanned: 0, redeemed: 0,
      activePrintRun: true, complete: true,
    });
    assert.equal(partial.printReadiness.printable, false);
    assert.equal(tenantPage.data[0].printAccounting.needsReconciliation, 2,
      "legacy printed and redeemed states without item evidence remain explicit");

    const stressRows = Number(process.env.MSCQR_PERF_ROWS || 100000);
    assert(Number.isInteger(stressRows) && stressRows >= 1 && stressRows <= 200000);
    await bootstrap.$executeRawUnsafe(`
      INSERT INTO public."QRCode" (id, code, "licenseeId", "batchId", status, "updatedAt")
      SELECT gen_random_uuid()::text, 'batch-stress-' || n, $1, $2, 'ACTIVE', now()
      FROM generate_series(1, $3::integer) AS n
    `, ids.licenseeB, ids.foreign, stressRows);
    await bootstrap.$executeRawUnsafe('ANALYZE public."QRCode"');
    const stressStart = performance.now();
    const stressPage = expectSuccess(await invoke(getBatches, {
      user: tenantClaims(), requestId: "batch-pg-100k-tenant", query: { limit: "2", offset: "0" },
      originalUrl: "/api/qr/batches",
    }), "large tenant page");
    assert.equal(stressPage.meta.total, 3, "foreign inventory cannot change the tenant total");
    assert.equal(stressPage.data[0]._count.qrCodes, 2);
    console.log(`${stressRows} batch application path ${Math.round(performance.now() - stressStart)}ms`);

    let previousTotal = 2; // Use the already-authorized partial-print batch.
    for (const total of [100000, 200000]) {
      await bootstrap.$executeRawUnsafe(`
        INSERT INTO public."QRCode" (id, code, "licenseeId", "batchId", status, "updatedAt")
        SELECT gen_random_uuid()::text, 'batch-owned-stress-' || n, $1, $2,
          (CASE WHEN n % 100 = 0 THEN 'BLOCKED' WHEN n % 100 = 1 THEN 'PRINTED' ELSE 'ALLOCATED' END)::public."QRStatus", now()
        FROM generate_series($3::integer + 1, $4::integer) AS n
      `, ids.licenseeA, ids.childA, previousTotal, total);
      await bootstrap.$executeRawUnsafe('ANALYZE public."QRCode"');
      const startedAt = performance.now();
      const ownedBatch = expectSuccess(await invoke(getBatches, {
        user: manufacturerClaims(), requestId: `batch-pg-owned-${total}`, query: { licenseeId: ids.licenseeA },
        originalUrl: "/api/qr/batches",
      }), "large manufacturer batch").data.find((row) => row.id === ids.childA);
      const owned = ownedBatch.printAccounting;
      const elapsedMs = Math.round(performance.now() - startedAt);
      assert.equal(owned.totalAllocated, total);
      assert.equal(owned.confirmedPrinted, 1);
      assert.equal(owned.awaitingRecovery, 1);
      assert.equal(owned.retiredBlocked, total / 100);
      assert.equal(owned.needsReconciliation, total / 100 - 1);
      assert.equal(owned.available, total - 2 - owned.retiredBlocked - owned.needsReconciliation);
      assert.equal(owned.complete, false);
      assert.equal(ownedBatch._count.qrCodes, total);
      assert.equal(Object.hasOwn(ownedBatch, "reservableSummary"), false);
      assert.equal(Object.hasOwn(ownedBatch, "_reservableSummary"), false);
      assert.deepEqual(ownedBatch.inventoryCounts, {
        dormant: 0, active: 0, activated: 1, allocated: total - 2 * (total / 100) - 1,
        printed: total / 100, redeemed: 0, blocked: total / 100, scanned: 0,
      });
      assert.equal(Object.hasOwn(owned, "statusCounts"), false, "internal status counts stay outside six-bucket accounting");
      console.log(`${total} owned identities via manufacturer batch application path ${elapsedMs}ms`);
      previousTotal = total;
    }

    await bootstrap.$transaction(async (tx) => {
      const job = await tx.printJob.create({ data: {
        batchId: ids.childA, manufacturerId: ids.manufacturerA, quantity: 1, status: "PENDING",
      } });
      const session = await tx.printSession.create({ data: {
        printJobId: job.id, batchId: ids.childA, manufacturerId: ids.manufacturerA,
        status: "ACTIVE", totalItems: 1,
      } });
      const qr = await tx.qRCode.update({
        where: { code: "batch-owned-stress-3" }, data: { status: "ACTIVATED", printJobId: job.id },
      });
      await tx.printItem.create({ data: { printSessionId: session.id, qrCodeId: qr.id, code: qr.code } });
    });
    const withReservation = expectSuccess(await invoke(getBatches, {
      user: manufacturerClaims(), requestId: "batch-pg-six-bucket-accounting",
      query: { licenseeId: ids.licenseeA }, originalUrl: "/api/qr/batches",
    }), "all six accounting buckets").data.find((row) => row.id === ids.childA).printAccounting;
    assert.deepEqual(withReservation, {
      totalAllocated: 200000, available: 195998, reservedInProgress: 1, confirmedPrinted: 1,
      awaitingRecovery: 1, retiredBlocked: 2000, needsReconciliation: 1999, scanned: 0, redeemed: 0,
      activePrintRun: true, complete: false,
    });

    const emptyId = "10000000-0000-4000-8000-000000000405";
    await bootstrap.batch.create({ data: {
      id: emptyId, name: "Empty allocation", licenseeId: ids.licenseeA, manufacturerId: ids.manufacturerA,
      parentBatchId: ids.source, rootBatchId: ids.source, startCode: "EMPTY", endCode: "EMPTY", totalCodes: 0,
    } });
    const emptyMap = expectSuccess(await invoke(getBatchAllocationMap, {
      user: tenantClaims(), requestId: "batch-pg-empty-allocation", params: { id: emptyId },
      originalUrl: `/api/qr/batches/${emptyId}/allocation-map`,
    }), "empty child allocation").data;
    assert.equal(emptyMap.selectedBatch._count.qrCodes, 0);
    assert.equal(emptyMap.selectedBatch.printAccounting.totalAllocated, 0);
    assert.equal(emptyMap.selectedBatch.printableCodes, 0);

    await prisma.$transaction(async (tx) => {
      const requestId = "batch-pg-repeatable-read";
      const auditId = "10000000-0000-4000-8000-000000009003";
      const purpose = "batch-operational-read";
      const route = "GET /api/qr/batches/:id/allocation-map";
      const [{ scope_fingerprint: scope }] = await tx.$queryRaw`
        SELECT scope_fingerprint FROM app_rls.batch_operational_scope(
          ${capabilities.tenant}, ${purpose}, ${requestId}, ${auditId}, NULL::text, ${route}, ${emptyId})
      `;
      await bootstrap.qRCode.create({ data: {
        code: "BOR-EMPTY-NEW", displayCode: "EMPTY", licenseeId: ids.licenseeA, batchId: emptyId, status: "ALLOCATED",
      } });
      const rows = await tx.$queryRaw`
        SELECT row_data FROM app_rls.batch_operational_rows(
          ${capabilities.tenant}, ${purpose}, ${requestId}, ${auditId}, NULL::text, ${route}, ${emptyId},
          ${scope}, 0, 0)
      `;
      const empty = rows.find(({ row_data }) => row_data.id === emptyId)?.row_data;
      assert.equal(empty?._count.qrCodes, 0, "count and accounting read the same authorized snapshot");
      assert.equal(empty?._reservableSummary?.accounting.totalAllocated, 0);
    }, { isolationLevel: "RepeatableRead" });
    const committedMap = expectSuccess(await invoke(getBatchAllocationMap, {
      user: tenantClaims(), requestId: "batch-pg-empty-after-commit", params: { id: emptyId },
      originalUrl: `/api/qr/batches/${emptyId}/allocation-map`,
    }), "allocation after concurrent commit").data;
    assert.equal(committedMap.selectedBatch._count.qrCodes, 1);
    assert.equal(committedMap.selectedBatch.printAccounting.totalAllocated, 1);

    console.log("batch operational reads PostgreSQL 18 application-path proof passed");
  } finally {
    await Promise.allSettled([prisma.$disconnect(), bootstrap.$disconnect()]);
  }
};

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
