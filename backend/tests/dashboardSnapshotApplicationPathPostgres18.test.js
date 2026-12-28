const assert = require("node:assert");
const { createHash, randomBytes, randomUUID } = require("node:crypto");
const { EventEmitter } = require("node:events");
const { PrismaClient } = require("@prisma/client");

const enabled = process.env.MSCQR_DASHBOARD_POSTGRES18_TEST === "true";
const confirmed = process.env.MSCQR_DASHBOARD_POSTGRES18_CONFIRM === "MSCQR_RUN_LOCAL_DASHBOARD_POSTGRES18_TEST";

const ids = {
  orgA: "00000000-0000-4000-8000-000000000101",
  orgB: "00000000-0000-4000-8000-000000000102",
  licenseeA: "00000000-0000-4000-8000-000000000201",
  licenseeB: "00000000-0000-4000-8000-000000000202",
  adminA: "00000000-0000-4000-8000-000000000301",
  manufacturerA: "00000000-0000-4000-8000-000000000303",
  manufacturerB: "00000000-0000-4000-8000-000000000304",
  platformA: "00000000-0000-4000-8000-000000000307",
  orgAdminA: "00000000-0000-4000-8000-000000000308",
  superAdminA: "00000000-0000-4000-8000-000000000309",
  batchA: "00000000-0000-4000-8000-000000000401",
  batchB: "00000000-0000-4000-8000-000000000402",
  qrA: "00000000-0000-4000-8000-000000000501",
  qrB: "00000000-0000-4000-8000-000000000502",
};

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
  userId: ids.adminA,
  email: "admin-a@example.invalid",
  role: "LICENSEE_ADMIN",
  orgId: ids.orgA,
  licenseeId: ids.licenseeA,
  linkedLicenseeIds: [],
  sessionId: "dashboard-tenant",
  sessionStage: "ACTIVE",
  authAssurance: "PASSWORD",
  authenticatedAt: new Date(),
  mfaVerifiedAt: null,
  ...overrides,
});
const manufacturerClaims = (overrides = {}) => ({
  userId: ids.manufacturerA,
  email: "manufacturer-a@example.invalid",
  role: "MANUFACTURER_ADMIN",
  orgId: ids.orgA,
  licenseeId: ids.licenseeA,
  linkedLicenseeIds: [ids.licenseeA, ids.licenseeB],
  sessionId: "dashboard-manufacturer",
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
  sessionId: "dashboard-platform",
  sessionStage: "ACTIVE",
  authAssurance: "ADMIN_MFA",
  authenticatedAt: new Date(),
  mfaVerifiedAt: new Date(),
  ...overrides,
});
const capability = (value) => createHash("sha256").update(`dashboard-snapshot:${value}`).digest("base64url").slice(0, 43);
const capabilities = Object.fromEntries(
  [ids.adminA, ids.manufacturerA, ids.platformA, ids.orgAdminA, ids.superAdminA].map((userId) => [userId, capability(userId)])
);
const capabilityFor = (user) => capabilities[user.userId] || capabilities[user.role?.includes("MANUFACTURER") ? ids.manufacturerA : ids.adminA];
const request = (user, requestId, query = {}, originalUrl = "/api/dashboard/stats") => ({
  user,
  requestId,
  query,
  originalUrl,
  databaseSessionCapability: capabilityFor(user),
});
const invoke = async (controller, req) => {
  const response = { status: 200, body: null };
  const res = {
    status(code) { response.status = code; return this; },
    json(payload) { response.body = payload; return this; },
  };
  await controller(req, res);
  return response;
};
const expectStats = (response, expected, label) => {
  assert.equal(response.status, 200, `${label} status: ${JSON.stringify(response.body)}`);
  assert.equal(response.body?.success, true, `${label} success`);
  assert.deepEqual(response.body.data, expected, `${label} response`);
};

const main = async () => {
  if (!enabled) {
    console.log("dashboard snapshot PostgreSQL 18 application-path proof skipped");
    return;
  }
  assert(confirmed, "Set MSCQR_DASHBOARD_POSTGRES18_CONFIRM=MSCQR_RUN_LOCAL_DASHBOARD_POSTGRES18_TEST");
  safeUrl(process.env.DATABASE_URL, "mscqr_rls_cert_app");
  safeUrl(process.env.MSCQR_DASHBOARD_BOOTSTRAP_URL, "mscqr_rls_cert_admin");

  process.env.NODE_ENV = "test";
  delete process.env.REDIS_URL;
  delete process.env.REDIS_HOST;
  const databaseModule = require("../dist/config/database");
  const prisma = databaseModule.default || databaseModule;
  const bootstrap = new PrismaClient({ datasourceUrl: process.env.MSCQR_DASHBOARD_BOOTSTRAP_URL });
  const { getDashboardStats } = require("../dist/controllers/dashboardController");
  const { dashboardEvents } = require("../dist/controllers/eventsController");
  const { canDeliverDashboardAuditDelta, getDashboardSnapshot } = require("../dist/services/dashboardSnapshotService");
  const { bumpCacheNamespaceVersion } = require("../dist/services/versionedCacheService");
  const successfulRequestIds = [];
  const success = (id) => { successfulRequestIds.push(id); return id; };

  try {
    const [{ major }] = await prisma.$queryRawUnsafe("SELECT current_setting('server_version_num')::int / 10000 AS major");
    assert.equal(major, 18);
    const [snapshotFunction] = await bootstrap.$queryRawUnsafe("SELECT proconfig FROM pg_catalog.pg_proc WHERE oid='app_rls.dashboard_snapshot_data(text,text,text,text)'::regprocedure");
    assert(snapshotFunction?.proconfig?.includes("jit=off"), "dashboard data must avoid per-request RLS JIT compilation");
    await bootstrap.$transaction([
      bootstrap.user.update({ where: { id: ids.manufacturerA }, data: { role: "MANUFACTURER_ADMIN" } }),
      bootstrap.user.create({ data: {
        id: ids.orgAdminA,
        email: "org-admin-dashboard@example.invalid",
        name: "Dashboard Org Admin",
        role: "ORG_ADMIN",
        orgId: ids.orgA,
        licenseeId: ids.licenseeA,
      } }),
      bootstrap.user.create({ data: {
        id: ids.superAdminA,
        email: "super-admin-dashboard@example.invalid",
        name: "Dashboard Super Admin",
        role: "SUPER_ADMIN",
      } }),
      bootstrap.manufacturerLicenseeLink.create({ data: {
        manufacturerId: ids.manufacturerA,
        licenseeId: ids.licenseeB,
        isPrimary: false,
      } }),
      bootstrap.batch.update({ where: { id: ids.batchB }, data: { manufacturerId: ids.manufacturerA } }),
      bootstrap.inventoryStatusRollup.create({ data: {
        batchId: ids.batchA,
        licenseeId: ids.licenseeA,
        manufacturerId: ids.manufacturerA,
        totalCodes: 9,
        dormant: 1,
        active: 2,
        activated: 1,
        allocated: 1,
        printed: 1,
        redeemed: 1,
        blocked: 1,
        scanned: 1,
      } }),
    ]);
    const sessionExpiry = new Date(Date.now() + 60 * 60_000);
    await bootstrap.refreshToken.createMany({ data: [
      [ids.adminA, ids.orgA, "PASSWORD"],
      [ids.manufacturerA, ids.orgA, "PASSWORD"],
      [ids.platformA, null, "ADMIN_MFA"],
      [ids.orgAdminA, ids.orgA, "PASSWORD"],
      [ids.superAdminA, null, "ADMIN_MFA"],
    ].map(([userId, orgId, assurance], index) => ({
      id: `00000000-0000-4000-9000-00000000003${index + 1}`,
      userId, orgId, tokenHash: createHash("sha256").update(`dashboard-refresh-${userId}`).digest("hex"),
      expiresAt: sessionExpiry, sessionCapabilityHash: createHash("sha256").update(capabilities[userId]).digest("hex"),
      sessionCapabilityHashVersion: "sha256-v1", sessionCapabilityAssurance: assurance,
      sessionCapabilityExpiresAt: sessionExpiry,
    })) });
    await bootstrap.$executeRawUnsafe(`ANALYZE public."RefreshToken", public."User", public."Organization", public."Licensee", public."ManufacturerLicenseeLink", public."Batch", public."InventoryStatusRollup", public."QRCode", public."AuditLog"`);

    expectStats(await invoke(getDashboardStats, request(tenantClaims({
      userId: ids.orgAdminA,
      email: "org-admin-dashboard@example.invalid",
      role: "ORG_ADMIN",
    }), success("dashboard-pg-org-rollup"))), {
      totalQRCodes: 1,
      activeLicensees: 1,
      manufacturers: 2,
      totalBatches: 1,
    }, "stale rollup cannot override authoritative tenant inventory");
    const partialRollup = await getDashboardSnapshot(request(platformClaims(), success("dashboard-pg-partial-rollup")));
    assert.equal(partialRollup.totalQRCodes, 2, "one batch rollup cannot omit another batch");
    assert.deepEqual(partialRollup.qr.byStatus, { ACTIVE: 2 }, "QR status counts come from authoritative rows");

    await bootstrap.inventoryStatusRollup.delete({ where: { batchId: ids.batchA } });
    const fallback = await getDashboardSnapshot(request(tenantClaims(), success("dashboard-pg-tenant-fallback")));
    assert.equal(fallback.totalQRCodes, 1);
    assert.deepEqual(fallback.qr.byStatus, { ACTIVE: 1 }, "fallback keeps sparse QR groupBy keys");

    const manufacturerAll = await getDashboardSnapshot(request(manufacturerClaims(), success("dashboard-pg-manufacturer-all")));
    assert.deepEqual({
      totalQRCodes: manufacturerAll.totalQRCodes,
      activeLicensees: manufacturerAll.activeLicensees,
      manufacturers: manufacturerAll.manufacturers,
      totalBatches: manufacturerAll.totalBatches,
    }, { totalQRCodes: 2, activeLicensees: 2, manufacturers: 1, totalBatches: 2 });
    const [fingerprint] = await prisma.$transaction((tx) => tx.$queryRaw`
      SELECT scope_fingerprint FROM app_rls.dashboard_snapshot_scope(
        ${capabilities[ids.manufacturerA]}, 'dashboard-snapshot-read',
        ${success("dashboard-pg-fingerprint-parity")}, ${randomUUID()}, NULL, 'GET /api/dashboard/stats'
      )
    `);
    const [expectedFingerprint] = await bootstrap.$queryRaw`
      SELECT md5(concat_ws('|', 'manufacturer', ${ids.manufacturerA}, 'MANUFACTURER_ADMIN', 'all',
        string_agg(ml."licenseeId"||':'||ml."isPrimary"::text||':'||extract(epoch FROM ml."updatedAt")::text,',' ORDER BY ml."licenseeId"))) AS value
      FROM public."ManufacturerLicenseeLink" ml
      JOIN public."Licensee" l ON l.id=ml."licenseeId"
      JOIN public."Organization" o ON o.id=l."orgId"
      WHERE ml."manufacturerId"=${ids.manufacturerA} AND l."isActive" AND l."suspendedAt" IS NULL AND o."isActive"
    `;
    assert.equal(fingerprint.scope_fingerprint, expectedFingerprint.value, "manufacturer fingerprint keeps its original membership semantics");
    const manufacturerSelected = await getDashboardSnapshot(request(
      manufacturerClaims(),
      success("dashboard-pg-manufacturer-selected"),
      { licenseeId: ids.licenseeB }
    ));
    assert.deepEqual({
      totalQRCodes: manufacturerSelected.totalQRCodes,
      activeLicensees: manufacturerSelected.activeLicensees,
      manufacturers: manufacturerSelected.manufacturers,
      totalBatches: manufacturerSelected.totalBatches,
    }, { totalQRCodes: 1, activeLicensees: 2, manufacturers: 1, totalBatches: 1 }, "selector narrows data but not active membership count");

    expectStats(await invoke(getDashboardStats, request(platformClaims(), success("dashboard-pg-platform-global"))), {
      totalQRCodes: 2,
      activeLicensees: 2,
      manufacturers: 4,
      totalBatches: 2,
    }, "platform global aggregate");
    expectStats(await invoke(getDashboardStats, request(platformClaims({
      userId: ids.superAdminA, email: "super-admin-dashboard@example.invalid", role: "SUPER_ADMIN",
    }), success("dashboard-pg-super-admin"))), {
      totalQRCodes: 2, activeLicensees: 2, manufacturers: 4, totalBatches: 2,
    }, "super administrator retains the scoped dashboard");
    expectStats(await invoke(getDashboardStats, request(platformClaims(), success("dashboard-pg-platform-selected"), { licenseeId: ids.licenseeA })), {
      totalQRCodes: 1,
      activeLicensees: 1,
      manufacturers: 2,
      totalBatches: 1,
    }, "platform selected aggregate");

    await bootstrap.user.update({ where: { id: ids.platformA }, data: { orgId: ids.orgA, licenseeId: ids.licenseeA } });
    expectStats(await invoke(getDashboardStats, request(platformClaims(), success("dashboard-pg-platform-legacy-hints"))), {
      totalQRCodes: 2,
      activeLicensees: 2,
      manufacturers: 4,
      totalBatches: 2,
    }, "platform legacy hints are not authority");
    await bootstrap.user.update({ where: { id: ids.platformA }, data: { orgId: null, licenseeId: null } });

    await bootstrap.licensee.update({ where: { id: ids.licenseeB }, data: { suspendedAt: new Date() } });
    expectStats(await invoke(getDashboardStats, request(platformClaims(), success("dashboard-pg-platform-suspended-global"))), {
      totalQRCodes: 2,
      activeLicensees: 2,
      manufacturers: 4,
      totalBatches: 2,
    }, "platform global preserves isActive-only licensee count");
    assert.equal((await invoke(getDashboardStats, request(platformClaims(), "dashboard-pg-platform-suspended-selected", { licenseeId: ids.licenseeB }))).status, 404);
    await bootstrap.licensee.update({ where: { id: ids.licenseeB }, data: { suspendedAt: null } });

    await bootstrap.organization.update({ where: { id: ids.orgB }, data: { isActive: false } });
    const inactiveLinkAggregate = await getDashboardSnapshot(request(manufacturerClaims(), success("dashboard-pg-manufacturer-inactive-link")));
    assert.deepEqual({ totalQRCodes: inactiveLinkAggregate.totalQRCodes, activeLicensees: inactiveLinkAggregate.activeLicensees, totalBatches: inactiveLinkAggregate.totalBatches }, { totalQRCodes: 1, activeLicensees: 1, totalBatches: 1 });
    await bootstrap.organization.update({ where: { id: ids.orgB }, data: { isActive: true } });

    await bootstrap.manufacturerLicenseeLink.update({
      where: { manufacturerId_licenseeId: { manufacturerId: ids.manufacturerA, licenseeId: ids.licenseeB } },
      data: { isPrimary: true },
    });
    assert.equal((await invoke(getDashboardStats, request(manufacturerClaims(), "dashboard-pg-ambiguous-primary"))).status, 404);
    await bootstrap.manufacturerLicenseeLink.update({
      where: { manufacturerId_licenseeId: { manufacturerId: ids.manufacturerA, licenseeId: ids.licenseeB } },
      data: { isPrimary: false },
    });

    assert.equal((await invoke(getDashboardStats, request(tenantClaims(), "dashboard-pg-foreign", { licenseeId: ids.licenseeB }))).status, 404);
    assert.equal((await invoke(getDashboardStats, request(platformClaims({ authAssurance: "PASSWORD", mfaVerifiedAt: null }), "dashboard-pg-weak-platform"))).status, 404);
    expectStats(await invoke(getDashboardStats, request(manufacturerClaims(), success("dashboard-pg-password-manufacturer"))), {
      totalQRCodes: 2, activeLicensees: 2, manufacturers: 1, totalBatches: 2,
      qrStats: { total: 2, byStatus: { ACTIVE: 2 }, dormant: 2, allocated: 0, printed: 0, redeemed: 0, blocked: 0, scansToday: undefined },
    }, "manufacturer password assurance retains its existing scoped dashboard");
    await bootstrap.user.update({ where: { id: ids.manufacturerA }, data: { role: "MANUFACTURER_ADMIN" } });
    expectStats(await invoke(getDashboardStats, request(manufacturerClaims({ role: "MANUFACTURER_ADMIN" }), success("dashboard-pg-manufacturer-admin"))), {
      totalQRCodes: 2, activeLicensees: 2, manufacturers: 1, totalBatches: 2,
      qrStats: { total: 2, byStatus: { ACTIVE: 2 }, dormant: 2, allocated: 0, printed: 0, redeemed: 0, blocked: 0, scansToday: undefined },
    }, "manufacturer administrator retains password-based scoped access");
    const priorSecrets = { jwt: process.env.JWT_SECRET_CURRENT, tokenHash: process.env.TOKEN_HASH_SECRET_CURRENT };
    process.env.JWT_SECRET_CURRENT = randomBytes(32).toString("base64url");
    process.env.TOKEN_HASH_SECRET_CURRENT = randomBytes(32).toString("base64url");
    let server;
    try {
      const { createBackendApp } = require("../dist/app");
      const { signAccessToken } = require("../dist/services/auth/tokenService");
      const { sealCookieToken } = require("../dist/services/auth/cookieTokenProtectionService");
      const link = await bootstrap.manufacturerLicenseeLink.findUniqueOrThrow({
        where: { manufacturerId_licenseeId: { manufacturerId: ids.manufacturerA, licenseeId: ids.licenseeA } },
        select: { updatedAt: true },
      });
      const token = signAccessToken({
        ...manufacturerClaims({ role: "MANUFACTURER_ADMIN" }),
        sessionId: "00000000-0000-4000-9000-000000000032",
        scopeVersion: link.updatedAt.toISOString(),
      });
      const headers = {
        authorization: `Bearer ${token}`,
        "x-database-session-capability": sealCookieToken(capabilities[ids.manufacturerA], "auth.database-session"),
      };
      server = await new Promise((resolve) => {
        const listener = createBackendApp().listen(0, "127.0.0.1", () => resolve(listener));
      });
      const origin = `http://127.0.0.1:${server.address().port}`;
      const read = (path) => fetch(`${origin}${path}`, { headers, signal: AbortSignal.timeout(15000) });
      const foreignBatch = randomUUID();
      const extraQrIds = [randomUUID(), randomUUID()];
      const now = Date.now();
      const repeatedEventIds = [randomUUID(), randomUUID()];
      const printedCode = await bootstrap.qRCode.findUniqueOrThrow({ where: { id: ids.qrB }, select: { code: true } });
      const activityFixtures = [
        ["CREATE_BATCH", ids.manufacturerA, now - 1000],
        ["CONFIRM_PRINT", ids.manufacturerA, now - 2000],
        ["UPDATE_BATCH", ids.manufacturerA, now - 49 * 60 * 60_000],
        ["CREATE_PRINT_JOB", ids.manufacturerA, now + 60_000],
        ["CREATE_BATCH", ids.adminA, now - 500],
        ["AUDIT_LOGS_READ", ids.manufacturerA, now - 500],
      ].map(([action, userId, at]) => ({
        id: randomUUID(), userId, action, entityType: "Batch", entityId: ids.batchA,
        licenseeId: ids.licenseeA, orgId: ids.orgA, createdAt: new Date(at),
      }));
      await bootstrap.$transaction([
        bootstrap.batch.create({ data: {
          id: foreignBatch, licenseeId: ids.licenseeA, manufacturerId: ids.manufacturerB,
          name: "Same brand, different manufacturer", startCode: "dashboard-other", endCode: "dashboard-other", totalCodes: 1,
        } }),
        bootstrap.qRCode.createMany({ data: [
          { id: extraQrIds[0], code: "dashboard-other", licenseeId: ids.licenseeA, batchId: foreignBatch, status: "ALLOCATED" },
          { id: extraQrIds[1], code: "dashboard-unallocated", licenseeId: ids.licenseeA, status: "DORMANT" },
        ] }),
        bootstrap.qRCode.update({ where: { id: ids.qrA }, data: { status: "ALLOCATED" } }),
        bootstrap.qRCode.update({ where: { id: ids.qrB }, data: { status: "PRINTED" } }),
        bootstrap.auditLog.createMany({ data: activityFixtures }),
        bootstrap.qrScanLog.createMany({ data: repeatedEventIds.map((id) => ({
          id, qrCodeId: ids.qrB, code: printedCode.code, batchId: ids.batchB, licenseeId: ids.licenseeB, status: "PRINTED",
        })) }),
        bootstrap.printAuditEvent.createMany({ data: repeatedEventIds.map((id) => ({
          id, qrCodeId: ids.qrB, batchId: ids.batchB, eventType: "REPRINT_REQUESTED",
        })) }),
      ]);
      await bumpCacheNamespaceVersion("dashboard-snapshot");
      try {
        const reads = await Promise.all([read("/api/dashboard/stats"), read("/api/dashboard/stats")]);
        const snapshots = await Promise.all(reads.map(async (response) => {
          const payload = await response.json();
          assert.equal(response.status, 200, JSON.stringify(payload));
          assert.equal(payload.data.totalQRCodes, 2);
          assert.equal(payload.data.qrStats.total, 2);
          assert.deepEqual(payload.data.qrStats.byStatus, { ALLOCATED: 1, PRINTED: 1 });
          assert(payload.data.qrStats.scansToday >= 2, "repeat scans count as scan events, not as additional QR identities");
          return payload.data.qrStats;
        }));
        assert.deepEqual(snapshots[0], snapshots[1]);
        const qrStats = await read("/api/qr/stats");
        assert.equal(qrStats.status, 403, "the brand inventory route is unavailable to manufacturers");
        const activity = await read(`/api/audit/logs?licenseeId=${ids.licenseeA}&limit=5&purpose=dashboard-personal-activity`);
        const activityBody = await activity.json();
        assert.equal(activity.status, 200, JSON.stringify(activityBody));
        const fixtureIds = new Set(activityFixtures.map((row) => row.id));
        assert.deepEqual(activityBody.data.logs.map((log) => log.id).filter((id) => fixtureIds.has(id)),
          activityFixtures.slice(0, 2).map((log) => log.id));
        const otherActor = await read(`/api/audit/logs?licenseeId=${ids.licenseeA}&userId=${ids.adminA}&purpose=dashboard-personal-activity`);
        assert.equal(otherActor.status, 403);
      } finally {
        await bootstrap.$transaction([
          bootstrap.auditLog.deleteMany({ where: { id: { in: activityFixtures.map((row) => row.id) } } }),
          bootstrap.qrScanLog.deleteMany({ where: { id: { in: repeatedEventIds } } }),
          bootstrap.printAuditEvent.deleteMany({ where: { id: { in: repeatedEventIds } } }),
          bootstrap.qRCode.deleteMany({ where: { id: { in: extraQrIds } } }),
          bootstrap.batch.delete({ where: { id: foreignBatch } }),
          bootstrap.qRCode.updateMany({ where: { id: { in: [ids.qrA, ids.qrB] } }, data: { status: "ACTIVE" } }),
        ]);
        await bumpCacheNamespaceVersion("dashboard-snapshot");
      }
      const abort = new AbortController();
      const events = await fetch(`${origin}/api/events/dashboard`, { headers,
        signal: AbortSignal.any([abort.signal, AbortSignal.timeout(15000)]) });
      try {
        assert.equal(events.status, 200, "real authenticated dashboard SSE request succeeds");
        const reader = events.body.getReader();
        const decoder = new TextDecoder();
        let stream = "";
        for (let index = 0; index < 16 && stream.length < 65536 && !stream.includes('"type":"snapshot"'); index += 1) {
          const chunk = await reader.read();
          if (chunk.done) break;
          stream += decoder.decode(chunk.value, { stream: true });
        }
        assert.match(stream, /"type":"snapshot"/);
      } finally { abort.abort(); }
    } finally {
      if (server) await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
      for (const [key, value] of [["JWT_SECRET_CURRENT", priorSecrets.jwt], ["TOKEN_HASH_SECRET_CURRENT", priorSecrets.tokenHash]]) {
        if (value === undefined) delete process.env[key]; else process.env[key] = value;
      }
    }
    for (const role of ["MANUFACTURER_USER", "MANUFACTURER"]) {
      await bootstrap.user.update({ where: { id: ids.manufacturerA }, data: { role } });
      assert.equal((await invoke(getDashboardStats, request(manufacturerClaims({ role }), "dashboard-retired-" + role))).status, 404);
    }
    await bootstrap.user.update({ where: { id: ids.manufacturerA }, data: { role: "MANUFACTURER_ADMIN" } });
    await bootstrap.refreshToken.updateMany({ where: { userId: ids.manufacturerA }, data: { sessionCapabilityExpiresAt: new Date(0) } });
    assert.equal((await invoke(getDashboardStats, request(manufacturerClaims(), "dashboard-pg-expired-capability"))).status, 404);
    await bootstrap.refreshToken.updateMany({ where: { userId: ids.manufacturerA }, data: { sessionCapabilityExpiresAt: sessionExpiry } });
    assert.equal((await invoke(getDashboardStats, request(
      manufacturerClaims({ userId: ids.adminA, email: "admin-a@example.invalid" }),
      "dashboard-pg-forged-role",
      { licenseeId: ids.licenseeB }
    ))).status, 404);
    assert.equal((await invoke(getDashboardStats, request(tenantClaims(), "", {}))).status, 404);

    await bootstrap.user.update({ where: { id: ids.adminA }, data: { isActive: false } });
    assert.equal((await invoke(getDashboardStats, request(tenantClaims(), "dashboard-pg-disabled-actor"))).status, 404);
    await bootstrap.user.update({ where: { id: ids.adminA }, data: { isActive: true } });

    await assert.rejects(prisma.$transaction(async (tx) => {
      await tx.$executeRawUnsafe(`SELECT set_config('app.user_id','${ids.adminA}',true),set_config('app.role','LICENSEE_ADMIN',true),set_config('app.organization_id','${ids.orgA}',true),set_config('app.licensee_id','${ids.licenseeA}',true),set_config('app.manufacturer_id','',true),set_config('app.auth_assurance','password-verified',true),set_config('app.request_id','dashboard-pg-wrong-purpose',true),set_config('app.purpose','wrong-purpose',true)`);
      return tx.$queryRawUnsafe(`SELECT * FROM app_rls.dashboard_snapshot_scope('${"Z".repeat(43)}','dashboard-snapshot-read','dashboard-pg-wrong-purpose','00000000-0000-4000-8000-000000009001',NULL,'GET /api/dashboard/stats')`);
    }), /AUTH_SESSION_CAPABILITY_DENIED|operational read access denied/i);

    const privileges = await bootstrap.$queryRawUnsafe(`SELECT
      has_function_privilege('mscqr_rls_cert_app','app_rls.dashboard_snapshot_scope(text,text,text,text,text,text)','EXECUTE') AS scope_wrapper,
      has_function_privilege('mscqr_rls_cert_app','app_rls.dashboard_snapshot_data(text,text,text,text,text,text,text)','EXECUTE') AS data_wrapper,
      has_function_privilege('mscqr_rls_cert_app','app_rls.dashboard_snapshot_scope(text,text,text)','EXECUTE') AS legacy_wrapper,
      has_function_privilege('mscqr_rls_cert_app','app_rls.dashboard_scope_fingerprint(text)','EXECUTE') AS fingerprint_helper,
      has_function_privilege('mscqr_rls_cert_app','app_rls.authorize_dashboard_snapshot(text,text,text)','EXECUTE') AS authorize_helper`);
    assert.deepEqual(privileges[0], { scope_wrapper: true, data_wrapper: true, legacy_wrapper: false, fingerprint_helper: false, authorize_helper: false });
    await assert.rejects(prisma.$queryRawUnsafe("SELECT app_rls.dashboard_scope_fingerprint(NULL)"), /permission denied/i);
    await assert.rejects(prisma.$queryRawUnsafe('SELECT "email" FROM public."User"'), /permission denied/i);

    const deltaRequest = request(manufacturerClaims(), success("dashboard-pg-delta-linked"), {}, "/api/events/dashboard");
    assert.equal(await canDeliverDashboardAuditDelta(deltaRequest, ids.licenseeB), true);
    await bootstrap.manufacturerLicenseeLink.delete({
      where: { manufacturerId_licenseeId: { manufacturerId: ids.manufacturerA, licenseeId: ids.licenseeB } },
    });
    assert.equal(await canDeliverDashboardAuditDelta(request(manufacturerClaims(), "dashboard-pg-delta-revoked", {}, "/api/events/dashboard"), ids.licenseeB), false);
    await bootstrap.manufacturerLicenseeLink.create({ data: { manufacturerId: ids.manufacturerA, licenseeId: ids.licenseeB, isPrimary: false } });

    const sseReq = Object.assign(new EventEmitter(), request(tenantClaims(), success("dashboard-pg-sse-initial"), {}, "/api/events/dashboard"));
    const writes = [];
    const sseRes = {
      setHeader() {},
      flushHeaders() {},
      write(chunk) { writes.push(String(chunk)); return true; },
      end() {},
      status() { return this; },
      json() { return this; },
    };
    await dashboardEvents(sseReq, sseRes);
    sseReq.emit("close");
    const sseOutput = writes.join("");
    assert.match(sseOutput, /"type":"snapshot"/);
    assert.match(sseOutput, /"byStatus":\{"ACTIVE":1\}/);

    await Promise.all([1, 2].map((index) => invoke(getDashboardStats, request(
      tenantClaims(),
      success(`dashboard-pg-concurrent-${index}`)
    ))));

    const auditRows = await bootstrap.auditLog.findMany({
      where: { action: "DASHBOARD_SNAPSHOT_READ" },
      select: { userId: true, orgId: true, licenseeId: true, details: true },
    });
    for (const requestId of successfulRequestIds) {
      assert.equal(auditRows.filter((row) => row.details?.requestId === requestId).length, 1, `${requestId} has one immutable attribution`);
    }
    for (const requestId of [
      "dashboard-pg-platform-suspended-selected",
      "dashboard-pg-ambiguous-primary",
      "dashboard-pg-foreign",
      "dashboard-pg-weak-platform",
      "dashboard-pg-forged-role",
      "dashboard-pg-disabled-actor",
      "dashboard-pg-expired-capability",
      "dashboard-pg-wrong-purpose",
      "dashboard-pg-delta-revoked",
    ]) assert(!auditRows.some((row) => row.details?.requestId === requestId), `${requestId} denial must not commit attribution`);
    assert(auditRows.filter((row) => row.details?.requestId === "dashboard-pg-manufacturer-selected").every((row) => row.orgId === ids.orgB && row.licenseeId === ids.licenseeB));

    const expiryRequestId = "dashboard-pg-mid-snapshot-expiry";
    const auditId = randomUUID();
    let snapshotResult;
    await bootstrap.$transaction(async (blocker) => {
      // Let scope authorization finish, then hold the QR aggregate past the session deadline.
      await blocker.$executeRawUnsafe('LOCK TABLE public."QRCode" IN ACCESS EXCLUSIVE MODE');
      const expiresAt = new Date(Date.now() + 2000);
      await bootstrap.refreshToken.updateMany({
        where: { userId: ids.platformA },
        data: { sessionCapabilityExpiresAt: expiresAt },
      });
      snapshotResult = prisma.$transaction(async (tx) => {
        const [scope] = await tx.$queryRaw`
          SELECT scope_fingerprint FROM app_rls.dashboard_snapshot_scope(
            ${capabilities[ids.platformA]}, 'dashboard-snapshot-read', ${expiryRequestId},
            ${auditId}, NULL, 'GET /api/dashboard/stats'
          )
        `;
        await tx.$queryRaw`
          SELECT * FROM app_rls.dashboard_snapshot_data(
            ${capabilities[ids.platformA]}, 'dashboard-snapshot-read', ${expiryRequestId},
            ${auditId}, NULL, 'GET /api/dashboard/stats', ${scope.scope_fingerprint}
          )
        `;
      }).then(() => null, (error) => error);

      while (Date.now() < expiresAt.getTime()) {
        const [{ waiting }] = await blocker.$queryRaw`
          SELECT EXISTS (
            SELECT 1 FROM pg_locks
            WHERE locktype = 'relation' AND relation = 'public."QRCode"'::regclass AND NOT granted
          ) AS waiting
        `;
        if (waiting) {
          await new Promise((resolve) => setTimeout(resolve, Math.max(0, expiresAt.getTime() - Date.now()) + 20));
          return;
        }
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      assert.fail("The snapshot did not reach the QR aggregate before the capability deadline");
    });
    assert.match(String((await snapshotResult)?.message), /dashboard access denied: session expired during snapshot/);
    assert.equal(await bootstrap.auditLog.count({ where: { id: auditId } }), 0,
      "expired partial snapshot rolls back its success audit");
    await bootstrap.refreshToken.updateMany({
      where: { userId: ids.platformA },
      data: { sessionCapabilityExpiresAt: sessionExpiry },
    });

    const stressRows = Number(process.env.MSCQR_PERF_ROWS || 200000);
    assert(Number.isInteger(stressRows) && stressRows >= 1 && stressRows <= 200000);
    await bootstrap.$executeRawUnsafe(`
      INSERT INTO public."QRCode" (id, code, "licenseeId", "batchId", status, "updatedAt")
      SELECT gen_random_uuid()::text, 'dashboard-stress-' || n, $1, $2, 'ACTIVE', now()
      FROM generate_series(1, $3::integer) AS n
    `, ids.licenseeB, ids.batchB, stressRows);
    await bootstrap.$executeRawUnsafe('ANALYZE public."QRCode"');
    await bumpCacheNamespaceVersion("dashboard-snapshot");
    const stressStart = performance.now();
    expectStats(await invoke(getDashboardStats, request(tenantClaims(), "dashboard-pg-large-tenant")), {
      totalQRCodes: 1, activeLicensees: 1, manufacturers: 2, totalBatches: 1,
    }, "large tenant isolation");
    const platformStart = performance.now();
    expectStats(await invoke(getDashboardStats, request(platformClaims(), "dashboard-pg-large-platform")), {
      totalQRCodes: stressRows + 2, activeLicensees: 2, manufacturers: 4, totalBatches: 2,
    }, "large platform fallback");
    assert(performance.now() - platformStart < 5000, "large platform dashboard stays within its transaction budget");
    console.log(`${stressRows} dashboard application paths ${Math.round(performance.now() - stressStart)}ms`);

    console.log("dashboard snapshot PostgreSQL 18 application-path proof passed");
  } finally {
    await Promise.allSettled([prisma.$disconnect(), bootstrap.$disconnect()]);
  }
};

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
