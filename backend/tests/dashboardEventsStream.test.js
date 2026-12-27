const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const path = require("node:path");

const dist = path.resolve(__dirname, "../dist");
const mockModule = (name, exportsValue) => {
  const filename = require.resolve(path.join(dist, name));
  require.cache[filename] = { id: filename, filename, loaded: true, exports: exportsValue };
};

let auditListener;
let checks = 0;
let gate;
let printListener;
let releaseInitial;
const initial = new Promise((resolve) => { releaseInitial = resolve; });
let snapshot = initial;
mockModule("services/auditService.js", { onAuditLog: (callback) => { auditListener = callback; return () => { auditListener = null; }; } });
mockModule("services/printJobRealtimeService.js", {
  onPrintJobRealtimeEvent: (callback) => { printListener = callback; return () => { printListener = null; }; },
  canUserReceivePrintJobEvent: require("../dist/services/printJobRealtimeService").canUserReceivePrintJobEvent,
});
mockModule("services/dashboardSnapshotService.js", {
  dashboardAuditRoutingKey: req => req.selected,
  matchesDashboardAuditScope: (req, id) => req.user.role === "MANUFACTURER_ADMIN" || id === req.user.licenseeId,
  authorizeDashboardStream: async () => snapshot,
  getDashboardSnapshot: () => snapshot,
  canDeliverDashboardAuditDelta: async (req, licenseeId) => {
    checks++;
    await gate;
    return !req.revoked && req.user.licenseeId === licenseeId;
  },
});
const { dashboardEvents } = require("../dist/controllers/eventsController");

(async () => {
  const req = { user: { userId: "manufacturer-a", licenseeId: "tenant-a", role: "LICENSEE_ADMIN" } };
  const res = new EventEmitter();
  const writes = [];
  res.setHeader = () => undefined;
  res.flushHeaders = () => undefined;
  res.write = (chunk) => { writes.push(String(chunk)); return true; };
  res.status = () => res;
  res.end = () => res.emit("close");
  const running = dashboardEvents(req, res);
  assert(printListener && auditListener, "subscriptions must be established before the initial snapshot read");
  await printListener({ licenseeId: "tenant-a", batchId: "batch-a", type: "print_job.created" });
  releaseInitial({ totalQRCodes: 1, activeLicensees: 1, manufacturers: 1, totalBatches: 1, qr: {} });
  await running;
  assert(writes.join("").includes('"reason":"initial_race"'), "a committed change during initial load must cause refresh");

  const count = () => writes.filter((chunk) => chunk.includes('"type":"summary.refresh"')).length;
  const before = count();
  await printListener({ licenseeId: "tenant-b", batchId: "batch-b", type: "print_job.created" });
  assert.equal(count(), before, "other tenant print events must be filtered");
  await printListener({ licenseeId: "tenant-a", batchId: "batch-a", type: "print_job.created" });
  assert.equal(count(), before + 1);
  assert(!writes.join("").includes("batch-a"), "refresh hints do not need a batch identifier");
  const print = () => printListener({ licenseeId: "tenant-a", type: "print_job.created" });
  let grant;
  gate = new Promise(resolve => { grant = resolve; });
  const burstStart = checks;
  const printing = Array.from({ length: 100 }, print);
  req.revoked = true;
  grant();
  await Promise.all(printing);
  assert.equal(checks - burstStart, 2, "one active and one trailing governed refresh");
  assert.equal(count(), before + 1, "revocation during a pending check denies both hints");
  assert(!writes.join("").includes("audit.delta"), "print hints are never durable audit deltas");
  req.revoked = false;
  gate = undefined;
  req.user.role = "MANUFACTURER_ADMIN";
  await printListener({ manufacturerId: "manufacturer-b", licenseeId: "tenant-a", type: "print_job.created" });
  assert.equal(count(), before + 1, "a linked brand alone must not deliver another manufacturer's print signal");
  await auditListener({ id: "audit-a", licenseeId: "tenant-a", entityType: "Batch", action: "ALLOCATED", details: { private: "audit-detail" } });
  assert.equal(count(), before + 2);
  assert(!writes.join("").includes('"reason":"personal_activity"'), "activity with no actor is never personal");
  await auditListener({ licenseeId: "tenant-a", userId: "manufacturer-b", entityType: "Batch", action: "ALLOCATED" });
  assert(!writes.join("").includes('"reason":"personal_activity"'), "another manufacturer's action is never personal");
  const beforeReads = checks;
  for (const action of ["AUDIT_LOGS_READ", "DASHBOARD_SNAPSHOT_READ"]) {
    await auditListener({ licenseeId: "tenant-a", userId: req.user.userId, action });
  }
  assert.equal(checks, beforeReads, "reads excluded from personal activity need no delivery check");
  assert(!writes.join("").includes('"reason":"personal_activity"'), "activity reads cannot trigger their own refresh");
  await auditListener({ licenseeId: "tenant-a", userId: req.user.userId, entityType: "Batch", action: "ALLOCATED" });
  assert(writes.join("").includes('"reason":"personal_activity"'), "personal activity triggers an authenticated re-read");
  assert(!writes.join("").includes("audit-detail"), "manufacturer dashboard must not receive audit details");
  req.user.role = "LICENSEE_ADMIN";
  await auditListener({ id: "audit-b", licenseeId: "tenant-a", entityType: "Batch", action: "ALLOCATED" });
  assert(writes.join("").includes('"type":"audit.delta"'));
  const deltas = () => writes.filter((chunk) => chunk.includes('"type":"audit.delta"')).length;
  req.user.role = "ORG_ADMIN";
  await auditListener({ id: "read-event", licenseeId: "tenant-a", action: "AUDIT_LOGS_READ" });
  assert(writes.join("").includes("read-event"), "admin audit records are never collapsed");
  const beforeOrgAdmin = deltas();
  await auditListener({ id: "audit-org", licenseeId: "tenant-a", entityType: "Batch", action: "ALLOCATED" });
  assert.equal(deltas(), beforeOrgAdmin + 1, "organization admins must receive governed audit deltas");
  let release;
  gate = new Promise(resolve => { release = resolve; });
  checks = 0;
  const burst = Array.from({ length: 10 }, (_, index) =>
    auditListener({ id: "ordered-" + index, licenseeId: "tenant-a", action: "ALLOCATED" }));
  for (let i = 0; i < 100; i++) await auditListener({ licenseeId: "tenant-b" });
  assert(auditListener, "foreign events must not exhaust the tenant queue");
  release();
  await Promise.all(burst);
  assert.equal(checks, 10);
  assert.deepEqual(writes.join("").match(/ordered-\d+/g), burst.map((_, i) => "ordered-" + i));

  req.user.role = "MANUFACTURER_ADMIN";
  gate = new Promise(resolve => { release = resolve; });
  checks = 0;
  const refresh = (licenseeId = "tenant-a") => auditListener({ licenseeId, action: "ALLOCATED", entityType: "Batch" });
  const starting = count();
  const pending = Array.from({ length: 100 }, () => refresh());
  const denied = refresh("tenant-b");
  const trailing = refresh();
  const concurrent = checks;
  release();
  await Promise.all([...pending, denied, trailing]);
  assert.equal(concurrent, 1);
  assert.equal(checks, 4, "only adjacent pending manufacturer signals can coalesce");
  assert.equal(count(), starting + 3);

  gate = new Promise(resolve => { release = resolve; });
  checks = 0;
  const closing = [refresh(), refresh()];
  res.end();
  release();
  await Promise.all(closing);
  assert.equal(checks, 1);
  assert.equal(count(), starting + 3);
  assert.equal(auditListener, null);
  assert.equal(printListener, null);

  snapshot = new Promise((resolve) => { releaseInitial = resolve; });
  const foreignWrites = [];
  const foreignRes = new EventEmitter();
  foreignRes.setHeader = res.setHeader;
  foreignRes.flushHeaders = res.flushHeaders;
  foreignRes.write = (chunk) => { foreignWrites.push(String(chunk)); return true; };
  foreignRes.status = () => foreignRes;
  foreignRes.end = () => foreignRes.emit("close");
  const foreignRunning = dashboardEvents({ user: { licenseeId: "tenant-a", role: "LICENSEE_ADMIN" } }, foreignRes);
  await auditListener({ id: "foreign-audit", licenseeId: "tenant-b", entityType: "Batch", action: "ALLOCATED" });
  releaseInitial({ totalQRCodes: 1, activeLicensees: 1, manufacturers: 1, totalBatches: 1, qr: {} });
  await foreignRunning;
  assert(!foreignWrites.join("").includes('"reason":"initial_race"'), "foreign tenant activity must not dirty the initial snapshot");
  foreignRes.writableNeedDrain = true;
  await auditListener({ licenseeId: "tenant-a" });
  assert.equal(auditListener, null, "a blocked client must reconnect");
  foreignRes.end();
  gate = new Promise(resolve => { release = resolve; });
  await dashboardEvents({ user: { licenseeId: "tenant-a", role: "LICENSEE_ADMIN" } }, foreignRes);
  assert.equal(auditListener, null);
  foreignRes.writableNeedDrain = false;
  await dashboardEvents({ user: { licenseeId: "tenant-a", role: "LICENSEE_ADMIN" } }, foreignRes);
  const overflow = Array.from({ length: 34 }, (_, i) => auditListener({ id: i, licenseeId: "tenant-a" }));
  assert.equal(auditListener, null, "a saturated queue must close");
  release();
  await Promise.all(overflow);
  snapshot = new Promise(resolve => { releaseInitial = resolve; });
  const changes = new EventEmitter();
  const hints = [];
  Object.assign(changes, {
    setHeader: res.setHeader, flushHeaders: res.flushHeaders, status: () => changes,
    end: () => changes.emit("close"), write: line => { hints.push(String(line)); return true; },
  });
  const subscribing = dashboardEvents({ user: { licenseeId: "tenant-a", role: "LICENSEE_ADMIN" }, query: { view: "changes" } }, changes);
  await auditListener({ id: "during-handshake", licenseeId: "tenant-a", entityType: "Batch" });
  assert(!hints.join("").includes('"type":"ready"'));
  releaseInitial();
  await subscribing;
  assert.match(hints.join(""), /"type":"ready".*"reason":"initial_race"/s);
  assert(!hints.join("").includes('"type":"snapshot"'));
  changes.end();
  assert.equal(auditListener, null);
  console.log("dashboard event stream tests passed");
})().catch((error) => { console.error(error); process.exitCode = 1; });
