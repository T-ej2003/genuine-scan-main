const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const { test } = require("node:test");
const stub = (name, exports) => {
  const id = require.resolve("../dist/services/" + name);
  require.cache[id] = { id, filename: id, loaded: true, exports };
};
const streams = new Set();
let active = 0, peak = 0, calls = 0;
stub("auditService", { onAuditLog: cb => { streams.add(cb); return () => streams.delete(cb); } });
const printers = new Set();
stub("printJobRealtimeService", {
  onPrintJobRealtimeEvent: cb => { printers.add(cb); return () => printers.delete(cb); },
  canUserReceivePrintJobEvent: req => req.printEligible,
});
stub("dashboardSnapshotService", {
  getDashboardSnapshot: async () => ({ qr: {} }),
  dashboardAuditRoutingKey: req => req.selected,
  matchesDashboardAuditScope: (req, tenant) => !req.selected || req.selected === tenant, // Unselected manufacturer can have multiple linked tenants.
  canDeliverDashboardAuditDelta: async (req, tenant) => {
    calls++;
    req.admittedAt = calls;
    peak = Math.max(peak, ++active);
    await new Promise(resolve => setImmediate(resolve));
    active--;
    return req.allowed && req.user.licenseeId === tenant;
  },
});
const { dashboardEvents } = require("../dist/controllers/eventsController");
async function connect(i) {
  const req = { allowed: true, user: { role: "MANUFACTURER_ADMIN", userId: String(i), licenseeId: String(i % 4) } };
  const res = new EventEmitter();
  res.setHeader = () => {};
  res.end = () => res.emit("close");
  res.refreshes = 0;
  res.write = chunk => { if (chunk.includes("summary.refresh")) res.refreshes++; return true; };
  await dashboardEvents(req, res);
  return { req, res };
}
const broadcast = event => Promise.all(Array.from(streams, cb => cb(event)));
test("independent Dashboard streams bound scope checks and drop closed or revoked recipients", async () => {
  for (const size of [1, 10, 50, 100, 520]) {
    const clients = await Promise.all(Array.from({ length: size }, (_, i) => connect(i)));
    try {
      peak = calls = 0;
      await broadcast({ licenseeId: "0", entityType: "Support", action: "UPDATE", userId: "other" });
      const irrelevant = calls;
      peak = calls = 0;
      const signal = { licenseeId: "0", entityType: "Batch", action: "ALLOCATED" };
      const pending = broadcast(signal);
      if (size > 1) {
        clients.at(-1).res.end();
        clients[0].req.allowed = false;
      }
      await pending;
      console.log({ size, irrelevant, calls, peak });
      assert.equal(irrelevant, 0);
      assert(peak <= 2);
      assert.equal(active, 0);
      assert.equal(calls, size > 2 ? size - 1 : size);
      clients.forEach(({res}, i) => assert.equal(res.refreshes, Number(i % 4 === 0 && (i > 0 || size === 1))));
      clients[0].req.allowed = true;
      await broadcast({ licenseeId: "0", entityType: "Support", userId: "0", action: "UPDATE" });
      assert.equal(clients[0].res.refreshes, size === 1 ? 2 : 1);
      clients[0].res.writableNeedDrain = true;
      await broadcast(signal);
      clients.push(await connect(0));
      await broadcast(signal);
      assert.equal(clients.at(-1).res.refreshes, 1);
    } finally {
      clients.forEach(({res}) => res.end());
      assert.equal(streams.size, 0);
    }
  }
});

test("overflow closes the excess stream and queued work observes revocation", async () => {
  const clients = await Promise.all(Array.from({ length: 523 }, (_, i) => connect(i)));
  try {
    calls = peak = 0;
    const pending = broadcast({ licenseeId: "0", entityType: "Batch", action: "ALLOCATED" });
    assert.equal(peak, 2);
    assert.equal(streams.size, 522);
    clients[4].req.allowed = false;
    clients[8].res.end();
    await pending;
    assert.equal(calls, 521);
    assert.equal(active, 0);
    assert.equal(clients[4].res.refreshes, 0);
    assert.equal(clients[8].res.refreshes, 0);
    assert.equal(clients[12].res.refreshes, 1);
  } finally {
    clients.forEach(({res}) => res.end());
    assert.equal(streams.size, 0);
  }
});

test("a quiet tenant need not drain a busy tenant's backlog first", async () => {
  const clients = await Promise.all(Array.from({ length: 50 }, (_, i) => connect(i * 4)));
  clients.push(await connect(1));
  try {
    calls = peak = 0;
    for (const { req } of clients) req.selected = req.user.licenseeId;
    await Promise.all(["0", "1"].map(licenseeId =>
      broadcast({ licenseeId, entityType: "Batch", action: "ALLOCATED" })));
    assert.equal(calls, clients.length);
    assert.equal(peak, 2);
    assert(clients.at(-1).req.admittedAt <= 4);
    assert(clients.every(({ res }) => res.refreshes === 1));
  } finally {
    clients.forEach(({ res }) => res.end());
  }
});

test("only manufacturer hints already waiting for the same tenant share a fresh check", async () => {
  const clients = await Promise.all([0, 4, 8, 12].map(connect));
  try {
    calls = peak = 0;
    const event = (entityType, licenseeId = "0") => broadcast({ licenseeId, entityType, action: "UPDATE" });
    const work = [event("Batch"), event("PrintJob"), event("QRCode", "1")];
    clients[3].req.allowed = false;
    await Promise.all(work);
    // Two active streams need a new check for the second signal. Two waiting
    // streams can check both together. Each foreign scope still gets checked.
    assert.equal(calls, 10);
    assert.deepEqual(clients.map(({ res }) => res.refreshes), [2, 2, 2, 0]);
    assert.equal(active, 0);
  } finally {
    clients.forEach(({ res }) => res.end());
  }
});

test("a burst from different actors cannot evict a manufacturer stream with equivalent refreshes", async () => {
  const { res } = await connect(0);
  try {
    calls = peak = 0;
    const signal = userId => broadcast({ licenseeId: "0", entityType: "Batch", action: "UPDATE", userId });
    const first = signal("other");
    const queued = Array.from({ length: 100 }, (_, i) => signal(String(i + 1)));
    queued.push(signal("0"));
    await Promise.all([first, ...queued]);
    assert.equal(streams.size, 1);
    assert.equal(calls, 2);
    assert.equal(res.refreshes, 3); // In flight, trailing counter refresh, personal activity
    await signal("other");
    assert.equal(calls, 3);
    assert.equal(res.refreshes, 4);
  } finally {
    res.end();
  }
});

test("only queued copies of the identical event and manufacturer session share admission", async () => {
  const clients = await Promise.all([4, 8, 0, 0, 0, 12].map(connect));
  const [, , leader, tab, rotated, other] = clients;
  for (const client of [leader, tab, rotated, other]) {
    Object.assign(client.req.user, { sessionId: "same", sessionStage: "ACTIVE", authAssurance: "PASSWORD" });
    client.req.databaseSessionCapability = "x".repeat(43);
  }
  rotated.req.databaseSessionCapability = "y".repeat(43);
  const event = () => ({ licenseeId: "0", entityType: "Batch", action: "UPDATE" });
  try {
    calls = peak = 0;
    await Promise.all([broadcast(event()), broadcast({ ...event(), entityType: "PrintJob" })]);
    assert.equal(calls, 7); // two admitted twice, one pair, rotated session, other actor
    assert.ok(clients.every(c => c.res.refreshes === 2));
    assert.equal(peak, 2);
    leader.req.allowed = tab.req.allowed = false;
    await broadcast(event());
    assert.equal(tab.res.refreshes, 2);
    assert.equal(other.res.refreshes, 3);
    leader.req.allowed = tab.req.allowed = true;
    const inFlight = broadcast(event());
    leader.res.end();
    await inFlight;
    assert.equal(leader.res.refreshes, 2);
    assert.equal(tab.res.refreshes, 3);
    assert.equal(active, 0);
  } finally {
    clients.forEach(c => c.res.end());
  }
});

test("print invalidations join only pending identical tabs after individual print routing", async () => {
  const clients = await Promise.all([4, 8, 0, 0, 0, 12, 0].map(connect));
  const [, , first, second, rotated, other, excluded] = clients;
  for (const { req } of clients) {
    req.printEligible = req !== excluded.req;
    Object.assign(req.user, { sessionId: "same", sessionStage: "ACTIVE", authAssurance: "PASSWORD" });
    req.databaseSessionCapability = "x".repeat(43);
  }
  rotated.req.databaseSessionCapability = "y".repeat(43);
  const event = { licenseeId: "0" };
  const send = () => Promise.all(Array.from(printers, cb => cb(event)));
  try {
    calls = peak = 0;
    await send();
    assert.equal(calls, 5);
    assert.equal(peak, 2);
    assert.deepEqual(clients.map(c => c.res.refreshes), [1, 1, 1, 1, 1, 1, 0]);
    const replay = send();
    first.req.allowed = second.req.allowed = false;
    await replay;
    assert.equal(calls, 10);
    assert.equal(second.res.refreshes, 1);
    assert.equal(other.res.refreshes, 2);
    assert.equal(rotated.res.refreshes, 2);
  } finally {
    clients.forEach(c => c.res.end());
    assert.equal(printers.size, 0);
  }
});
