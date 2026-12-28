const assert = require("node:assert/strict");
const express = require("express");
const { once } = require("node:events");
const { test } = require("node:test");

// Never connect to an ambient Redis instance. Run the distributed case only
// against the disposable loopback store started by the local test runner.
process.env.IP_HASH_SALT = require("node:crypto").randomBytes(32).toString("hex");
delete process.env.REDIS_HOST;
delete process.env.REDIS_URL;
const port = process.env.TEST_SESSION_REDIS_PORT;
if (port) {
  assert.match(port, /^\d{4,5}$/);
  process.env.REDIS_URL = "redis://127.0.0.1:" + port;
}


async function replica(t) {
  for (const name of ["services/redisService", "middleware/publicRateLimit", "middleware/sessionRateLimit"]) {
    delete require.cache[require.resolve("../dist/" + name)];
  }
  const { getRedisClient, closeRedisConnections } = require("../dist/services/redisService");
  t.after(closeRedisConnections);
  const { sessionSourceLimits, checkSessionBudget, SessionLimitExceeded } = require("../dist/middleware/sessionRateLimit");
  const app = express();
  const verified = new Map();
  for (const action of ["refresh", "logout"]) {
    app.all("/" + action, ...sessionSourceLimits(action), async (req, res, next) => {
      const identity = verified.get(req.query.fixture);
      if (!identity) return res.sendStatus(401);
      try {
        await checkSessionBudget(req, res, action, ...identity);
        res.sendStatus(204);
      } catch (error) {
        if (error instanceof SessionLimitExceeded) return error.respond(req, res);
        next(error);
      }
    });
  }
  app.use((_error, _req, res, _next) => res.sendStatus(503));
  const server = app.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const call = async (user, session, action = "refresh", method = "POST") => {
    const fixture = String(verified.size);
    if (user) verified.set(fixture, [user, session]);
    const response = await fetch(`http://127.0.0.1:${server.address().port}/${action}?fixture=${fixture}`, { method });
    if (response.status !== 429) return response.status;
    assert.ok(Number(response.headers.get("retry-after")) > 0);
    return (await response.json()).scope;
  };
  return { call, redis: await getRedisClient() };
}

test("same network supports independent verified sessions with bounded bursts", async t => {
  const { call: first, redis } = await replica(t);
  const second = redis ? (await replica(t)).call : first;
  const call = i => i % 2 ? first : second;
  const users = Array.from({ length: 50 }, (_, i) => "tenant-" + (i % 4) + "-user-" + i);
  const results = await Promise.all(users.map((user, i) => call(i)(user, "same-time")));
  for (const n of [1, 5, 20, 50]) assert.deepEqual(results.slice(0, n), Array(n).fill(204));
  assert.equal(await first(null), "account.refresh:burst");
  // A refresh flood cannot consume the independent POST/DELETE logout budget.
  const tabs = await Promise.all(Array.from({ length: 7 }, (_, i) =>
    call(i)(users[0], "session", "logout", i % 2 ? "POST" : "DELETE")));
  assert.equal(tabs.filter(status => status === 204).length, 6);
  assert.equal(tabs.filter(status => status === "account.logout:session").length, 1);
  for (let i = 0; i < 5; i++) assert.equal(await call(i)(users[0], "other-" + i, "logout"), 204);
  assert.equal(await second(users[0], "new-device", "logout"), "account.logout:actor");
  assert.equal(await first(users[1], "session", "logout"), 204);
  if (!redis) return;
  const keys = await redis.keys("rl:public:account.*");
  assert.ok(keys.length > 100 && keys.length < 120);
  assert.ok(keys.every(key => !/tenant-|same-time|new-device/.test(key)));
  const burst = keys.find(key => key.includes("refresh:burst"));
  assert.ok(await redis.pttl(burst) > 0);
  await redis.pexpire(burst, 1);
  await new Promise(resolve => setTimeout(resolve, 20));
  assert.equal(await second(null), 401);
  assert.equal(await second(users[1], "same-time"), 204);
  const original = redis.call;
  try {
    redis.call = async (...args) => {
      // Let both network checks pass, then interrupt the verified account charge.
      if (args.some(arg => String(arg).includes("account.security:actor"))) throw new Error("store interrupted");
      return original.apply(redis, args);
    };
    assert.equal(await first(users[2], "same-time"), 503);
  } finally {
    redis.call = original;
  }
  assert.equal(await first(users[2], "same-time"), 204);
  for (let i = 0; i < 10; i++) assert.equal(await call(i)(users[2], "rotated-" + i), 204);
  assert.equal(await second(users[2], "new-device"), "account.security:actor");
});
