const assert = require("node:assert/strict");
const test = require("node:test");
const redis = require("../dist/services/redisService");
const { getOrComputeVersionedCache } = require("../dist/services/versionedCacheService");

test("delayed same-version miss shares computation until publication without crossing scopes", async t => {
  let version = 1, computations = 0;
  const started = Promise.withResolvers();
  const publish = Promise.withResolvers();
  const client = {
    get: async key => key.endsWith(":version") ? String(version) : null,
    set: async () => {
      started.resolve();
      await publish.promise;
    },
  };
  t.mock.method(redis, "isRedisConfigured", () => true);
  t.mock.method(redis, "getRedisClient", async () => client);
  const read = key => getOrComputeVersionedCache("dashboard", key, 5, async () => ++computations);
  const first = read("actor-a");
  await started.promise;
  const second = read("actor-a");
  const other = read("actor-b");
  await new Promise(resolve => setImmediate(resolve));
  version++;
  const invalidated = read("actor-a");
  publish.resolve();
  assert.deepEqual(await Promise.all([first, second, other, invalidated]), [1, 1, 2, 3]);
  assert.equal(computations, 3);
  client.set = async () => { throw new Error("publication failed"); };
  await assert.rejects(read("actor-a"), /publication failed/);
  client.set = async () => {};
  assert.equal(await read("actor-a"), 5);
});
