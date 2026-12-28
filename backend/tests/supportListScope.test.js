const assert = require("node:assert/strict");
const { test } = require("node:test");
const { UserRole } = require("@prisma/client");
const { requirePlatformAdmin } = require("../dist/middleware/rbac");
const { listSupportTickets } = require("../dist/controllers/supportController");

function response() {
  return {
    status(code) { this.code = code; return this; },
    json(body) { this.body = body; },
  };
}

test("only the two explicitly authorised platform roles reach ticket controllers", () => {
  for (const role of Object.values(UserRole)) {
    const res = response();
    requirePlatformAdmin({ user: { role } }, res, () => { res.code = 200; });
    assert.equal(res.code, ["SUPER_ADMIN", "PLATFORM_SUPER_ADMIN"].includes(role) ? 200 : 403, role);
  }
  const res = response();
  requirePlatformAdmin({}, res, () => assert.fail("missing actor"));
  assert.equal(res.code, 401);
});

test("missing or conflicting ticket selectors cannot turn into platform reads", async () => {
  const licenseeId = "55555555-aaaa-4111-8111-111111111111";
  for (const query of [{}, { scope: "platform", licenseeId }, { licenseeId: "__platform_all__" }]) {
    const res = response();
    await listSupportTickets({ user: { role: "SUPER_ADMIN" }, query }, res);
    assert.equal(res.code, 400);
  }
});
