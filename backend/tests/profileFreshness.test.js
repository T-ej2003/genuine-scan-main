const assert = require("node:assert/strict");
const test = require("node:test");
const context = require("../dist/rls-waves/session-b/b01/canonicalAuthContext");
const { updateMyProfile } = require("../dist/controllers/accountController");

test("freshness expiring between middleware and profile SQL requests the role's verification", async t => {
  let checks = 0;
  t.mock.method(context, "withDatabaseAuthenticatedSession", async (_, options, run) => {
    assert.equal(options.purpose, "account-profile-update");
    return run({ $queryRaw: async sql => {
      assert.match(sql.join("?"), /require_recent_sensitive_session/);
      checks++;
      return [{ authorized: false }];
    } });
  });
  for (const role of ["LICENSEE_ADMIN", "MANUFACTURER", "MANUFACTURER_ADMIN", "MANUFACTURER_USER",
    "ORG_ADMIN", "SUPER_ADMIN", "PLATFORM_SUPER_ADMIN"]) {
    const res = { status(code) { this.code = code; return this; }, json(value) { this.body = value; } };
    await updateMyProfile({ user: { userId: "actor", sessionId: "session", role },
      requestId: "profile-test", body: { name: "Profile test" } }, res);
    assert.equal(res.code, 428, role);
    assert.equal(res.body.code, "STEP_UP_REQUIRED");
    assert.equal(res.body.data.stepUpMethod, ["ORG_ADMIN", "SUPER_ADMIN", "PLATFORM_SUPER_ADMIN"].includes(role)
      ? "ADMIN_MFA" : "PASSWORD_REAUTH");
  }
  assert.equal(checks, 7);
});
