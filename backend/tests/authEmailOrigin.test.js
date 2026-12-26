const assert = require("node:assert/strict");
const { resolveWebAppBaseUrl } = require("../dist/services/auth/authEmailService");
process.env.NODE_ENV = "production";
delete process.env.PUBLIC_ADMIN_WEB_BASE_URL;
for (const value of ["", "https://localhost", "http://app.example", "https://staging.example", "https://app.example@other.example", "https://app.example/path", "https://app.example/?next=x"]) {
  process.env.WEB_APP_BASE_URL = value;
  assert.throws(resolveWebAppBaseUrl);
}
process.env.WEB_APP_BASE_URL = "https://app.example/";
assert.equal(resolveWebAppBaseUrl(), "https://app.example");
