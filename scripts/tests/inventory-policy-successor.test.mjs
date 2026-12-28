import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

test("inventory successor only fences inactive workflows and retains every prior USING clause", () => {
  const read = name => readFileSync(new URL("../../documents/security/rls-program/inventory-gate-review/" + name, import.meta.url), "utf8");
  const manifest = JSON.parse(read("manifest.json"));
  const checksum = text => createHash("sha256").update(text).digest("hex");
  const old = read("rollback.sql");
  assert.equal(checksum(old), manifest.sqlSha256.rollback);
  assert.equal(manifest.productionAuthorized, false);
  const contexts = {
    tenant_directory: ["tenant_directory_operation"],
    qr_system: ["qr_operation", "analytics_rollup_operation"],
    printing_lifecycle: ["printing_session_id", "printing_operation"],
    printing_run_projection: ["printing_operation"],
  };
  const prior = old.trimEnd().split(";\n");
  assert.equal(prior.length, Object.keys(contexts).length);
  const expected = Object.entries(contexts).map(([workflow, keys], i) => {
    const prefix = 'ALTER POLICY "' + workflow + '_qrcode_select" ON public."QRCode" USING ';
    assert.ok(prior[i].startsWith(prefix));
    const body = prior[i].slice(prefix.length).replace(/;$/, "");
    const checks = keys.map(key => {
      const setting = "current_setting('app." + key + "',true)";
      assert.ok(body.includes(setting));
      return "coalesce(" + setting + ",'') <> ''";
    });
    return prefix + "((SELECT " + checks.join(" OR ") + ") AND " + body + ");\n";
  }).join("");
  assert.equal(read("forward.sql"), expected);
  assert.equal(checksum(expected), manifest.sqlSha256.forward);
});
