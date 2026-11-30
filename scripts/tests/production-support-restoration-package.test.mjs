import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { buildSupportRestorationSql, readSupportCatalogueSql } from "../aws/production-support-restoration-package.mjs";

const require = createRequire(import.meta.url);
const candidateHarness = require("../../backend/tests/helpers/p2TestDb.js");
const sourceSha = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
const predecessorSha = "76e2f2b6b956cd40d837ba873e6ef46d491bdc2e";
const adminUrl = process.env.MSCQR_SUPPORT_TRANSITION_POSTGRES18_ADMIN_URL;
const psql = (url, input) => execFileSync("psql", [url, "-X", "-qAt", "-v", "ON_ERROR_STOP=1"], {
  input, encoding: "utf8", stdio: ["pipe", "pipe", "pipe"],
}).trim();
const fingerprint = (url) => psql(url, readSupportCatalogueSql);
const build = (direction, predecessorFingerprint, successorFingerprint, certify) =>
  buildSupportRestorationSql({ direction, sourceSha, predecessorFingerprint, successorFingerprint, certify });

test("Support production package scopes DDL to the approved database, roles and objects", () => {
  const [before, after] = ["1".repeat(64), "2".repeat(64)];
  const forward = build("forward", before, after);
  assert.match(forward, /current_database\(\) <> 'mscqr_production_rls_green_phase2'/);
  assert.match(forward, /session_user <> 'mscqr_prod_admin'/);
  assert.match(forward, /GRANT EXECUTE ON FUNCTION app_rls\.b03_request_access_review\([^\n]+ TO "mscqr_prd_rls_phase2_app";/);
  assert.match(forward, /REVOKE CREATE ON SCHEMA app_rls FROM "mscqr_prd_rls_phase2_auth_owner";/);
  assert.doesNotMatch(forward, /CREATE POLICY "b03_authenticated_|DISABLE ROW LEVEL SECURITY|GRANT .*TABLE.* TO "mscqr_prd_rls_phase2_app"/);
  const rollback = build("rollback", before, after);
  assert.match(rollback, /DROP FUNCTION app_rls\.b03_request_access_review\(/);
  assert.match(rollback, /REVOKE SELECT \("referenceCode"/);
  assert.doesNotMatch(rollback, /REVOKE SELECT \("id"|DROP POLICY "b03_authenticated_|GRANT CREATE ON SCHEMA/);
  assert.throws(() => build("forward", before, before));
  assert.throws(() => build("forward", "unbound", after));
});

test("Support transition and reverse match both installed catalogues on disposable PostgreSQL", { skip: !adminUrl }, () => {
  const workspace = fs.mkdtempSync(path.join(os.tmpdir(), "mscqr-support-transition-"));
  process.env.P2_TEST_DATABASE_ADMIN_URL = adminUrl;
  const snapshot = (harness, verify) => {
    const info = harness.resolveP2TestDatabase();
    try {
      const urls = harness.runGeneratedRlsSchemaSetup(info);
      return verify(urls);
    } finally {
      harness.dropP2TestDatabase(info);
    }
  };
  try {
    const archive = path.join(workspace, "predecessor.tar");
    execFileSync("git", ["archive", "--output", archive, predecessorSha, "backend/prisma", "backend/prisma.config.ts",
      "backend/tests/helpers/p2TestDb.js", "backend/tests/helpers/testDbSafetyGuard.js",
      "scripts/p2-postgres18-init.sql", "scripts/rls/sql/generated"]);
    execFileSync("tar", ["-xf", archive, "-C", workspace]);
    fs.symlinkSync(path.resolve("backend/node_modules"), path.join(workspace, "backend/node_modules"));
    const priorHarness = require(path.join(workspace, "backend/tests/helpers/p2TestDb.js"));
    const after = snapshot(candidateHarness, ({ administratorUrl }) => fingerprint(administratorUrl));
    snapshot(priorHarness, ({ administratorUrl, seedUrl, runtimeUrl, preauthUrl }) => {
      assert.match(psql(administratorUrl, "SHOW server_version;"), /^18\./);
      const before = fingerprint(administratorUrl);
      const forward = build("forward", before, after, true);
      const rollback = build("rollback", before, after, true);
      psql(seedUrl, `INSERT INTO public."RequestAccess" ("id","referenceCode","fullName","workEmail","companyName","roleTitle","country","monthlyGarmentVolume","message","updatedAt")
        VALUES ('disposable-support-sentinel','RA-DISPOSABLE','Test Operator','nobody@example.invalid','Test Company','Test Role','GB','1','Preserve data',now());`);
      const readRow = () => psql(seedUrl, `SELECT to_jsonb(r) FROM public."RequestAccess" r WHERE id='disposable-support-sentinel';`);
      const original = readRow();
      assert.ok(original);
      assert.throws(() => psql(runtimeUrl, forward), /SUPPORT_RESTORATION_EXECUTOR_INVALID|permission denied/);
      assert.throws(() => psql(administratorUrl, build("forward", "0".repeat(64), after, true)), /SUPPORT_RESTORATION_CATALOGUE_MISMATCH/);
      assert.throws(() => psql(administratorUrl, build("forward", before, "0".repeat(64), true)), /SUPPORT_RESTORATION_CATALOGUE_MISMATCH/);
      assert.equal(fingerprint(administratorUrl), before);
      psql(administratorUrl, forward);
      assert.equal(fingerprint(administratorUrl), after);
      const routineOid = () => psql(administratorUrl, `SELECT p.oid FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='app_rls' AND p.proname='b03_request_access_review';`);
      const oid = routineOid();
      psql(administratorUrl, forward);
      assert.equal(routineOid(), oid);
      assert.equal(fingerprint(administratorUrl), after);
      assert.throws(() => psql(runtimeUrl, 'SELECT id FROM public."RequestAccess";'), /permission denied/);
      assert.throws(() => psql(preauthUrl, "SELECT app_rls.b03_request_access_review(NULL,1,0,NULL,NULL,false,NULL,false,'probe');"), /permission denied/);
      assert.equal(readRow(), original);
      psql(administratorUrl, rollback);
      psql(administratorUrl, rollback);
      assert.equal(fingerprint(administratorUrl), before);
      assert.equal(readRow(), original);
      psql(administratorUrl, forward);
      assert.equal(fingerprint(administratorUrl), after);
    });
  } finally {
    fs.rmSync(workspace, { recursive: true, force: true });
  }
});
