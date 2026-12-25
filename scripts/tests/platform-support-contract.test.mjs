import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { validatePlatformSupport } from "../rls/lib/platform-support-contract.mjs";

const { workflows } = JSON.parse(fs.readFileSync("documents/security/rls-program/workflows.json"));
const sql = fs.readFileSync("backend/src/rls-waves/session-b/b03/b03AuthenticatedFunctions.sql", "utf8");

test("platform ticket owners and reporter attachments remain independent", () => {
  validatePlatformSupport(workflows, sql);
});

test("each ticket entry point independently requires verified actor, role and recent MFA", () => {
  for (const op of ["list_support_tickets", "get_support_ticket", "update_support_ticket", "add_support_ticket_message"]) {
    const start = sql.indexOf("CREATE OR REPLACE FUNCTION app_rls.b03_" + op + "(");
    for (const [check, replacement] of [
      ["b03_require_authenticated_actor", "wrong_actor"],
      ["'SUPER_ADMIN','PLATFORM_SUPER_ADMIN'", "'SUPER_ADMIN','PLATFORM_SUPER_ADMIN','ORG_ADMIN'"],
      ["IF NOT FOUND THEN", "IF false THEN"],
      ["require_recent_mfa_session", "missing_mfa"],
    ]) {
      const altered = sql.slice(0, start) + sql.slice(start).replace(check, replacement);
      assert.throws(() => validatePlatformSupport(workflows, altered), new RegExp("b03_" + op));
    }
  }
  assert.throws(() => validatePlatformSupport(workflows, sql.replaceAll('r."reporterUserId"=actor."userId" AND r."licenseeId"=actor."licenseeId"))', 'true))')));
});
