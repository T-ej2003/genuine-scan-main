import assert from "node:assert/strict";
import { namedFunctionContractFor } from "./named-sql-function-contracts.mjs";

// These are B03 function owners, never the retired B02 controller reads.
// PLATFORM_SUPER_ADMIN is independently named in all four predecessor routines.
const roles = "('SUPER_ADMIN','PLATFORM_SUPER_ADMIN')";
const read = " NOT IN ('support-ticket-read','support-ticket-update')";
const tickets = [
  ["list_support_tickets", read, "WHERE (p_licensee_id='__platform_all__' OR t.\"licenseeId\"=p_licensee_id)"],
  ["get_support_ticket", read, "WHERE t.id=p_ticket_id;"],
  ["update_support_ticket", "<>'support-ticket-update'", "WHERE t.id=p_ticket_id FOR UPDATE;", "SUPPORT_TICKET_UPDATED"],
  ["add_support_ticket_message", "<>'support-ticket-message'", "WHERE t.id=p_ticket_id;", "SUPPORT_TICKET_MESSAGE_ADDED"],
];

function body(sql, operation) {
  const parts = sql.split("CREATE OR REPLACE FUNCTION app_rls.b03_" + operation + "(");
  assert.equal(parts.length, 2, operation + " requires exactly one definition");
  return parts[1].split("$fn$;")[0];
}

export function validatePlatformSupport(workflows, sql) {
  for (const [operation, purpose, selector, audit] of tickets) {
    const name = "app_rls.b03_" + operation;
    const suffix = operation.replaceAll("_", "-");
    const owner = "workflow-internal-backend-src-rls-waves-session-b-b03-repository-functions-ts-" + suffix;
    const contract = namedFunctionContractFor(name);
    assert.deepEqual(contract.canonicalWorkflowIds, [owner]);
    const workflow = workflows.find(w => w.id === owner);
    assert.deepEqual(workflow.runtimeIdentities, ["identity-authenticated-app"]);
    assert.deepEqual(workflow.supportingEvidence.map(e => e.method), contract.tableCommands.map(() => "$function:" + name));
    if (!audit) {
      const legacy = workflows.find(w => w.id === "workflow-http-backend-src-controllers-support-controller-ts-" + suffix);
      assert.equal(legacy.platformReadScopeClass, "licensee-bounded-read");
    }
    const routine = body(sql, operation);
    const checks = [
      "SELECT * INTO actor FROM app_rls.b03_require_authenticated_actor(p_request_id);",
      "IF actor.role NOT IN " + roles + "\n     OR current_setting('app.purpose',true)" + purpose,
      "RAISE EXCEPTION 'B03_SUPPORT_TICKET_DENIED' USING ERRCODE='42501';",
      "PERFORM 1 FROM app_rls.require_recent_mfa_session(\n    current_setting('app.auth_session_id',true),clock_timestamp()::timestamp without time zone,30",
      "IF NOT FOUND THEN\n    RAISE EXCEPTION 'B03_SUPPORT_TICKET_DENIED' USING ERRCODE='42501';",
      selector,
    ];
    if (audit) checks.push('INSERT INTO public."AuditLog"', "actor.user_id", "'" + audit + "'");
    let offset = 0;
    for (const check of checks) {
      const pos = routine.indexOf(check, offset);
      assert(pos >= 0, name + " missing or reordered " + check);
      offset = pos + check.length;
    }
    assert(!routine.includes('"SupportIssueReport"'), name + " cannot inherit screenshot authority");
  }
  const screenshot = body(sql, "support_issue_screenshot_access");
  assert(screenshot.includes("app_rls.revalidate_authenticated_actor("));
  assert(screenshot.includes("AND (actor.role IN " + roles + ' OR\n      (r."reporterUserId"=actor."userId" AND r."licenseeId"=actor."licenseeId"))'));
}
