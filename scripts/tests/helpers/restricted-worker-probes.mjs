import assert from "node:assert/strict";

export function verifyRestrictedWorkers(execute) {
  const id = "'b0000000-0000-4000-a000-000000000001'";
  const call = (sql, context = true, role = "worker") => () => execute(`BEGIN;
    SET LOCAL SESSION AUTHORIZATION mscqr_prd_rls_phase2_${role};
    ${context ? `SET LOCAL app.system_identity='identity-worker';
      SET LOCAL app.job_type='SUPPORT_RESPONSE_EMAIL'; SET LOCAL app.request_id=${id};` : ""}
    SELECT ${sql}; ROLLBACK;`);
  const claim = (limit) => `count(*) FROM app_rls.b03_claim_support_response_emails(now()::timestamp,${limit})`;
  const print = (limit) => `app_rls.printing_worker_reconcile('RECONCILE_BATCHES',${id},${limit})`;
  const complete = `app_rls.b03_complete_support_response_email('unknown',${id},'SENT',NULL,NULL)`;
  assert.equal(call(claim(1))(), "0");
  assert.equal(call(print(1))(), "0");
  for (const query of [claim(1), complete, print(1)]) {
    for (const role of ["app", "preauth"]) assert.throws(call(query, true, role), /permission denied/i);
  }
  assert.throws(call(claim(1), false), /B03_SUPPORT_EMAIL_WORKER_DENIED/);
  assert.throws(call(complete), /B03_SUPPORT_EMAIL_WORKER_DENIED/);
  for (const limit of ["NULL", 0, 1001]) {
    assert.throws(call(claim(limit)), /B03_SUPPORT_EMAIL_WORKER_DENIED/);
    assert.throws(call(print(limit)), /PRINTING_WORKER_DENIED/);
  }
}
