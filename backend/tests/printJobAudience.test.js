const assert = require("node:assert/strict");
const service = require("../dist/services/notificationService");
const calls = [];
service.createRoleNotifications = async input => { calls.push(input); };
const { notifySystemPrintEvent } = require("../dist/controllers/print-job/shared");
(async () => {
  const input = { databaseBoundary: {}, orgId: "org", licenseeId: "tenant", type: "system_print_job_created" };
  await notifySystemPrintEvent(input);
  await notifySystemPrintEvent({ ...input, orgId: null });
  await notifySystemPrintEvent({ ...input, licenseeId: null });
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0], { ...input, title: undefined, body: undefined, data: null, audience: "MANUFACTURER", channels: ["WEB"] });
  service.createRoleNotifications = async () => { throw Error("B03_DENIED"); };
  await assert.rejects(notifySystemPrintEvent(input), /B03_DENIED/);
})().catch(error => { console.error(error); process.exitCode = 1; });
