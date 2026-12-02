import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { assertFrozenDbaPackage, verifyNativeDbaTask } from "../aws/production-native-dba-receipts.mjs";

const prefix = "arn:aws:ecs:eu-west-2:368992683803";
const clusterArn = `${prefix}:cluster/mscqr-prod-euw2-main`;
const taskArn = `${prefix}:task/mscqr-prod-euw2-main/${"a".repeat(32)}`;
const family = "mscqr-governed-dba-test";
const taskDefinitionArn = `${prefix}:task-definition/${family}:1`;
const imageDigest = `sha256:${"b".repeat(64)}`;
const log = { status: "MIGRATION_TRANSACTION_COMPLETE",
  sql_sha256: "c".repeat(64), source_sha: "25900e17e8a51e6811171d13095fa5507cbb0eb0",
  database_resource_id: "db-3C27FYJOJ2IY27X7QGQG5YB4IM" };
const from = Date.parse("2026-12-01T10:00:00Z");
const until = from + 300_000;
const executionArn = "arn:aws:iam::368992683803:user/test-execution-operator";

test("a substituted local package cannot pass the sealed manifest preflight", context => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "mscqr-sealed-package-test-"));
  context.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  fs.writeFileSync(path.join(directory, "forward-manifest.json"), JSON.stringify({ stageTransactions: [] }));
  assert.throws(() => assertFrozenDbaPackage(directory), /DBA package hash mismatch: forward-manifest.json/);
});

function fixture() {
  const expected = { family, containerDefinitions: [{ name: "catalogue",
    image: `immutable-registry/mscqr-backend@${imageDigest}` }], tags: [{ key: "Environment", value: "production" }] };
  const task = { taskArn, clusterArn, launchType: "FARGATE", lastStatus: "STOPPED",
    enableExecuteCommand: false, taskDefinitionArn, startedAt: new Date(from + 1000).toISOString(),
    stoppedAt: new Date(from + 4000).toISOString(),
    overrides: { containerOverrides: [{ name: "catalogue" }], inferenceAcceleratorOverrides: [] },
    containers: [{ imageDigest, name: "catalogue", exitCode: 0 }] };
  const definition = { ...structuredClone(expected), taskDefinitionArn, status: "ACTIVE" };
  const network = { awsvpcConfiguration: { assignPublicIp: "DISABLED", subnets: ["subnet-approved"], securityGroups: ["sg-approved"] } };
  const identity = { eventSource: "ecs.amazonaws.com", awsRegion: "eu-west-2", recipientAccountId: "368992683803",
    userIdentity: { arn: executionArn } };
  const registration = { ...structuredClone(identity), eventName: "RegisterTaskDefinition",
    requestParameters: { tags: expected.tags }, responseElements: { taskDefinition: definition } };
  const launch = { ...structuredClone(identity), eventName: "RunTask", requestParameters: { cluster: clusterArn,
    taskDefinition: taskDefinitionArn, enableExecuteCommand: false, count: 1, launchType: "FARGATE",
    networkConfiguration: structuredClone(network) }, responseElements: { tasks: [{ taskArn }] } };
  const events = [{ timestamp: from + 3000, message: JSON.stringify(log) }];
  const aws = (args) => {
    if (args[1] === "describe-tasks") return { tasks: [task], failures: [] };
    if (args[1] === "lookup-events") {
      const event = args[3].endsWith("RegisterTaskDefinition") ? registration : launch;
      return { Events: [{ CloudTrailEvent: JSON.stringify(event) }] };
    }
    assert.equal(args[1], "get-log-events");
    assert.ok(args.includes(`release-dba-migration/catalogue/${"a".repeat(32)}`));
    return { events };
  };
  return { task, definition, launch, events, verify: (overrides) => verifyNativeDbaTask({
    aws, taskArn, expected, network, executionArn, sqlSha256: log.sql_sha256,
    authorizedFrom: from, authorizedUntil: until, previousCommitTime: 0, ...overrides,
  }) };
}

test("reads a committed receipt directly from the exact stopped AWS task and verifies launch provenance", () => {
  assert.equal(fixture().verify().commitTime, from + 3000);
});

test("rejects wrong or overlapping execution windows", () => {
  assert.throws(() => fixture().verify({ authorizedUntil: from + 3000 }), /transaction order/);
  assert.throws(() => fixture().verify({ previousCommitTime: from + 1000 }), /transaction order/);
});

test("rejects a missing receipt or one substituted from a different SQL, source or database", () => {
  const missing = fixture();
  missing.events.length = 0;
  assert.throws(missing.verify, /one committed DBA receipt/);
  for (const field of ["sql_sha256", "source_sha", "database_resource_id"]) {
    const forged = fixture();
    forged.events[0].message = JSON.stringify({ ...log, [field]: "different" });
    assert.throws(forged.verify);
  }
});

test("a failed successor assertion does not yield a committed migration receipt", () => {
  const failedSuccessor = fixture();
  failedSuccessor.events[0].message = JSON.stringify({ ...log, status: "SUCCESSOR_CATALOGUE_MISMATCH" });
  assert.throws(failedSuccessor.verify, /MIGRATION_TRANSACTION_COMPLETE/);
});

test("rejects runtime overrides, different images, unsuccessful tasks and an altered task contract", () => {
  for (const change of [
    ({ task }) => { task.overrides.containerOverrides[0].command = ["changed"]; },
    ({ task }) => { task.containers[0].imageDigest = "different"; },
    ({ task }) => { task.containers[0].exitCode = 1; },
    ({ definition }) => { definition.containerDefinitions[0].command = ["changed"]; },
    ({ launch }) => { launch.userIdentity.arn = "unapproved"; },
    ({ launch }) => { launch.requestParameters.networkConfiguration.awsvpcConfiguration.assignPublicIp = "ENABLED"; },
  ]) {
    const value = fixture();
    change(value);
    assert.throws(value.verify);
  }
});
