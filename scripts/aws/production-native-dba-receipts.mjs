import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { canonicalizeEcsTaskDefinition } from "../../infra/aws/terraform/lambda/production-rls-approval-broker/ecs-task-definition-readback.mjs";

const stages = ["bridge-forward", "recovery-forward", "support-forward"];
const cluster = "arn:aws:ecs:eu-west-2:368992683803:cluster/mscqr-prod-euw2-main";
const taskArnPattern = /^arn:aws:ecs:eu-west-2:368992683803:task\/mscqr-prod-euw2-main\/[a-f0-9]{32}$/;
const databaseResourceId = "db-3C27FYJOJ2IY27X7QGQG5YB4IM";
const databaseInstance = "mscqr-production-rls-green-phase2";
const toolingSource = "25900e17e8a51e6811171d13095fa5507cbb0eb0";
export const forwardManifestSha = "d4d117960d9d792c4518f07e2bc231dd47a2b290a58abd5a8ddc9d3a068a2492";
export const rollbackManifestSha = "ce7b97f2700e4214c7551267d65f056b873544559637be7dca1a1c2bb475d5fe";
const byTag = (tags) => tags.map(({ key, value }) => [key, value]).sort();
const timestamp = (value) => {
  const time = Date.parse(value);
  assert.ok(Number.isFinite(time), "Invalid DBA execution timestamp");
  return time;
};

function readSealedFile(directory, name, expectedSha) {
  const bytes = readFileSync(path.join(directory, name));
  assert.equal(createHash("sha256").update(bytes).digest("hex"), expectedSha, `DBA package hash mismatch: ${name}`);
  return bytes;
}

export function assertFrozenDbaPackage(directory) {
  const forward = JSON.parse(readSealedFile(directory, "forward-manifest.json", forwardManifestSha));
  const rollback = JSON.parse(readSealedFile(directory, "rollback-manifest.json", rollbackManifestSha));
  assert.equal(forward.networkSha256, rollback.networkSha256);
  readSealedFile(directory, "network.json", forward.networkSha256);
  for (const { stage, sqlSha256, taskSha256 } of [...forward.stageTransactions, ...rollback.stageTransactions]) {
    readSealedFile(directory, `${stage}.sql`, sqlSha256);
    readSealedFile(directory, `${stage}.task.json`, taskSha256);
  }
}

function readEcsAuditEvents(aws, eventName, from, until) {
  return aws(["cloudtrail", "lookup-events", "--lookup-attributes",
    `AttributeKey=EventName,AttributeValue=${eventName}`,
    "--start-time", new Date(from).toISOString(), "--end-time", new Date(until).toISOString()]).Events
    .map(({ CloudTrailEvent }) => JSON.parse(CloudTrailEvent))
    .filter(event => event.eventSource === "ecs.amazonaws.com" && event.eventName === eventName &&
      event.awsRegion === "eu-west-2" && event.recipientAccountId === "368992683803" && !event.errorCode);
}

export function verifyNativeDbaTask({ aws, taskArn, expected, network, executionArn, sqlSha256,
  previousCommitTime, authorizedFrom, authorizedUntil }) {
  assert.match(taskArn, taskArnPattern);
  const observed = aws(["ecs", "describe-tasks", "--cluster", cluster, "--tasks", taskArn]);
  assert.deepEqual(observed.failures, []);
  assert.equal(observed.tasks.length, 1);
  const [task] = observed.tasks;
  assert.equal(task.taskArn, taskArn);
  assert.equal(task.clusterArn, cluster);
  assert.equal(task.launchType, "FARGATE");
  assert.equal(task.lastStatus, "STOPPED");
  assert.equal(task.enableExecuteCommand, false);
  assert.deepEqual(task.overrides, { containerOverrides: [{ name: "catalogue" }], inferenceAcceleratorOverrides: [] });
  assert.equal(task.containers.length, 1);
  assert.equal(task.containers[0].name, "catalogue");
  assert.equal(task.containers[0].imageDigest, expected.containerDefinitions[0].image.split("@")[1]);
  assert.equal(task.containers[0].exitCode, 0);
  const started = timestamp(task.startedAt), stopped = timestamp(task.stoppedAt);
  assert.ok(started >= authorizedFrom && started > previousCommitTime && stopped >= started
    && stopped <= authorizedUntil, "DBA task failed authorization window or transaction order");

  const definitionArn = task.taskDefinitionArn;
  assert.match(definitionArn, /^arn:aws:ecs:eu-west-2:368992683803:task-definition\/mscqr-governed-dba-[a-z0-9-]+:[1-9][0-9]*$/);
  const registrations = readEcsAuditEvents(aws, "RegisterTaskDefinition", authorizedFrom, started)
    .filter(event => event.responseElements?.taskDefinition?.taskDefinitionArn === definitionArn);
  assert.equal(registrations.length, 1, "DBA registration audit is missing or ambiguous");
  const [registration] = registrations;
  assert.equal(registration.userIdentity.arn, executionArn);
  assert.equal(canonicalizeEcsTaskDefinition(registration.responseElements.taskDefinition), canonicalizeEcsTaskDefinition(expected),
    "DBA task definition differs from the sealed execution contract");
  assert.deepEqual(byTag(registration.requestParameters.tags), byTag(expected.tags));
  const launches = readEcsAuditEvents(aws, "RunTask", authorizedFrom, started)
    .filter(event => event.responseElements?.tasks?.some(item => item.taskArn === taskArn));
  assert.equal(launches.length, 1, "DBA launch audit is missing or ambiguous");
  const [launch] = launches;
  assert.equal(launch.userIdentity.arn, executionArn);
  const request = launch.requestParameters;
  assert.equal(request.cluster, cluster);
  assert.equal(request.taskDefinition, definitionArn);
  assert.equal(request.enableExecuteCommand, false);
  assert.equal(request.count, 1);
  assert.equal(request.launchType, "FARGATE");
  assert.deepEqual(request.networkConfiguration, network);
  assert.deepEqual(request.overrides ?? {}, {});

  const group = "/ecs/mscqr-production/full-rls-green";
  const stream = `release-dba-migration/catalogue/${taskArn.split("/").at(-1)}`;
  const logs = aws(["logs", "get-log-events", "--log-group-name", group, "--log-stream-name", stream,
    "--start-from-head", "--limit", "10", "--no-paginate"]);
  assert.equal(logs.events.length, 1, "Expected one committed DBA receipt");
  const [event] = logs.events;
  assert.ok(Number.isSafeInteger(event.timestamp) && event.timestamp >= started && event.timestamp <= stopped,
    "DBA receipt time does not match the task execution");
  assert.deepEqual(JSON.parse(event.message), {
    status: "MIGRATION_TRANSACTION_COMPLETE", sql_sha256: sqlSha256,
    source_sha: toolingSource, database_resource_id: databaseResourceId,
  });
  return { taskArn, definitionArn, group, stream, sqlSha256, commitTime: event.timestamp, stoppedAt: stopped };
}

// Evidence readback only. This is not an approval, a drain check, or a grant
// of migration or ECS write authority.
export function readNativeDbaReceipts({ aws, directory, taskArns, executionArn, from, until, stagePrefix = false, rollbackStage }) {
  const authorizedFrom = timestamp(from), authorizedUntil = timestamp(until);
  assert.ok(authorizedFrom < authorizedUntil, "Invalid DBA execution window");
  const count = rollbackStage ? 1 : stagePrefix ? taskArns.length : stages.length;
  assert.ok(count > 0 && count <= stages.length);
  assert.equal(taskArns.length, count, "Wrong number of committed migration receipts");
  assert.equal(new Set(taskArns).size, count, "Duplicate DBA task receipt");
  const manifest = JSON.parse(readSealedFile(directory, "forward-manifest.json", forwardManifestSha));
  const rollback = JSON.parse(readSealedFile(directory, "rollback-manifest.json", rollbackManifestSha));
  const network = JSON.parse(readSealedFile(directory, "network.json", manifest.networkSha256));
  assert.match(executionArn, /^arn:aws:(?:iam|sts)::368992683803:\S+$/);
  assert.deepEqual(manifest.stageTransactions.map(({ stage }) => stage), stages);
  const database = aws(["rds", "describe-db-instances", "--db-instance-identifier", databaseInstance]).DBInstances;
  assert.equal(database.length, 1);
  assert.equal(database[0].DBInstanceIdentifier, databaseInstance);
  assert.equal(database[0].DbiResourceId, databaseResourceId);
  assert.equal(database[0].Engine, "postgres");
  assert.equal(database[0].EngineVersion, "18.4");
  const receipts = [];
  const selected = rollbackStage ? rollback.stageTransactions.filter(({ stage }) => stage === rollbackStage) :
    manifest.stageTransactions.slice(0, count);
  assert.equal(selected.length, count);
  for (const { stage, sqlSha256, taskSha256 } of selected) {
    readSealedFile(directory, `${stage}.sql`, sqlSha256);
    const expected = JSON.parse(readSealedFile(directory, `${stage}.task.json`, taskSha256));
    // RDS DBName describes the instance's initial database. The sealed task
    // selects the release database, and the SQL checks current_database().
    assert.deepEqual(expected.containerDefinitions[0].environment.filter(({ name }) => name === "PGDATABASE"),
      [{ name: "PGDATABASE", value: "mscqr_production_rls_green_phase2" }]);
    const previousCommitTime = receipts.at(-1)?.stoppedAt ?? -Infinity;
    receipts.push({ stage, ...verifyNativeDbaTask({ aws, taskArn: taskArns[receipts.length], expected, network, executionArn, sqlSha256,
      previousCommitTime, authorizedFrom, authorizedUntil }) });
  }
  return { databaseResourceId, toolingSource, forwardManifestSha, rollbackManifestSha, receipts };
}
