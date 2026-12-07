import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { authenticateSuccessorApproval, readSuccessorPackage } from "./production-rls-successor-executor.mjs";
import { PRINTING_ROUTINE_DELTA } from "./apply-production-printing-routine-delta.mjs";
import { APP_ONLY } from "./production-app-only-contract.mjs";
import { appOnlyVerifierNetwork } from "./production-app-only-policy.mjs";
import { createProductionAwsCommandRunner, PRODUCTION_AWS_CREDENTIAL_SOURCE } from "./production-credential-source-contract.mjs";
import { STAGE_B } from "./production-green-stage-b-contract.mjs";

export function prepareSuccessorTask({ envelope, ca, source, database, verification }) {
  const pkg = readSuccessorPackage(envelope.statement.direction, undefined, envelope.statement.packageId);
  const approval = authenticateSuccessorApproval(envelope, pkg, source, verification);
  assert.equal(database.DBInstanceIdentifier, "mscqr-production-rls-green-phase2");
  assert.equal(database.DbiResourceId, approval.databaseResourceId);
  assert.equal(database.Endpoint.Address, approval.databaseHostname);
  assert.equal(database.Endpoint.Port, 5432);
  assert.equal(database.EngineVersion, "18.4");
  assert.equal(database.DBInstanceStatus, "available");
  assert.equal(createHash("sha256").update(ca).digest("hex"), approval.caSha256);
  const taskDefinition = `arn:aws:ecs:${APP_ONLY.region}:${APP_ONLY.account}:task-definition/${approval.taskFamily}:${approval.taskRevision}`;
  const temporaryDirectory = "/var/run/mscqr-successor";
  const definition = {
    family: approval.taskFamily, networkMode: "awsvpc", requiresCompatibilities: ["FARGATE"],
    cpu: "1024", memory: "2048", executionRoleArn: PRINTING_ROUTINE_DELTA.executionRoleArn,
    runtimePlatform: STAGE_B.taskRuntimePlatform, volumes: [{ name: "executor-tmp" }],
    containerDefinitions: [{
      name: "rls-successor", image: approval.executorImage, essential: true, entryPoint: ["node"],
      command: ["/app/scripts/aws/production-rls-successor-executor.mjs"],
      readonlyRootFilesystem: true, privileged: false, interactive: false, pseudoTerminal: false,
      mountPoints: [{ sourceVolume: "executor-tmp", containerPath: temporaryDirectory, readOnly: false }],
      environment: [
        { name: "TMPDIR", value: temporaryDirectory },
        { name: "MSCQR_SUCCESSOR_APPROVAL", value: JSON.stringify(envelope) },
        { name: "MSCQR_SUCCESSOR_CA_BASE64", value: ca.toString("base64") },
      ],
      secrets: [{ name: "MSCQR_SUCCESSOR_DB_PASSWORD", valueFrom: PRINTING_ROUTINE_DELTA.administratorSecretArn }],
      logConfiguration: { logDriver: "awslogs", options: { "awslogs-region": APP_ONLY.region,
        "awslogs-group": PRINTING_ROUTINE_DELTA.logGroup, "awslogs-stream-prefix": "rls-successor" } },
    }],
  };
  assert.ok(Buffer.byteLength(JSON.stringify(definition)) < 60 * 1024);
  return { definition, launch: { cluster: APP_ONLY.clusterArn, taskDefinition, launchType: "FARGATE",
    count: 1, enableExecuteCommand: false, clientToken: approval.oneUseId, networkConfiguration: appOnlyVerifierNetwork() } };
}

// Preparation only. The reviewed operator performs registration and launch
// using the existing one-use terminal journal and AWS CLI mechanism.
if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  assert.equal(process.argv.length, 5);
  const [, , approvalFile, caFile, output] = process.argv;
  const envelope = JSON.parse(fs.readFileSync(approvalFile));
  const main = execFileSync("gh", ["api", "repos/T-ej2003/genuine-scan-main/branches/main",
    "--jq", "select(.protected==true)|.commit.sha"], { encoding: "utf8" }).trim();
  assert.equal(execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim(), main);
  assert.equal(execFileSync("git", ["status", "--porcelain"], { encoding: "utf8" }), "");
  const run = createProductionAwsCommandRunner({
    credentialSource: PRODUCTION_AWS_CREDENTIAL_SOURCE.NAMED_PROFILE, profile: "mscqr-ops-admin",
  });
  const aws = (...args) => JSON.parse(run([...args, "--output", "json", "--no-cli-pager"]));
  assert.equal(aws("sts", "get-caller-identity").Arn, "arn:aws:iam::368992683803:user/mscqr-ops-admin");
  const { DBInstances: [database] } = aws("rds", "describe-db-instances",
    "--db-instance-identifier", "mscqr-production-rls-green-phase2");
  const { definition, launch } = prepareSuccessorTask({ envelope, ca: fs.readFileSync(caFile), source: main, database });
  const [repository, digest] = definition.containerDefinitions[0].image.split("@");
  const { imageDetails: [image] } = aws("ecr", "describe-images", "--repository-name", repository.split("/").at(-1),
    "--image-ids", `imageDigest=${digest}`);
  assert.equal(image.imageDigest, digest);
  const { taskDefinitionArns } = aws("ecs", "list-task-definitions", "--family-prefix", definition.family);
  assert.equal(taskDefinitionArns.length, 0, "Successor authorization already has an active task definition");
  fs.mkdirSync(output, { mode: 0o700 });
  for (const [file, value] of [["definition.json", definition], ["launch.json", launch]]) {
    fs.writeFileSync(path.join(output, file), JSON.stringify(value, null, 2) + "\n", { flag: "wx", mode: 0o600 });
  }
}
