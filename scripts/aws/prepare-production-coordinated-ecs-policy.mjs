import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { createProductionAwsCommandRunner, PRODUCTION_AWS_CREDENTIAL_SOURCE } from "./production-credential-source-contract.mjs";
import { canonicalSha256 } from "./production-green-stage-b-contract.mjs";
import { coordinatedServices } from "./production-coordinated-activation.mjs";

const role = "mscqr-production-release-deployer";
const region = "eu-west-2";
const account = "368992683803";
const cluster = `arn:aws:ecs:${region}:${account}:cluster/mscqr-prod-euw2-main`;
const names = ["MSCQRProductionGreenStageBFinalApplyWrite", "MSCQRProductionGreenStageBTaskDefinitionRegistration",
  "MSCQRProductionFrontendActivation", "MSCQRProductionSupportEmailWorkerActivation"];
const named = profile => createProductionAwsCommandRunner({ credentialSource: PRODUCTION_AWS_CREDENTIAL_SOURCE.NAMED_PROFILE, profile });
const deploy = named(role);
const audit = named("mscqr-ops-admin");
const json = (run, args) => JSON.parse(run([...args, "--output", "json", "--no-cli-pager"]));
const read = (...args) => json(deploy, args);
const simulate = (...args) => json(audit, args);
const family = spec => `arn:aws:ecs:${region}:${account}:task-definition/${spec.family}:*`;
const service = spec => `arn:aws:ecs:${region}:${account}:service/mscqr-prod-euw2-main/${spec.service}`;
const actions = item => [item.Action].flat();

assert.match(read("sts", "get-caller-identity").Arn, /^arn:aws:sts::368992683803:assumed-role\/mscqr-production-release-deployer\//);
assert.equal(simulate("sts", "get-caller-identity").Arn, `arn:aws:iam::${account}:user/mscqr-ops-admin`);
const output = process.argv[2];
assert.ok(path.isAbsolute(output ?? ""), "Use an absolute private output directory");
fs.mkdirSync(output, { mode: 0o700 });
const write = (name, value) => fs.writeFileSync(path.join(output, name), `${JSON.stringify(value, null, 2)}\n`, { flag: "wx", mode: 0o600 });
const packages = names.map((name, index) => {
  const arn = index < 2 ? `arn:aws:iam::${account}:policy/${name}` : null;
  const oldVersion = arn && read("iam", "get-policy", "--policy-arn", arn).Policy.DefaultVersionId;
  const before = arn ? read("iam", "get-policy-version", "--policy-arn", arn, "--version-id", oldVersion).PolicyVersion.Document :
    read("iam", "get-role-policy", "--role-name", role, "--policy-name", name).PolicyDocument;
  const versionCount = arn && simulate("iam", "list-policy-versions", "--policy-arn", arn).Versions.length;
  return { name, arn, oldVersion, versionCount, before, after: structuredClone(before) };
});
const [backend, frontend, printing, support] = coordinatedServices;
const updateFor = spec => ({
  Effect: "Allow", Action: "ecs:UpdateService", Resource: service(spec),
  Condition: { StringEquals: { "aws:RequestedRegion": region }, ArnEquals: { "ecs:cluster": cluster },
    ArnLike: { "ecs:task-definition": family(spec) } },
});
const [, , web, supportActivation] = packages;
function replaceUpdate(policy, spec) {
  const matching = policy.Statement.filter(statement => statement.Effect === "Allow" &&
    actions(statement).includes("ecs:UpdateService") && statement.Resource === service(spec));
  assert.equal(matching.length, 1, "Live policy drifted");
  const [prior] = matching;
  const kept = actions(prior).filter(action => action !== "ecs:UpdateService");
  if (kept.length) prior.Action = kept;
  else policy.Statement.splice(policy.Statement.indexOf(prior), 1);
  policy.Statement.push(updateFor(spec));
}
replaceUpdate(web.after, frontend);
replaceUpdate(supportActivation.after, support);
// Keep the managed-policy histories intact. AWS limits both to five versions.
// Extend the existing inline deployment authorization for the exact services.
supportActivation.after.Statement.push(updateFor(backend), updateFor(printing));
const webRegistration = web.after.Statement.filter(statement => statement.Effect === "Allow" && statement.Action === "ecs:RegisterTaskDefinition");
assert.equal(webRegistration.length, 1);
assert.equal(webRegistration[0].Resource, "*");
webRegistration[0].Resource = family(frontend);
function registerFor(spec, cpu, memory) {
  return {
    Effect: "Allow", Action: "ecs:RegisterTaskDefinition", Resource: family(spec),
    Condition: { StringEquals: { "aws:RequestedRegion": region, "ecs:privileged": "false" },
      "ForAllValues:StringEquals": { "ecs:compute-compatibility": ["FARGATE"] },
      Null: { "ecs:compute-compatibility": "false" },
      NumericEquals: { "ecs:task-cpu": cpu, "ecs:task-memory": memory } },
  };
}
webRegistration[0].Condition = registerFor(frontend, 256, 512).Condition;
supportActivation.after.Statement.push(registerFor(backend, 2048, 4096),
  registerFor(printing, 512, 1024), registerFor(support, 512, 1024));
for (const pack of packages) {
  assert.deepEqual(pack.after.Statement.filter(item => actions(item).includes("iam:PassRole")),
    pack.before.Statement.filter(item => actions(item).includes("iam:PassRole")), "PassRole changed");
  write(`${pack.name}.before.json`, pack.before);
  write(`${pack.name}.after.json`, pack.after);
  assert.ok(JSON.stringify(pack.after).length <= 6144, "IAM policy size limit exceeded");
}

const context = (key, type, value) => ({ ContextKeyName: key, ContextKeyType: type, ContextKeyValues: [String(value)] });
function simulateDecision(action, resource, expected, extra) {
  const result = simulate("iam", "simulate-custom-policy", "--policy-input-list",
    ...packages.map(pack => JSON.stringify(pack.after)), "--action-names", action, "--resource-arns", resource,
    "--context-entries", JSON.stringify([context("aws:RequestedRegion", "string", region), ...extra]));
  assert.equal(result.EvaluationResults.length, 1);
  assert.equal(result.EvaluationResults[0].EvalDecision, expected, `${action} ${resource}`);
  return { action, resource, context: extra, decision: expected };
}
const validation = [];
for (const spec of coordinatedServices) {
  const ecsContext = context("ecs:cluster", "string", cluster);
  for (const revision of ["1", "999"]) {
    validation.push(simulateDecision("ecs:UpdateService", service(spec), "allowed",
      [ecsContext, context("ecs:task-definition", "string", family(spec).replace("*", revision))]));
  }
  validation.push(simulateDecision("ecs:UpdateService", service(spec), "implicitDeny",
    [ecsContext, context("ecs:task-definition", "string", family(spec === backend ? frontend : backend).replace("*", "999"))]));
  validation.push(simulateDecision("ecs:UpdateService", service(spec), "implicitDeny", [ecsContext]));
  const cpu = spec === backend ? 2048 : spec === frontend ? 256 : 512;
  const memory = spec === backend ? 4096 : spec === frontend ? 512 : 1024;
  validation.push(simulateDecision("ecs:RegisterTaskDefinition", family(spec).replace("*", "999"), "allowed",
    [context("ecs:compute-compatibility", "stringList", "FARGATE"), context("ecs:privileged", "string", "false"),
      context("ecs:task-cpu", "numeric", cpu), context("ecs:task-memory", "numeric", memory)]));
}
validation.push(simulateDecision("ecs:UpdateService", `${cluster.replace(":cluster/", ":service/")}/unrelated`, "implicitDeny",
  [context("ecs:cluster", "string", cluster), context("ecs:task-definition", "string", family(backend).replace("*", "999"))]));
write("simulator-results.json", validation);
write("policy-versions.json", packages.map(({ name, arn, oldVersion, versionCount }) => ({ name, arn, oldVersion, versionCount })));
write("after-hashes.json", Object.fromEntries(packages.map(({ name, after }) => [name, canonicalSha256(after)])));
