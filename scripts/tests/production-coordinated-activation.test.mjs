import test from "node:test";
import assert from "node:assert/strict";
import { coordinatedServices, executeCoordinatedRelease, prepareCoordinatedTasks, verifyDirectEcsStage } from "../aws/production-coordinated-activation.mjs";

const cluster = "arn:aws:ecs:eu-west-2:368992683803:cluster/mscqr-prod-euw2-main";
const ecs = "arn:aws:ecs:eu-west-2:368992683803";
const ecr = "368992683803.dkr.ecr.eu-west-2.amazonaws.com";
const digest = digit => `sha256:${digit.repeat(64)}`;
const previous = digest("1");
const next = digest("2");
const stages = ["bridge-forward", "recovery-forward", "support-forward"];

function drainFixtureWriters(fixture) {
  for (const service of fixture.services.values()) {
    if (service.taskDefinition.includes(":mscqr-frontend:")) continue;
    service.desiredCount = service.runningCount = 0;
  }
}

function fixture() {
  const images = Object.fromEntries(coordinatedServices.map(spec => [spec.repository, next]));
  const services = new Map();
  const definitions = new Map();
  const calls = [];
  const arnOf = spec => `${ecs}:service/mscqr-prod-euw2-main/${spec.service}`;
  const definitionOf = (spec, revision = 1) => `${ecs}:task-definition/${spec.family}:${revision}`;
  for (const spec of coordinatedServices) {
    const taskDefinition = definitionOf(spec);
    services.set(arnOf(spec), { serviceArn: arnOf(spec), clusterArn: cluster, taskDefinition, status: "ACTIVE",
      desiredCount: spec.count, runningCount: spec.count, pendingCount: 0,
      deployments: [{ id: "old", status: "PRIMARY", taskDefinition, rolloutState: "COMPLETED" }] });
    definitions.set(taskDefinition, { status: "ACTIVE", taskDefinitionArn: taskDefinition, family: spec.family,
      containerDefinitions: [{ name: spec.container, image: `${ecr}/${spec.repository}@${previous}`, environment: [] }] });
  }
  const aws = args => {
    const option = key => args[args.indexOf(key) + 1];
    const action = args[1];
    if (action === "describe-services") return { failures: [], services: [structuredClone(services.get(option("--services")))] };
    if (action === "describe-task-definition") return { taskDefinition: structuredClone(definitions.get(option("--task-definition"))), tags: [] };
    if (action === "describe-images") return { imageDetails: [previous, next].filter(value => args.includes(`imageDigest=${value}`))
      .map(imageDigest => ({ repositoryName: option("--repository-name"), registryId: "368992683803", imageDigest })) };
    if (action === "list-tasks") {
      const spec = coordinatedServices.find(item => item.service === option("--service-name"));
      return { taskArns: Array.from({ length: services.get(arnOf(spec)).runningCount }, (_, offset) => `${spec.service}/${offset}`) };
    }
    if (action === "describe-tasks") return { failures: [], tasks: args.slice(args.indexOf("--tasks") + 1).map(taskArn => {
      const spec = coordinatedServices.find(item => item.service === taskArn.split("/")[0]);
      const taskDefinitionArn = services.get(arnOf(spec)).taskDefinition;
      const container = definitions.get(taskDefinitionArn).containerDefinitions[0];
      return { taskArn, taskDefinitionArn, lastStatus: "RUNNING", containers: [{ name: container.name, imageDigest: container.image.split("@")[1] }] };
    }) };
    calls.push(action);
    if (action === "register-task-definition") {
      const body = JSON.parse(option("--cli-input-json"));
      const spec = coordinatedServices.find(item => item.family === body.family);
      body.taskDefinitionArn = definitionOf(spec, 2);
      body.status = "ACTIVE";
      definitions.set(body.taskDefinitionArn, body);
      return { taskDefinition: body };
    }
    assert.equal(action, "update-service");
    const service = services.get(option("--service"));
    assert.equal(option("--cluster"), cluster);
    const desiredCount = Number(option("--desired-count"));
    const taskDefinition = option("--task-definition");
    Object.assign(service, { desiredCount, runningCount: desiredCount, taskDefinition,
      deployments: [{ id: "new", taskDefinition, rolloutState: "COMPLETED" }] });
    return { service };
  };
  const servicesScope = prepareCoordinatedTasks({ aws, images }).map(entry => entry.scope);
  const receiptList = [];
  const options = { aws, images, scope: { services: servicesScope, forwardManifestSha256: "a".repeat(64), rollbackManifestSha256: "b".repeat(64) },
    authenticate: () => {}, assertForwardWindow: () => {}, authenticateContainment: () => {},
    claim: () => calls.push("claim"), evidence: ({ status }) => calls.push(status),
    confirmDrain: () => calls.push("operator-drain"), waitStable: () => {}, health: () => {},
    runMigration: stage => { calls.push(stage); receiptList.push(stage); return stage; },
    verifyReceipts: taskArns => ({ receipts: taskArns.map(stage => ({ stage })) }), confirmInverse: () => false };
  return { calls, options, services, definitions, receiptList };
}
test("coordinated executor drains writers and authenticates all native receipts before registering and activating all services", async () => {
  const f = fixture();
  const result = await executeCoordinatedRelease(f.options);
  assert.equal(result.status, "COORDINATED_ACTIVE");
  assert.deepEqual(f.receiptList, stages);
  assert.ok(f.calls.indexOf("operator-drain") < f.calls.indexOf(stages[0]));
  assert.ok(f.calls.indexOf(stages[2]) < f.calls.indexOf("register-task-definition"));
  assert.ok(f.calls.indexOf("register-task-definition") < f.calls.indexOf("COORDINATED_ACTIVATE_INTENT"));
  assert.equal(result.services.length, 4);
  for (const { candidateArn, service } of result.services) {
    const definition = f.definitions.get(candidateArn);
    if (!service.includes("frontend"))
      assert.equal(definition.containerDefinitions[0].environment.find(env => env.name === "PRINT_RECOVERY_QUALIFIED_ZEBRA_DEVICES").value, "[]");
  }
});

test("failed migrations and invalid receipts leave writers drained and never activate ECS", async () => {
  for (const change of [
    { runMigration: () => { throw Error("DBA failed"); } },
    { verifyReceipts: () => ({ receipts: [{ stage: "wrong" }] }) },
  ]) {
    const f = fixture();
    await assert.rejects(executeCoordinatedRelease({ ...f.options, ...change }));
    assert.equal(f.calls.filter(action => action === "update-service").length, 3);
    assert.ok(!f.calls.includes("register-task-definition"));
    assert.ok(!f.calls.includes("COORDINATED_ACTIVATE_INTENT"));
  }
});

test("rejects an unapproved image, service target or authorization before consuming a claim", async () => {
  for (const change of [
    options => { options.images["mscqr-web"] = digest("a"); },
    options => { options.scope.services[0].service = "mscqr-unrelated"; },
    options => { options.authenticate = () => { throw Error("Expired approval"); }; },
  ]) {
    const f = fixture();
    change(f.options);
    await assert.rejects(executeCoordinatedRelease(f.options));
    assert.deepEqual(f.calls, []);
  }
});

test("a failed health check stops owned candidate writers without reversing the database", async () => {
  const f = fixture();
  f.options.health = () => { throw Error("Readiness failed"); };
  f.options.confirmInverse = () => { throw Error("Post-activation inverse must not be attempted"); };
  await assert.rejects(executeCoordinatedRelease(f.options), /Readiness failed/);
  assert.ok(f.calls.includes("COORDINATED_CONTAINMENT_INTENT"));
  assert.deepEqual(f.receiptList, stages);
  assert.equal([...f.services.values()][0].desiredCount, 0);
});

test("a later ambiguous ECS update contains confirmed writers without touching the ambiguous service", async () => {
  const f = fixture();
  const aws = f.options.aws;
  f.options.aws = args => {
    const answer = aws(args);
    if (args[1] === "update-service" && args.includes(`${ecs}:service/mscqr-prod-euw2-main/mscqr-frontend-servi-euw2`))
      throw Error("Lost update response");
    return answer;
  };
  f.options.confirmInverse = () => { throw Error("Post-activation inverse must not be attempted"); };
  await assert.rejects(executeCoordinatedRelease(f.options), /Lost update response/);
  const [backend, frontend] = f.services.values();
  assert.equal(backend.desiredCount, 0);
  assert.equal(frontend.desiredCount, 2);
  assert.match(frontend.taskDefinition, /:2$/);
  assert.deepEqual(f.receiptList, stages);
});

test("containment drains an admitted writer after ECS rolls it back to the scoped predecessor", async () => {
  const f = fixture();
  const worker = coordinatedServices[2];
  const service = [...f.services.values()][2];
  const previousArn = service.taskDefinition;
  f.options.waitStable = spec => {
    if (spec === worker && service.taskDefinition !== previousArn) {
      service.taskDefinition = previousArn;
      service.deployments = [{ id: "rollback", taskDefinition: previousArn, rolloutState: "COMPLETED" }];
      throw Error("ECS circuit breaker rolled the worker back");
    }
  };
  f.options.confirmInverse = () => { throw Error("Post-activation inverse must not be attempted"); };
  await assert.rejects(executeCoordinatedRelease(f.options), /ECS circuit breaker rolled the worker back/);
  assert.equal(service.taskDefinition, previousArn);
  assert.equal(service.desiredCount, 0);
  assert.equal(service.runningCount, 0);
  assert.deepEqual([...f.services.values()].map(item => item.desiredCount), [0, 2, 0, 0]);
  assert.equal(f.calls.filter(call => call === "COORDINATED_CONTAINED").length, 2);
  assert.deepEqual(f.receiptList, stages);
});

test("a journal upload failure does not prevent containment", async () => {
  const f = fixture();
  f.options.evidence = ({ status }) => {
    if (["COORDINATED_ACTIVE", "COORDINATED_STOPPED", "COORDINATED_CONTAINMENT_INTENT"].includes(status))
      throw Error("Journal unavailable");
  };
  await assert.rejects(executeCoordinatedRelease(f.options), error =>
    error instanceof AggregateError && error.errors.every(failure => failure.message === "Journal unavailable"));
  assert.equal([...f.services.values()][0].desiredCount, 0);
});

test("an expired forward approval still permits only claimed containment", async () => {
  const f = fixture();
  let expired = false;
  f.options.authenticate = () => { if (expired) throw Error("Approval expired"); };
  f.options.health = () => { expired = true; };
  f.options.authenticateContainment = () => { assert.equal(expired, true); f.calls.push("bound-containment"); };
  await assert.rejects(executeCoordinatedRelease(f.options), /Approval expired/);
  assert.equal([...f.services.values()][0].desiredCount, 0);
  assert.equal(f.calls.filter(call => call === "bound-containment").length, 1);
  assert.deepEqual(f.receiptList, stages);
});

test("an ambiguous containment call leaves that service alone and drains the other confirmed writers", async () => {
  const f = fixture();
  const aws = f.options.aws;
  f.options.aws = args => {
    if (args[1] === "update-service" && args.at(-1) === "0" &&
        args.includes(`${ecs}:service/mscqr-prod-euw2-main/mscqr-backend-servi-euw2`) &&
        args.includes(`${ecs}:task-definition/mscqr-production-rls-green-backend-candidate:2`))
      throw Error("Ambiguous containment");
    return aws(args);
  };
  f.options.health = ({ service }) => {
    if (service === "mscqr-support-email-worker") throw Error("Support health failed");
  };
  await assert.rejects(executeCoordinatedRelease(f.options), error =>
    error instanceof AggregateError && error.errors.some(failure => failure.message === "Ambiguous containment"));
  assert.deepEqual([...f.services.values()].map(service => service.desiredCount), [2, 2, 0, 0]);
});

test("a known pre-activation stop permits only the approved verified inverse and then restores predecessors", async () => {
  const f = fixture();
  let stop = true;
  f.options.authenticate = () => {
    if (stop && f.receiptList.length === 3 && !f.calls.includes("register-task-definition")) {
      stop = false;
      throw Error("Known pre-activation stop");
    }
  };
  f.options.confirmInverse = () => true;
  await assert.rejects(executeCoordinatedRelease(f.options), /Known pre-activation stop/);
  assert.deepEqual(f.receiptList, [...stages, "support-rollback", "recovery-rollback-preactivation", "bridge-rollback"]);
  assert.ok(!f.calls.includes("COORDINATED_ACTIVATE_INTENT"));
  assert.deepEqual([...f.services.values()].map(service => service.desiredCount), [2, 2, 1, 1]);
});

test("direct stages read back drained writers and require the ordered successor before preparing activation", () => {
  const f = fixture();
  const { aws, images } = f.options;
  const scope = { ...f.options.scope, images, directStage: "drain" };
  assert.equal(verifyDirectEcsStage({ aws, scope }).services.length, 3);
  scope.directStage = "migrate";
  assert.throws(() => verifyDirectEcsStage({ aws, scope }), /scaling/);
  drainFixtureWriters(f);
  assert.equal(verifyDirectEcsStage({ aws, scope }).services.length, 3);
  scope.directStage = coordinatedServices[0].service;
  for (const evidence of [[], [stages[0], stages[2], stages[1]], stages.slice(0, 2)]) {
    const verifyReceipts = () => ({ receipts: evidence.map(stage => ({ stage })) });
    assert.throws(() => verifyDirectEcsStage({ aws, scope, verifyReceipts }), /successor receipt chain/);
  }
  const verifyReceipts = () => ({ receipts: stages.map(stage => ({ stage })) });
  const plan = verifyDirectEcsStage({ aws, scope, verifyReceipts });
  assert.equal(plan.candidate.containerDefinitions[0].image, `${ecr}/mscqr-backend@${next}`);
  assert.deepEqual(f.calls, []);
  scope.directStage = "unapproved-service";
  assert.throws(() => verifyDirectEcsStage({ aws, scope, verifyReceipts }), /Unknown direct release stage/);
});

test("direct result rejects a stable rollback to the predecessor", () => {
  const f = fixture();
  const { aws, images } = f.options;
  const scope = { ...f.options.scope, images, directStage: coordinatedServices[0].service };
  const [backend] = f.services.values();
  drainFixtureWriters(f);
  const verifyReceipts = () => ({ receipts: stages.map(stage => ({ stage })) });
  const plan = verifyDirectEcsStage({ aws, scope, verifyReceipts });
  const { taskDefinition } = aws(["ecs", "register-task-definition", "--cli-input-json", JSON.stringify(plan.candidate)]);
  const resultArn = taskDefinition.taskDefinitionArn;
  const verify = () => verifyDirectEcsStage({ aws, scope, resultArn, verifyReceipts });
  backend.desiredCount = backend.runningCount = plan.desiredCount;
  assert.throws(verify, /Concurrent ECS change/);
  backend.taskDefinition = resultArn;
  backend.deployments = [{ taskDefinition: resultArn, rolloutState: "COMPLETED" }];
  assert.equal(verify().service, scope.directStage);
});

test("direct backend activation rejects a restarted predecessor worker at every verification point", () => {
  const f = fixture();
  const { aws, images } = f.options;
  const scope = { ...f.options.scope, images, directStage: coordinatedServices[0].service };
  const [, , printing, support] = f.services.values();
  drainFixtureWriters(f);
  const verifyReceipts = () => ({ receipts: stages.map(stage => ({ stage })) });
  const verify = stageOptions => verifyDirectEcsStage({ aws, scope, verifyReceipts, ...stageOptions });
  const plan = verify();
  const { taskDefinition } = aws(["ecs", "register-task-definition", "--cli-input-json", JSON.stringify(plan.candidate)]);
  for (const worker of [printing, support]) {
    worker.desiredCount = worker.runningCount = 1;
    for (const stageOptions of [{}, { registeredArn: taskDefinition.taskDefinitionArn }, { resultArn: taskDefinition.taskDefinitionArn }]) {
      assert.throws(() => verify(stageOptions), /Concurrent ECS scaling/);
    }
    worker.desiredCount = worker.runningCount = 0;
  }
  assert.doesNotThrow(() => verify({ registeredArn: taskDefinition.taskDefinitionArn }));
});
