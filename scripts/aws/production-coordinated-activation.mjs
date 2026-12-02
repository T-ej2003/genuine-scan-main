import assert from "node:assert/strict";
import { appOnlyDefinitionSha256, appOnlyServiceConfigurationSha256, APP_ONLY, buildAppOnlyRegistrationRequest } from "./production-app-only-contract.mjs";
import { normalizeEcsTaskDefinitionReadback } from "../../infra/aws/terraform/lambda/production-rls-approval-broker/ecs-task-definition-readback.mjs";

const registry = "368992683803.dkr.ecr.eu-west-2.amazonaws.com";
const arn = "arn:aws:ecs:eu-west-2:368992683803";
export const coordinatedServices = Object.freeze([
  { service: APP_ONLY.service, family: APP_ONLY.family, container: APP_ONLY.container, repository: "mscqr-backend", count: 2 },
  { service: "mscqr-frontend-servi-euw2", family: "mscqr-frontend", container: "frontend", repository: "mscqr-web", count: 2 },
  { service: "mscqr-printing-worker", family: "mscqr-production-printing-worker", container: "worker", repository: "mscqr-worker", count: 1 },
  { service: "mscqr-support-email-worker", family: "mscqr-production-support-email-worker", container: "worker", repository: "mscqr-worker", count: 1 },
].map(Object.freeze));

const hash = /^[a-f0-9]{64}$/;
const qualifiedPermit = "CONNECTOR_UPGRADE_CERTIFICATION_PERMIT";
const recoveryDevices = "PRINT_RECOVERY_QUALIFIED_ZEBRA_DEVICES";
const imageRef = (spec, digest) => `${registry}/${spec.repository}@${digest}`;
const serviceArn = (spec) => `${arn}:service/${APP_ONLY.cluster}/${spec.service}`;

function definitionArn(spec, value) {
  assert.match(value ?? "", new RegExp(`^${arn}:task-definition/${spec.family}:[1-9][0-9]*$`));
  return value;
}

function candidateFor(spec, predecessor, digest) {
  const request = normalizeEcsTaskDefinitionReadback(predecessor);
  request.tags = predecessor.tags ?? [];
  assert.equal(request.containerDefinitions.length, 1);
  const [container] = request.containerDefinitions;
  assert.equal(container.name, spec.container);
  container.image = imageRef(spec, digest);
  if (spec.repository === "mscqr-backend" || spec.repository === "mscqr-worker") {
    assert.ok(!(container.secrets ?? []).some(({ name }) => [qualifiedPermit, recoveryDevices].includes(name)),
      "A secret overrides release-controlled printer configuration");
    container.environment = (container.environment ?? []).filter(({ name }) => name !== qualifiedPermit && name !== recoveryDevices);
    container.environment.push({ name: recoveryDevices, value: "[]" });
  }
  return buildAppOnlyRegistrationRequest(request);
}

function readService(aws, spec) {
  const response = aws(["ecs", "describe-services", "--cluster", APP_ONLY.clusterArn, "--services", serviceArn(spec), "--include", "TAGS"]);
  assert.deepEqual(response.failures, []);
  assert.equal(response.services.length, 1);
  const [service] = response.services;
  assert.equal(service.serviceArn, serviceArn(spec));
  assert.equal(service.clusterArn, APP_ONLY.clusterArn);
  assert.equal(service.status, "ACTIVE");
  return service;
}

function readDefinition(aws, spec, taskDefinition) {
  const response = aws(["ecs", "describe-task-definition", "--task-definition", definitionArn(spec, taskDefinition), "--include", "TAGS"]);
  assert.equal(response.taskDefinition.taskDefinitionArn, taskDefinition);
  assert.equal(response.taskDefinition.family, spec.family);
  assert.equal(response.taskDefinition.status, "ACTIVE");
  return { ...response.taskDefinition, tags: response.tags };
}

function requireImages(aws, spec, digests) {
  const response = aws(["ecr", "describe-images", "--repository-name", spec.repository,
    "--image-ids", ...[...new Set(digests)].map(digest => `imageDigest=${digest}`)]);
  assert.deepEqual(response.imageDetails.map(item => item.imageDigest).sort(), [...new Set(digests)].sort());
  assert.ok(response.imageDetails.every(item => item.repositoryName === spec.repository && String(item.registryId) === APP_ONLY.account));
}

function checkTasks(aws, spec, taskDefinition, count, digest) {
  const { taskArns } = aws(["ecs", "list-tasks", "--cluster", APP_ONLY.clusterArn, "--service-name", spec.service, "--desired-status", "RUNNING"]);
  assert.equal(taskArns.length, count);
  if (!count) return;
  const response = aws(["ecs", "describe-tasks", "--cluster", APP_ONLY.clusterArn, "--tasks", ...taskArns]);
  assert.deepEqual(response.failures, []);
  assert.deepEqual(response.tasks.map(task => task.taskArn).sort(), [...taskArns].sort());
  for (const task of response.tasks) {
    assert.equal(task.taskDefinitionArn, taskDefinition);
    assert.equal(task.lastStatus, "RUNNING");
    assert.notEqual(task.healthStatus, "UNHEALTHY");
    assert.equal(task.containers.length, 1);
    assert.equal(task.containers[0].name, spec.container);
    assert.equal(task.containers[0].imageDigest, digest);
    assert.notEqual(task.containers[0].healthStatus, "UNHEALTHY");
  }
}

export function prepareCoordinatedTasks({ aws, images }) {
  return coordinatedServices.map(spec => {
    const service = readService(aws, spec);
    const predecessor = readDefinition(aws, spec, service.taskDefinition);
    const [container] = predecessor.containerDefinitions;
    const digest = images[spec.repository];
    assert.match(digest ?? "", /^sha256:[a-f0-9]{64}$/);
    assert.equal(service.desiredCount, spec.count);
    assert.equal(service.runningCount, spec.count);
    assert.equal(service.pendingCount, 0);
    assert.equal(service.deployments.length, 1);
    assert.equal(service.deployments[0].rolloutState, "COMPLETED");
    assert.equal(service.deployments[0].taskDefinition, service.taskDefinition);
    const previousDigest = container.image.split("@")[1];
    assert.match(previousDigest ?? "", /^sha256:[a-f0-9]{64}$/);
    assert.equal(container.image, imageRef(spec, previousDigest));
    checkTasks(aws, spec, service.taskDefinition, spec.count, previousDigest);
    requireImages(aws, spec, [digest, previousDigest]);
    const candidate = candidateFor(spec, predecessor, digest);
    const scope = {
      service: spec.service, previousArn: service.taskDefinition, previousDigest, digest,
      deploymentId: service.deployments[0].id, serviceSha256: appOnlyServiceConfigurationSha256(service),
      predecessorSha256: appOnlyDefinitionSha256(predecessor), candidateSha256: appOnlyDefinitionSha256(candidate),
    };
    return { spec, scope, candidate };
  });
}

function assertService(aws, entry, definition, count, { stable = true } = {}) {
  const service = readService(aws, entry.spec);
  assert.equal(appOnlyServiceConfigurationSha256(service), entry.scope.serviceSha256, "Unexpected service configuration");
  assert.equal(service.taskDefinition, definition, "Concurrent ECS change");
  assert.equal(service.desiredCount, count, "Concurrent ECS scaling");
  if (stable) {
    assert.equal(service.runningCount, count);
    assert.equal(service.pendingCount, 0);
    assert.ok(service.deployments.every(deployment => deployment.taskDefinition === definition ||
      (deployment.desiredCount === 0 && deployment.runningCount === 0 && deployment.pendingCount === 0)));
    checkTasks(aws, entry.spec, definition, count, definition === entry.scope.previousArn ? entry.scope.previousDigest : entry.scope.digest);
  }
  return service;
}

// Direct execution uses the same task shapes and readback checks as coordinated execution.
export function verifyDirectEcsStage({ aws, scope, resultArn, registeredArn, verifyReceipts }) {
  const { directStage, services, images } = scope;
  const step = coordinatedServices.find(spec => spec.service === directStage);
  assert.ok(step || ["drain", "migrate"].includes(directStage), "Unknown direct release stage");
  assert.deepEqual(services.map(entry => entry.service), coordinatedServices.map(spec => spec.service));
  const entries = coordinatedServices.map((spec, index) => {
    const approved = services[index];
    assert.equal(approved.digest, images[spec.repository]);
    const previous = readDefinition(aws, spec, approved.previousArn);
    assert.equal(appOnlyDefinitionSha256(previous), approved.predecessorSha256);
    assert.equal(previous.containerDefinitions[0].image, imageRef(spec, approved.previousDigest));
    const candidate = candidateFor(spec, previous, approved.digest);
    assert.equal(appOnlyDefinitionSha256(candidate), approved.candidateSha256);
    requireImages(aws, spec, [approved.digest, approved.previousDigest]);
    return { spec, scope: approved, candidate };
  });
  const writers = entries.filter(({ spec }) => spec.repository !== "mscqr-web");
  if (!step) {
    assert.ok(!resultArn && !registeredArn);
    for (const entry of writers) {
      const drained = directStage === "migrate";
      const service = assertService(aws, entry, entry.scope.previousArn, drained ? 0 : entry.spec.count);
      if (!drained) assert.equal(service.deployments.find(item => item.status === "PRIMARY")?.id, entry.scope.deploymentId);
    }
    return { services: writers.map(({ spec, scope }) => ({ service: spec.service, previousArn: scope.previousArn })) };
  }
  // All four services depend on the authenticated full migration chain.
  assert.deepEqual(verifyReceipts().receipts.map(item => item.stage), forward, "Database successor receipt chain is incomplete or out of order");
  const entry = entries.find(value => value.spec === step);
  const backend = entries[0];
  for (const writer of writers.filter(value => value !== entry)) {
    const observed = readService(aws, writer.spec).taskDefinition;
    if (entry === backend || (writer !== backend && observed === writer.scope.previousArn)) {
      assertService(aws, writer, writer.scope.previousArn, 0);
    } else {
      assert.equal(appOnlyDefinitionSha256(readDefinition(aws, writer.spec, observed)), writer.scope.candidateSha256,
        "Writer is not running its approved successor");
      assertService(aws, writer, observed, writer.spec.count);
    }
  }
  const candidateArn = resultArn ?? registeredArn;
  if (candidateArn) {
    assert.equal(appOnlyDefinitionSha256(readDefinition(aws, step, candidateArn)), entry.scope.candidateSha256, "Wrong candidate definition");
  }
  if (resultArn) {
    const service = assertService(aws, entry, resultArn, step.count);
    assert.equal(service.deployments.length, 1, "ECS candidate has not reached steady state");
    assert.equal(service.deployments[0].rolloutState, "COMPLETED", "ECS candidate rollout is incomplete");
  } else {
    assertService(aws, entry, entry.scope.previousArn, step.repository === "mscqr-web" ? step.count : 0);
  }
  return { service: step.service, previousArn: entry.scope.previousArn, desiredCount: step.count, candidate: entry.candidate };
}

function update(aws, entry, definition, count) {
  return aws(["ecs", "update-service", "--cluster", APP_ONLY.clusterArn, "--service", serviceArn(entry.spec),
    "--task-definition", definitionArn(entry.spec, definition), "--desired-count", String(count)]);
}

const forward = ["bridge-forward", "recovery-forward", "support-forward"];
const inverse = ["bridge-rollback", "recovery-rollback-preactivation", "support-rollback"];

export async function executeCoordinatedRelease({ scope, images, aws, authenticate, assertForwardWindow, authenticateContainment, claim, evidence, confirmDrain,
  waitStable, runMigration, verifyReceipts, health, confirmInverse }) {
  await authenticate();
  const entries = prepareCoordinatedTasks({ aws, images });
  assert.deepEqual(entries.map(entry => entry.scope), scope.services, "Unapproved ECS definitions");
  assert.ok(hash.test(scope.forwardManifestSha256) && hash.test(scope.rollbackManifestSha256));
  await claim();
  const taskArns = [];
  const applied = [];
  const registered = new Map();
  const admitted = [];
  const drained = [];
  let mutationInFlight = false;
  let admissionStarted = false;
  const event = (status, value = {}) => evidence({ status, ...value });
  try {
    for (const entry of entries.filter(({ spec }) => spec.repository !== "mscqr-web")) {
      const current = assertService(aws, entry, entry.scope.previousArn, entry.spec.count);
      assert.equal(current.deployments[0].id, entry.scope.deploymentId);
      await authenticate();
      await event("COORDINATED_DRAIN_INTENT", { service: entry.spec.service });
      assertForwardWindow();
      mutationInFlight = true;
      update(aws, entry, entry.scope.previousArn, 0);
      await waitStable(entry.spec);
      assertService(aws, entry, entry.scope.previousArn, 0);
      drained.push(entry);
      mutationInFlight = false;
    }
    await confirmDrain();
    for (const stage of forward) {
      for (const entry of drained) assertService(aws, entry, entry.scope.previousArn, 0);
      await authenticate();
      await event("COORDINATED_MIGRATION_INTENT", { stage });
      assertForwardWindow();
      mutationInFlight = true;
      taskArns.push(await runMigration(stage));
      const result = await verifyReceipts(taskArns);
      assert.deepEqual(result.receipts.map(item => item.stage), forward.slice(0, taskArns.length));
      await event("COORDINATED_MIGRATION_VERIFIED", { stage, receipt: result.receipts.at(-1) });
      applied.push(stage);
      mutationInFlight = false;
    }
    for (const entry of entries) {
      await authenticate();
      await event("COORDINATED_REGISTER_INTENT", { service: entry.spec.service });
      assertForwardWindow();
      mutationInFlight = true;
      const answer = aws(["ecs", "register-task-definition", "--cli-input-json", JSON.stringify(entry.candidate)]);
      const candidateArn = definitionArn(entry.spec, answer.taskDefinition.taskDefinitionArn);
      assert.equal(appOnlyDefinitionSha256(readDefinition(aws, entry.spec, candidateArn)), entry.scope.candidateSha256);
      registered.set(entry, candidateArn);
      await event("COORDINATED_REGISTERED", { service: entry.spec.service, candidateArn });
      mutationInFlight = false;
    }
    for (const entry of entries) {
      const candidateArn = registered.get(entry);
      assertService(aws, entry, entry.scope.previousArn, drained.includes(entry) ? 0 : entry.spec.count);
      await authenticate();
      await event("COORDINATED_ACTIVATE_INTENT", { service: entry.spec.service, candidateArn });
      assertForwardWindow();
      admissionStarted = true;
      mutationInFlight = true;
      update(aws, entry, candidateArn, entry.spec.count);
      admitted.push(entry);
      mutationInFlight = false;
      await waitStable(entry.spec);
      assertService(aws, entry, candidateArn, entry.spec.count);
      await health(entry.spec);
      await event("COORDINATED_ACTIVE", { service: entry.spec.service, candidateArn });
    }
    return { status: "COORDINATED_ACTIVE", services: entries.map(entry => ({
      service: entry.spec.service, candidateArn: registered.get(entry), digest: entry.scope.digest,
    })) };
  } catch (error) {
    if (admissionStarted) {
      // Recovery-generation writes may have begun. Keep database successor and
      // stop only owned writer services. Never guess an ambiguous ECS result.
      const containmentErrors = [];
      const attempt = async (operation) => {
        try { await operation(); } catch (failure) { containmentErrors.push(failure); }
      };
      await attempt(() => event("COORDINATED_STOPPED", { applied, admissionStarted, mutationInFlight }));
      const stopping = [];
      for (const entry of admitted.filter(({ spec }) => spec.repository !== "mscqr-web")) {
        await attempt(async () => {
          const current = readService(aws, entry.spec);
          const definition = current.taskDefinition;
          const rolledBack = definition === entry.scope.previousArn;
          if (!rolledBack && definition !== registered.get(entry)) return;
          await authenticateContainment();
          assertService(aws, entry, definition, rolledBack && current.desiredCount === 0 ? 0 : entry.spec.count, { stable: false });
          // These emergency stops are part of the already claimed release. A
          // failed journal upload must not keep a confirmed writer running.
          await attempt(() => event("COORDINATED_CONTAINMENT_INTENT", { service: entry.spec.service }));
          update(aws, entry, definition, 0);
          stopping.push({ entry, definition });
        });
      }
      if (stopping.length) await attempt(() => waitStable(stopping.map(({ entry }) => entry.spec)));
      for (const { entry, definition } of stopping) {
        await attempt(async () => {
          assertService(aws, entry, definition, 0);
          await event("COORDINATED_CONTAINED", { service: entry.spec.service });
        });
      }
      if (containmentErrors.length)
        throw new AggregateError([error, ...containmentErrors], "Coordinated release stopped with containment errors", { cause: error });
      throw error;
    }
    await event("COORDINATED_STOPPED", { applied, admissionStarted, mutationInFlight });
    if (!mutationInFlight && applied.length && await confirmInverse(applied)) {
      for (const entry of drained) assertService(aws, entry, entry.scope.previousArn, 0);
      for (const stage of inverse.slice(0, applied.length).reverse()) {
        await authenticate();
        await event("COORDINATED_ROLLBACK_INTENT", { stage });
        assertForwardWindow();
        const receipt = await runMigration(stage);
        await verifyReceipts([receipt], stage);
        await event("COORDINATED_ROLLBACK_VERIFIED", { stage, receipt });
      }
      // Restore only a verified predecessor after every inverse succeeded.
      for (const entry of drained) {
        await authenticate();
        await event("COORDINATED_RESTORE_INTENT", { service: entry.spec.service });
        assertForwardWindow();
        update(aws, entry, entry.scope.previousArn, entry.spec.count);
        await waitStable(entry.spec);
        assertService(aws, entry, entry.scope.previousArn, entry.spec.count);
      }
    }
    throw error;
  }
}
