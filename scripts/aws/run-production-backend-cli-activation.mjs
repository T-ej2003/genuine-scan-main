#!/usr/bin/env node
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createInterface } from "node:readline/promises";
import { parseArgs } from "node:util";
import { fileURLToPath, pathToFileURL } from "node:url";
import { APP_ONLY, APP_ONLY_DOMAINS, buildAppOnlyCandidate, captureAppOnlyPredecessor } from "./production-app-only-contract.mjs";
import { createAppOnlyEcsReaders, createAppOnlyActivationAdapters } from "./production-app-only-adapters.mjs";
import { executeAppOnlyActivation } from "./production-app-only-activation.mjs";
import { createAppOnlyEvidenceWriter, downloadAppOnlyArtifact, parseAppOnlyArtifactReference } from "./production-app-only-artifacts.mjs";
import { authenticateAppOnlyImages } from "./production-app-only-images.mjs";
import { deriveAppOnlyImpact } from "./production-app-only-impact.mjs";
import { assertAppOnlyRequirements } from "./production-app-only-requirements.mjs";
import { assertBackendCliActivationAuthorization } from "./production-backend-cli-authorization.mjs";
import { createAssumedRoleSessionEnvironment, createProductionAwsCommandRunner, createProductionGithubCommandRunner,
  normalizeProductionAwsCommandArguments, productionAwsExecutable, productionGithubExecutable, PRODUCTION_AWS_CREDENTIAL_SOURCE } from "./production-credential-source-contract.mjs";
import { createProductionEnvironmentApprovalEvidence, PRODUCTION_ENVIRONMENT_APPROVAL } from "./production-github-environment-approval.mjs";
import { canonicalSha256, PRODUCTION_ACTIVATION_LIFECYCLE } from "./production-green-stage-b-contract.mjs";
import { assertProtectedCheckout } from "./prepare-production-initial-activation-reconciler-installation.mjs";
import { assertFrozenDbaPackage, forwardManifestSha, rollbackManifestSha, readNativeDbaReceipts } from "./production-native-dba-receipts.mjs";
import { executeCoordinatedRelease, prepareCoordinatedTasks, verifyDirectEcsStage } from "./production-coordinated-activation.mjs";
import { verifyGate5Image } from "./production-app-only-gate5.mjs";
import { verifyCoordinatedWebRelease } from "./verify-production-web-release-authorization.mjs";
import { verifyImageEvidenceSignature } from "./production-green-stage-b-image-evidence.mjs";
import { createPinnedRootAttestationVerifier } from "./production-root-attestation-key.mjs";
import { CANONICAL_PRODUCTION_ORIGIN, CANONICAL_PRODUCTION_READINESS_URL, assertProductionBackendReadiness } from "./production-backend-readiness-contract.mjs";

const root = fileURLToPath(new URL("../../", import.meta.url));
const repository = PRODUCTION_ENVIRONMENT_APPROVAL.repository;
const readJson = (value) => JSON.parse(value);
export const createBackendCliAwsRunner = (exec = execFileSync) => createProductionAwsCommandRunner({
  credentialSource: PRODUCTION_AWS_CREDENTIAL_SOURCE.NAMED_PROFILE, profile: "mscqr-ops-admin",
  exec: (file, args, options) => exec(file, args, { ...options,
    env: { ...options.env, AWS_MAX_ATTEMPTS: "1", AWS_RETRY_MODE: "standard" } }),
});

export function assertBackendCliSourceImpact(impact) {
  assert.equal(impact.liveToCandidate.sourceClassificationComplete, true, "Unclassified live-to-candidate source path");
  assert.equal(impact.candidateToProtected.sourceClassificationComplete, true, "Unclassified candidate-to-tooling source path");
  for (const range of [impact.liveToCandidate, impact.candidateToProtected]) {
    assert.deepEqual(Object.keys(range.changed).sort(), [...APP_ONLY_DOMAINS].sort(), "Incomplete source impact domains");
    assert.deepEqual(range.unknown, [], "Unknown source path requires its separate release route");
    for (const domain of APP_ONLY_DOMAINS)
      assert.equal(range.changed[domain], false, "Infrastructure, SQL or RLS change requires its separate release route");
  }
  assert.deepEqual(impact.candidateToProtected.application, [], "Backend application changed after image publication");
  return impact;
}

export function readBackendCliPredecessorSource(run, digest) {
  assert.match(digest || "", /^sha256:[a-f0-9]{64}$/);
  const response = readJson(run(["ecr", "describe-images", "--repository-name", "mscqr-backend",
    "--image-ids", `imageDigest=${digest}`, "--output", "json", "--no-cli-pager"]));
  assert.equal(response.imageDetails?.length, 1);
  const image = response.imageDetails[0];
  assert.equal(image.repositoryName, "mscqr-backend"); assert.equal(String(image.registryId), APP_ONLY.account);
  assert.equal(image.imageDigest, digest);
  const sourceTags = image.imageTags?.filter((tag) => /^[a-f0-9]{40}$/.test(tag)) || [];
  assert.equal(sourceTags.length, 1, "Live predecessor has no unique immutable source tag");
  assert.ok(image.imageTags.every((tag) => tag === sourceTags[0] || tag === `${sourceTags[0]}-backend-only`),
    "Live predecessor contains an unreviewed image tag");
  return sourceTags[0];
}

export function assertBackendCliProbe(result, authorization) {
  assert.deepEqual(Object.keys(result || {}).sort(), ["status", "sourceSha", "candidateSourceSha", "probeImageDigest",
    "applicationImageDigest", "taskDefinitionArn", "taskArn", "classification", "deltaObjects", "requirementsSha256"].sort());
  assert.equal(result.status, "PRODUCTION_RLS_CATALOGUE_PROBED");
  assert.equal(result.sourceSha, authorization.sourceSha);
  assert.equal(result.candidateSourceSha, authorization.candidateSourceSha);
  assert.equal(result.applicationImageDigest, authorization.candidateDigest);
  assert.equal(result.requirementsSha256, authorization.requirementsSha256);
  assert.equal(result.classification, "MATCH"); assert.deepEqual(result.deltaObjects, []);
  assert.match(result.taskArn, /^arn:aws:ecs:eu-west-2:368992683803:task\/mscqr-prod-euw2-main\/[a-f0-9]{32}$/);
  assert.match(result.taskDefinitionArn, /^arn:aws:ecs:eu-west-2:368992683803:task-definition\/mscqr-production-app-only-compatibility-verifier:[1-9][0-9]*$/);
  return result;
}

export function assertBackendCliApprovalReadback(authorization, { run, environment, approvals, now = Date.now() }) {
  assertBackendCliActivationAuthorization(authorization, { run, now });
  assert.equal(run.run_attempt, 1, "Approval workflow rerun is not authorized");
  const approved = (Array.isArray(approvals) ? approvals : []).flatMap((event) =>
    event?.state === "approved" && (event.environments || []).some((item) => item?.id === environment?.id && item?.name === "production")
      ? [{ state: "approved", environmentId: environment.id, environmentName: "production", userId: event.user?.id, userLogin: event.user?.login }]
      : []);
  assert.equal(approved.length, 1, "Exactly one authenticated production review is required");
  const approval = authorization.approval;
  const observed = createProductionEnvironmentApprovalEvidence({ environmentConfig: environment,
    repository, environment: "production", sourceSha: authorization.sourceSha,
    workflowRef: PRODUCTION_ENVIRONMENT_APPROVAL.backendCliActivationWorkflowRef,
    eventName: "workflow_dispatch", workflowRunId: run.id, workflowRunAttempt: run.run_attempt,
    executionActor: run.actor.login, observedAt: approval.observedAt, actualApproval: approved[0] });
  assert.deepEqual(observed, approval, "Production review or environment configuration changed");
  return authorization;
}

const reviewReadback = (githubRun, authorization, run) => {
  const api = (endpoint) => readJson(githubRun("gh", ["api", `repos/${repository}/${endpoint}`]));
  return assertBackendCliApprovalReadback(authorization, { run,
    environment: api("environments/production"), approvals: api(`actions/runs/${run.id}/approvals`) });
};

export const reserveAuthorization = (run, authorization, { readOnly = false } = {}) => {
  const key = `production-backend-cli-activation/${authorization.authorizationSha256}/claim.json`;
  const body = { schemaVersion: 1, kind: "BACKEND_CLI_ACTIVATION_CLAIM", sourceSha: authorization.sourceSha,
    candidateSourceSha: authorization.candidateSourceSha, candidateDigest: authorization.candidateDigest,
    predecessorTaskDefinitionArn: authorization.predecessorTaskDefinitionArn,
    authorizationSha256: authorization.authorizationSha256 };
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "mscqr-backend-cli-claim-"));
  try {
    fs.chmodSync(directory, 0o700);
    const file = path.join(directory, "claim.json");
    const bytes = Buffer.from(`${JSON.stringify(body)}\n`);
    fs.writeFileSync(file, bytes, { flag: "wx", mode: 0o600 });
    // Conditional create is the one-use distributed claim. An ambiguous result stops; never retry.
    if (!readOnly) run(["s3api", "put-object", "--bucket", PRODUCTION_ACTIVATION_LIFECYCLE.bucket,
      "--key", key, "--body", file, "--if-none-match", "*", "--server-side-encryption", "AES256", "--output", "json", "--no-cli-pager"]);
    const readback = path.join(directory, "readback.json");
    run(["s3api", "get-object", "--bucket", PRODUCTION_ACTIVATION_LIFECYCLE.bucket,
      "--key", key, readback, "--output", "json", "--no-cli-pager"]);
    assert.deepEqual(fs.readFileSync(readback), bytes, "Activation claim readback changed");
    return { key, sha256: canonicalSha256(body) };
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
};

export async function runBackendCliActivation({ reference, profile = "mscqr-ops-admin", probeProfile = "default", journalDir,
  awsRun, githubRun = createProductionGithubCommandRunner(), probe = execFileSync, now = Date.now } = {}) {
  assert.equal(profile, "mscqr-ops-admin", "Root and alternate deployment profiles are forbidden");
  assert.equal(probeProfile, "default", "The bounded catalogue probe requires the approved root profile");
  assert.ok(path.isAbsolute(journalDir || ""), "A private external journal directory is required");
  const journalStat = fs.lstatSync(journalDir);
  const journalPath = fs.realpathSync(journalDir), checkoutPath = fs.realpathSync(root);
  assert.ok(journalStat.isDirectory() && !journalStat.isSymbolicLink() && (journalStat.mode & 0o077) === 0
    && journalPath !== checkoutPath && !journalPath.startsWith(checkoutPath + path.sep),
  "A private external journal directory is required");
  const run = awsRun || createBackendCliAwsRunner();
  const downloaded = downloadAppOnlyArtifact({ kind: "backendCliAuthorization", reference, repositoryRoot: root, githubRun });
  const authorization = readJson(downloaded.bytes.toString("utf8"));
  assert.ok(!authorization.coordinatedReleaseSha256, "Coordinated approval cannot authorize the app-only route");
  const assertFresh = () => {
    assertProtectedCheckout({ sourceSha: authorization.sourceSha, repositoryRoot: root });
    const main = readJson(githubRun("gh", ["api", `repos/${repository}/branches/main`]));
    assert.equal(main.protected, true); assert.equal(main.commit?.sha, authorization.sourceSha);
    reviewReadback(githubRun, authorization, downloaded.run);
  };
  assertFresh();
  const caller = readJson(run(["sts", "get-caller-identity", "--output", "json", "--no-cli-pager"]));
  assert.equal(caller.Account, APP_ONLY.account);
  assert.equal(caller.Arn, `arn:aws:iam::${APP_ONLY.account}:user/mscqr-ops-admin`);
  const readers = createAppOnlyEcsReaders(run);
  const live = readers.readLive();
  const predecessor = captureAppOnlyPredecessor(live);
  assert.equal(predecessor.taskDefinitionArn, authorization.predecessorTaskDefinitionArn);
  const predecessorSourceSha = readBackendCliPredecessorSource(run, predecessor.backendDigest);
  const impact = assertBackendCliSourceImpact(deriveAppOnlyImpact({ repositoryRoot: root, liveSourceSha: predecessorSourceSha,
    candidateSourceSha: authorization.candidateSourceSha, protectedSourceSha: authorization.sourceSha }));
  const authenticateImages = () => authenticateAppOnlyImages({ sourceSha: authorization.sourceSha,
    candidateDigest: authorization.candidateDigest, publicationReference: authorization.publicationReference,
    authorizationReference: authorization.imageAuthorizationReference, repositoryRoot: root, githubRun,
    run: (args) => run(args) });
  const images = authenticateImages();
  assert.equal(images.candidateSourceSha, authorization.candidateSourceSha);
  const requirementsBytes = downloadAppOnlyArtifact({ kind: "requirements", reference: authorization.requirementsReference,
    repositoryRoot: root, githubRun }).bytes;
  const requirements = readJson(requirementsBytes.toString("utf8"));
  assertAppOnlyRequirements(requirements, { sourceSha: authorization.sourceSha,
    candidateSourceSha: authorization.candidateSourceSha, repositoryRoot: root });
  assert.equal(requirements.requirementsSha256, authorization.requirementsSha256);
  const args = ["scripts/aws/probe-production-rls-catalogue.mjs", "--source-sha", authorization.sourceSha,
    "--candidate-source-sha", authorization.candidateSourceSha, "--candidate-digest", authorization.candidateDigest,
    "--publication-reference", JSON.stringify(authorization.publicationReference),
    "--image-authorization-reference", JSON.stringify(authorization.imageAuthorizationReference),
    "--requirements-reference", JSON.stringify(authorization.requirementsReference), "--aws-profile", probeProfile];
  assertFresh();
  const claim = reserveAuthorization(run, authorization);
  const probeResult = assertBackendCliProbe(readJson(probe(process.execPath, args, { cwd: root, encoding: "utf8", timeout: 15 * 60 * 1000, maxBuffer: 65536 })), authorization);
  const probeVerifiedAt = now();
  const body = { schemaVersion: 1, kind: "BACKEND_CLI_ACTIVATION_PREPARATION", sourceSha: authorization.sourceSha,
    candidateSourceSha: authorization.candidateSourceSha, predecessorSourceSha, candidateDigest: authorization.candidateDigest,
    predecessor, generatedAt: new Date(probeVerifiedAt).toISOString(),
    evidence: { authorization: authorization.authorizationSha256, images: images.evidenceSha256,
      requirements: requirements.requirementsSha256, probe: canonicalSha256(probeResult), impact: impact.impactSha256 },
    candidateDefinitionSha256: canonicalSha256(buildAppOnlyCandidate(live.definition, authorization.candidateDigest)) };
  const preparation = { ...body, preparationSha256: canonicalSha256(body) };
  const journal = createAppOnlyEvidenceWriter({ repositoryRoot: root, sourceSha: authorization.sourceSha,
    preparationSha256: preparation.preparationSha256, directory: journalDir });
  const writeEvidence = async (event) => {
    const local = journal.writeEvidence(event);
    const key = `production-backend-cli-activation/${authorization.authorizationSha256}/journal/${path.basename(local.path)}`;
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "mscqr-backend-cli-readback-"));
    try {
      fs.chmodSync(directory, 0o700);
      run(["s3api", "put-object", "--bucket", PRODUCTION_ACTIVATION_LIFECYCLE.bucket,
        "--key", key, "--body", local.path, "--if-none-match", "*", "--server-side-encryption", "AES256", "--output", "json", "--no-cli-pager"]);
      const readback = path.join(directory, "journal.json");
      run(["s3api", "get-object", "--bucket", PRODUCTION_ACTIVATION_LIFECYCLE.bucket,
        "--key", key, readback, "--output", "json", "--no-cli-pager"]);
      assert.deepEqual(fs.readFileSync(readback), fs.readFileSync(local.path), "Deployment journal readback changed");
    } finally { fs.rmSync(directory, { recursive: true, force: true }); }
  };
  const authenticate = async () => {
    assertFresh();
    assert.ok(now() - probeVerifiedAt <= APP_ONLY.maxEvidenceAgeMs, "Database compatibility evidence expired");
    authenticateImages();
  };
  await authenticate();
  await writeEvidence({ status: "CLAIM_INTENT", sourceSha: authorization.sourceSha,
    preparationSha256: preparation.preparationSha256, authorizationSha256: authorization.authorizationSha256 });
  await writeEvidence({ status: "CLAIMED", claim });
  return executeAppOnlyActivation(preparation, createAppOnlyActivationAdapters({ run, preparation,
    authenticate, writeEvidence }));
}


const fileSha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const dbaRunnerSha = "795d3dc2aa0849920687d9037e766327a90eba1b410df2336f8d6d46b7205182";
const iamRole = "mscqr-production-release-deployer";
const policyPrefix = "arn:aws:iam::368992683803:policy/";
const coordinatedCallTimeoutMs = 15_000;
const coordinatedWaitTimeoutMs = 11 * 60_000;
// One in-flight activation waiter, one shared containment waiter, bounded AWS
// calls for three writers, and the final health check.
const coordinatedContainmentReserveMs = 2 * coordinatedWaitTimeoutMs + 40 * coordinatedCallTimeoutMs;

export function assertCoordinatedSessionLifetime(expiration, until) {
  assert.ok(expiration >= until + coordinatedContainmentReserveMs,
    "The pinned AWS session must cover the approved forward window and 32 minutes for containment");
}

export function pinCoordinatedDeployer(namedDeployer, { execute = execFileSync, executable = productionAwsExecutable(), now = Date.now } = {}) {
  // Freeze the temporary credentials in memory. An assumed-role ARN can be
  // reused by a new session whose operator-configured name is unchanged.
  const credentials = readJson(namedDeployer(["configure", "export-credentials", "--format", "process"]));
  const expiration = Date.parse(credentials.Expiration);
  assert.ok(expiration > now(), "A live deployment session is required");
  const credentialEnvironment = createAssumedRoleSessionEnvironment({ credentials });
  const deploy = args => execute(executable, normalizeProductionAwsCommandArguments(args), {
    encoding: "utf8", stdio: ["ignore", "pipe", "pipe"],
    timeout: args[0] === "ecs" && args[1] === "wait" ? coordinatedWaitTimeoutMs : coordinatedCallTimeoutMs,
    env: { ...credentialEnvironment, AWS_MAX_ATTEMPTS: "1", AWS_RETRY_MODE: "standard" },
  });
  return { deploy, expiration };
}

function coordinatedAws() {
  const namedDeployer = createProductionAwsCommandRunner({
    credentialSource: PRODUCTION_AWS_CREDENTIAL_SOURCE.NAMED_PROFILE, profile: iamRole,
  });
  const { deploy, expiration } = pinCoordinatedDeployer(namedDeployer);
  const audit = createBackendCliAwsRunner((file, args, options) =>
    execFileSync(file, args, { ...options, timeout: coordinatedCallTimeoutMs }));
  const json = (run, args) => readJson(run([...args, "--output", "json", "--no-cli-pager"]));
  const deployerArn = json(deploy, ["sts", "get-caller-identity"]).Arn;
  assert.match(deployerArn,
    /^arn:aws:sts::368992683803:assumed-role\/mscqr-production-release-deployer\/[\w+=,.@-]+$/);
  assert.equal(json(audit, ["sts", "get-caller-identity"]).Arn, "arn:aws:iam::368992683803:user/mscqr-ops-admin");
  return { audit, deploy, deployerArn, expiration, aws: args => json(["logs", "cloudtrail"].includes(args[0]) ? audit : deploy, args) };
}

function checkCoordinatedPolicies(aws, expected) {
  const observed = {};
  for (const name of ["MSCQRProductionGreenStageBFinalApplyWrite", "MSCQRProductionGreenStageBTaskDefinitionRegistration"]) {
    const arn = policyPrefix + name;
    const version = aws(["iam", "get-policy", "--policy-arn", arn]).Policy.DefaultVersionId;
    observed[name] = canonicalSha256(aws(["iam", "get-policy-version", "--policy-arn", arn, "--version-id", version]).PolicyVersion.Document);
  }
  for (const name of ["MSCQRProductionFrontendActivation", "MSCQRProductionSupportEmailWorkerActivation"]) {
    observed[name] = canonicalSha256(aws(["iam", "get-role-policy", "--role-name", iamRole, "--policy-name", name]).PolicyDocument);
  }
  assert.deepEqual(observed, expected, "The approved ECS authorization is not installed");
}

export function assertDirectApproval(scope, authorization, deployerArn) {
  assert.equal(scope.deployerArn, deployerArn, "Wrong approved release-deployer session");
  assert.equal(scope.artifactSourceSha, authorization.candidateSourceSha, "Wrong approved artifact source");
  assert.match(scope.admissionEvidenceSha256 ?? "", /^[a-f0-9]{64}$/, "Approved admission evidence required");
  if (scope.directStage !== "drain") {
    assert.match(scope.quiescenceEvidenceSha256 ?? "", /^[a-f0-9]{64}$/, "Approved quiescence evidence required");
  }
}

export function directStageJournalPhase({ claimDirect, registeredArn, resultArn }) {
  if (claimDirect) return "claim";
  if (registeredArn) return "registration";
  if (resultArn) return "result";
  return null;
}

async function coordinatedCli(values) {
  const { aws, audit, deploy, deployerArn, expiration } = coordinatedAws();
  const scopeBytes = fs.readFileSync(values["coordinated-manifest"]);
  assert.ok(scopeBytes.length <= 65536, "Oversized coordinated manifest");
  const scope = readJson(scopeBytes);
  const direct = Object.hasOwn(scope, "directStage");
  const claimDirect = values["claim-direct-stage"];
  const resultArn = values["direct-result-task-definition"];
  const registeredArn = values["direct-registered-task-definition"];
  assert.ok(direct || (!claimDirect && !resultArn && !registeredArn && !values["admission-evidence"] && !values["quiescence-evidence"]),
    "Direct operation requires direct stage scope");
  assert.ok([claimDirect, resultArn, registeredArn, values["verify-coordinated-preflight"]].filter(Boolean).length <= 1);
  const artifactSourceSha = direct ? scope.artifactSourceSha : scope.sourceSha;
  if (values["prepare-coordinated"]) {
    assert.ok(Object.keys(values).every(key => ["coordinated-manifest", "prepare-coordinated"].includes(key)));
    const plan = prepareCoordinatedTasks({ aws, images: scope.images }).map(entry => entry.scope);
    process.stdout.write(`${JSON.stringify({ ...scope, services: plan }, null, 2)}\n`);
    return;
  }
  const githubRun = createProductionGithubCommandRunner({ exec: (file, args, options) =>
    execFileSync(file === "gh" ? productionGithubExecutable() : "/usr/bin/unzip", args,
      { ...options, timeout: coordinatedCallTimeoutMs }) });
  const reference = parseAppOnlyArtifactReference(values["authorization-reference"]);
  const downloaded = downloadAppOnlyArtifact({ kind: "backendCliAuthorization", reference, repositoryRoot: root, githubRun });
  const authorization = readJson(downloaded.bytes);
  assert.equal(fileSha(scopeBytes), authorization.coordinatedReleaseSha256, "Coordinated approval scope mismatch");
  assert.equal(scope.sourceSha, authorization.sourceSha);
  assert.equal(artifactSourceSha, authorization.candidateSourceSha);
  if (direct) {
    assertDirectApproval(scope, authorization, deployerArn);
    assert.equal(fileSha(fs.readFileSync(values["admission-evidence"])), scope.admissionEvidenceSha256, "Admission evidence changed");
    if (scope.directStage !== "drain") {
      assert.equal(fileSha(fs.readFileSync(values["quiescence-evidence"])), scope.quiescenceEvidenceSha256, "Quiescence evidence changed");
    }
  }
  assert.match(scope.sourceSha, /^[a-f0-9]{40}$/);
  assert.equal(scope.forwardManifestSha256, forwardManifestSha);
  assert.equal(scope.rollbackManifestSha256, rollbackManifestSha);
  const from = Date.parse(scope.from), until = Date.parse(scope.until);
  assert.ok(from >= Date.parse(authorization.issuedAt) - 30 * 60_000 && from < until &&
    until <= Date.parse(authorization.issuedAt) + 30 * 60_000, "Invalid coordinated authorization window");
  if (direct) assert.ok(expiration >= until, "AWS session expires inside the stage window");
  else assertCoordinatedSessionLifetime(expiration, until);
  assert.equal(scope.services[0]?.previousArn, authorization.predecessorTaskDefinitionArn);
  assert.deepEqual(Object.keys(scope.images).sort(), ["mscqr-backend", "mscqr-web", "mscqr-worker"]);
  assert.equal(scope.images["mscqr-backend"], authorization.candidateDigest);
  assert.equal(scope.dbaRunnerSha256, dbaRunnerSha);

  const folder = fs.realpathSync(values["sealed-migration-directory"]);
  assertFrozenDbaPackage(folder);
  execFileSync("/usr/bin/shasum", ["-a", "256", "-c", "SHA256SUMS"], { cwd: folder, stdio: "ignore" });
  const runner = fs.realpathSync(values["dba-runner"]);
  const tooling = fs.realpathSync(values["dba-tooling-checkout"]);
  assert.equal(fileSha(fs.readFileSync(runner)), dbaRunnerSha, "Unexpected private DBA runner");
  const git = args => execFileSync("git", ["-C", tooling, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  const frozenTooling = "25900e17e8a51e6811171d13095fa5507cbb0eb0";
  assert.equal(git(["rev-parse", "HEAD"]), frozenTooling);
  assert.equal(git(["status", "--porcelain"]), "", "Frozen DBA tooling checkout changed");
  assert.ok(git(["rev-list", "--first-parent", scope.sourceSha]).split("\n").includes(frozenTooling),
    "Approved source is missing from the frozen DBA tooling's first-parent history");
  const journalDir = fs.realpathSync(values["journal-dir"]);
  const stat = fs.statSync(journalDir);
  assert.ok(stat.isDirectory() && !(stat.mode & 0o077) && !journalDir.startsWith(root), "Private external journal required");
  const phase = directStageJournalPhase({ claimDirect, registeredArn, resultArn });
  const outputDirectory = phase ? path.join(journalDir, authorization.authorizationSha256, phase) : journalDir;
  let journal;
  const evidence = (event) => {
    journal ??= createAppOnlyEvidenceWriter({ repositoryRoot: root, sourceSha: scope.sourceSha,
      preparationSha256: authorization.coordinatedReleaseSha256, directory: outputDirectory });
    assert.equal(fs.realpathSync(outputDirectory), outputDirectory, "Symlinked release evidence directory");
    const local = journal.writeEvidence(event);
    const suffix = phase ? `${phase}/` : "";
    const key = `production-backend-cli-activation/${authorization.authorizationSha256}/journal/${suffix}${path.basename(local.path)}`;
    audit(["s3api", "put-object", "--bucket", PRODUCTION_ACTIVATION_LIFECYCLE.bucket, "--key", key,
      "--body", local.path, "--if-none-match", "*", "--server-side-encryption", "AES256"]);
  };

  const verifyImages = async () => {
    const stageB = authenticateAppOnlyImages({ sourceSha: scope.sourceSha, candidateDigest: authorization.candidateDigest,
      publicationReference: authorization.publicationReference, authorizationReference: authorization.imageAuthorizationReference,
      repositoryRoot: root, githubRun, run: deploy });
    assert.equal(stageB.candidateSourceSha, artifactSourceSha, "Wrong attested application source");
    if (direct) assert.equal(stageB.imageImpact.webPublicationRequired, false, "Web inputs changed after publication");
    assert.equal(stageB.images.find(item => item.service === "worker")?.digest, scope.images["mscqr-worker"]);
    const trusted = downloadAppOnlyArtifact({ kind: "imageAuthorization", reference: authorization.imageAuthorizationReference,
      repositoryRoot: root, githubRun });
    const rootVerifier = createPinnedRootAttestationVerifier();
    const web = await verifyCoordinatedWebRelease({ sourceSha: artifactSourceSha, stageBAuthorization: readJson(trusted.bytes),
      webAuthorization: readJson(fs.readFileSync(values["web-authorization"])), verifyWeb: rootVerifier,
      verifyStageBImageEvidence: options => verifyImageEvidenceSignature({ ...options, verify: rootVerifier }) });
    assert.equal(web.webImageRef, `368992683803.dkr.ecr.eu-west-2.amazonaws.com/mscqr-web@${scope.images["mscqr-web"]}`);
    assert.equal(web.webAuthorizationSha256, scope.webAuthorizationSha256);
    assert.deepEqual(Object.keys(scope.gate5).sort(), Object.keys(scope.images).sort());
    const directory = fs.realpathSync(values["gate5-directory"]);
    return Object.entries(scope.images).map(([repo, digest]) => {
      const report = scope.gate5[repo];
      const read = suffix => fs.readFileSync(path.join(directory, `${repo}${suffix}.json`));
      const findingEvidence = verifyGate5Image({ imageRef: `368992683803.dkr.ecr.eu-west-2.amazonaws.com/${repo}@${digest}`, report,
        scanBytes: read(""), ...(report.applicabilitySha256 !== undefined && {
          applicabilityBytes: read(".applicability"), sbomBytes: read(".sbom"),
        }), requiredUntil: until, verify: rootVerifier });
      return { repository: repo, digest, reportSha256: report.reportSha256, ...findingEvidence };
    });
  };
  const assertForwardWindow = () => {
    assert.ok(Date.now() >= from && Date.now() <= until, "Approved execution window closed");
  };
  const authenticate = () => {
    assertForwardWindow();
    assertProtectedCheckout({ sourceSha: scope.sourceSha, repositoryRoot: root,
      exec: (_file, args, options) => execFileSync("/usr/bin/git", args, { ...options, timeout: coordinatedCallTimeoutMs }) });
    const main = readJson(githubRun("gh", ["api", `repos/${repository}/branches/main`]));
    assert.equal(main.protected, true);
    assert.equal(main.commit.sha, scope.sourceSha);
    reviewReadback(githubRun, authorization, downloaded.run);
    assertForwardWindow();
  };
  authenticate();
  const verifiedApplicability = await verifyImages();
  checkCoordinatedPolicies(aws, scope.iamPolicies);
  if (!direct || scope.directStage === "migrate") {
    const dba = createProductionAwsCommandRunner({ credentialSource: PRODUCTION_AWS_CREDENTIAL_SOURCE.NAMED_PROFILE, profile: "default" });
    assert.equal(readJson(dba(["sts", "get-caller-identity", "--output", "json"])).Arn, scope.dbaExecutionArn,
      "Private DBA runner identity is outside the approved scope");
  }

  const rds = aws(["rds", "describe-db-instances", "--db-instance-identifier", "mscqr-production-rls-green-phase2"]).DBInstances;
  assert.deepEqual(rds.map(instance => [instance.DbiResourceId, instance.EngineVersion]), [["db-3C27FYJOJ2IY27X7QGQG5YB4IM", "18.4"]]);
  const receiptDirectory = path.join(journalDir, "dba-receipts");
  if (direct) {
    assert.ok(claimDirect || resultArn || registeredArn || values["verify-coordinated-preflight"], "Choose direct preflight, claim or result verification");
    const plan = verifyDirectEcsStage({ aws, scope, resultArn, registeredArn, verifyReceipts: () => {
      assert.ok(Date.parse(scope.dbaUntil) <= from, "Migration receipts must precede this stage");
      return readNativeDbaReceipts({ aws, directory: folder, taskArns: scope.dbaTaskArns,
        executionArn: scope.dbaExecutionArn, from: scope.dbaFrom, until: scope.dbaUntil });
    } });
    if (resultArn && scope.directStage === APP_ONLY.service) {
      const readiness = await fetch(CANONICAL_PRODUCTION_READINESS_URL, {
        redirect: "error", signal: AbortSignal.timeout(15000), cache: "no-store",
      });
      assert.equal(readiness.status, 200);
      assertProductionBackendReadiness(await readiness.json(), { expectedReleaseSha: artifactSourceSha });
    }
    if (resultArn && scope.directStage === "mscqr-frontend-servi-euw2") {
      const response = await fetch(`${CANONICAL_PRODUCTION_ORIGIN}/login`, {
        redirect: "error", signal: AbortSignal.timeout(15000), cache: "no-store",
      });
      assert.equal(response.status, 200);
      await response.body?.cancel();
    }
    const status = claimDirect ? "DIRECT_STAGE_CLAIMED" : resultArn ? "DIRECT_STAGE_RESULT_VERIFIED" :
      registeredArn ? "DIRECT_REGISTRATION_VERIFIED" : "DIRECT_PREFLIGHT_VERIFIED";
    if (claimDirect) {
      authenticate();
      const claim = reserveAuthorization(audit, authorization);
      evidence({ status, claim, stage: scope.directStage, deployerArn, artifactSourceSha, verifiedApplicability });
    }
    if (resultArn || registeredArn) {
      reserveAuthorization(audit, authorization, { readOnly: true });
      evidence({ status, stage: scope.directStage, taskDefinitionArn: resultArn ?? registeredArn, artifactSourceSha });
    }
    process.stdout.write(`${JSON.stringify({ status, stage: scope.directStage, from: scope.from, until: scope.until,
      releasePolicySha: scope.sourceSha, artifactSourceSha, verifiedApplicability, ...plan }, null, 2)}\n`);
    return;
  }
  if (values["verify-coordinated-preflight"]) {
    assert.deepEqual(prepareCoordinatedTasks({ aws, images: scope.images }).map(entry => entry.scope), scope.services);
    process.stdout.write('COORDINATED_PREFLIGHT_VERIFIED\n');
    for (const finding of verifiedApplicability) process.stdout.write(`${JSON.stringify(finding)}\n`);
    return;
  }
  assert.ok(process.stdin.isTTY, "Run from the operator terminal");
  const terminal = createInterface({ input: process.stdin, output: process.stderr });
  const confirm = async (message, word) => (await terminal.question(`${message} Type ${word}: `)) === word;
  try {
    assert.ok(await confirm("Verify that print admission and scheduled callers have been stopped and accepted work is safely fenced.", "DRAIN"), "Drain not confirmed");
    const result = await executeCoordinatedRelease({ scope, images: scope.images, aws, authenticate, assertForwardWindow,
      authenticateContainment: () => {
        assert.equal(aws(["sts", "get-caller-identity"]).Arn, deployerArn, "Claimed deployer session changed");
      },
      claim: () => {
        const claimed = reserveAuthorization(audit, authorization);
        fs.mkdirSync(receiptDirectory, { mode: 0o700 });
        evidence({ status: "COORDINATED_CLAIMED", claim: claimed, verifiedApplicability });
      }, evidence,
      confirmDrain: async () => {
        assert.ok(await confirm("Verify zero application DB sessions and confirm no independent writer can reconnect.", "ZERO_WRITERS"),
          "Database drain not confirmed");
        evidence({ status: "COORDINATED_DRAIN_VERIFIED_BY_OPERATOR" });
      },
      waitStable: specs => deploy(["ecs", "wait", "services-stable", "--cluster", APP_ONLY.clusterArn, "--services",
        ...[specs].flat().map(spec => spec.service)]),
      runMigration: stage => {
        assertFrozenDbaPackage(folder);
        assert.equal(fileSha(fs.readFileSync(runner)), dbaRunnerSha);
        execFileSync("/bin/bash", [runner, stage], { timeout: 6 * 60_000, stdio: "ignore",
          env: { HOME: process.env.HOME, PATH: process.env.PATH, MSCQR_FROZEN_MIGRATION_DIR: folder,
            MSCQR_APPROVED_RECEIPT_DIRECTORY: receiptDirectory, MSCQR_APPROVED_RELEASE_SHA: scope.sourceSha,
            MSCQR_APPROVED_TOOLING_CHECKOUT: tooling } });
        const result = readJson(fs.readFileSync(path.join(receiptDirectory, `${stage}-receipt/run-result.json`)));
        assert.deepEqual(result.failures, []);
        assert.equal(result.tasks.length, 1);
        return result.tasks[0].taskArn;
      },
      verifyReceipts: async (taskArns, rollbackStage) => {
        for (;;) {
          try {
            return readNativeDbaReceipts({ aws, directory: folder, taskArns, executionArn: scope.dbaExecutionArn,
              from: scope.from, until: scope.until, stagePrefix: true, rollbackStage });
          } catch (error) {
            if (Date.now() + 10_000 >= until || !/DBA (registration|launch) audit is missing or ambiguous/.test(error.message)) throw error;
            await new Promise(resolve => setTimeout(resolve, 10_000));
          }
        }
      },
      health: async spec => {
        if (spec.repository === "mscqr-worker") return; // Exact running digest and ECS health checked above.
        const url = spec.repository === "mscqr-backend" ? CANONICAL_PRODUCTION_READINESS_URL : `${CANONICAL_PRODUCTION_ORIGIN}/login`;
        const result = await fetch(url, { redirect: "error", signal: AbortSignal.timeout(15000), cache: "no-store" });
        assert.equal(result.status, 200, "Production HTTPS smoke failed");
        if (spec.repository === "mscqr-backend")
          assertProductionBackendReadiness(await result.json(), { expectedReleaseSha: scope.sourceSha });
        else await result.body?.cancel();
      },
      confirmInverse: () => scope.allowPreactivationRollback === true &&
        confirm("Verify callers remain drained, maintenance holds are absent and no successor generation state has been written.", "ROLLBACK"),
    });
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } finally { terminal.close(); }
}

if (process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url) {
  try {
    const { values } = parseArgs({ options: { "authorization-reference": { type: "string" }, "aws-profile": { type: "string" },
      "probe-aws-profile": { type: "string" }, "journal-dir": { type: "string" },
      "verify-native-dba-receipts": { type: "boolean" }, "sealed-migration-directory": { type: "string" },
      "dba-task-arn": { type: "string", multiple: true }, "dba-execution-arn": { type: "string" }, "execution-from": { type: "string" },
      "execution-until": { type: "string" },
      "coordinated-manifest": { type: "string" }, "prepare-coordinated": { type: "boolean" },
      "verify-coordinated-preflight": { type: "boolean" }, "claim-direct-stage": { type: "boolean" },
      "direct-result-task-definition": { type: "string" }, "direct-registered-task-definition": { type: "string" }, "admission-evidence": { type: "string" },
      "quiescence-evidence": { type: "string" }, "dba-stage-prefix": { type: "boolean" },
      "dba-rollback-stage": { type: "string" }, "dba-runner": { type: "string" },
      "dba-tooling-checkout": { type: "string" }, "gate5-directory": { type: "string" },
      "web-authorization": { type: "string" } }, strict: true });
    if (values["coordinated-manifest"]) {
      const allowed = ["coordinated-manifest", "prepare-coordinated", "verify-coordinated-preflight", "claim-direct-stage", "direct-result-task-definition", "direct-registered-task-definition", "admission-evidence", "quiescence-evidence", "authorization-reference",
        "sealed-migration-directory", "dba-runner", "dba-tooling-checkout", "gate5-directory", "web-authorization", "journal-dir"];
      assert.ok(Object.keys(values).every(key => allowed.includes(key)));
      await coordinatedCli(values);
    } else if (values["verify-native-dba-receipts"]) {
      assert.ok(Object.keys(values).every(key => ["verify-native-dba-receipts", "sealed-migration-directory",
        "dba-task-arn", "dba-execution-arn", "execution-from", "execution-until", "dba-stage-prefix", "dba-rollback-stage"].includes(key)));
      const run = createProductionAwsCommandRunner({ credentialSource: PRODUCTION_AWS_CREDENTIAL_SOURCE.NAMED_PROFILE,
        profile: "mscqr-production-release-deployer" });
      const audit = createBackendCliAwsRunner();
      const jsonResponse = (runner, args) => readJson(runner([...args, "--output", "json", "--no-cli-pager"]));
      const caller = jsonResponse(run, ["sts", "get-caller-identity"]);
      assert.equal(caller.Account, APP_ONLY.account);
      assert.match(caller.Arn, /^arn:aws:sts::368992683803:assumed-role\/mscqr-production-release-deployer\/[\w+=,.@-]+$/);
      const reader = jsonResponse(audit, ["sts", "get-caller-identity"]);
      assert.equal(reader.Account, APP_ONLY.account);
      assert.equal(reader.Arn, `arn:aws:iam::${APP_ONLY.account}:user/mscqr-ops-admin`);
      const aws = args => jsonResponse(["logs", "cloudtrail"].includes(args[0]) ? audit : run, args);
      const result = readNativeDbaReceipts({ aws, directory: values["sealed-migration-directory"],
        taskArns: values["dba-task-arn"], executionArn: values["dba-execution-arn"],
        from: values["execution-from"], until: values["execution-until"],
        stagePrefix: values["dba-stage-prefix"], rollbackStage: values["dba-rollback-stage"] });
      process.stdout.write(`${JSON.stringify({ status: "NATIVE_DBA_RECEIPTS_VERIFIED", ...result })}\n`);
    } else {
      assert.ok(!["sealed-migration-directory", "dba-task-arn", "dba-execution-arn", "execution-from", "execution-until", "dba-stage-prefix", "dba-rollback-stage"].some(key => key in values));
      assert.ok(!["prepare-coordinated", "verify-coordinated-preflight", "claim-direct-stage", "direct-result-task-definition", "direct-registered-task-definition", "admission-evidence", "quiescence-evidence", "dba-runner", "dba-tooling-checkout",
        "gate5-directory", "web-authorization"].some(key => key in values));
      const result = await runBackendCliActivation({ reference: parseAppOnlyArtifactReference(values["authorization-reference"]),
        profile: values["aws-profile"], probeProfile: values["probe-aws-profile"], journalDir: values["journal-dir"] });
      process.stdout.write(`${JSON.stringify({ status: result.status, candidateTaskDefinition: result.candidateTaskDefinition,
        deployedBackendDigest: result.deployedBackendDigest, journalDir: values["journal-dir"] })}\n`);
    }
  } catch {
    process.stderr.write("Backend CLI activation stopped. Preserve the journal; do not retry an ambiguous mutation.\n");
    process.exitCode = 1;
  }
}
