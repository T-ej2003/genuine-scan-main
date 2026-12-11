import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import yaml from "js-yaml";
import { assertStageBImageBindings } from "../aws/stage-b-image-bindings.mjs";

const root = "infra/aws/terraform/production-green-stage-b-image-publisher";
const dispatcher = yaml.load(fs.readFileSync(".github/workflows/production-green-stage-b-images.yml", "utf8"));
const reusable = yaml.load(fs.readFileSync(".github/workflows/production-green-stage-b-image-build.yml", "utf8"));
const backendPublisher = yaml.load(fs.readFileSync(".github/workflows/production-green-backend-image-publish.yml", "utf8"));
const trust = JSON.parse(fs.readFileSync(`${root}/trust-policy.json`, "utf8"));
const policy = JSON.parse(fs.readFileSync(`${root}/permissions-policy.json`, "utf8"));
const subjectTemplate = JSON.parse(fs.readFileSync(`${root}/oidc-subject-template.json`, "utf8"));
const transition = JSON.parse(fs.readFileSync("documents/security/rls-program/PRODUCTION_GREEN_STAGE_B_OIDC_SUBJECT_TRANSITION.json", "utf8"));
const environmentContract = JSON.parse(fs.readFileSync(`${root}/github-environment-contract.json`, "utf8"));
const roleArn = "arn:aws:iam::368992683803:role/mscqr-production-stage-b-image-publisher";
const publisherEnvironment = "production-stage-b-image-publish";
const publisherSubject = `repo:T-ej2003/genuine-scan-main:environment:${publisherEnvironment}`;
const repos = [
  "arn:aws:ecr:eu-west-2:368992683803:repository/mscqr-backend",
  "arn:aws:ecr:eu-west-2:368992683803:repository/mscqr-worker",
];
const publisherSha = "a".repeat(40);
const rlsChecksums = JSON.parse(fs.readFileSync("documents/security/rls-program/generated/checksums.json", "utf8"));
const publisherSource = fs.readFileSync("scripts/aws/publish-ecs-images.sh", "utf8");

function runPublisher({ backendRepository = "mscqr-backend", imageMode = "absent", repositoryMode = "immutable", scope = "backend" } = {}) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "image-publisher-cas-"));
  const bin = path.join(directory, "bin");
  const log = path.join(directory, "calls.log");
  fs.mkdirSync(bin);
  const executable = (name, body) => {
    const file = path.join(bin, name);
    fs.writeFileSync(file, `#!/usr/bin/env bash\nset -euo pipefail\n${body}\n`, { mode: 0o755 });
  };
  executable("aws", String.raw`
echo "aws $*" >> "$PUBLISHER_CALL_LOG"
if [[ "$1 $2" == "ecr describe-repositories" ]]; then
  repository=""; while (( $# )); do [[ "$1" == "--repository-names" ]] && { repository="$2"; break; }; shift; done
  [[ "$PUBLISHER_REPOSITORY_MODE" == "read-failure" ]] && { echo 'An error occurred (AccessDeniedException) when calling DescribeRepositories' >&2; exit 254; }
  mutability="IMMUTABLE"
  [[ "$PUBLISHER_REPOSITORY_MODE" == "mutable" ]] && mutability="MUTABLE"
  [[ "$PUBLISHER_REPOSITORY_MODE" == "exclusion" ]] && mutability="IMMUTABLE_WITH_EXCLUSION"
  [[ "$PUBLISHER_REPOSITORY_MODE" == "wrong-identity" ]] && repository="other"
  [[ "$PUBLISHER_REPOSITORY_MODE" == "malformed" ]] && { echo '{"repositories":[]}'; exit; }
  printf '{"repositories":[{"repositoryName":"%s","repositoryArn":"arn:aws:ecr:eu-west-2:368992683803:repository/%s","registryId":"368992683803","repositoryUri":"368992683803.dkr.ecr.eu-west-2.amazonaws.com/%s","imageTagMutability":"%s"}]}\n' "$repository" "$repository" "$repository" "$mutability"
  exit
fi
if [[ "$1 $2" == "ecr get-login-password" ]]; then echo password; exit; fi
if [[ "$1 $2" == "ecr describe-images" ]]; then
  repository=""; tag=""; while (( $# )); do
    [[ "$1" == "--repository-name" ]] && repository="$2"
    [[ "$1" == "--image-ids" ]] && tag="$(printf '%s' "$2" | cut -d= -f2-)"
    shift
  done
  case "$PUBLISHER_IMAGE_MODE" in
    absent) echo 'An error occurred (ImageNotFoundException) when calling DescribeImages' >&2; exit 254 ;;
    access-denied) echo 'An error occurred (AccessDeniedException) when calling DescribeImages' >&2; exit 254 ;;
    repository-not-found) echo 'An error occurred (RepositoryNotFoundException) when calling DescribeImages' >&2; exit 254 ;;
    server-error) echo 'An error occurred (ServerException) when calling DescribeImages' >&2; exit 254 ;;
    unexpected-error) echo 'unexpected transport failure' >&2; exit 42 ;;
    malformed) echo '{"imageDetails":[]}'; exit ;;
    mismatched) printf '{"imageDetails":[{"registryId":"368992683803","repositoryName":"other","imageDigest":"sha256:%064d","imageTags":["%s"]}]}\n' 0 "$tag"; exit ;;
    existing) printf '{"imageDetails":[{"registryId":"368992683803","repositoryName":"%s","imageDigest":"sha256:%064d","imageTags":["%s"]}]}\n' "$repository" 0 "$tag"; exit ;;
  esac
fi
echo "unexpected aws call: $*" >&2; exit 90`);
  executable("docker", String.raw`
echo "docker $*" >> "$PUBLISHER_CALL_LOG"
[[ "$1" == "login" ]] && { cat >/dev/null; exit; }
[[ "$1 $2 $3" == "buildx imagetools inspect" ]] && { [[ " $* " == *" --raw "* ]] && echo '{"manifests":[{"platform":{"os":"linux","architecture":"amd64"}}]}' || echo 'Platform: linux/amd64'; exit; }
[[ "$1 $2" == "buildx inspect" ]] && exit
[[ "$1 $2" == "buildx use" ]] && exit
[[ "$1 $2" == "buildx build" ]] && exit
[[ "$1" == "pull" ]] && exit
[[ "$1 $2" == "image inspect" ]] && { echo '{}'; exit; }
exit`);
  executable("git", String.raw`
[[ "$1 $2" == "rev-parse HEAD" ]] && { echo "$PUBLISHER_SHA"; exit; }
[[ "$1 $2 $3" == "remote get-url origin" ]] && { echo 'https://github.com/T-ej2003/genuine-scan-main.git'; exit; }
exec /usr/bin/git "$@"`);
  executable("npm", "echo \"npm $*\" >> \"$PUBLISHER_CALL_LOG\"");
  const result = spawnSync("bash", ["scripts/aws/publish-ecs-images.sh", scope], {
    cwd: process.cwd(),
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: `${bin}:${process.env.PATH}`,
      PUBLISHER_CALL_LOG: log,
      PUBLISHER_IMAGE_MODE: imageMode,
      PUBLISHER_REPOSITORY_MODE: repositoryMode,
      PUBLISHER_SHA: publisherSha,
      MSCQR_AWS_CREDENTIAL_SOURCE: "github-oidc-release-deployer",
      AWS_ACCESS_KEY_ID: "fixture-a",
      AWS_SECRET_ACCESS_KEY: "fixture-b",
      AWS_SESSION_TOKEN: "fixture-c",
      AWS_ACCOUNT_ID: "368992683803",
      AWS_REGION: "eu-west-2",
      BACKEND_ECR_REPO: backendRepository,
      IMAGE_TAG: publisherSha,
      SOURCE_RELEASE_SHA: publisherSha,
      SOURCE_CONTRACT_SHA256: rlsChecksums.sourceContractSha256,
      MIGRATION_SET_DIGEST: rlsChecksums.migrationSetDigest,
    },
  });
  const calls = fs.existsSync(log) ? fs.readFileSync(log, "utf8").trim().split("\n").filter(Boolean) : [];
  fs.rmSync(directory, { recursive: true, force: true });
  return { ...result, calls };
}

test("publisher treats only ImageNotFound as absent and preserves immutable-tag reuse", () => {
  const absent = runPublisher();
  assert.equal(absent.status, 0, absent.stderr);
  assert.equal(absent.calls.filter((call) => call.startsWith("docker buildx build ")).length, 1);

  const existing = runPublisher({ imageMode: "existing" });
  assert.equal(existing.status, 0, existing.stderr);
  assert.equal(existing.calls.some((call) => call.startsWith("docker buildx build ")), false);
  assert.match(existing.stdout, /Reusing immutable backend image/);
});

test("publisher preserves namespaced ECR repository names without deriving temporary paths from them", () => {
  const result = runPublisher({ backendRepository: "team/backend" });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.calls.some((call) => call.includes("--repository-names team/backend")), true);
  assert.equal(result.calls.some((call) => call.includes("--repository-name team/backend")), true);
  assert.match(publisherSource, /repository_file="\$PREFLIGHT_DIR\/repository-\$\{repository_index\}\.json"/);
  assert.doesNotMatch(publisherSource, /repository_file=.*repository_name/);
});

test("publisher fails closed on every non-ImageNotFound tag lookup failure", () => {
  for (const [imageMode, errorCode] of [
    ["access-denied", "AccessDeniedException"],
    ["repository-not-found", "RepositoryNotFoundException"],
    ["server-error", "ServerException"],
    ["unexpected-error", "UNCLASSIFIED"],
  ]) {
    const result = runPublisher({ imageMode });
    assert.notEqual(result.status, 0, imageMode);
    assert.equal(result.calls.some((call) => call.startsWith("docker buildx build ")), false, imageMode);
    assert.match(result.stderr, new RegExp(`AWS error: ${errorCode}`), imageMode);
    assert.doesNotMatch(result.stderr, /fixture-[abc]/, imageMode);
  }
});

test("publisher rejects malformed tag readback and unauthenticated repository state before push", () => {
  for (const input of [
    { imageMode: "malformed" },
    { imageMode: "mismatched" },
    { repositoryMode: "mutable" },
    { repositoryMode: "exclusion" },
    { repositoryMode: "wrong-identity" },
    { repositoryMode: "malformed" },
    { repositoryMode: "read-failure" },
  ]) {
    const result = runPublisher(input);
    assert.notEqual(result.status, 0, JSON.stringify(input));
    assert.equal(result.calls.some((call) => call.startsWith("docker buildx build ")), false, JSON.stringify(input));
  }
});

test("four-image publisher authenticates every repository and target tag before its first push", () => {
  const result = runPublisher({ scope: "production-green-stage-b" });
  assert.equal(result.status, 0, result.stderr);
  const firstPush = result.calls.findIndex((call) => call.startsWith("docker buildx build "));
  const repositoryChecks = result.calls.map((call, index) => [call, index]).filter(([call]) => call.startsWith("aws ecr describe-repositories "));
  const tagChecks = result.calls.map((call, index) => [call, index]).filter(([call]) => call.startsWith("aws ecr describe-images "));
  assert.equal(repositoryChecks.length, 2);
  assert.equal(tagChecks.length, 4);
  assert.ok(firstPush > Math.max(...repositoryChecks.map(([, index]) => index), ...tagChecks.map(([, index]) => index)));
  assert.equal(result.calls.filter((call) => call.startsWith("docker buildx build ")).length, 4);
});

const canAssume = (claims) => {
  const expected = trust.Statement[0].Condition.StringEquals;
  return Object.entries(expected).every(([name, value]) => claims[name] === value);
};
const allows = (action, resource) => policy.Statement.some((statement) => statement.Effect === "Allow"
  && (statement.Action === action || statement.Action.includes?.(action))
  && (statement.Resource === "*" || statement.Resource.includes?.(resource)));
const denies = (action) => policy.Statement.some((statement) => statement.Effect === "Deny"
  && statement.Action.some((pattern) => pattern === action || (pattern.endsWith("*") && action.startsWith(pattern.slice(0, -1)))));

test("Stage B dispatcher exposes only a merged release SHA and calls the fixed reusable workflow", () => {
  assert.deepEqual(Object.keys(dispatcher.on.workflow_dispatch.inputs), ["release_sha"]);
  assert.deepEqual(dispatcher.permissions, { contents: "read", "id-token": "write" });
  assert.deepEqual(dispatcher.jobs["verify-release"].permissions, { contents: "read" });
  assert.match(dispatcher.jobs["verify-release"].steps.at(-1).run, /stage-b-release-gate\.mjs/);
  assert.equal(dispatcher.jobs["build-and-attest"].uses, "./.github/workflows/production-green-stage-b-image-build.yml");
  assert.deepEqual(Object.keys(dispatcher.jobs["build-and-attest"].with), ["release_sha"]);
  assert.equal(dispatcher.jobs["build-and-attest"].with.release_sha, "${{ inputs.release_sha }}");
});

test("only the reusable build job receives fixed OIDC publishing authority", () => {
  assert.equal(reusable.on.workflow_call.inputs.release_sha.required, true);
  assert.deepEqual(Object.keys(reusable.on.workflow_call.inputs), ["release_sha"]);
  const job = reusable.jobs["build-and-attest"];
  assert.equal(reusable.permissions["id-token"], undefined);
  assert.equal(job.environment, publisherEnvironment);
  assert.equal(job.permissions["id-token"], "write");
  assert.equal(job.env.AWS_REGION, "eu-west-2");
  assert.equal(job.env.AWS_ACCOUNT_ID, "368992683803");
  assert.equal(job.env.BACKEND_ECR_REPO, "mscqr-backend");
  assert.equal(job.env.WORKER_ECR_REPO, "mscqr-worker");
  const steps = job.steps;
  assert.ok(steps.findIndex((step) => /stage-b-release-gate/.test(step.run || "")) < steps.findIndex((step) => step.uses === "aws-actions/configure-aws-credentials@v6"));
  assert.match(JSON.stringify(job), /PRODUCTION_STAGE_B_IMAGE_PUBLISH_ROLE/);
  assert.doesNotMatch(JSON.stringify(reusable), /inputs\.(role|repository|dockerfile|context|tag|label|platform|build)/i);
  assert.doesNotMatch(JSON.stringify(reusable), /mscqr-frontend:20|ecs update-service|deploy-ecs-service/i);
});

test("both publisher workflows visibly authorize only T-ej2003 before environment or AWS access", () => {
  for (const [workflow, jobName] of [[backendPublisher, "publish-and-verify"], [reusable, "build-and-attest"]]) {
    const authorize = workflow.jobs["authorize-operator"];
    const publish = workflow.jobs[jobName];
    assert.ok(authorize);
    assert.equal(authorize.environment, undefined);
    assert.deepEqual(authorize.permissions, undefined);
    assert.match(authorize.steps[0].run, /github\.actor.*T-ej2003/);
    assert.equal(publish.needs, "authorize-operator");
    assert.equal(publish.environment, publisherEnvironment);
    assert.match(JSON.stringify(publish), /PRODUCTION_STAGE_B_IMAGE_PUBLISH_ROLE/);
    assert.doesNotMatch(JSON.stringify(workflow), /AWS_ROLE_TO_ASSUME|ecs:(?:UpdateService|RunTask)|lambda:InvokeFunction|secretsmanager:|rds:|kms:|s3:|network|traffic|deploy-ecs-service/i);
  }
  assert.equal(backendPublisher.permissions["id-token"], undefined);
  assert.equal(backendPublisher.jobs["publish-and-verify"].permissions["id-token"], "write");
});

test("OIDC trust permits only the dedicated default-sub publishing environment", () => {
  const expected = trust.Statement[0].Condition.StringEquals;
  assert.equal(trust.Statement[0].Principal.Federated, "arn:aws:iam::368992683803:oidc-provider/token.actions.githubusercontent.com");
  assert.deepEqual(expected, {
    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
    "token.actions.githubusercontent.com:sub": publisherSubject,
  });
  assert.equal(canAssume(expected), true);
  for (const value of [
    "repo:other/repository:environment:production-stage-b-image-publish",
    "repo:T-ej2003/genuine-scan-main:environment:production",
    "repo:T-ej2003/genuine-scan-main:environment:staging",
    "repo:T-ej2003/genuine-scan-main:environment:other-publisher",
    "repo:T-ej2003/genuine-scan-main:pull_request",
    "repo:T-ej2003/genuine-scan-main:ref:refs/heads/main",
    "repo:T-ej2003/genuine-scan-main:ref:refs/tags/v1",
  ]) assert.equal(canAssume({ ...expected, "token.actions.githubusercontent.com:sub": value }), false);
  assert.equal(canAssume({ ...expected, "token.actions.githubusercontent.com:aud": "other-audience" }), false);
});

test("repository OIDC stays default and consumers declare exact subject migrations", () => {
  assert.deepEqual(subjectTemplate.repositoryOidcSubjectTemplate, { use_default: true, activation: "do-not-change" });
  assert.equal(subjectTemplate.publisherEnvironment, publisherEnvironment);
  assert.equal(subjectTemplate.publisherSubject, publisherSubject);
  const expectedWorkflows = [
    "aws-dr-alb-apply.yml", "aws-dr-cleanup-apply.yml", "aws-dr-db-apply.yml", "aws-dr-dns-apply.yml",
    "aws-dr-hardening-apply.yml", "aws-dr-object-storage-apply.yml", "aws-dr-operations.yml",
    "aws-dr-regional-readiness.yml", "aws-dr-snapshot-apply.yml", "auto-failover-monitor.yml",
    "deploy-ecs-release.yml", "production-green-stage-b-image-build.yml", "publish-ecs-images.yml",
    "release-gate.yml", "staging-terraform-remote-state-drift.yml",
  ];
  assert.deepEqual(transition.repositoryOidcConsumers.map(({ workflow }) => workflow.split("/").at(-1)).sort(), expectedWorkflows.sort());
  assert.equal(transition.status, "superseded-do-not-apply");
  const releaseGate = transition.repositoryOidcConsumers.find(({ workflow }) => workflow.endsWith("release-gate.yml"));
  assert.match(releaseGate.migration, /exact default production-environment subject/);
  assert.ok(transition.repositoryOidcConsumers.filter(({ workflow }) => !workflow.endsWith("production-green-stage-b-image-build.yml") && !workflow.endsWith("release-gate.yml")).every(({ migration }) => migration.startsWith("none;")));
  assert.ok(transition.repositoryOidcConsumers.find(({ workflow }) => workflow.endsWith("staging-terraform-remote-state-drift.yml")).migration.includes("missing MSCQRStagingTerraformPlanRole"));
});

test("dedicated GitHub environment contract permits the sole operator and only reviewed publisher workflows", () => {
  assert.deepEqual(environmentContract, {
    name: publisherEnvironment,
    deploymentBranches: "protected-main-only",
    requiredReviewers: false,
    preventSelfReview: false,
    forbidUnprotectedBranchesAndTags: true,
    variables: ["PRODUCTION_STAGE_B_IMAGE_PUBLISH_ROLE"],
    forbiddenSecrets: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"],
    requiresEnvironmentSecrets: false,
    activation: "operator-configured; not managed by Terraform",
  });
  assert.equal(environmentContract.forbidUnprotectedBranchesAndTags, true);
  assert.deepEqual(environmentContract.variables, ["PRODUCTION_STAGE_B_IMAGE_PUBLISH_ROLE"]);
  assert.equal(environmentContract.requiresEnvironmentSecrets, false);
  const workflowFiles = fs.readdirSync(".github/workflows").filter((file) => file.endsWith(".yml"));
  for (const file of workflowFiles.filter((file) => !["production-green-stage-b-image-build.yml", "production-green-backend-image-publish.yml", "production-deploy.yml"].includes(file))) {
    assert.doesNotMatch(fs.readFileSync(`.github/workflows/${file}`, "utf8"), new RegExp(`environment:\\s*${publisherEnvironment}`));
  }
});

test("Terraform OIDC trust policies use only the repository-approved AWS claim keys", () => {
  const allowed = new Set([
    "token.actions.githubusercontent.com:aud",
    "token.actions.githubusercontent.com:sub",
    "token.actions.githubusercontent.com:repository_id",
    "token.actions.githubusercontent.com:repository_owner_id",
    "token.actions.githubusercontent.com:ref",
    "token.actions.githubusercontent.com:job_workflow_ref",
  ]);
  for (const file of fs.readdirSync("infra/aws/terraform", { recursive: true }).filter((entry) => entry.endsWith("trust-policy.json"))) {
    const document = JSON.parse(fs.readFileSync(`infra/aws/terraform/${file}`, "utf8"));
    for (const statement of document.Statement || []) {
      for (const conditions of Object.values(statement.Condition || {})) {
        for (const key of Object.keys(conditions)) {
          if (key.startsWith("token.actions.githubusercontent.com:")) assert.equal(allowed.has(key), true, `${file} uses unsupported ${key}`);
        }
      }
    }
  }
});

test("security rebaseline signer trust is exact-repository, exact-workflow, protected-main and environment scoped", () => {
  const trust = JSON.parse(fs.readFileSync("infra/aws/terraform/production-security-rebaseline-signer/trust-policy.json", "utf8"));
  const statement = trust.Statement.find(({ Sid }) => Sid === "ProtectedSecurityRebaselineEnvironmentOnly");
  assert.equal(statement.Effect, "Allow");
  assert.equal(statement.Principal.Federated, "arn:aws:iam::368992683803:oidc-provider/token.actions.githubusercontent.com");
  assert.equal(statement.Action, "sts:AssumeRoleWithWebIdentity");
  assert.deepEqual(statement.Condition.StringEquals, {
    "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
    "token.actions.githubusercontent.com:sub": "repo:T-ej2003/genuine-scan-main:environment:production-security-rebaseline-signing",
    "token.actions.githubusercontent.com:repository_id": "1145608538",
    "token.actions.githubusercontent.com:repository_owner_id": "183396573",
    "token.actions.githubusercontent.com:ref": "refs/heads/main",
    "token.actions.githubusercontent.com:job_workflow_ref": "T-ej2003/genuine-scan-main/.github/workflows/sign-production-security-rebaseline.yml@refs/heads/main",
  });
});

test("publisher permissions are ECR-only for the reviewed repositories", () => {
  assert.equal(allows("ecr:GetAuthorizationToken", "*"), true);
  for (const repository of repos) {
    assert.equal(allows("ecr:PutImage", repository), true);
    assert.equal(allows("ecr:UploadLayerPart", repository), true);
    assert.equal(allows("ecr:BatchGetImage", repository), true);
    assert.equal(allows("ecr:DescribeImageScanFindings", repository), true);
    assert.equal(allows("ecr:GetLifecyclePolicy", repository), true);
    assert.equal(allows("ecr:GetRepositoryPolicy", repository), true);
    for (const action of ["ecr:BatchDeleteImage", "ecr:PutLifecyclePolicy", "ecr:PutImageTagMutability", "ecr:PutImageScanningConfiguration"]) assert.equal(allows(action, repository), false);
  }
  for (const action of ["ecr:PutImage", "ecr:GetLifecyclePolicy", "ecr:GetRepositoryPolicy"]) assert.equal(allows(action, "arn:aws:ecr:eu-west-2:368992683803:repository/mscqr-web"), false, action);
  for (const action of ["ecs:UpdateService", "ecs:RunTask", "lambda:InvokeFunction", "secretsmanager:GetSecretValue", "rds:ModifyDBInstance", "iam:CreateRole"]) {
    assert.equal(allows(action, "*"), false);
    assert.equal(denies(action), true);
  }
  assert.equal(allows("kms:Decrypt", "*"), false);
  assert.equal(allows("s3:PutObject", "*"), false);
  assert.equal(roleArn.endsWith("mscqr-production-stage-b-image-publisher"), true);
});

test("dedicated backend publisher is exact-SHA, environment-scoped, digest-first, and deployment-free", () => {
  const inputs = ["release_sha", "connector_fresh_install_distribution", "connector_upgrade_distribution", "connector_bridge_candidate_metadata", "connector_distribution_artifact_id",
    "connector_distribution_run_id", "connector_distribution_archive_sha256", "connector_installer_sha256"];
  assert.deepEqual(Object.keys(backendPublisher.on.workflow_dispatch.inputs), inputs);
  assert.deepEqual(Object.keys(backendPublisher.on.workflow_call.inputs), inputs);
  assert.deepEqual(backendPublisher.on.workflow_dispatch.inputs.connector_fresh_install_distribution, { description: "Include an exact-source certified fresh-install distribution artifact", required: false, type: "boolean", default: false });
  assert.equal(backendPublisher.on.workflow_dispatch.inputs.connector_upgrade_distribution.default, false);
  assert.equal(backendPublisher.on.workflow_dispatch.inputs.connector_bridge_candidate_metadata.default, false);
  const steps = backendPublisher.jobs["publish-and-verify"].steps;
  const bridge = steps.findIndex((step) => step.name === "Stage reviewed unpublished bridge candidate metadata");
  assert.ok(bridge > steps.findIndex((step) => step.name === "Preserve current production connector download"));
  assert.ok(bridge < steps.findIndex((step) => step.uses?.startsWith("aws-actions/configure-aws-credentials@")));
  assert.match(steps[bridge].run, /git show "\$GITHUB_SHA:\.github\/workflows\/connector-candidate\/connector-bridge-candidate\.json"/);
  assert.match(steps[bridge].run, /stage-connector-bridge-candidate\.mjs/);
  const sourceGate = steps.find((step) => step.name === "Require an exact merged main source").run;
  assert.match(sourceGate, /test "\$GITHUB_REF" = refs\/heads\/main/);
  assert.match(sourceGate, /test "\$GITHUB_SHA" = "\$\(git rev-parse FETCH_HEAD\)"/);
  assert.equal(steps.find((step) => step.name === "Verify unpublished bridge permit inside the immutable image").if,
    "inputs.connector_bridge_candidate_metadata");
  assert.match(JSON.stringify(backendPublisher), /Preserve current production connector download/);
  assert.match(JSON.stringify(backendPublisher), /verify-fresh-install-distribution[.]mjs/);
  assert.match(JSON.stringify(backendPublisher), /certified-upgrade/);
  assert.deepEqual(backendPublisher.permissions, { contents: "read" });
  const job = backendPublisher.jobs["publish-and-verify"];
  assert.deepEqual(job.permissions, { contents: "read", actions: "read", attestations: "read", "id-token": "write" });
  assert.equal(job.environment, publisherEnvironment);
  assert.equal(job.env.AWS_REGION, "eu-west-2");
  assert.equal(job.env.BACKEND_ECR_REPO, "mscqr-backend");
  assert.equal(job.env.PLATFORMS, "linux/amd64");
  const text = JSON.stringify(backendPublisher);
  assert.match(text, /PRODUCTION_STAGE_B_IMAGE_PUBLISH_ROLE/);
  assert.match(text, /stage-b-release-gate/);
  assert.match(text, /apply-ecr-repository-controls\.sh backend/);
  assert.match(text, /publish-ecs-images\.sh backend/);
  assert.match(text, /BACKEND_IMAGE_TAG/);
  assert.match(text, /\$\{RELEASE_SHA\}-connector-\$\{CONNECTOR_VERSION\}/);
  assert.match(text, /connector-contract\.json/);
  assert.match(text, /CONNECTOR_VERSION=\\"\$\(cat \\"\$RUNNER_TEMP\/connector-version\\"\)\\"/);
  assert.match(text, /INSTALLER_SHA256/);
  const verifier = steps.find(step => step.name === "Verify certified connector bytes inside the published image").run;
  assert.match(verifier, /docker run --rm --net none --entrypoint node/);
  const stage = steps.find(step => step.name === "Preserve current production connector download").run;
  assert.match(stage, /if \(current\.version === manifest\.latestVersion\) \{\s+fs\.copyFileSync\(receiptPath, root \+ '\/production-download-receipt\.json'\)/);
  const prune = steps.find(step => step.name === "Limit connector build context to served releases").run;
  assert.match(prune, /preservedReleases\.map\(release => release\.version\)/);
  assert.match(verifier, /jq -er '\.preservedReleases\[\] \| \[\.version, \.sha256, \(\.scope \/\/ "none"\)\] \| @tsv'/);
  assert.match(verifier, /verify_connector "\$version" "\$digest" "\$latest_version" "\$scope"/);
  assert.match(verifier, /if \[\[ "\$CONNECTOR_DISTRIBUTION" == "true" \]\]; then\s+latest_version="\$CONNECTOR_VERSION"\s+verify_connector "\$CONNECTOR_VERSION" "\$INSTALLER_SHA256" "\$latest_version" "\$CONNECTOR_SCOPE"/);
  assert.match(text, /backend-only/);
  assert.match(text, /SOURCE_RELEASE_SHA/);
  assert.match(text, /@sha256:/);
  assert.equal(job.steps.some((step) => step.uses === "aquasecurity/trivy-action@v0.36.0" && step.with?.severity === "CRITICAL" && step.with?.["exit-code"] === "1"), true);
  assert.equal(job.steps.some((step) => step.uses === "aquasecurity/trivy-action@v0.36.0" && step.with?.severity === "HIGH" && step.with?.output?.endsWith("trivy-high.json")), true);
  assert.match(text, /trivy-high\.json/);
  assert.match(text, /backend\.spdx\.json/);
  assert.match(text, /cosign sign/);
  const provenanceType = "https://mscqr.com/attestations/release-provenance/v1";
  const legacyProvenanceType = ["mscqr", "release", "provenance"].join("-");
  const attestationStep = job.steps.find((step) => step.name === "Generate SBOM, sign, attest, and verify immutable digest");
  assert.equal(new URL(provenanceType).protocol, "https:");
  assert.equal(job.env.PROVENANCE_ATTESTATION_TYPE, provenanceType);
  assert.match(attestationStep.run, /cosign attest --yes --type "\$PROVENANCE_ATTESTATION_TYPE"/);
  assert.match(attestationStep.run, /PROVENANCE_ATTESTATION_TYPE="\$PROVENANCE_ATTESTATION_TYPE" .*verify-release-artifacts/s);
  assert.doesNotMatch(attestationStep.run, new RegExp(`--type ${legacyProvenanceType}`));
  assert.match(text, /verify-release-artifacts/);
  assert.match(text, /production-green-read-only-rls-canary\.mjs/);
  assert.doesNotMatch(text, /AWS_ROLE_TO_ASSUME|aws-actions\/configure-aws-credentials@v6[\s\S]*AWS_ACCESS_KEY_ID|ecs:(?:UpdateService|RunTask)|lambda:InvokeFunction|deploy-ecs-service|inputs\.(?:role|repository|services|platform)/i);
});

test("backend publication binds bare or prefixed upload-artifact digests to one canonical reference", () => {
  const job = backendPublisher.jobs["publish-and-verify"];
  const run = job.steps.find((step) => step.name === "Bind publication evidence to run, artifact, and image source").run;
  const script = run.match(/node --input-type=module <<'NODE'[^\n]*\n([\s\S]*?)\nNODE/)?.[1];
  assert.ok(script, "publication reference producer must be executable");
  assert.equal(job.outputs.security_artifact_digest, "${{ steps.reference.outputs.digest }}");
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "backend-publication-reference-"));
  try {
    fs.writeFileSync(path.join(directory, "production-green-backend-image.jsonl"), "{}\n");
    const digest = "a".repeat(64);
    for (const input of [digest, `sha256:${digest}`]) {
      const result = spawnSync("node", ["--input-type=module"], { input: script, encoding: "utf8", env: { ...process.env,
        RUNNER_TEMP: directory, RELEASE_SHA: "b".repeat(40), GITHUB_RUN_ID: "12", GITHUB_RUN_ATTEMPT: "1", ARTIFACT_ID: "34", ARTIFACT_DIGEST: input } });
      assert.equal(result.status, 0, result.stderr);
      assert.equal(JSON.parse(result.stdout.split("\n").find((line) => line.startsWith("value=")).slice(6)).artifactDigest, `sha256:${digest}`);
      assert.match(result.stdout, new RegExp(`digest=sha256:${digest}`));
    }
    const invalid = spawnSync("node", ["--input-type=module"], { input: script, encoding: "utf8", env: { ...process.env,
      RUNNER_TEMP: directory, RELEASE_SHA: "b".repeat(40), GITHUB_RUN_ID: "12", GITHUB_RUN_ATTEMPT: "1", ARTIFACT_ID: "34", ARTIFACT_DIGEST: "bad" } });
    assert.notEqual(invalid.status, 0);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test("current protected main publishes one canonical backend with an exact immutable alias", () => {
  const backendPublish = backendPublisher.jobs["publish-and-verify"].steps.find((step) => step.name === "Publish fixed backend image and bind immutable digest").run;
  const stageBPublish = reusable.jobs["build-and-attest"].steps.find((step) => /Publish immutable backend/.test(step.name)).run;
  assert.match(backendPublish, /IMAGE_TAG=\"\$BACKEND_IMAGE_TAG\"/);
  assert.match(backendPublish, /SOURCE_RELEASE_SHA=\"\$RELEASE_SHA\"/);
  assert.match(backendPublish, /"\$RELEASE_SHA" == "\$GITHUB_SHA"/);
  assert.match(backendPublish, /IMAGE_TAG="\$RELEASE_SHA" SOURCE_RELEASE_SHA="\$RELEASE_SHA"/);
  assert.match(backendPublish, /aws ecr batch-get-image.*imageTag=\$RELEASE_SHA/);
  assert.match(backendPublish, /--image-digest "\$digest"/);
  assert.match(backendPublish, /test "\$alias_digest" = "\$digest"/);
  assert.match(stageBPublish, /publish-ecs-images\.sh production-green-stage-b/);
  assert.doesNotMatch(stageBPublish, /backend-only/);
  assert.match(JSON.stringify(reusable), /production-green-stage-b-images/);
  const verify = reusable.jobs["build-and-attest"].steps.find(step => step.name === "Verify preserved installer inside the immutable backend");
  assert.match(verify.run, /--net none.*--entrypoint node/);
  assert.match(verify.run, /\/tmp\/verify-connector\.mjs verify \/app\/local-print-agent\/releases "\$version" "\$digest"/);
});

test("Stage B signing recovers only through constrained existing-entry verification", () => {
  const attestationStep = reusable.jobs["build-and-attest"].steps.find((step) => step.name === "Generate SBOMs, sign, and attest provenance");
  assert.match(attestationStep.run, /cosign-idempotent-sign-and-attest\.sh"? sign/);
  assert.match(attestationStep.run, /cosign-idempotent-sign-and-attest\.sh"? attest/);
  assert.match(JSON.stringify(attestationStep.env), /COSIGN_CERT_IDENTITY_REGEXP/);
  assert.match(JSON.stringify(attestationStep.env), /COSIGN_CERT_OIDC_ISSUER/);
  assert.doesNotMatch(attestationStep.run, /insecure-ignore-tlog|COSIGN_TLOG_UPLOAD=false|--upload=false/);
});

test("Stage B keeps trusted workflow tooling separate from the older release source checkout", () => {
  const job = reusable.jobs["build-and-attest"];
  const steps = job.steps;
  const toolingCheckout = steps.find((step) => step.name === "Checkout trusted workflow tooling");
  const releaseCheckout = steps.find((step) => step.uses === "actions/checkout@v6" && step.with?.path === "release-source");
  const toolingBinding = steps.find((step) => step.name === "Bind the trusted workflow tooling revision");
  const packageStep = steps.find((step) => step.name === "Bind the exact release and verified RLS package");
  const publishStep = steps.find((step) => /Publish immutable backend/.test(step.name));
  const signingStep = steps.find((step) => step.name === "Generate SBOMs, sign, and attest provenance");
  const verifyStep = steps.find((step) => step.name === "Verify signed immutable artifacts");
  assert.equal(toolingCheckout.with.ref, "${{ github.sha }}");
  assert.equal(toolingCheckout.with.path, undefined);
  assert.equal(releaseCheckout.with.ref, "${{ inputs.release_sha }}");
  assert.equal(releaseCheckout.with.path, "release-source");
  assert.match(toolingBinding.run, /git fetch --no-tags origin main/);
  assert.match(toolingBinding.run, /rev-parse FETCH_HEAD/);
  assert.match(toolingBinding.run, /cosign-idempotent-sign-and-attest\.sh/);
  assert.equal(packageStep["working-directory"], "release-source");
  assert.equal(publishStep["working-directory"], "release-source");
  assert.equal(signingStep["working-directory"], "release-source");
  assert.equal(verifyStep["working-directory"], "release-source");
  assert.match(signingStep.run, /\$GITHUB_WORKSPACE\/scripts\/aws\/cosign-idempotent-sign-and-attest\.sh/);
  assert.match(verifyStep.run, /\$GITHUB_WORKSPACE\/scripts\/aws\/verify-release-artifacts\.sh/);
  assert.doesNotMatch(signingStep.run, /(^|\s)\.\/scripts\/aws\/cosign-idempotent-sign-and-attest\.sh/);
  assert.match(signingStep.run, /git.*rev-parse.*HEAD/);
});

test("Stage B source identity is checked before ECR or Docker access", () => {
  const publisher = fs.readFileSync("scripts/aws/publish-ecs-images.sh", "utf8");
  const guard = publisher.indexOf('if [[ "$SERVICE_SCOPE" == "production-green-stage-b" ]]');
  const ecrLookup = publisher.indexOf('aws ecr describe-repositories');
  assert.ok(guard >= 0 && guard < ecrLookup);
  assert.match(publisher, /Stage B SOURCE_RELEASE_SHA must equal IMAGE_TAG and the checked-out release SHA/);
  assert.match(publisher, /SOURCE_RELEASE_SHA.*IMAGE_TAG/);
  assert.match(backendPublisher.jobs["publish-and-verify"].steps.find((step) => step.name === "Publish fixed backend image and bind immutable digest").run, /SOURCE_RELEASE_SHA=\"\$RELEASE_SHA\"/);
});

test("all four fixed Stage B service identities remain immutable image bindings", () => {
  const releaseSha = "a".repeat(40); const sourceContractSha256 = "b".repeat(64); const migrationSetDigest = "c".repeat(64);
  for (const [service, title] of [["backend", "mscqr-backend"], ["worker", "mscqr-worker"], ["rls-executor", "mscqr-rls-executor"], ["rls-canary", "mscqr-rls-canary"]]) {
    assert.doesNotThrow(() => assertStageBImageBindings({ service, releaseSha, sourceContractSha256, migrationSetDigest, labels: {
      "org.opencontainers.image.revision": releaseSha,
      "com.mscqr.rls.source-contract-sha256": sourceContractSha256,
      "com.mscqr.rls.migration-set-digest": migrationSetDigest,
      "org.opencontainers.image.title": title,
    } }));
  }
});

test("publisher Terraform plan safety root owns only the dedicated role, exact policy, and attachment", () => {
  const main = fs.readFileSync(`${root}/main.tf`, "utf8");
  const provider = fs.readFileSync(`${root}/providers.tf`, "utf8");
  assert.match(main, /resource "aws_iam_role" "publisher"/);
  assert.match(main, /resource "aws_iam_policy" "publisher"/);
  assert.match(main, /resource "aws_iam_role_policy_attachment" "publisher"/);
  assert.match(main, /permissions_boundary = "arn:aws:iam::368992683803:policy\/MSCQRProductionStageBImagePublisherBoundary"/);
  assert.doesNotMatch(main, /aws_(ecs|db|rds|lambda|secretsmanager|security_group|vpc|ecr)_/);
  assert.match(provider, /allowed_account_ids = \["368992683803"\]/);
  assert.doesNotMatch(fs.readFileSync(`${root}/outputs.tf`, "utf8"), /aws_secretsmanager|password\s*=/i);
});
