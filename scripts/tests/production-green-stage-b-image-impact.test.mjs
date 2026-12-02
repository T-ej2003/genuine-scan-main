import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  assertImageImpactReport,
  assertProductionImageReuseResult,
  assertStageBTrustedToolingReuseResult,
  assertStageBTrustedWorkflowSeparation,
  computeStageBToolingInputTreeSha256,
  deriveStageBToolingInputTreeSha256,
  imageImpactReportFor,
  imageReuseCompatibility,
  classifyStageBImageReusePath,
  parseStageBImageReuseCliArgs,
  parseStageBClosureMode,
  STAGE_B_IMAGE_REUSE_RULES_VERSION,
  STAGE_B_TRUSTED_IMAGE_WORKFLOW_PATH,
  reportFor,
} from "../aws/validate-stage-b-image-reuse.mjs";

const imageReleaseSha = "a".repeat(40);
test("frontend runtime inputs require publication while test paths remain test-only", () => {
  for (const file of ["src/components/ui/directory-page-controls.tsx", "src/features/batches/hooks.ts", "src/hooks/useUserDirectoryPage.ts", "src/lib/api/internal-client-core.ts", "src/pages/AuditLogs.tsx"]) {
    assert.deepEqual(classifyStageBImageReusePath(file), { file, category: "runtimeApplicationSource", imageAffecting: true });
    assert.equal(imageImpactReportFor({ imageReleaseSha: "a".repeat(40), toolingSha: "b".repeat(40), toolingInputTreeSha256: "c".repeat(64), changedFiles: [file] }).imageReuseCompatible, false);
  }
  assert.equal(classifyStageBImageReusePath("src/test/audit-scope.test.tsx").category, "testOnly");
  assert.deepEqual(classifyStageBImageReusePath("playwright.system.config.ts"), {
    file: "playwright.system.config.ts", category: "testOnly", imageAffecting: false,
  });
  assert.equal(classifyStageBImageReusePath("playwright.other.config.ts").category, "unknown");
  assert.equal(classifyStageBImageReusePath("src/unreviewed/runtime.bin").category, "runtimeApplicationSource");
  for (const file of ["public/fixtures/foo.json", "public/test/index.html", "public/e2e/asset.js"]) assert.deepEqual(classifyStageBImageReusePath(file), { file, category: "runtimeApplicationSource", imageAffecting: true });
});

test("governed web publisher changes require web publication while activation and IAM stay control-plane only", () => {
  const report = imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: [
    ".github/workflows/production-web-image.yml",
    ".github/workflows/production-web-activation.yml",
    "infra/aws/terraform/production-web-release/main.tf",
    "scripts/aws/production-web-release-contract.mjs",
  ] });
  assert.deepEqual(report.webAffectingFiles, [".github/workflows/production-web-image.yml"]);
  assert.equal(report.webPublicationRequired, true);
  assert.equal(report.classifiedChangedFiles.find(({ file }) => file.endsWith("production-web-activation.yml")).imageAffecting, false);
  assert.equal(report.classifiedChangedFiles.find(({ file }) => file.endsWith("main.tf")).category, "terraformOnly");
});

test("every direct production web Docker input requires web publication", () => {
  const inputs = [
    ".dockerignore", "Dockerfile.ecs-frontend", "components.json", "docker/nginx-entrypoint.sh", "eslint.config.js", "index.html",
    "nginx.ecs-frontend.conf", "package.json", "package-lock.json", "postcss.config.js", "public/favicon.ico",
    "shared/contracts.ts", "src/App.tsx", "tailwind.config.ts", "tsconfig.app.json", "tsconfig.incremental-strict.json", "tsconfig.json",
    "tsconfig.node.json", "vite.config.ts", "vitest.config.ts",
  ];
  for (const file of inputs) {
    const report = imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: [file] });
    assert.equal(report.webPublicationRequired, true, file);
    assert.deepEqual(report.webAffectingFiles, [file], file);
  }
  for (const file of ["backend/src/app.ts", "infra/aws/terraform/production-web-release/main.tf", ".github/workflows/release-gate.yml"]) {
    assert.equal(imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: [file] }).webPublicationRequired, false, file);
  }
});
const toolingSha = "b".repeat(40);
const toolingInputTreeSha256 = "c".repeat(64);
const compatibilityReport = (classifiedChangedFiles) => ({
  schemaVersion: 2,
  imageReleaseSha,
  comparisonBaseSha: imageReleaseSha,
  toolingSha,
  comparisonHeadIdentity: "tooling-input-tree-sha256",
  toolingInputTreeSha256,
  comparisonHeadSha256: toolingInputTreeSha256,
  classificationRulesVersion: STAGE_B_IMAGE_REUSE_RULES_VERSION,
  classifiedChangedFiles,
  trustedToolingOnlyPaths: [],
  imageReuseCompatible: true,
});

test("the reviewed two-SHA workflow boundary keeps the exact 29bf release image-compatible", () => {
  const releaseSha = "29bf92a14d5e832575009bd76b16886feff62cbd";
  const protectedSha = "a37fe2559f15094494122825a7d7365ca1218120";
  const boundary = assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseSha, toolingSha: protectedSha });
  assert.deepEqual(Object.fromEntries(Object.entries(boundary).filter(([key]) => ["file", "category", "imageAffecting"].includes(key))), { file: STAGE_B_TRUSTED_IMAGE_WORKFLOW_PATH, category: "trustedToolingOnly", imageAffecting: false });
  assert.match(boundary.publicationInputFingerprint, /^[a-f0-9]{64}$/);
  const report = imageImpactReportFor({ imageReleaseSha: releaseSha, toolingSha: protectedSha, toolingInputTreeSha256: "d".repeat(64), changedFiles: [STAGE_B_TRUSTED_IMAGE_WORKFLOW_PATH] });
  assert.deepEqual(report.imageAffectingFiles, []);
  assert.deepEqual(report.trustedToolingOnlyPaths, [STAGE_B_TRUSTED_IMAGE_WORKFLOW_PATH]);
  assert.equal(report.imageReuseCompatible, true);
});

test("an explicit OIDC publisher transport transition is security-checked without becoming an image-content change", () => {
  const releaseWorkflow = "29bf92a14d5e832575009bd76b16886feff62cbd";
  const toolingWorkflow = "a37fe2559f15094494122825a7d7365ca1218120";
  const read = (replacement) => (sha) => {
    const source = execFileSync("git", ["show", `${sha}:${STAGE_B_TRUSTED_IMAGE_WORKFLOW_PATH}`], { encoding: "utf8" });
    return sha === toolingWorkflow ? replacement(source) : source;
  };
  assert.doesNotThrow(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseWorkflow, toolingSha: toolingWorkflow, readFile: read((source) => source.replace("run: ./scripts/aws/publish-ecs-images.sh production-green-stage-b", "run: MSCQR_AWS_CREDENTIAL_SOURCE=github-oidc-release-deployer ./scripts/aws/publish-ecs-images.sh production-green-stage-b")) }));
  assert.throws(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseWorkflow, toolingSha: toolingWorkflow, readFile: read((source) => source.replace("run: ./scripts/aws/publish-ecs-images.sh production-green-stage-b", "run: MSCQR_AWS_CREDENTIAL_SOURCE=github-access-keys ./scripts/aws/publish-ecs-images.sh production-green-stage-b")) }), /publication inputs/);
});

test("trusted workflow publication inputs are complete and inherited image inputs fail closed", () => {
  const releaseSha = "29bf92a14d5e832575009bd76b16886feff62cbd";
  const protectedSha = "a37fe2559f15094494122825a7d7365ca1218120";
  const read = (mutate) => (sha) => {
    const source = execFileSync("git", ["show", `${sha}:${STAGE_B_TRUSTED_IMAGE_WORKFLOW_PATH}`], { encoding: "utf8" });
    return sha === protectedSha ? mutate(source) : source;
  };
  for (const [label, replacement] of [
    ["platform", ["PLATFORMS: linux/amd64", "PLATFORMS: linux/arm64"]],
    ["backend repository", ["BACKEND_ECR_REPO: mscqr-backend", "BACKEND_ECR_REPO: other-backend"]],
    ["worker repository", ["WORKER_ECR_REPO: mscqr-worker", "WORKER_ECR_REPO: other-worker"]],
  ]) assert.throws(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseSha, toolingSha: protectedSha, readFile: read((source) => source.replace(...replacement)) }), label);
  assert.throws(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseSha, toolingSha: protectedSha, readFile: read((source) => source.replace("AWS_ACCOUNT_ID: \"368992683803\"", "AWS_ACCOUNT_ID: \"368992683803\"\n      BACKEND_DOCKERFILE: backend/Otherfile")) }), /publication inputs/);
  assert.throws(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseSha, toolingSha: protectedSha, readFile: read((source) => source.replace("AWS_ACCOUNT_ID: \"368992683803\"", "AWS_ACCOUNT_ID: \"368992683803\"\n      BACKEND_BUILD_CONTEXT: changed")) }), /publication inputs/);
  assert.throws(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseSha, toolingSha: protectedSha, readFile: read((source) => source.replace("MIGRATION_SET_DIGEST: ${{ steps.package.outputs.migration_digest }}", "MIGRATION_SET_DIGEST: changed")) }), /publication inputs/);
  assert.throws(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseSha, toolingSha: protectedSha, readFile: read((source) => source.replace("npm ci && npm --prefix backend ci", "npm ci --ignore-scripts && npm --prefix backend ci")) }), /publication inputs|missing/);
  assert.throws(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseSha, toolingSha: protectedSha, readFile: read((source) => source.replace("PLATFORMS: linux/amd64", "PLATFORMS: linux/amd64\n      UNKNOWN_BUILD_FLAG: enabled")) }), /unknown publication-affecting/);
  assert.throws(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseSha, toolingSha: protectedSha, readFile: read((source) => source.replace("      - name: Publish immutable backend, worker, executor, and canary images", "      - name: Unreviewed release-source mutation\n        working-directory: release-source\n        run: printf changed > backend/changed\n      - name: Publish immutable backend, worker, executor, and canary images")) }), /publication inputs/);
  assert.doesNotThrow(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseSha, toolingSha: protectedSha, readFile: read((source) => source.replace("AWS_REGION: eu-west-2", "AWS_REGION: eu-west-2\n      UNRELATED_ENV: ignored")) }));
  assert.doesNotThrow(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseSha, toolingSha: protectedSha, readFile: read((source) => source.replace("sign \"$image_ref\"", "sign \"$image_ref\" # signing-only")) }));
  assert.doesNotThrow(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseSha, toolingSha: protectedSha, readFile: read((source) => source.replace("attest \"$image_ref\" spdxjson", "attest \"$image_ref\" spdxjson # attestation-only")) }));
});

test("a release checkout mutation requires fresh images in PR evidence and remains blocked for reuse", () => {
  const imageReleaseSha = "d53b21b3ae47177f39c4056732dcac061cd94898";
  const toolingSha = "897234d09008d3d99cbc4526cb6a0eee6e872d6b";
  const workflow = STAGE_B_TRUSTED_IMAGE_WORKFLOW_PATH;
  const inputs = { imageReleaseSha, toolingSha, toolingInputTreeSha256: "d".repeat(64),
    changedFiles: [{ file: workflow, category: "trustedToolingOnly", imageAffecting: false }] };
  const report = imageImpactReportFor(inputs);
  assert.equal(report.newImagesRequired, true);
  assert.equal(report.imageReuseCompatible, false);
  assert.equal(report.deploymentAuthorized, false);
  assert.deepEqual(report.imageAffectingFiles, [workflow]);
  assert.deepEqual(report.trustedToolingOnlyPaths, []);
  assert.equal(report.trustedWorkflowProof, undefined);
  assert.throws(() => imageReuseCompatibility(inputs), /effective image publication inputs/);
  const readFile = (sha) => {
    const source = execFileSync("git", ["show", `${sha}:${workflow}`], { encoding: "utf8" });
    return sha === toolingSha ? source.replace("npm ci && npm --prefix backend ci", "npm --prefix backend ci && npm ci") : source;
  };
  assert.throws(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha, toolingSha, readFile }), /dependency installation/);
  assert.equal(assertStageBTrustedWorkflowSeparation({ imageReleaseSha, toolingSha, readFile, reportImageChanges: true }), null);
});

test("trustedToolingOnly reuse requires the authenticated current publication proof", () => {
  const releaseSha = "29bf92a14d5e832575009bd76b16886feff62cbd";
  const toolingSha = "a37fe2559f15094494122825a7d7365ca1218120";
  const result = imageImpactReportFor({ imageReleaseSha: releaseSha, toolingSha, toolingInputTreeSha256: "d".repeat(64), changedFiles: [STAGE_B_TRUSTED_IMAGE_WORKFLOW_PATH] });
  assert.doesNotThrow(() => assertStageBTrustedToolingReuseResult(result));
  assert.throws(() => assertStageBTrustedToolingReuseResult({ ...result, trustedWorkflowProof: undefined }), /publication proof/);
  assert.throws(() => assertStageBTrustedToolingReuseResult({ ...result, publicationInputFingerprint: "e".repeat(64) }), /fingerprint/);
  assert.throws(() => assertStageBTrustedToolingReuseResult({ ...result, classifiedChangedFiles: [{ file: STAGE_B_TRUSTED_IMAGE_WORKFLOW_PATH, category: "trustedToolingOnly", imageAffecting: false }, { file: "unknown/build-input", category: "unknown", imageAffecting: false }] }), /unknown/);
});

test("image-reuse consumers accept only the current rules version", () => {
  const files = [{ file: "scripts/plan-production-green-stage-b.mjs", category: "toolingOnly", imageAffecting: false }];
  const report = compatibilityReport(files);
  assert.equal(imageReuseCompatibility({ imageReleaseSha: imageReleaseSha, toolingSha, currentHead: toolingSha, changedFiles: files, toolingInputTreeSha256, reviewedReport: report }).classificationRulesVersion, STAGE_B_IMAGE_REUSE_RULES_VERSION);
  for (const classificationRulesVersion of ["stage-b-image-reuse-v4", "stage-b-image-reuse-v5", "stage-b-image-reuse-v6", undefined]) {
    assert.throws(() => imageReuseCompatibility({ imageReleaseSha, toolingSha, currentHead: toolingSha, changedFiles: files, toolingInputTreeSha256, reviewedReport: { ...report, classificationRulesVersion } }), /rules are stale/);
  }
});

test("a committed reviewed report may retain its pre-report tooling revision", () => {
  const imageReleaseSha = "29bf92a14d5e832575009bd76b16886feff62cbd";
  const reportCommit = execFileSync("git", ["rev-parse", "798851e5"], { encoding: "utf8" }).trim();
  const reportToolingSha = execFileSync("git", ["rev-parse", "0aa7831b317e32956a930b16d3e072eebc0bee07"], { encoding: "utf8" }).trim();
  const changedFiles = execFileSync("git", ["diff", "--name-only", `${imageReleaseSha}..${reportCommit}`], { encoding: "utf8" }).trim().split(/\r?\n/).filter(Boolean);
  const toolingInputTreeSha256 = deriveStageBToolingInputTreeSha256(reportCommit);
  const reviewedReport = reportFor({ imageReleaseSha, toolingSha: reportToolingSha, changedFiles, toolingInputTreeSha256 });
  assert.notEqual(reviewedReport.toolingSha, reportCommit);
  assert.equal(reviewedReport.toolingInputTreeSha256, toolingInputTreeSha256);
  assert.doesNotThrow(() => imageReuseCompatibility({ imageReleaseSha, toolingSha: reportCommit, currentHead: reportCommit, changedFiles, toolingInputTreeSha256, reviewedReport }));
});

test("the two-SHA workflow boundary rejects a release-build command change", () => {
  const releaseSha = "29bf92a14d5e832575009bd76b16886feff62cbd";
  const protectedSha = "a37fe2559f15094494122825a7d7365ca1218120";
  const readWorkflow = (sha) => {
    const source = execFileSync("git", ["show", `${sha}:${STAGE_B_TRUSTED_IMAGE_WORKFLOW_PATH}`], { encoding: "utf8" });
    return sha === protectedSha ? source.replace("./scripts/aws/publish-ecs-images.sh production-green-stage-b", "./scripts/aws/publish-ecs-images.sh backend") : source;
  };
  assert.throws(() => assertStageBTrustedWorkflowSeparation({ imageReleaseSha: releaseSha, toolingSha: protectedSha, readFile: readWorkflow }), /publication inputs/);
});

test("a stale compatibility report cannot authorize the exact two-SHA release", () => {
  const releaseSha = "29bf92a14d5e832575009bd76b16886feff62cbd";
  const protectedSha = "a37fe2559f15094494122825a7d7365ca1218120";
  const files = [{ file: STAGE_B_TRUSTED_IMAGE_WORKFLOW_PATH, category: "trustedToolingOnly", imageAffecting: false }];
  assert.throws(() => imageReuseCompatibility({
    imageReleaseSha: releaseSha,
    toolingSha: protectedSha,
    currentHead: protectedSha,
    changedFiles: files,
    toolingInputTreeSha256,
    reviewedReport: { ...compatibilityReport(files), imageReleaseSha: "c45f2d788ce29c2067bfb4e8afff46f8b1c238ea", comparisonBaseSha: "c45f2d788ce29c2067bfb4e8afff46f8b1c238ea" },
  }), /different image release SHA/);
});

test("non-image-affecting pull-request impact is merge-ready for reviewed reuse", () => {
  const report = imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: ["scripts/plan-production-green-stage-b.mjs"] });
  assert.equal(report.status, "merge-ready-reuse-compatible");
  assert.equal(report.imageReuseCompatible, true);
  assert.equal(report.newImagesRequired, false);
  assert.equal(report.deploymentAuthorized, false);
});

test("the reviewed broker Lambda package is control-plane-only", () => {
  for (const file of [
    "infra/aws/terraform/lambda/production-rls-approval-broker/index.mjs",
    "infra/aws/terraform/lambda/production-rls-approval-broker/b03-approval.mjs",
    "infra/aws/terraform/lambda/production-rls-approval-broker/b03-completion.mjs",
    "infra/aws/terraform/lambda/production-rls-approval-broker/package.json",
    "infra/aws/terraform/lambda/production-rls-approval-broker/package-lock.json",
  ]) assert.deepEqual(classifyStageBImageReusePath(file), { file, category: "controlPlaneOnly", imageAffecting: false });
  assert.equal(classifyStageBImageReusePath("infra/aws/terraform/lambda/production-rls-approval-broker/other.mjs").imageAffecting, true);
});

test("package-lock image impact is merge-ready but requires fresh protected-main images", () => {
  const report = imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: ["package-lock.json"] });
  assert.deepEqual(report.imageAffectingFiles, ["package-lock.json"]);
  assert.equal(report.status, "merge-ready-new-images-required");
  assert.equal(report.imageReuseCompatible, false);
  assert.equal(report.newImagesRequired, true);
  assert.equal(report.deploymentAuthorized, false);
});

test("Stage A Terraform changes are classified as infrastructure-only without image rebuild", () => {
  const file = "infra/aws/terraform/production-green-stage-a/main.tf";
  assert.deepEqual(classifyStageBImageReusePath(file), { file, category: "terraformOnly", imageAffecting: false });
  const report = imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: [file] });
  assert.deepEqual(report.imageAffectingFiles, []);
  assert.equal(report.imageReuseCompatible, true);
  assert.equal(report.newImagesRequired, false);
});

test("isolated app-only IAM source is infrastructure-only without waiving neighboring image inputs", () => {
  const prefix = "infra/aws/terraform/production-app-only-permissions/";
  for (const name of ["main.tf.json", ".terraform.lock.hcl"]) {
    const file = prefix + name;
    assert.deepEqual(classifyStageBImageReusePath(file), { file, category: "terraformOnly", imageAffecting: false });
  }
  for (const name of ["Dockerfile", "package-lock.json", "runtime.sh", "nested/main.tf.json"])
    assert.equal(classifyStageBImageReusePath(prefix + name).imageAffecting, true);
  assert.equal(classifyStageBImageReusePath(prefix.replace("permissions/", "permissions-extra/") + "main.tf.json").imageAffecting, true);
});

test("Terraform classification stays bounded and runtime image behavior remains fail-closed", () => {
  const ecrTerraform = ["infra/aws/terraform/main.tf", "infra/aws/terraform/ecr-protection-handoff.tf", "infra/aws/terraform/production-ecr-protection/monitor.tf", "infra/aws/terraform/production-ecr-protection/bootstrap-apply-policy.json", "infra/aws/terraform/production-ecr-protection/bootstrap-monitor-boundary.json"];
  for (const file of ecrTerraform)
    assert.deepEqual(classifyStageBImageReusePath(file), { file, category: "terraformOnly", imageAffecting: false });
  const ecrReport = imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: ecrTerraform });
  assert.deepEqual(ecrReport.imageAffectingFiles, []);
  assert.equal(ecrReport.imageReuseCompatible, true);
  assert.equal(classifyStageBImageReusePath("infra/aws/terraform/production-ecr-protection/unreviewed.tf").category, "unknown");
  for (const worker of ["support-email", "printing"])
    for (const file of ["main.tf", "versions.tf", ".terraform.lock.hcl"])
      assert.deepEqual(classifyStageBImageReusePath(`infra/aws/terraform/production-${worker}-worker/${file}`), { file: `infra/aws/terraform/production-${worker}-worker/${file}`, category: "terraformOnly", imageAffecting: false });
  assert.equal(classifyStageBImageReusePath("infra/aws/terraform/production-support-email-worker/unreviewed.tf").category, "unknown");
  assert.equal(classifyStageBImageReusePath("infra/aws/terraform/production-printing-worker/unreviewed.tf").category, "unknown");
  for (const file of [
    "infra/aws/terraform/production-green-stage-b/main.tf",
    "infra/aws/terraform/production-green-stage-b-image-publisher/main.tf",
    "infra/aws/terraform/production-green-stage-b-publisher-bootstrap/main.tf",
    "infra/aws/terraform/production-initial-activation-policy-reconciler/main.tf",
    "infra/aws/terraform/production-component-deployment-state/main.tf",
    "infra/aws/terraform/production-security-rebaseline-signer/main.tf",
  ]) assert.equal(classifyStageBImageReusePath(file).category, "terraformOnly");
  assert.equal(classifyStageBImageReusePath("infra/aws/terraform/unrelated/main.tf").category, "unknown");

  const backend = imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: ["backend/src/app.ts"] });
  assert.deepEqual(backend.imageAffectingFiles, ["backend/src/app.ts"]);
  assert.equal(backend.newImagesRequired, true);
  assert.throws(() => imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: ["frontend/src/App.tsx"] }), /unclassified/);
});

test("Playwright sources and snapshots are test-only without masking runtime assets", () => {
  for (const file of [
    "e2e/batch-reissue-recovery.spec.ts",
    "e2e/nested/workflow.spec.ts",
    "e2e/client-pages.visual.spec.ts-snapshots/client-mfa-setup-light.png",
  ]) assert.deepEqual(classifyStageBImageReusePath(file), { file, category: "testOnly", imageAffecting: false });

  assert.equal(classifyStageBImageReusePath("e2evil/workflow.spec.ts").category, "unknown");
  assert.equal(classifyStageBImageReusePath("snapshots/client-mfa-setup-light.png").category, "unknown");
  assert.equal(classifyStageBImageReusePath("src/assets/logo.png").imageAffecting, true);
  assert.equal(classifyStageBImageReusePath("backend/src/app.ts").imageAffecting, true);

  const report = imageImpactReportFor({
    imageReleaseSha,
    toolingSha,
    toolingInputTreeSha256,
    changedFiles: ["e2e/batch-reissue-recovery.spec.ts", "e2e/client-pages.visual.spec.ts-snapshots/client-mfa-setup-light.png"],
  });
  assert.deepEqual(report.imageAffectingFiles, []);
  assert.equal(report.imageReuseCompatible, true);
});

test("rotation evidence schema is canonical tooling-only input", () => {
  const file = ".security/rotation-evidence.schema.json";
  assert.deepEqual(classifyStageBImageReusePath(file), { file, category: "toolingOnly", imageAffecting: false });
  const report = imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: [file] });
  assert.deepEqual(report.imageAffectingFiles, []);
  assert.equal(report.imageReuseCompatible, true);
});

test("the backend-copied database verifier requires a fresh image", () => {
  const file = "scripts/aws/production-app-only-database-verifier.mjs";
  assert.deepEqual(classifyStageBImageReusePath(file), { file, category: "imageBuildInput", imageAffecting: true });
  const report = imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: [file] });
  assert.deepEqual(report.imageAffectingFiles, [file]);
  assert.equal(report.imageReuseCompatible, false);
});

test("tooling and deployment Compose inputs are image-reuse compatible while unknown paths remain fail-closed", () => {
  const files = [".gitleaks-baseline.json", ".gitleaksignore", "docker-compose.yml", "docker-compose.asg-web.yml", "docker-compose.rls-certification.yml", "docker-compose.p2-test.yml", "docker-compose.production-read-only-rls-canary-test.yml", "docker/nginx-root-entrypoint.sh"];
  for (const file of files) assert.deepEqual(classifyStageBImageReusePath(file), { file, category: "toolingOnly", imageAffecting: false });
  const report = imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: files });
  assert.deepEqual(report.imageAffectingFiles, []);
  assert.equal(report.imageReuseCompatible, true);
  assert.throws(() => imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: ["unknown/security-scan-output.bin"] }), /unclassified/);
});

test("approved base image identities are explicit backend and frontend build inputs", () => {
  const file = "docker/base-image-identities.json";
  assert.equal(classifyStageBImageReusePath(file).imageAffecting, true);
  const report = imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: [file] });
  assert.equal(report.imageReuseCompatible, false);
  assert.equal(report.webPublicationRequired, true);
  assert.throws(() => imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: ["docker/unreviewed-image-identities.json"] }), /unclassified/);
});

test("the hosted prerequisite action is CI-only without trusting arbitrary actions", () => {
  const file = ".github/actions/converge-stage-b-prerequisites/action.yml";
  assert.deepEqual(classifyStageBImageReusePath(file), { file, category: "ciOnly", imageAffecting: false });
  assert.equal(classifyStageBImageReusePath(".github/actions/unreviewed/action.yml").category, "unknown");
});

test("historical Gitleaks remediation matches only the diagnosed fingerprint", () => {
  const target = "c1fbb3030c0a84c07299657822ac7b4faadef426:scripts/tests/production-cutover-producers.test.mjs:generic-api-key:174";
  const ignored = readFileSync(new URL("../../.gitleaksignore", import.meta.url), "utf8").split(/\r?\n/).filter(Boolean);
  assert.equal(ignored.filter((entry) => entry === target).length, 1);

  const fingerprints = new Set(ignored.filter((entry) => !entry.startsWith("#")));
  assert.equal(fingerprints.has(target), true);
  assert.equal(fingerprints.has("c1fbb3030c0a84c07299657822ac7b4faadef426:scripts/tests/production-cutover-producers.test.mjs:generic-api-key:175"), false);
  assert.equal(fingerprints.has("a".repeat(40) + ":scripts/tests/production-cutover-producers.test.mjs:generic-api-key:174"), false);
  assert.equal(fingerprints.has("c1fbb3030c0a84c07299657822ac7b4faadef426:scripts/tests/production-cutover-producers.test.mjs:private-key:174"), false);
});

test("false compatibility and unknown classification fail closed", () => {
  const report = imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: ["package-lock.json"] });
  assert.throws(() => assertImageImpactReport({ report: { ...report, imageReuseCompatible: true }, imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: ["package-lock.json"] }), /stale, incomplete, or falsely compatible/);
  assert.throws(() => imageImpactReportFor({ imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: ["unknown/runtime.bin"] }), /unclassified/);
});

test("production image reuse accepts only an exact compatible reviewed result", () => {
  const files = [{ file: "scripts/plan-production-green-stage-b.mjs", category: "toolingOnly", imageAffecting: false }];
  const result = imageReuseCompatibility({ imageReleaseSha, toolingSha, toolingInputTreeSha256, currentHead: toolingSha, changedFiles: files, reviewedReport: compatibilityReport(files) });
  assert.equal(assertProductionImageReuseResult(result), result);
  assert.throws(() => assertProductionImageReuseResult({ imageReuseCompatible: false, imageBuildInputsChanged: true, imageAffectingFiles: ["package-lock.json"] }), /unsafe/);
});

test("closure mode is mandatory and explicit", () => {
  assert.equal(parseStageBClosureMode(["--mode", "pull-request"]), "pull-request");
  assert.equal(parseStageBClosureMode(["--mode", "production"]), "production");
  assert.throws(() => parseStageBClosureMode([]), /requires --mode/);
  assert.throws(() => parseStageBClosureMode(["--mode", "unknown"]), /Unsupported/);
});

test("image-reuse CLI keeps boolean options out of SHA positionals", () => {
  const imageReleaseSha = "a".repeat(40);
  const toolingSha = "b".repeat(40);
  assert.deepEqual(parseStageBImageReuseCliArgs(["--mode", "production", "--write-reviewed-report"]), {
    mode: "production",
    positionals: [],
    writeReviewedReport: true,
    writeImageImpactReport: false,
  });
  assert.deepEqual(parseStageBImageReuseCliArgs(["--write-reviewed-report", "--mode", "production"]), {
    mode: "production",
    positionals: [],
    writeReviewedReport: true,
    writeImageImpactReport: false,
  });
  assert.deepEqual(parseStageBImageReuseCliArgs(["--mode", "production", imageReleaseSha, "--write-reviewed-report", toolingSha]), {
    mode: "production",
    positionals: [imageReleaseSha, toolingSha],
    writeReviewedReport: true,
    writeImageImpactReport: false,
  });
  assert.deepEqual(parseStageBImageReuseCliArgs(["--mode", "production"]), {
    mode: "production",
    positionals: [],
    writeReviewedReport: false,
    writeImageImpactReport: false,
  });
  assert.throws(() => parseStageBImageReuseCliArgs(["--mode", "production", "--write-reviewd-report"]), /Unknown option/);
  assert.throws(() => parseStageBImageReuseCliArgs(["--mode", "production", "--totally-unknown"]), /Unknown option/);
  assert.throws(() => parseStageBImageReuseCliArgs(["--mode", "production", imageReleaseSha, toolingSha, "garbage"]), /at most/);
  assert.throws(() => parseStageBImageReuseCliArgs(["--mode", "production", "not-a-sha"]), /SHA positional is invalid/);
  assert.throws(() => parseStageBImageReuseCliArgs(["--mode", "production", "g".repeat(40)]), /SHA positional is invalid/);
});

test("image-impact report generation is deterministic and exact", () => {
  const args = { imageReleaseSha, toolingSha, toolingInputTreeSha256, changedFiles: ["package-lock.json", "scripts/a.mjs"] };
  const first = imageImpactReportFor(args);
  const second = imageImpactReportFor(args);
  assert.deepEqual(first, second);
  assert.doesNotThrow(() => assertImageImpactReport({ report: first, ...args }));
});

test("tooling input digest excludes both compatibility evidence artifacts but detects real tooling changes", () => {
  const evidenceJson = "documents/ops/iam/MSCQRProductionGreenStageBImageReuseCompatibility-v1.json";
  const evidenceMarkdown = "documents/ops/iam/MSCQRProductionGreenStageBImageReuseCompatibility-v1.md";
  const toolingInput = "scripts/plan-production-green-stage-b.mjs";
  const files = [evidenceJson, evidenceMarkdown, toolingInput];
  const digest = (contents) => computeStageBToolingInputTreeSha256({
    files,
    readFile: (file) => contents[file],
  });
  const baseline = digest({ [evidenceJson]: "json-a", [evidenceMarkdown]: "markdown-a", [toolingInput]: "tooling-a" });
  assert.equal(digest({ [evidenceJson]: "json-b", [evidenceMarkdown]: "markdown-a", [toolingInput]: "tooling-a" }), baseline);
  assert.equal(digest({ [evidenceJson]: "json-a", [evidenceMarkdown]: "markdown-b", [toolingInput]: "tooling-a" }), baseline);
  assert.equal(digest({ [evidenceJson]: "json-b", [evidenceMarkdown]: "markdown-b", [toolingInput]: "tooling-a" }), baseline);
  assert.notEqual(digest({ [evidenceJson]: "json-a", [evidenceMarkdown]: "markdown-a", [toolingInput]: "tooling-b" }), baseline);
});

test("canonical compatibility JSON and Markdown describe the same reviewed boundary", () => {
  const report = JSON.parse(readFileSync(new URL("../../documents/ops/iam/MSCQRProductionGreenStageBImageReuseCompatibility-v1.json", import.meta.url), "utf8"));
  const markdown = readFileSync(new URL("../../documents/ops/iam/MSCQRProductionGreenStageBImageReuseCompatibility-v1.md", import.meta.url), "utf8");
  for (const [label, value] of [
    ["schema version", report.schemaVersion],
    ["identity model", report.identityModel],
    ["image release", report.imageReleaseSha],
    ["comparison base", report.comparisonBaseSha],
    ["tooling revision", report.toolingSha],
    ["comparison head identity", report.comparisonHeadIdentity],
    ["comparison head", report.comparisonHeadSha256],
    ["tooling input tree", report.toolingInputTreeSha256],
    ["rules version", report.classificationRulesVersion],
    ["image reuse compatible", String(report.imageReuseCompatible)],
    ["image build inputs changed", String(report.imageBuildInputsChanged)],
    ["trusted tooling only paths", report.trustedToolingOnlyPaths.length ? report.trustedToolingOnlyPaths.join(", ") : "(none)"],
    ["image affecting files", report.imageAffectingFiles.length ? report.imageAffectingFiles.join(", ") : "(none)"],
    ["reason", report.reason],
  ]) assert.equal(markdown.includes(`${label}: ${value}`), true, `${label} is not synchronized`);
  for (const { file, category, imageAffecting } of report.classifiedChangedFiles) {
    assert.equal(markdown.includes(`| ${file} | ${category} | ${imageAffecting} |`), true, `${file} classification is not synchronized`);
  }
  assert.equal("trustedWorkflowProof" in report, false);
  assert.equal("publicationInputFingerprint" in report, false);
  assert.equal(markdown.includes("trustedToolingOnly"), false);
  assert.equal(markdown.includes("trusted-workflow proof"), false);
  assert.equal(markdown.includes("publicationInputFingerprint"), false);
});

test("dependency classification changes still require fresh frontend images", () => {
  const report = imageImpactReportFor({ imageReleaseSha: "a".repeat(40), toolingSha: "b".repeat(40), toolingInputTreeSha256: "c".repeat(64), changedFiles: ["package.json", "package-lock.json"] });
  assert.equal(report.newImagesRequired, true);
  assert.equal(report.webPublicationRequired, true);
  assert.deepEqual(report.webAffectingFiles, ["package-lock.json", "package.json"]);
});
