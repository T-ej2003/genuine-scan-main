# Coordinated terminal release

The existing backend CLI supports a coordinated, four-service release. The protected backend CLI authorization workflow approves the exact manifest digest. It performs no migration or deployment. The terminal authenticates the existing signed image releases and verifies the private DBA task's native AWS receipt after each committed stage.

Direct AWS CLI execution is also supported through the stage verification procedure below. Both paths use the protected publication, approval and audit contracts.

## Prepare ECS authorization

Generate a fresh policy bundle using the existing named roles. The command only reads IAM and runs its simulator.

```bash
export IAM_BUNDLE="$HOME/MSCQR-Recovery/pr898-iam-$(date -u +%Y%m%dT%H%M%SZ)"
node scripts/aws/prepare-production-coordinated-ecs-policy.mjs "$IAM_BUNDLE"
for p in MSCQRProductionFrontendActivation MSCQRProductionSupportEmailWorkerActivation; do
  diff -u "$IAM_BUNDLE/$p.before.json" "$IAM_BUNDLE/$p.after.json" || test "$?" -eq 1
done
jq . "$IAM_BUNDLE/simulator-results.json"
```

Both managed policies already have five versions. Keep their history and use the two existing inline policies. Frontend registration is constrained to its existing nonprivileged Fargate shape. Updates require the exact cluster, service and its own task-definition family. Existing worker and backend PassRole restrictions are unchanged.

After separate IAM approval, run the following from the named IAM operator account. Use `after` to apply and `before` to reverse. The precondition compares both current policies against the corresponding snapshots before writing either. If the second write fails, inspect both policies before continuing.

```bash
aws sts get-caller-identity --profile mscqr-ops-admin --region eu-west-2
export IAM_DIRECTION=after       # use before only for separately approved IAM rollback
bash <<'SH'
set -euo pipefail
aws_iam=(aws --profile mscqr-ops-admin --region eu-west-2 --no-cli-pager)
role=mscqr-production-release-deployer
policies=(MSCQRProductionFrontendActivation MSCQRProductionSupportEmailWorkerActivation)
case "$IAM_DIRECTION" in after) expected=before ;; before) expected=after ;; *) exit 2 ;; esac
for p in "${policies[@]}"; do
  cmp <("${aws_iam[@]}" iam get-role-policy --role-name "$role" --policy-name "$p" --query PolicyDocument --output json | jq -Sc .) \
      <(jq -Sc . "$IAM_BUNDLE/$p.$expected.json")
done
for p in "${policies[@]}"; do
  "${aws_iam[@]}" iam put-role-policy --role-name "$role" --policy-name "$p" --policy-document "file://$IAM_BUNDLE/$p.$IAM_DIRECTION.json"
  cmp <("${aws_iam[@]}" iam get-role-policy --role-name "$role" --policy-name "$p" --query PolicyDocument --output json | jq -Sc .) \
      <(jq -Sc . "$IAM_BUNDLE/$p.$IAM_DIRECTION.json")
done
SH
```

## Authenticate and assemble the approved release

Refresh the existing MFA-backed terminal session. Keep the named release-deployer for ECS writes. The existing audit profile authenticates CloudTrail and CloudWatch, and the exact private DBA runner uses its separately authorized identity.

```bash
serial=$(aws iam list-mfa-devices --profile mscqr-production-bootstrap-operator --user-name mscqr-production-bootstrap-operator --query 'MFADevices[0].SerialNumber' --output text)
aws configure mfa-login --profile mscqr-production-bootstrap-operator --update-profile mscqr-production-bootstrap-mfa --serial-number "$serial" --duration-seconds 129600 --region eu-west-2
aws sts get-caller-identity --profile mscqr-production-release-deployer --region eu-west-2
aws sts get-caller-identity --profile mscqr-ops-admin --region eu-west-2
aws sts get-caller-identity --profile default --region eu-west-2
```

Use a clean checkout of the protected release commit. Publish and verify the exact application digests through the existing Stage B and production web publishers. Retain their signed image authorizations, immutable publication references, and the exact Trivy files named `mscqr-backend.json`, `mscqr-worker.json` and `mscqr-web.json`. The backend-only publisher may attach its legacy tag to the canonical image without rebuilding it. Keep the existing .24.1 signed download in the verified image.

Create a private `release-input.json` containing these fields. These values come from the approved release evidence and cannot be filled with older digests.

- `sourceSha` is the exact protected release commit. `images` maps `mscqr-backend`, `mscqr-web` and `mscqr-worker` to their signed digests.
- `forwardManifestSha256` is `d4d117960d9d792c4518f07e2bc231dd47a2b290a58abd5a8ddc9d3a068a2492`. `rollbackManifestSha256` is `ce7b97f2700e4214c7551267d65f056b873544559637be7dca1a1c2bb475d5fe`. `dbaRunnerSha256` is `795d3dc2aa0849920687d9037e766327a90eba1b410df2336f8d6d46b7205182`.
- `dbaExecutionArn` is the exact separately approved private DBA caller. `from` and `until` are UTC timestamps inside the protected authorization's 30-minute validity. Use a forward window that leaves 32 minutes on the pinned AWS session for containment. Set `allowPreactivationRollback` to `true` only when the approved window explicitly covers the inverses.
- `iamPolicies` is the contents of the policy bundle's `after-hashes.json`. `webAuthorizationSha256` is the signed web authorization's `authorizationSha256`.
- `gate5` maps the same three repository names to `{digest, decision, reportSha256}`. Only the approved operator can set `decision` to `APPROVED`. Unresolved HIGH findings remain visible under the exact `VulnerabilityID|PkgName|InstalledVersion` keys and do not represent accepted risk. CRITICAL findings block the terminal unless authenticated evidence establishes non-applicability.

### Gate 5 applicability evidence

Retain the unmodified protected publisher scans, including findings assessed as non-applicable. For each image with a proposed exclusion, the established root attestation signer must first verify the image, the signed SPDX statement, vendor evidence and component bytes. Keep the verified in-toto SPDX statement as `<repository>.sbom.json` in the existing Gate 5 directory. Preserve the vendor advisory snapshot and component verification alongside the evidence. Verify that the component is captured by the signed SBOM with its SHA-256 and a package containment relationship. Use the exact vulnerability identifier, binary package name, installed version and PURL from the raw Trivy finding.

Write a statement JSON containing:

- `kind` set to `MSCQR_GATE5_APPLICABILITY_V1`, `issuer` set to `arn:aws:iam::368992683803:root`, and `imageRef` set to the full digest-pinned image reference.
- `scanSha256` and `sbomSha256` as SHA-256 of the exact input files. The signer attests that the SBOM bytes came from successful verification against the protected publisher identity.
- `issuedAt` and `expiresAt` as UTC timestamps at most 24 hours apart, covering the full authorized execution window.
- `findings` as an array. Each entry includes `VulnerabilityID`, `PkgName`, `InstalledVersion`, `packagePurl`, `status: "not_affected"`, `justification`, `vendor: {url, sha256}`, and `component: {path, sha256}`. The vendor hash binds the retained advisory snapshot. The component path and hash must match the signed SPDX statement.

Use the existing root-only KMS evidence signer after the operator reviews the statement. From the protected checkout, pass the exact statement path and envelope destination to the following command.

```bash
node --input-type=module - "$statement_path" "$envelope_path" <<'NODE'
import fs from "node:fs";
import { canonicalSha256 } from "./scripts/aws/production-green-stage-b-contract.mjs";
import { createRootAttestationKmsSigner } from "./scripts/aws/production-root-attestation-signer.mjs";
import { createProductionAwsCommandRunner, PRODUCTION_AWS_CREDENTIAL_SOURCE } from "./scripts/aws/production-credential-source-contract.mjs";
const [input, output] = process.argv.slice(2);
const run = createProductionAwsCommandRunner({
  credentialSource: PRODUCTION_AWS_CREDENTIAL_SOURCE.NAMED_PROFILE, profile: "default",
});
const identity = JSON.parse(run(["sts", "get-caller-identity", "--output", "json"]));
if (identity.Arn !== "arn:aws:iam::368992683803:root") throw Error("Existing root evidence identity required");
const statement = JSON.parse(fs.readFileSync(input));
const signatureBase64 = createRootAttestationKmsSigner({ run })({
  digest: Buffer.from(canonicalSha256(statement), "hex"),
});
fs.writeFileSync(output, JSON.stringify({ statement, signatureBase64 }) + "\n", { mode: 0o600, flag: "wx" });
NODE
```

Store the envelope as `<repository>.applicability.json`. Add its SHA-256 as `applicabilitySha256` in that repository's Gate 5 scope before protected approval. The runner verifies the signature with the pinned root attestation key and records accepted findings in the coordinated journal. The verifier records every remaining HIGH key and the original report hash. A CRITICAL finding without valid applicable evidence blocks the release. If an image digest changes, verify the new image and signed SBOM before signing a new statement.

```bash
export RELEASE_DIR="$HOME/MSCQR-Recovery/pr898-release"
install -d -m 700 "$RELEASE_DIR/journal"
export FROZEN="$HOME/MSCQR-Recovery/2026-12-01/migration"
export DBA_RUNNER="$HOME/MSCQR-Recovery/compatibility-2026-12-01/pr897-ci/run-approved-stage.review-only.sh"
export DBA_TOOLING="$HOME/MSCQR-Recovery/post-pr897-d53b21b3/tooling-25900e17"
git -C "$DBA_TOOLING" fetch origin main
(cd "$(dirname "$FROZEN")" && shasum -a 256 -c CHECKPOINT_SHA256SUMS --quiet)
node scripts/aws/run-production-backend-cli-activation.mjs --prepare-coordinated \
  --coordinated-manifest "$RELEASE_DIR/release-input.json" > "$RELEASE_DIR/release.json"
scope_hash=$(shasum -a 256 "$RELEASE_DIR/release.json" | cut -d ' ' -f1)
source_sha=$(jq -er .sourceSha "$RELEASE_DIR/release.json")
gh workflow run authorize-production-backend-cli-activation.yml --ref main \
  -f source_sha="$source_sha" -f candidate_source_sha="$source_sha" \
  -f candidate_digest="$(jq -er '.images["mscqr-backend"]' "$RELEASE_DIR/release.json")" \
  -f predecessor_task_definition_arn="$(jq -er '.services[0].previousArn' "$RELEASE_DIR/release.json")" \
  -f publication_reference="$(jq -c . "$RELEASE_DIR/stage-b-publication-reference.json")" \
  -f image_authorization_reference="$(jq -c . "$RELEASE_DIR/stage-b-authorization-reference.json")" \
  -f coordinated_release_sha256="$scope_hash"
```

After the protected approval succeeds, save the immutable backend CLI authorization artifact reference as `terminal-authorization-reference.json`, using the existing artifact fields `sourceSha, runId, runAttempt, artifactId, artifactDigest, fileSha256`. Build the same command for read-only preflight and execution.

```bash
release=(node scripts/aws/run-production-backend-cli-activation.mjs
  --coordinated-manifest "$RELEASE_DIR/release.json"
  --authorization-reference "$(jq -c . "$RELEASE_DIR/terminal-authorization-reference.json")"
  --sealed-migration-directory "$FROZEN"
  --dba-runner "$DBA_RUNNER" --dba-tooling-checkout "$DBA_TOOLING"
  --gate5-directory "$RELEASE_DIR/gate5" --web-authorization "$RELEASE_DIR/web-authorization.json"
  --journal-dir "$RELEASE_DIR/journal")
"${release[@]}" --verify-coordinated-preflight
# Only after explicit production database and ECS approval:
"${release[@]}"
```

Use Bash for the array commands. Before `DRAIN`, keep new printing and independent scheduled writers blocked and settle accepted work. The terminal scales the three writer services to zero and verifies that their ECS tasks stopped. Before typing `ZERO_WRITERS`, independently verify that database sessions drained and that no other caller can reconnect. This observation is operator-confirmed and recorded in the journal. The executor then runs the exact Bridge → Recovery → Support transactions, authenticates each committed receipt and its in-transaction successor guards, registers the four task definitions, and verifies immutable running digests and HTTPS health. Keep the external printing admission hold until the existing signed .24.1 session and fences are healthy.

The authorization is consumed once. When a call has an ambiguous outcome, stop and reconcile CloudTrail, ECS, the DBA receipt folder and the durable journal. Before any successor admission, only verified committed transactions can be reversed, with an explicitly authorized drained inverse and fresh maintenance verification. After any successor admission, the executor retains the database successor. The original claimed deployer session may scale its confirmed writer tasks to zero even after the forward window closes. Continue through governed forward recovery. Preserve unresolved identities and fences.

## Direct AWS CLI by stage

Use the same protected authorization workflow, artifact references, named identities, journal and frozen packages. The approval binds exact JSON bytes. The verifier does not perform ECS or database writes. Its claim operation uses the existing conditional activation audit claim. It fails on replay. A lost claim or AWS response requires reconciliation against the journal, S3 audit record, CloudTrail and ECS before any retry.

1. Prepare the initial service baseline as shown above before draining. Preserve its four `services` entries across stage approvals. Use separate private manifests. Set `sourceSha` to protected main (the release policy), `artifactSourceSha` to the actual protected build SHA and `deployerArn` to the exact current release-deployer STS ARN. Supply `artifactSourceSha` as `candidate_source_sha` in the approval dispatch. The verifier checks Stage B image-impact reuse across that range and authenticates the signed Stage B and web authorizations for the actual artifact source. Follow the existing authorization expiry requirements. Runtime or publication input changes require fresh publication. Preserve original scanner bytes and applicable signed evidence.
2. Use `directStage: "drain"`, then `"migrate"`, then the exact ECS service name for each activation. Bind the SHA-256 of the independently verified admission evidence as `admissionEvidenceSha256`. For migration and activation, bind `quiescenceEvidenceSha256` as well. The operator verifies that the documented control covers all printing, diagnostics, pairing, upgrades, maintenance, independent writers and in-flight work. The verifier binds the evidence bytes. Its ECS checks alone cannot establish global quiescence.
3. Use fresh protection for each independent stage. Prepare and verify the exact scope before consuming the approval. Keep the stage's authorized `from` and `until` and the named deployer session valid through the commands. Verify the same STS ARN from the shell before issuing AWS writes. Never use an expired stage claim to issue further writes. A subsequent authorized stage can use a fresh session. This separates waiting for quiescence from database and ECS authorization.

Use the existing `release` array with the current stage manifest and authorization reference. Add the applicable evidence files and claim only at execution:

```bash
release+=(--admission-evidence "$ADMISSION_EVIDENCE")
# For migrate and ECS activation stages:
release+=(--quiescence-evidence "$QUIESCENCE_EVIDENCE")
umask 077
"${release[@]}" --verify-coordinated-preflight
"${release[@]}" --claim-direct-stage > "$STAGE_PLAN.json"
```

For the drain stage, omit the quiescence argument until its evidence exists. Using the named release-deployer, scale only the three writers named by the stage plan to zero using `aws ecs update-service --cluster mscqr-prod-euw2-main --service "$service" --task-definition "$previous_arn" --desired-count 0`. Wait with `aws ecs wait services-stable` for those exact services. Settle accepted work and prevent independent writers from reconnecting. If relying on transient handoff expiry, record the last possible write and wait the full 900 seconds from that point. Independently verify zero application, pre-auth and worker database sessions before approving migration. Preserve unresolved print identities, diagnostics and journals.

For migration, use the existing independently authorized private DBA runner and set `MSCQR_FROZEN_MIGRATION_DIR`, `MSCQR_APPROVED_RECEIPT_DIRECTORY`, `MSCQR_APPROVED_RELEASE_SHA` and `MSCQR_APPROVED_TOOLING_CHECKOUT` to the approved paths and policy SHA. Run `bash "$DBA_RUNNER" bridge-forward`, then `recovery-forward`, then `support-forward`. **After each command**, authenticate its ordered receipt prefix before starting the next:

```bash
# dba_tasks contains repeated --dba-task-arn arguments in committed order.
node scripts/aws/run-production-backend-cli-activation.mjs --verify-native-dba-receipts   --dba-stage-prefix --sealed-migration-directory "$FROZEN"   --dba-execution-arn "$DBA_EXECUTION_ARN" --execution-from "$DBA_FROM"   --execution-until "$DBA_UNTIL" "${dba_tasks[@]}"
```

The approved ECS manifests bind the exact three ordered `dbaTaskArns`, `dbaFrom` and `dbaUntil` from that earlier execution. The verifier authenticates all three native receipts against the sealed SQL and task definitions. The sealed transactions verify their catalogue successors before committing. Keep other database writers fenced through the first activation. Any intervening database mutation invalidates the activation preparation.

For each ECS approval, run the following with its own stage plan and `release` array. Backend readiness precedes the other services. Keep printing admission closed until the original signed .24.1 connector, printer state and fences are verified. Windows qualification is independent and separately authorized.

```bash
ecs=(aws --profile mscqr-production-release-deployer --region eu-west-2 --no-cli-pager ecs)
cluster=mscqr-prod-euw2-main
service=$(jq -er .service "$STAGE_PLAN.json")
desired=$(jq -er .desiredCount "$STAGE_PLAN.json")
jq -e .candidate "$STAGE_PLAN.json" > "$CANDIDATE_JSON"
candidate_arn=$("${ecs[@]}" register-task-definition --cli-input-json "file://$CANDIDATE_JSON"   --query taskDefinition.taskDefinitionArn --output text)
"${release[@]}" --direct-registered-task-definition "$candidate_arn"
"${ecs[@]}" update-service --cluster "$cluster" --service "$service"   --task-definition "$candidate_arn" --desired-count "$desired"
"${ecs[@]}" wait services-stable --cluster "$cluster" --services "$service"
"${release[@]}" --direct-result-task-definition "$candidate_arn"
```

The final readback requires the approved candidate and exact running digest, with backend readiness or frontend HTTP smoke where applicable. Complete the existing authenticated functional acceptance before reopening admission. After a failed or ambiguous update, reconcile before making further changes. Before successor writer admission, use only explicitly approved qualified inverse stages for verified committed transactions, in reverse order while drained. Use `--dba-rollback-stage` with the exact inverse task receipt. After a successor writer could have started, retain the database successor and contain affected writers. Restore an application predecessor only if compatible with the catalogue that remains serving.

## Windows qualification

Configure the existing `CONNECTOR_UPGRADE_CERTIFICATION_PERMIT` on the current backend under a separate production approval. Issue one permit at a time for the exact live manufacturer, printer, registration, agent and device. Its `backendSourceSha` is the deployed application SHA. Use a fresh attempt UUID and at most four hours of validity. Read the exact permitted predecessor, installer and runtime digests from the two unpublished catalogue entries. Do not install or publish either candidate without its separate authorization.

On the original Windows user account, verify the installer before launching. Keep the existing maintenance hold and preserve the local state and dispatch journal. Run this once per approved hop, setting `$releaseDirectory` to the folder holding the authentic signed production installers.

```powershell
$hops = @{
  '2026.11.29.3' = @{
    Before = 'b1441b8b618645d36311e5ec9d02727c9e643f9618a2365e10ca94bcb001e704'
    Installer = 'e16083ee4cc6637b7c1bd7e1c49751bed6d6602b3fceb0227f484403644e57fc'
    After = '29ff26afb3319eab0cae34cfdb22fb9b48060cb750565cae1d648ea23076b1db'
  }
  '2026.11.29.4' = @{
    Before = '29ff26afb3319eab0cae34cfdb22fb9b48060cb750565cae1d648ea23076b1db'
    Installer = 'f40c6c6e2e0f5ad648b729925ef2124a8b17b72a272903e4a6e94eada07ed45e'
    After = 'ad486d1bf40172188bf8f9dbe7ebf7b4119f405afb746867d5f5a55ea3e21308'
  }
}
$version = Read-Host 'Enter the separately approved target version'
if (-not $hops.ContainsKey($version)) { throw 'Unsupported version' }
$hop = $hops[$version]
$runtime = Join-Path $env:LOCALAPPDATA 'MSCQR\local-print-agent\bin\mscqr-local-print-agent.exe'
$installer = Join-Path $releaseDirectory "MSCQR-Connector-Windows-$version.exe"
if ((Get-FileHash -LiteralPath $runtime -Algorithm SHA256).Hash -ine $hop.Before) { throw 'Wrong predecessor' }
if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash -ine $hop.Installer) { throw 'Wrong installer' }
$signature = Get-AuthenticodeSignature -LiteralPath $installer
if ($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate -or
    $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -cne 'L&D Health Ltd') {
  throw 'Installer signature or timestamp is invalid'
}
$result = Start-Process -FilePath $installer -Wait -PassThru
if ($result.ExitCode -ne 0) { throw "Installer stopped with exit code $($result.ExitCode)" }
if ((Get-FileHash -LiteralPath $runtime -Algorithm SHA256).Hash -ine $hop.After) { throw 'Wrong installed runtime' }
```

Complete manufacturer sensitive authentication and keep the same printer and registration. Compare identity, public key, journal and startup state, then verify the authenticated maintenance release. Qualify the .29.3 runtime before requesting the .29.4 permit. Keep the recovery allowlist empty until the existing Zebra passes separately authorized physical recovery and quiescence qualification. [Existing connector acceptance procedure](../internal/connector-offline-upgrade-certification.md)
