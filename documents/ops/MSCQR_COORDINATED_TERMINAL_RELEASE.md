# Coordinated terminal release

The existing backend CLI supports a coordinated, four-service release. The protected backend CLI authorization workflow approves the exact manifest digest. It performs no migration or deployment. The terminal authenticates the existing signed image releases and verifies the private DBA task's native AWS receipt after each committed stage.

Direct AWS CLI deployment is also supported. Follow the [direct terminal procedure](#direct-terminal-procedure) under explicit production authorization. The coordinated executor remains available for operators who choose it.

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
- `gate5` maps the same three repository names to `{digest, decision, reportSha256}`. Only the approved operator can set `decision` to `APPROVED`. Unresolved HIGH findings remain visible under their exact finding keys and do not independently block activation. Reporting them does not accept risk. CRITICAL findings block the terminal unless authenticated evidence establishes non-applicability.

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

Store the envelope as `<repository>.applicability.json`. Add its SHA-256 as `applicabilitySha256` in that repository's Gate 5 scope before protected approval. The runner verifies the signature with the pinned root attestation key and records accepted findings in the coordinated journal. The verifier reports every remaining HIGH key alongside the original report hash and any verified applicability. A CRITICAL finding without valid applicable evidence blocks the release. If an image digest changes, verify the new image and signed SBOM before signing a new statement.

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

## Direct terminal procedure

Use the named MFA-backed release-deployer for ECS and the separately authorized private DBA identity for migration. Use the existing protected artifact trust, database and printing checks. Retain one exact-scope operator approval for the authorized production operations, including digests, target services, migration hashes and rollback boundaries. Refresh credentials and revalidate live preconditions where necessary. The coordinated executor's 30-minute window applies only to that executor. Direct ECS operations do not require a separate runner claim.

1. Authenticate the protected application build SHA and the exact immutable ECR digests, signatures, signed SBOMs and source attestations with the existing image verification tools. When release policy changes independently, retain the actual artifact source SHA and verify the full change range with the existing Stage B image-impact verifier, including the frontend inputs. Retain original digest-bound Trivy reports and their hashes. Apply the Gate 5 policy above using the existing verifier. Stop on unresolved CRITICAL findings or missing, invalid or expired required applicability evidence.
   For each approved image, use the same verifier without invoking the coordinated executor. Set `GATE5_ENTRY` to the approved per-image report binding, `SCAN` to the original report and `VALID_UNTIL` to the end of the planned activation. For a binding with applicability evidence, export `APPLICABILITY` and `SBOM` to the verified files.

   ```bash
   node --input-type=module - "$IMAGE_REF" "$GATE5_ENTRY" "$SCAN" "$VALID_UNTIL" <<'JS'
   import { readFileSync } from 'node:fs';
   import { verifyGate5Image } from './scripts/aws/production-app-only-gate5.mjs';
   const [, , imageRef, entry, scan, until] = process.argv;
   const report = JSON.parse(readFileSync(entry));
   const requiredUntil = Date.parse(until);
   if (!(requiredUntil > Date.now())) throw new Error('Invalid activation end time');
   const applicability = report.applicabilitySha256 === undefined ? {} : {
     applicabilityBytes: readFileSync(process.env.APPLICABILITY), sbomBytes: readFileSync(process.env.SBOM),
   };
   console.log(JSON.stringify(verifyGate5Image({ imageRef, report, scanBytes: readFileSync(scan), requiredUntil, ...applicability })));
   JS
   ```

2. Verify the live AWS identities and account, ECS cluster, service counts, task definitions and running digests. Capture the exact rollback revisions and check their compatibility. Close new printing, diagnostics, pairing, upgrades and maintenance through independently verified controls. Establish accepted-work fencing, settle transient handoffs, stop backend and worker writers, and independently verify zero application, pre-auth and worker DB sessions. Prove independent callers cannot reconnect. If using handoff expiry, wait the full 900 seconds after the last possible write. A load balancer change alone does not establish global quiescence. Preserve historical confirmation debt, unclaimed diagnostics and connector journal records.
3. Where required, verify the sealed manifests and use the existing authorized private DBA runner in order: `bridge-forward`, `recovery-forward`, then `support-forward`. Verify the existing runner's committed-stage evidence before proceeding. Authenticate the complete ordered native receipt chain with the existing read-only CLI before admitting successor writers. The unchanged sealed transactions assert the expected catalogue before committing.

   ```bash
   # dba_tasks contains the three --dba-task-arn arguments in committed order.
   node scripts/aws/run-production-backend-cli-activation.mjs --verify-native-dba-receipts \
     --sealed-migration-directory "$FROZEN" --dba-execution-arn "$DBA_EXECUTION_ARN" \
     --execution-from "$DBA_FROM" --execution-until "$DBA_UNTIL" "${dba_tasks[@]}"
   ```

4. Read the existing ECS definitions. Prepare and review successor registration requests for the exact service families. Preserve configuration, task and execution roles, secrets, tags and network settings. Bind the approved immutable image references and required printer configuration, including `PRINT_RECOVERY_QUALIFIED_ZEBRA_DEVICES=[]` and no unapproved upgrade permit. Recheck all non-target writers are still drained or already running their approved successors. In the first backend activation, both predecessor workers must still be drained. The terminal operator uses AWS CLI for each approved service.

   ```bash
   ecs=(aws --profile mscqr-production-release-deployer --region eu-west-2 --no-cli-pager ecs)
   cluster=mscqr-prod-euw2-main
   "${ecs[@]}" describe-task-definition --task-definition "$PREVIOUS_ARN" --include TAGS
   CANDIDATE_ARN=$(AWS_MAX_ATTEMPTS=1 "${ecs[@]}" register-task-definition --cli-input-json "file://$APPROVED_DEFINITION" \
     --query taskDefinition.taskDefinitionArn --output text)
   "${ecs[@]}" describe-task-definition --task-definition "$CANDIDATE_ARN" --include TAGS
   # Compare the registered definition and tags with the approved request before updating.
   AWS_MAX_ATTEMPTS=1 "${ecs[@]}" update-service --cluster "$cluster" --service "$SERVICE" \
     --task-definition "$CANDIDATE_ARN" --desired-count "$APPROVED_COUNT"
   "${ecs[@]}" wait services-stable --cluster "$cluster" --services "$SERVICE"
   "${ecs[@]}" describe-services --cluster "$cluster" --services "$SERVICE"
   "${ecs[@]}" list-tasks --cluster "$cluster" --service-name "$SERVICE" --desired-status RUNNING
   "${ecs[@]}" describe-tasks --cluster "$cluster" --tasks "${RUNNING_TASK_ARNS[@]}"
   ```

   Set `RUNNING_TASK_ARNS` from the service readback. Verify actual candidate revision, count, running container digests and health. A stable rollback to the predecessor is a failed candidate rollout. Verify backend readiness and the attested application SHA before activating the workers and frontend. Verify application workflows and the existing signed .24.1 session and printer fences before restoring printing admission. Windows qualification uses the separate procedure below.
5. Preserve CLI outputs and any ambiguous results for reconciliation. Stop on a failed gate. Before successor writer admission, only explicitly qualified and authorized inverses may reverse verified committed transactions while drained. After a successor writer could have started, retain the successor database, contain affected writers and recover forward. Restore an application revision only if it is compatible with the database that will remain serving.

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
