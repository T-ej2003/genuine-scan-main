# Coordinated terminal release

## Release order

1. Confirm the protected source, signed image digests, source and SBOM attestations, and digest-bound vulnerability dispositions. Use the same canonical backend digest for both publication records. Its signed Windows download must still match the current production installer.
2. Bind the operator authorization to both frozen manifests, the private DBA task and network hashes, the execution identities, the old and new ECS definitions, and the authorized window. Preserve the existing independent authorization requirements. Verify write permissions and rollback targets before draining production.
3. Stop new printing admission, drain accepted work and application database callers, and prevent scheduled callers from reconnecting. Verify zero writer sessions. Invoke the existing approved private DBA runner, in order, for `bridge-forward`, `recovery-forward`, and `support-forward`. Check each committed receipt and installed scope before continuing.
4. Authenticate the native receipts directly from ECS and CloudWatch. The readback below verifies the committed task evidence. The separate successor, drain, approval, and release checks remain required.
5. Register only the approved ECS definitions and deploy them by immutable digest after the database checks succeed. Keep `PRINT_RECOVERY_QUALIFIED_ZEBRA_DEVICES=[]`. Reopen eligible printing after application health, the existing signed connector session, printer readiness, and applicable fences are verified.

```sh
aws sts get-caller-identity --profile mscqr-production-release-deployer --region eu-west-2
node scripts/aws/run-production-backend-cli-activation.mjs \
  --verify-native-dba-receipts \
  --sealed-migration-directory "$MSCQR_FROZEN_MIGRATION_DIR" \
  --execution-from "$APPROVED_FROM_UTC" --execution-until "$APPROVED_UNTIL_UTC" \
  --dba-execution-arn "$APPROVED_DBA_EXECUTION_ARN" \
  --dba-task-arn "$BRIDGE_TASK_ARN" \
  --dba-task-arn "$RECOVERY_TASK_ARN" \
  --dba-task-arn "$SUPPORT_TASK_ARN"
```

For pre-activation rollback, stop and identify the committed stages. Verify the qualified rollback conditions and reverse only those stages, in Support → Recovery → Bridge order. Drain successor callers first if any started. If recovery state was written or its status is unknown, stop and use the existing governed forward-recovery procedure.

## Current execution boundaries

- The release-deployer policy allows backend `ecs:UpdateService` only for candidate revisions `:38` and `:39`. The Support worker policy allows only revision `:2`. No printing worker `ecs:UpdateService` grant was found in the attached or inline policies. Use the existing approved authorization mechanism to resolve these exact gaps before any drain or database execution.
- Native receipt readback uses the existing `mscqr-ops-admin` identity for CloudTrail and CloudWatch reads and the named release-deployer for ECS and RDS reads. Collect it within the stopped-task readback window. CloudTrail authenticates the task definition after deregistration and binds the original launch to the approved identity and private network.
- The app-only path retains its source classifier. Native receipt readback does not activate a service or replace the current coordinated release authorization.
- In Windows, qualify one unpublished connector hop at a time using the existing manufacturer maintenance and device-bound permit flow. Keep the original registration, keys, printer binding, journal, and unresolved evidence. Verify authenticated maintenance release before advancing. The production .29.4 artifact requires approval of its actual attested source before the second edge is configured. Keep recovery disabled until physical acceptance.
