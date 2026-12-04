# Canonical RLS successor for the PR #901 restoration

The named SQL contract registers the existing `app_rls.printing_upgrade_device_binding(text,text,text)` routine. Its source remains the reviewed offline incremental definition. The canonical printing upgrade phase installs it as the authentication function owner, with the same search path and application execution grant. The PostgreSQL package tests require the actual routine fingerprint and match all five canonical catalogue collections to the reviewed successor. The application fixture now checks the installed routine instead of creating it separately.

The successor retains all 57 applied Prisma migrations and 78 FORCE RLS tables. It converges the authenticated predecessor to the 327-routine, 434-policy successor. The production executor accepts only the two checked-in, manifest-bound SQL files. It checks the ledger and catalogue on the same serializable transaction before and after the fixed SQL runs. A failed check aborts the transaction. It will not treat a previously applied successor as authorization to execute again.

## Separate production authorization

The production operator must authenticate the exact protected main source, successful required checks, signed executor image provenance, current RDS identity and compatibility evidence. Register and launch nothing under the approval for this source correction.

The approval statement uses kind `MSCQR_RLS_SUCCESSOR_ONE_USE_V1`. It binds `source`, `direction`, `forwardManifestSha256`, `rollbackManifestSha256`, `runnerSha256`, `database`, `databaseResourceId`, `databaseHostname`, `caSha256`, `executorImage`, `oneUseId`, `taskFamily`, `taskRevision`, `authorizedFrom` and `expiresAt`. The existing root attestation signer signs the canonical statement with the existing pinned KMS key. The JSON envelope carries `statement` and `signatureBase64`. Use one new UUID per operator approval. The family is `mscqr-production-rls-successor-<oneUseId>`, revision 1. The authorization window is at most 30 minutes. Forward and rollback require distinct, nonoverlapping execution windows and approvals.

The approved command for preparation is:

```sh
node scripts/aws/prepare-production-rls-successor.mjs "$approval_envelope" "$verified_rds_ca" "$new_private_attempt_directory"
```

The command only reads AWS configuration and prepares the exact definition and launch request. The prepared family, revision, source, TLS CA and immutable executor are checked in the task. Use the established private ECS terminal process to record an exclusive registration intent for the approval UUID. Register once, compare the complete AWS readback against the prepared definition, and require revision 1. Record launch intent in the same durable journal and launch exactly once with the fixed request and client token. Record terminal task state, actual image digest, exit code, the committed catalogue receipt, and matching CloudTrail records, then deregister the exact temporary revision. The operator claims the UUID in the terminal journal before launch. A reused or uncertain claim requires reconciliation of the existing task, terminal logs and CloudTrail. An already-used authorization may not be launched in a separate journal.

Before authorization, close new application mutations and drain active writers as specified in the [coordinated terminal release procedure](MSCQR_COORDINATED_TERMINAL_RELEASE.md). Independently verify writer quiescence and preserve uncertain printing obligations. The executor also checks for connected managed writers. Check recoverability and the independent post-commit verification mechanism before permitting successor admission. Production rollback after admission remains governed by the existing containment and forward recovery procedure.

The reviewed historical Bridge, Recovery and Support packages and receipt verification keep their original hashes and scope. This successor adds a separate fixed task using the same private subnets, security group, execution role, credential reference and CloudWatch log group.
