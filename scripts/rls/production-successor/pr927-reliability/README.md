# PR #927 fixed production successor

The application source is `1fca141847dc22f472da55cbdd546b723ca42924`.
The starting catalogue is the sealed `connector-stopped-upgrade-pr912`
successor. The exact statement ranges, reviewed source hashes and catalogue
fingerprints are in the forward manifest. The workflow-evidence stage changes
the source contract only and executes zero SQL statements.

Use the existing signed one-use successor task. The approval binds the
protected executor source, executor image digest, runner hash, both manifests,
database, task identity and expiration. The forward manifest binds the
application source independently of the executor build. All stages run
in one serializable transaction, with the existing writer drain and TLS checks.
The executor compares all five catalogue collections between stages and
checks the same complete 57-entry Prisma ledger before and after the chain.

## Fixed inventory

The same executor image includes `inventory.sql` and psql. With separately
approved inventory credentials, a fixed read-only verifier task can invoke
`psql -X -v ON_ERROR_STOP=1 -f /app/scripts/rls/production-successor/pr927-reliability/inventory.sql`.
Use the reviewed production database binding and the approved CA with
`sslmode=verify-full`. Bind the separate `mscqr_pr927_inventory_read` credential
to the fixed task definition. Disable ECS Exec and launch overrides. The task
must not receive the migration administrator credential. Accept the report
only after successful task exit. It emits
migration names and checksums, aggregate counts and sanitized versions.
Versions are observations from the latest signed heartbeat per non-revoked
registration and cannot establish what an offline device currently runs.
Refresh-token counts describe persisted live credentials. Access-token
revocation must be checked through the existing session boundary.

The existing catalogue verifier lacks ledger access and cannot establish
complete account and printing coverage. Separate approval must cover CONNECT to
this database, public schema USAGE, and SELECT on only the following columns.
Use a login with no role memberships, ownership, write privileges, schema
CREATE or database TEMP, and a database-specific default read-only setting.
Neither this package nor its executor creates that login or grants privileges.

| Relation | Required columns |
| --- | --- |
| _prisma_migrations | migration_name, checksum, finished_at, rolled_back_at |
| User | id, role, status, isActive, deletedAt, email |
| ManufacturerLicenseeLink | manufacturerId, licenseeId |
| Licensee | id, orgId |
| RefreshToken | userId, revokedAt, expiresAt |
| Invite | role, usedAt, expiresAt, email |
| PrinterRegistration | id, trustStatus, revokedAt |
| PrinterAgentSession | id, registrationId, connectorVersion, lastSignedHeartbeatAt |
| PrintJob | status, pipelineState |
| PrintSession | id, status |
| PrintItem | printSessionId, state, pipelineState |

Keep FORCE RLS enabled. Use one temporary permissive SELECT policy named
`pr927_inventory_read` with `USING (true)` on each listed business table,
addressed exclusively to the dedicated read login. The ledger requires column
SELECT and must have RLS disabled as in the verified predecessor. The file
checks the exact login, read-only state, absence of write authority, and
coverage of all ten business tables, including denial if an applicable
restrictive policy could filter the report. The task returns aggregates only.
Do not grant BYPASSRLS. The inventory identity and policies remain unprovisioned.
Record and remove any separately authorized temporary catalogue changes
before rechecking the exact migration predecessor. Account-by-account
approval uses the existing [Manufacturer cutover inventory](../../../../documents/security/rls-program/canonical-manufacturer-review/README.md).
Account conversions, invitation reissue, credential revocation and print
recovery are separately authorized operator work.

## Safe stop

1. During an approved maintenance window, retain the current service revisions,
   immutable images and desired counts. Hold ingress in maintenance. Pause
   scheduled jobs and scaling or rollout paths that could start writers.
   Drain frontend, backend, print and support services, streams and connector
   sessions. Verify desired and running counts of zero and no pending tasks or
   deployments before applying the chain. Resolve account disposition and
   credentials, and preserve unresolved printing fences.
2. Keep the maintenance and scaling holds in place after the executor exits.
   Independently read the exact catalogue and ledger. For a pre-commit failure,
   require a match to the sealed predecessor before considering the recorded
   predecessor images. For ambiguous completion, compare against both sealed
   catalogues and leave services at zero until the result is resolved.
3. After a confirmed commit, stage only the approved compatible application
   and worker image digests with ingress still held and printing fenced. If
   cutover validation fails, return started services to zero and verify that
   tasks have stopped and writers have drained. Keep the maintenance and
   scaling holds, credentials revoked and printing fences intact.
4. For a database correction, seal the repair against the verified committed
   catalogue, certify it in disposable PostgreSQL, allowlist it in the same
   executor, and obtain a new signed one-use approval. Apply it while drained
   and independently verify the repair catalogue and ledger before retrying
   the compatible application cutover. Reopen ingress, background work and
   physical printing only after their respective acceptance checks.

The local certification proves atomic pre-commit recovery. Post-commit
containment and forward repair are operator procedures. This package has no
production inverse and does not authorize predecessor binaries after commit.

## Publication

The existing Stage B publication workflow accepts one protected-main source
SHA and always publishes backend, worker, executor and canary together. It has
no executor-only or verifier-only input. The web workflow is unnecessary.
With separate approval, use the existing Stage B workflow on the protected
commit that carries this package, then select its attested executor digest.
The fixed inventory is packaged in the same executor image. Continue to use
the already-published application and worker images from the approved
application SHA, subject to exact provenance and compatible-database readback.
