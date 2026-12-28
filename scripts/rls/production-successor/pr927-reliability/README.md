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
`sslmode=verify-full`. Use a dedicated read-only credential, a fixed task
definition, and disabled ECS Exec and
overrides. Accept the report only after successful task exit. It emits
migration names and checksums, aggregate counts and sanitized versions.
Versions are observations from the latest signed heartbeat per non-revoked
registration and cannot establish what an offline device currently runs.
Refresh-token counts describe persisted live credentials. Access-token
revocation must be checked through the existing session boundary.

The existing catalogue verifier lacks ledger access and cannot establish
complete account and printing coverage. Prefer a separately approved existing
inventory identity that can read all the required rows. Otherwise approval
must cover CONNECT, public schema USAGE, and SELECT limited to these columns,
with complete RLS visibility on the listed relations during the inventory:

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

The file uses `row_security = off` to fail if policies would filter rows. It
does not grant privileges or bypass RLS. If no existing complete reader
qualifies, obtain separate approval for an aggregate-only governed read
boundary. Do not grant the canary unrestricted table reads or BYPASSRLS.
Record and remove any separately authorized temporary catalogue changes
before rechecking the exact migration predecessor. Account-by-account
approval uses the existing [Manufacturer cutover inventory](../../../../documents/security/rls-program/canonical-manufacturer-review/README.md).
Account conversions, invitation reissue, credential revocation and print
recovery are separately authorized operator work.

## Safe stop

Drain writers, application and worker tasks, streams and connector sessions
before the run. Resolve the legacy access and credential plan and account for
open jobs and uncertain submissions before starting.

A pre-commit failure rolls back the entire transaction. Keep services
drained while an independent readback matches the original catalogue and
ledger. For ambiguous completion, compare live fingerprints against both
sealed states before taking any further action. For a committed transition
that fails downstream validation, keep services drained, preserve print
fences and revoked credentials, and obtain approval for a separately
certified forward repair. This package does not permit a production inverse
or a restart of the predecessor binaries against the successor.

## Publication

The existing Stage B publication workflow accepts one protected-main source
SHA and always publishes backend, worker, executor and canary together. It has
no executor-only or verifier-only input. The web workflow is unnecessary.
With separate approval, use the existing Stage B workflow on the protected
commit that carries this package, then select its attested executor digest.
The fixed inventory is packaged in the same executor image. Continue to use
the already-published application and worker images from the approved
application SHA, subject to exact provenance and compatible-database readback.
