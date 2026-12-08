# PR #891 Windows print recovery wire contract

Baseline `c384f7840c3f016cdc7fb7bd29a676b8352c7d5f`. Mac integrates on `fix/manufacturer-printing-restoration`. Windows transfers connector changes on `handoff/pr891-windows-connector`. The initial handoff ends at `6e3c8e2fc66d5dcbddb380d188f4c30b0e79fdbd` for candidate connector `2026.11.29.1`.

## Canonical values

Use UTF-8 compact `JSON.stringify` arrays in exactly the listed order. Use lower-case SHA-256 hex, unpadded base64url signatures, UTC timestamps with milliseconds and a literal `Z`, and canonical nonnegative decimal strings for generations. A challenge nonce encodes 32 random bytes as unpadded base64url. Keep the current registered connector key and existing signing implementation. Sign the statement array only. The envelope is `[statement, evidence, signature]`. The hash in the statement covers the canonical evidence array. The receipt acknowledgement is `{"committedReceiptDigest":"<sha256 of exact envelope bytes>"}` after durable commit. Receipt bytes remain unchanged when delivery is retried.

## Original completion

```text
["mscqr.print.completion-receipt.v1", registrationId, agentId, deviceFingerprint,
 printerId, printJobId, originalSessionId, printItemId, qrIdentity, originalAttemptId,
 payloadHash, deviceJobRef, evidenceType, evidenceSha256, observedAt]
["zt410.linkos.hv.v1", deviceSerial, port, firmware, driverVersion, deviceJobRef,
 returnedTokenSha256, observedAt]
["mscqr.print.receipt-delivery.v1", registrationId, agentId, deviceFingerprint,
 printerId, currentAgentSessionId, challengeId, challengeNonce, challengeExpiresAt,
 receiptEnvelopeSha256]
```

`originalSessionId` is the original database PrintSession ID. `qrIdentity` is the database QRCode ID. The separately signed delivery statement binds the immutable historical envelope to the current authorized device session and fresh server challenge. It allows delivery after the original connector session expired. It does not grant authorization to spool. The server must match the immutable attempt, registration, printer and payload and compare the token digest with the expected token captured by the server for the original payload. An identical previously committed receipt can receive the same acknowledgement after fresh delivery authorization. A different receipt for the same attempt must be rejected and audited. Blocked and retired QR identities remain fenced.

The evidence profile records an exact `^HV` token match on the tested Link-OS path. The allowed port for this profile is `USB001`. The observed token match alone is insufficient to confirm physical completion. Keep this profile disabled for confirmation until integrated tests establish which ejection and partial-label outcomes it proves.

## Current execution quiescence

```text
["mscqr.print.quiescence.v1", registrationId, agentId, deviceFingerprint,
 printerId, fencedGeneration, challengeId, challengeNonce, challengeExpiresAt,
 observedAt, evidenceType, evidenceSha256]
["zt410.linkos.stop.v1", deviceSerial, port, firmware, driverVersion, observedAt,
 [[windowsJobRef, disposition], ...], beforeClear, pausedAfterClear, afterResume]
[paused, formats, partial, remaining]
["mscqr.print.generation-release.v1", registrationId, agentId, deviceFingerprint,
 printerId, fencedGeneration, consumedChallengeId, acceptedEvidenceSha256,
 successorGeneration]
```

Windows job dispositions are `cancelled` or `already-terminal`, in ascending Windows job reference order with no duplicates. The host-status tuples are parsed `~HS` values from the same device. Persist the barrier before draining the submission mutex. Reconcile the exact Windows jobs, clear buffered work under the barrier, and capture the readbacks. A paused readback immediately after clear and a running readback after resume must both have zero formats, partial data and remaining labels. The local submission barrier stays closed during these checks and after the proof is sent.

The server must match the registered physical device and approved firmware, driver and transport profile. The challenge is short-lived, scoped to the current connector session and persisted fenced generation, and bound to the authoritative outstanding work set. Device status and a signed zero snapshot alone cannot prove that the work set was reconciled. Under the printer execution lock, consume the exact challenge once, recheck guarded Stop and the execution prerequisites, and commit the monotonic successor. The release travels only on the authenticated current connector session after commit. Windows must durably verify and apply the exact release before allowing any successor submission. An older release, lost connection or conflicting work keeps the barrier closed. Claim and intent issuance must recheck the authorized successor and independent QR eligibility. Quiescence never confirms an old attempt.

## Session delivery

Reuse the authenticated printer WebSocket and current registration key. Advertise `receiptRecoveryVersion: 1` in the hello and append `receipt-recovery-v1` to the existing signed hello payload. Use the shared signing builder so normal hello bindings remain intact. The connector sends `{"type":"request_receipt_recovery"}` only when its outbox has a receipt. The server's `receipt_recovery_challenge` contains `currentAgentSessionId`, `challengeId`, `nonce`, and `expiresAt`. The connector replies with `recover_print_receipt` and fields `statement`, `signature`, and `envelopeBase64url` (the original completion envelope bytes in unpadded base64url). The server responds with `print_receipt_committed`, carrying `challengeId` and `committedReceiptDigest`.

For a receipt-qualified connector, the server sends `completionCorrelation` and `qrIdentity` in the existing one-label `print_chunk`. Use that correlation verbatim instead of generating a random token on the connector. The expected reply is the ASCII string `MSCQR[<completionCorrelation>:AUTHENTICITY CHECK]`. Its SHA-256 is the evidence token hash, and the device job reference is `zebra-hv:<completionCorrelation>`. The server records the approved payload hash before sending the chunk. Only the existing governed ZPL transformation may be applied before submission. If the correlation is absent, the chunk has no durable receipt authority.

After guarded Stop, the server can send `print_execution_stopped` with `printJobId` following an authenticated heartbeat. Persist the submission barrier before requesting proof with `request_print_quiescence` and `printJobId`. The server's `print_quiescence_challenge` contains `currentAgentSessionId`, `printJobId`, `fencedGeneration`, `challengeId`, `nonce`, `issuedAt`, `expiresAt`, and the authoritative `windowsJobs` references. `windowsSpoolWork` also carries those same references in order, with the original signed `documentName` and UTC `submittedAt` where available. When a chunk requests `reportWindowsSpoolIdentity`, the connector appends the `windows-spool-identity-v1` domain and JSON array `[deviceJobRef, documentName, submittedAt]` to the existing signed spool acknowledgement. Live unbound or mismatched spool work remains fenced. The connector replies with `print_quiescence_proof`, `printJobId`, `challengeId`, and `envelopeBase64url` (unpadded base64url). The server responds with `print_generation_release`, `printJobId`, and the exact release array in `release`. If that response is lost, request quiescence again for the same stopped run while keeping the barrier closed.

After applying the release durably, send `executionGeneration` and `executionDeviceSerial` in the next heartbeat. The signing builder appends `execution-generation-v1`, the generation, and the device serial to the existing payload. The server can only issue successor work after that signed heartbeat. The connector must refuse work whose `executionGeneration` differs from its persisted release. Old stopped work remains fenced across reload and rollback.

## Ordinary Windows shutdown

For builds starting at 2026.12.8.1, the compatible server advertises `heartbeatAdmission: 1` in `session_ready`. The connector signs `workAdmission` using the shared builder and the `work-admission-v1` domain. Only an accepted `ready` heartbeat may acquire work. `busy` and `draining` retain session freshness without acquiring work. The first accepted `draining` heartbeat closes acquisition for that socket until disconnect. Progress and receipt acknowledgements retain their existing authority, and the server can still report an authoritative execution stop.

The connector decides admission after asynchronous discovery, immediately before signing and sending the heartbeat. On ordinary STOP it rejects new submission and waits for outstanding progress acknowledgements before closing. Lost acknowledgements leave the original evidence available for reconciliation. Older connectors keep their existing wire contract. A new connector connected to an older server refuses ordinary STOP while work needs a negotiated drain.

## Isolated acceptance

Use a disposable application database, Redis, separate `PRINT_AGENT_STATE_FILE` and `PRINT_AGENT_DISPATCH_JOURNAL_DIR`, new registration keys, and synthetic labels. Run the connector outbox and execution fence tests against a backend build, then use the dedicated ZT410. Exercise lost acknowledgement and restart, duplicate and conflicting receipts, altered signatures and evidence, partial output and missing ejection, stale challenge, stale generation release, interrupted drain, and submissions racing with release. Verify the 20 allocated, 1 confirmed, 1 uncertain, 18 available case. Retain attempt IDs and sanitized UTC device and backend evidence.

Build with `npm --prefix backend ci && npm --prefix backend run build`. Install the generated RLS package in the disposable PostgreSQL environment before starting the server. The checkout's `npm run rls:full-certify` printing lifecycle family exercises the governed functions on local PostgreSQL 18. Use only disposable registration and printer IDs in `PRINT_RECOVERY_QUALIFIED_ZEBRA_DEVICES`. Its entries have `registrationId`, `printerId`, `serial`, `firmware`, `driverVersion`, `receiptQualified`, and `quiescenceQualified`. Each capability is independently disabled by default. A physical evidence profile stays disabled on production until its qualification and release are authorized.

For a persistent disposable backend, use the repository's enterprise test setup with a loopback PostgreSQL 18 administrator URL and a private local file as `GITHUB_ENV`. Run `node scripts/enterprise-e2e-db.mjs prepare`, source the generated environment, then run `npm --prefix backend run test:e2e:seed` with the enterprise fixture variables from the Playwright job. Start with the generated authenticated and pre-auth runtime identities and a local Redis instance. Use the Windows connector only against this disposable backend. The certification command is a test runner and cleans up its databases.

Retain the database package and the connector's receipt outbox and generation ledger during qualification rollback. The no-replay tests assume those records survive. A legacy backend or connector must not be used to send additional labels while a generation barrier remains unresolved.
