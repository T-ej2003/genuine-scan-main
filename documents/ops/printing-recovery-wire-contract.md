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

Reuse the authenticated printer WebSocket and current registration key. Negotiate recovery capability before sending these frames. The server's `receipt_recovery_challenge` contains the current agent session ID, challenge ID, nonce and expiry. The connector replies with `recover_print_receipt`, carrying the signed delivery statement and the original completion envelope bytes encoded as base64url. The server responds with `print_receipt_committed`, carrying the challenge ID and `committedReceiptDigest`.

The server's `print_quiescence_challenge` contains the current agent session ID, fenced generation, challenge ID, nonce and expiry. The connector replies with `print_quiescence_proof`, carrying the signed quiescence envelope bytes encoded as base64url. The server responds with `print_generation_release`, carrying the generation-release array, on that same authenticated socket. Reject other generations even if their signed statements once verified. Register the successful release before accepting successor work. If the response is lost, reconcile with the server while the local barrier stays closed. A replacement socket must prove current ownership and recover the exact committed release. Frame names are reserved for the integrated implementation. The baseline socket does not yet handle them.

## Isolated acceptance

Use a disposable application database, Redis, separate `PRINT_AGENT_STATE_FILE` and `PRINT_AGENT_DISPATCH_JOURNAL_DIR`, new registration keys, and synthetic labels. Run the connector outbox and execution fence tests against a backend build, then use the dedicated ZT410. Exercise lost acknowledgement and restart, duplicate and conflicting receipts, altered signatures and evidence, partial output and missing ejection, stale challenge, stale generation release, interrupted drain, and submissions racing with release. Verify the 20 allocated, 1 confirmed, 1 uncertain, 18 available case. Retain attempt IDs and sanitized UTC device and backend evidence.
