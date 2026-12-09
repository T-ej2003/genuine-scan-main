# Legacy print execution clearance v1

Source baseline `e3bf6a1fb659f5a92e7df97c6236a82c110b4775`. This is the shared contract for the isolated Windows implementation and the Mac backend. It operates alongside the [existing exact-reference protocol](printing-recovery-wire-contract.md). The production capability is disabled. An accepted proof clears execution for a fenced generation. It never authorizes an original QR reprint, confirms the original output, retires an identity, or allocates a replacement.

## Canonical encoding

Every record below is a fixed-position JSON array. The first value of each top-level array is the exact domain shown. Camel-case names denote values and parenthesized schemas are expanded in place only where prefixed by `...`. Encode UTF-8 compact `JSON.stringify`, without BOM, whitespace, normalization, padding, or trailing newline. Reject inputs whose decoded bytes do not round-trip exactly. Maximum canonical frame payload 64 KiB. A digest is lower-case SHA-256 hex over the exact bytes. An ID is a lower-case hyphenated UUID. Timestamps use UTC with millisecond precision and `Z`. Generations and counter sequences are decimal strings, `0` or 1–18 digits without leading zero. Integer counters in device status are JSON integers in 0–2147483647. Text has 1–240 UTF-8 bytes, no control characters, no surrounding whitespace, and comparison is exact. A nonce is exactly 32 bytes of CSPRNG data in unpadded base64url. Ed25519 signatures are exactly 64 bytes in unpadded base64url. No nullable field may be omitted.

## Records and frames

```text
Scope = [tenantId, manufacturerId, registrationId, agentId, deviceFingerprint,
         savedPrinterId, nativeQueue, stoppedJobId, stoppedPrintSessionId]
Device = [serial, model, port, firmware, driverVersion, transport]
Attempt = [printItemId, attemptId, qrIdentityId, approvedPayloadSha256,
           originalExecutionGenerationOrNull, issuedAt, dispatchedAt, ackedAt,
           windowsSpoolIdentityOrNull, serverEvidenceSha256]
SpoolIdentity = [winspoolReference, documentName, submittedAt]
Status = [paused, formats, partial, remaining]
JournalRow = [printItemId, attemptId, filename, originalFileSha256, reservedAt]
SpoolResult = [printItemId, attemptId, ...SpoolIdentity, disposition]

Profile = ["mscqr.print.legacy-clearance-profile.v1", profileId, registrationId,
           savedPrinterId, nativeQueue, Device, qualifiedConnectorSourceSha,
           qualificationReceiptSha256, validFrom, expiresAt]

Capability = ["mscqr.print.legacy-clearance-capability.v1", registrationId, agentId,
              deviceFingerprint, savedPrinterId, currentAgentSessionId, profileSha256,
              connectorSourceSha, messageNonce, issuedAt]

Obligations = ["mscqr.print.legacy-clearance-obligations.v1", Scope,
               fencedGeneration, [Attempt, ...]]

Challenge = ["mscqr.print.legacy-clearance-challenge.v1", challengeId,
             currentAgentSessionId, Scope, fencedGeneration, profileSha256,
             obligationsSha256, challengeNonce, issuedAt, expiresAt]

Coverage = ["mscqr.print.legacy-clearance-journal.v1", obligationsSha256,
            [JournalRow, ...]]

Evidence = ["mscqr.print.legacy-clearance-native.v1", challengeSha256,
            obligationsSha256, coverageSha256, profileSha256, Device,
            fencedGeneration, barrierCheckpointSha256, barrierEstablishedAt,
            submissionPathsDrainedAt, exclusivePathEvidenceSha256, exclusiveFrom,
            startedAt, observedAt, [SpoolResult, ...],
            beforeClear, pausedAfterClear, afterResume]

Proof = ["mscqr.print.legacy-clearance-proof.v1", challengeSha256,
         obligationsSha256, coverageSha256, evidenceSha256, observedAt]

ProofEnvelope = [Proof, Coverage, Evidence, ed25519SignatureOverProof]

Release = ["mscqr.print.legacy-clearance-release.v1", releaseId, Scope,
           fencedGeneration, successorGeneration, challengeSha256, profileSha256,
           obligationsSha256, acceptedProofEnvelopeSha256, committedAt]

Activation = ["mscqr.print.legacy-clearance-activation.v1", releaseSha256,
              registrationId, savedPrinterId, currentAgentSessionId,
              successorGeneration, persistedReleaseCheckpointSha256,
              messageNonce, issuedAt]

Activated = ["mscqr.print.legacy-clearance-activated.v1", releaseSha256,
             currentAgentSessionId, successorGeneration]
```

`Device` has model `ZT410-300dpi`, port `USB001` and transport `ZEBRA_LINK_OS_USB_DRIVER`; the other fields are exact measured strings. `qualifiedConnectorSourceSha` and `connectorSourceSha` are full lower-case Git SHA-1 strings. The profile is server-owned and individually approved for the exact device, registration and immutable source; a connector claim cannot qualify its own build. The server also checks the authenticated session's admitted installed build for the approved source. All tests use separate synthetic registrations. No production profile ships enabled.

Use the authenticated printer WebSocket. Frames are strict objects with only the fields specified. Array fields carry canonical arrays. Acknowledge capability only after verifying its registered-key signature, exact authenticated scope, current qualification and signed session. Reject replayed nonces. Use the current server clock with a maximum 120-second capability/activation age and a 5-second future allowance.

| Frame `type` | Fields besides `type` |
|---|---|
| `print_legacy_clearance_capability` | `statement: Capability`, `signature` |
| `print_legacy_clearance_capability_accepted` | `profile: Profile` |
| `request_print_legacy_clearance` | `printJobId` |
| `print_legacy_clearance_challenge` | `challenge: Challenge`, `obligations: Obligations` |
| `print_legacy_clearance_proof` | `envelopeBase64url` containing exact canonical ProofEnvelope bytes |
| `print_legacy_clearance_release` | `release: Release` |
| `activate_print_legacy_clearance` | `statement: Activation`, `signature` |
| `print_legacy_clearance_activated` | `activation: Activated` |

Capability and Activation are signed over their canonical arrays. Proof signs only the Proof array, which binds the complete journal and native evidence. Release and Activated are server decisions carried only by the authenticated TLS socket, as in the existing release mechanism. A candidate must verify them before durably applying them. Array identity fields may not be substituted by frame routing. Recovery errors use the existing scoped recovery error response and never disclose private obligation data to the browser.

## Authoritative coverage and native execution

1. In the existing printer execution lock, resolve the guarded STOPPED job and STOPPED session, exact owner/registration/printer, full item and attempt population, and no competing work on this device. Include every unresolved issuance, dispatch, ACK, token, or original attempt/event obligation, irrespective of item state. Exclude confirmed work only on authoritative persisted confirmation and exclude pre-dispatch cancellation only when evidence proves no possible dispatch. An evidence-bearing CANCELLED item is included. A different unresolved stopped run, active producer, unknown attempt, incomplete history, ambiguous binding, missing required ACK/digest or more than 128 rows blocks v1. The set contains 1–128 unique `[printItemId, attemptId]` keys sorted by ASCII lexicographic order of that pair. Distinct attempts for one item cannot be collapsed. At least one original spool identity is null. For null, absence must be an exact persisted fact. Never infer absence from a missing response or manufacture a reference.
2. `serverEvidenceSha256` is computed by the server over `["mscqr.print.legacy-clearance-server-evidence.v1", Scope, itemState, pipelineState, canonicalRows]`. Each canonical row is `[kind, persistedRowId, utcTimestamp, valueSha256]`, sorted by `kind` then `persistedRowId` with exact duplicate keys denied. Kinds are `ISSUANCE`, `DISPATCH`, `ACK`, `ATTEMPT`, `TOKEN`, `EVENT`, `CONFIRMATION`, `CLEARANCE`. For each kind the server hashes the corresponding immutable persisted evidence projection, retaining the typed original identifiers, generation, timestamps, signed payload digest and evidence, with fixed-order fields for the owning schema revision. The server freezes that internal projection for a given backend build and compares the canonical evidence and obligations byte-for-byte under lock on every transition. Client code treats this digest as opaque. A change of backend projection revision invalidates uncommitted challenges. Complete attempt reconstruction is mandatory; null original generation is permitted only for a documented schema-3 record that predates generation tracking, while the current fence must remain exact.
3. The server creates a fresh session-bound challenge for at most 120 seconds, including the profile and set digests. Windows checks all scope bindings, then persists and verifies the stopped-generation barrier before opening any device-control path. It acquires the same exclusive submission lock used by all connector paths and waits for already-running submission paths to exit. The operator-established dedicated-device isolation must exclude writes through any other queue, client, interface or producer throughout clearance. The connector must check enforceable isolation evidence for the approved method and hash the evidence record. A manual assertion or empty spool inventory alone is insufficient.
4. Resolve each expected schema-3 journal filename directly from `sha256(JSON.stringify(["v3", jobId, printItemId, attemptId])) + ".json"`. Verify the record is a stable regular file with `journalVersion=3`, `state="ATTEMPT_RESERVED"`, and exact job, item, attempt, native queue and payload hash from the authoritative set. JournalRow hashes the original bytes. Compare pre/post file identity and bytes. Missing, unexpected or changed local work blocks proof. JournalRow order and cardinality must exactly match the obligation set. Preserve journal files and durable receipts. If a valid original receipt appears, stop clearance, submit it using existing receipt recovery, and let the server recompute obligations.
5. A present SpoolIdentity supplies the original `winspool-id:<nativeQueue>:<positive decimal Windows job ID>`, exact document name and UTC submission time. Every live spool job must uniquely match a present SpoolIdentity. Reject unfamiliar jobs and reused IDs before any device clear. For present references require exactly one SpoolResult in obligation order, with disposition `CANCELLED` or `ALREADY_TERMINAL`. No spool result is permitted for a null reference. In that case only the complete journal match plus a qualified device-wide barrier and buffer procedure provide coverage. With the exact device paused, reconcile only matched spool work and verify no outstanding or newly arrived spool work. After qualified buffer clearance, require paused status `[true,0,0,0]`, then running status `[false,0,0,0]` after resume. The before status must be paused. All physical claims are observations for execution containment, not historical print completion.
6. Time checks require challenge issue ≤ barrier establishment ≤ submission drain ≤ start ≤ observation ≤ server now < challenge expiry, and exclusive control established no later than start and retained through observation. If the barrier was already durable, record its verified observation in this challenge window. A barrier/checkpoint digest refers to the exact persisted record and is corroborated by local flush, reopen and generation checks. Disconnection, crash, mismatch, expiry or unknown device state requires keeping the barrier closed. Never blindly resume or rerun a possibly executed buffer operation. A new attempt requires fresh authoritative context, exclusive isolation and fresh device readback. No recovery stage submits a label.

### Operator-assisted Zebra verification

On an independently isolated ZT410, the operator pauses the printer and holds CANCEL for two seconds to clear pending label formats. Obtain fresh challenge context after the manual action. Keep the durable submission barrier and enforcing isolation in place from before the physical action through the verification.

The operator-assisted adapter rejects a nonempty Windows queue and independently reads the exact registered device. The first and second paused readings must both report zero pending formats, partial formats and labels remaining. The adapter neither cancels Windows jobs nor sends the device cancel command on this path. The v1 readiness check resumes the printer only after these checks, under the same isolation, and verifies an empty running device and Windows queue before proof. The backend still requires signed proof, release and activation before dispatch can resume. An operator acknowledgement supplies no clearance evidence and does not settle the original physical outcome.

This adapter requires an enforcing isolation provider qualified for the exact device and procedure. Do not advertise the profile or offer live clearance until that integration and hardware qualification pass.

[Zebra ZT400 Series control panel](https://docs.zebra.com/us/en/printers/industrial/zt400-series-industrial-printer-user-guide/c-zt4x0-ug-initial-printer-setup/r-zt4x0-ug-control-panel.html)

## Release, activation and downgrade

The backend verifies the registered signature and all schema, profile, digest, cardinality and eligibility predicates. Under the same locks it recomputes obligations and consumes the exact challenge atomically, durably recording the release before sending it. `successorGeneration` is exactly fenced generation plus one. An exact duplicate proof can retrieve the same release only under current authorization, with no further device action. A new authenticated session may request the stored release for the stopped job after renegotiation and under the same scope. It cannot replay an old uncommitted challenge. The backend revalidates unchanged obligations and release/fence before replay and before first activation. A changed set or mismatched generation keeps the fence closed.

Windows persists the exact release and verifies it after reopen before sending a current-session signed Activation. It still refuses new submission until the matching Activated reply; it durably records the accepted activation and verifies the generation on subsequent work. A lost activation acknowledgement is recovered by sending a fresh session-bound Activation for the exact committed decision. The backend may return the same result for the same committed activation under current authority and may never activate a new generation twice. A committed, activated generation never authorizes the old job or protected identities.

The durable local stop record and server gate apply even when capability negotiation fails or an older connector reconnects. Any build that cannot prove this exact activation must be denied successor work on an affected registration. Until a signed, backward-compatible checkpoint reader and downgrade rejection are qualified, refuse replacement by an incompatible runtime while an obligation, pending release or protected generation exists. Treat missing or rolled-back checkpoints as unknown state requiring reconciliation.

## Windows handoff

Use the [deterministic interoperability vectors](../../backend/tests/fixtures/legacy-print-execution-clearance-v1.json). Verify the listed exact signing bytes and SHA-256 values independently. The positive proof includes one missing-reference obligation and one exact-reference obligation. Negative cases cover missing or duplicate journal coverage, wrong device, unexpected spool work, residual formats, invalid time, changed digests, noncanonical bytes and invalid activation. Also test the backend-owned rejection cases against actual transaction state, including obligation changes after proof, competing work, release replay after revocation, invalid upgrade/downgrade and a late original receipt.

Implement in the existing recovery socket, journal and execution fence paths. Begin with synthetic journal matching, checkpoint persistence and signing against the vectors. Keep native device-wide clearance disabled until the exact isolation and device-control method has a separately approved qualification receipt. Reuse the established synthetic Windows acceptance environment and registered-key machinery.
