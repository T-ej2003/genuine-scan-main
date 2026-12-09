# Bounded MSCQR execution recovery v1

Bounded recovery authorizes only new MSCQR work on the original registered printer. A host transfer or cancelled host submission is a transport disposition. The physical outcome of each previously uncertain identity remains UNKNOWN. This policy makes no exclusive-device claim. External producers may submit through other queues, hosts or device interfaces, including between observations.

The strict device-wide protocol retains its existing schemas, signatures and validator. The bounded server profile is available only to test processes via `PRINT_BOUNDED_EXECUTION_RECOVERY_TEST_PROFILES`. Entries use the existing profile fields with the bounded profile wrapper below. Production qualification and enablement are separate gates.

## Interoperability

Use the [versioned schemas](../../backend/src/services/boundedPrintRecoveryWire.ts) and [deterministic Ed25519 vectors](../../backend/tests/fixtures/bounded-print-execution-recovery-v1.json). The fixture key is synthetic. Canonical bytes are compact UTF-8 JSON arrays, with exact ordering, timestamp formatting and lower-case SHA-256 hex. Sign the indicated statement bytes using the registered Connector key and encode signatures and proof envelopes as unpadded base64url. Every bounded domain is `mscqr.print.bounded-recovery-<kind>.v1`. The existing authoritative Scope, Device tuple and Obligations array are reused as input data.

| Array | Fields following its bounded domain |
| --- | --- |
| Profile | The exact approved strict-shaped device profile as a nested array. Approval and capability digests cover the bounded wrapper. |
| Capability | Registration, agent, device fingerprint, printer, current session, bounded profile digest, approved connector SHA, nonce, time. |
| Challenge | Request ID, proven session, scope, fenced generation, bounded profile digest, obligation digest, nonce, issue time, expiry, durable operator request ID. |
| Journal | Obligation digest and exactly one `[itemId, attemptId, originalJournalBytesSha256, reservedAt]` per authoritative attempt in order. |
| Evidence | Challenge, obligations, journal and bounded profile digests, operator request ID, fenced generation, durable barrier digest, barrier verification time, drain time, host accounting digest, ordered disposition rows, paused observation, ready observation. |
| Proof | Challenge, obligation, journal and evidence digests, and the ready observation time. Envelope is `[Proof, Journal, Evidence, SignatureOverProof]`. |
| Release | Existing release field order and bounded domain. Persist the exact canonical release before activation. |
| Activation | Existing activation field order and bounded domain, then the original durable barrier digest and a fresh ready observation taken after release. |
| Activated | Release digest, proven current session ID, successor generation. |

Reuse the authenticated WebSocket and existing `print_legacy_clearance_*` frame names for transport. Negotiate with the bounded signed Capability. The accepted `profile` contains the bounded wrapper. Prepare and verify retain the original request ID, scope, generation and bounded profile digest. Send `operator_prepared` only after durable local fencing and drain. The same authenticated operator acknowledgement is persisted before a challenge may issue. Keep the historical journal and fence through disconnect, failure, expiry or uncertain activation. Reconnect before release requires fresh operator context and evidence, with the existing fence retained. Loss of a release or activation acknowledgement must never trigger a new physical submission, a new generation or a fall back to strict evidence.

## Native acceptance criteria

An observation is `[observedAt, paused, [pendingFormats, partialFormats, labelsRemaining], liveQueueWorkCount, observedDeviceSha256]`. Independently verify the approved physical identity and exact registered Windows queue on each observation. Require known-zero queue and buffer counts, first paused and then ready, with fresh ready observations at proof and activation. A missing, partial, stale or conflicting read, any competing queue work, a restart or changed device keeps the fence closed. The Connector performs no automatic cancellation of external work.

The host accounting digest covers the canonical retained evidence that every MSCQR submission path is fenced and drained, including anything already handed off to a helper, spooler or port. Each attempt disposition is `[itemId, attemptId, originalPayloadSha256, outcome, authoritativeHostEvidenceSha256, accountedAt]`. Allowed outcomes are `HOST_TRANSFER_COMPLETED` and `HOST_CANCELLATION_DRAINED`. Both require positive attempt-correlated evidence from the approved provider that host-side transmission has ended and no delayed MSCQR work remains. A queue miss, an operator assertion, a reservation journal entry alone or an ambiguous terminal flag supplies no such evidence. A missing spool reference is eligible only if an independently retained source positively correlates the original attempt and payload and establishes one of those host dispositions. Never fabricate a spool reference. The vectors exercise that synthetic case and do not establish that the historical production case has this evidence.

Observe the existing signed activation acknowledgement, durably verify it and reopen local dispatch only for the authorized successor generation. Keep original identities, QR bindings, audit history and receipts unchanged. Never redispatch the stopped run. Recover any valid original receipt through the existing receipt path. The application projects bounded activation separately from strict clearance.
