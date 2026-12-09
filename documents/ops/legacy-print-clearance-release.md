# Legacy print clearance release prerequisites

The backend uses the [published v1 contract](legacy-print-execution-clearance-v1.md) and the existing connector WebSocket, printer execution lock, retirement approvals and receipt-recovery route. A committed release advances the generation. Dispatch remains blocked until the current connector proves that it durably applied that release. The original physical result stays unknown and the original QR identity stays protected.

## Database transition

The local catalogue certification exercises the delta from the PR909 catalogue. It changes `printing_connector_event`, `printing_run_projection`, `printing_retirement` and `printing_test_label_job`. The existing function owner needs column-level read access to the print-item event ID and creation timestamp to bind immutable event evidence. Existing RLS policy predicates and runtime grants apply.

Authenticate a fresh predecessor catalogue before sealing a production package. The retained post-release catalogue precedes PR909. If it still matches, compose the certified PR909 change and this delta as one governed successor. If PR909 has since been applied, use the narrower delta. A different catalogue requires reconciliation first. The local inverse is a catalogue test on a disposable database. A production inverse needs a compatibility check for legacy checkpoints, releases, activations and retirement approvals written since deployment.

## Historical attempt

For the exact incident item and attempt, the existing governed readback can return the approved payload digest, QR binding, original issuance, dispatch and ACK timestamps, and stored presence or absence of the device job reference, spool identity and execution generation. Include the original registration and scoped issuance, dispatch and ACK event digests. Keep raw print bytes, QR payload, credentials and signed journal contents out of the readback. Match independently retained schema-3 journal evidence before admitting any missing-generation record.

## Hardware acceptance

The connector candidate has a qualified-provider interface. Production has no exclusive-device isolation provider or approved qualification profile for the legacy case. The isolated Windows test needs an approved provider that holds exclusive control across the entire buffer procedure, then tests the exact printer, queue, device tuple, journal and generation. Software tests use synthetic connector evidence. Production remains gated by exact device qualification and separately authorized recovery.
