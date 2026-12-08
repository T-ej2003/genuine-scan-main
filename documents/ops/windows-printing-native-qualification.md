# Windows printing native qualification

Source baseline `e3bf6a1fb659f5a92e7df97c6236a82c110b4775`. Installed production connector `2026.12.6.1`. The target for this qualification is the Zebra ZT410 300dpi ZPL, serial `18J194402001`, queue `ZDesigner ZT410-300dpi ZPL`, port `USB001`, driver `8.6.4.23832`. The recorded firmware `V75.20.21Z` requires a fresh readback.

## Read-only discovery

Use the candidate's `--self-test` or invoke its compiled `listLocalPrinters()` from a standalone Windows Node process. The discovery-only paths do not start the connector session or open the dispatch journal. Run the same commands against a build of the baseline. For concurrent measurements, invoke `listLocalPrinters()` concurrently within one process to exercise the shared discovery flight. Record UTC start, command elapsed time, exit status, timeout, parse error, selected source, row count, inventory state and total response time. Record WebSocket heartbeat send and acknowledgement timestamps separately when the candidate is attached to the disposable backend.

Sample cold startup, warm refresh, one and five concurrent callers, idle, normal operator activity, a reconnect, a temporarily unavailable test printer and a disposable Windows instance with no installed queues. Repeat each observation at least five times. Inject timeout and malformed results via the existing discovery fixtures for deterministic failure coverage. A partial response maps to failed discovery with parse diagnostics unless a complete alternate enumeration succeeds. Only two explicit successful empty enumerations produce an authoritative empty. The UI may display the prior scoped inventory as stale. The prior inventory is not evidence of an available queue.

Baseline samples from the prior Windows readback totalled 18 commands. Get-Printer ranged 1,075–1,724 ms, CIM 563–1,804 ms, and Get-PrinterPort 896–1,780 ms. Four exceeded 1,500 ms. The candidate uses 2,000 ms per command and at most one shared batch of three commands. Validate that end-to-end status responses fit the browser's 2,500 ms timeout. The connection between discovery stalls and WebSocket closure remains unproven. Signed heartbeats still wait for their fresh observation; transport trust windows are unchanged.

## Isolation checkpoint before hardware changes

1. Prefer a dedicated ZT410 with a qualification record for the actual serial, driver, firmware and port. A different serial cannot establish the exact production device tuple. If the production Zebra is the only option, obtain approval for the specific maintenance and isolation window before taking it offline or changing any setting.
2. Use an isolated Windows account or VM, a disposable backend and synthetic registrations and items. Use a distinct loopback `PRINT_AGENT_PORT`, an absolute `PRINT_AGENT_STATE_FILE` and `PRINT_AGENT_DISPATCH_JOURNAL_DIR` in a new test directory. The generation and receipt files must resolve inside that directory. Restrict test connector network access to the disposable origin and deny its access to production. Confirm that the installed production service, journal and registration are outside that account. Keep before-and-after hashes of the historical journal and generation files, without exposing their contents.
3. Verify the precise Windows queue and driver and inspect current jobs with `Get-Printer`, `Get-PrinterDriver` and `Get-PrintJob`. Inspect the device with the existing Link-OS read-only `~HQSN`, `~HI` and `~HS` exchanges. Verify the physical serial, firmware, pause state, formats, partial format and remaining labels. Inspect all Windows queues and external host paths to the printer. Require exclusive control of every path capable of writing to that device before scheduling buffer clearance. Leave the live printer untouched if that cannot be established.
4. During an approved isolation window, confirm that production admission is closed for the target and no production spool jobs are present before disconnecting any production route. Keep unrelated controls unchanged. Abort on unexpected production or external work. The authorized test procedure may pause and resume only the isolated device. List exact synthetic spool job references before approving any cancellation. The existing `~JA` buffer cancellation and `~PS` resume commands are reserved for an explicitly approved, qualified procedure after disposition has been established. No blanket queue purge, reset or power cycle forms part of this plan.
5. Restore the printer and routes only after removing the disposable connector from the device, accounting for all synthetic submissions, checking spool and buffer readback, confirming the original configuration and checking production evidence hashes. Never restore a production route while the test connector can still submit.

## Acceptance cases

Each receipt records source SHA, runtime version and binary hash, exact device tuple, synthetic job/item/attempt IDs, UTC timestamps, physical output, submission count, original durable evidence, backend result, before/after accounting and duplicate count. No physical case has qualified yet.

| Case | Acceptance evidence | Maximum new submissions |
|---|---|---:|
| N01–N04 | Good discovery, injected timeout with display-only stale inventory, recovery with the same selected queue and genuine empty discovery from a clean instance | 0 |
| N05 | Observe one complete readable synthetic label, original attempt-bound device response, durable receipt and exactly one backend confirmation | 1 |
| N06 | Observe three distinct readable labels and three corresponding receipts and confirmations | 3 |
| N07 | Disconnect before dispatch; disconnect alone does not authorize releasing a protected identity | 0 |
| N08 | Disconnect after possible dispatch; preserve the journal and protect the uncertain identity | 1 |
| N09 / N13 | Interrupt delivery of a newly durable receipt; restart the isolated candidate; deliver and replay the original receipt with no second print | 1 |
| N10 | Synthetic historical schema-3 reservation with dispatch and ACK, CANCELLED item, no receipt or spool reference. Verify fail-closed now. Future clearance requires the reviewed proof and leaves the original outcome UNKNOWN | 0 |
| N11 | Deliver late original confirmation for a synthetic attempt above; verify serialized accounting and no second print | 0 |
| N12 | With qualified clearance, reserve only unaffected inventory and observe one eligible synthetic label | 1 |
| N14 | After separate Mac signing and publication approval, install the new signed connector on a clean isolated machine and verify compatibility and state paths | 0 |
| Additional completion boundaries | One attempt each for pause during output, partial output and missing media. Stop each case on unexpected output or ambiguous evidence | 3 |

Initial authorization should cover N05 alone. The remaining proposed maximum is nine additional submissions and requires a separate approved sequence. Queue acceptance, queue disappearance and a returned Link-OS token each require separate interpretation. In particular, compare the `^HV...,L` reply against observed complete, partial and missing output before certifying it as physical completion evidence.

## Legacy contract dependency

The existing [recovery wire contract](printing-recovery-wire-contract.md) supplies the exact-reference signature and restart/replay semantics. The [Recovery Centre contract](printing-recovery-centre.md#historical-no-reference-case) requires a separately reviewed versioned obligation and proof for the no-reference fixture. Obtain the committed source SHA, canonical digest, signing vectors and complete obligation, proof and release schemas before implementing or running a device-wide clearance. Empty spool and buffer reads do not cover the historical attempt by themselves. Preserve the original journal, ACK, QR binding, uncertainty and generation checkpoints.
