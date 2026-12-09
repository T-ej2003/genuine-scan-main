# Printing Recovery Centre

The Centre opens on `/printer-setup?recovery=1`. An optional saved-printer or run ID narrows the view. The server resolves manufacturer scope before selecting runs. The view reads a cursor-bounded summary from the existing run projection, reuses the existing actions and approvals, and subscribes to invalidations for the selected run. Event responses for the Centre omit run views and patches. Loading a run does not submit a command. A blocked or unknown action stays unavailable until the authoritative mutation predicates pass.

Printer connectivity, discovery, setup verification and production admission are shown independently. A failed discovery retains inventory only within the matching authorization, device and registration scope. Retained rows are display-only. The browser uses existing connector setup verification states and the local observation timestamp. No connector deadline, heartbeat or trust policy changes.

## Execution coverage and QR disposition

The former quiescence routine selected only ISSUED, AGENT_ACKED and FROZEN items. A CANCELLED item with original dispatch and ACK evidence could be omitted, leaving an empty signed work set. The successor includes persisted attempt, dispatch, ACK, token and historical event evidence for unresolved items, including CANCELLED rows. A genuine pre-dispatch cancellation contributes no execution work. The routine rejects missing work bindings and requires an exact scoped item inventory. It records a coverage digest with the challenge and rechecks it before commit, release replay and first activation. An older release without this coverage binding cannot clear a historical fence under the successor. A completed confirmation can resolve an item independently under the existing signed confirmation boundary.

Quiescence neither confirms historical printing nor retires the QR identity. Cancelled items and retired QR identities are separate facts. Print request approval is also separate from execution. The clean stopped-run workflow remains a full-quantity request, Licensee Admin forward, Super Admin approval, then authorized manufacturer execution. The request does not reserve other available QR identities.

## Historical no-reference case

Retained evidence for PJ-20261126-87A624B8 records an ACK and dispatch, no signed completion receipt and no original spool reference. Its physical outcome remains UNKNOWN. The original v3 journal supports an exact local identity match and prevents replay. It cannot reconstruct a trustworthy Windows spool job reference. Connector 2026.12.6.1 contains the signed protocol. Its current proof signs a list of exact spool references and device-level readbacks, plus the challenge binding. It cannot attest that a missing-reference historical attempt is covered by a device-wide clearance procedure. The observed production allowlist is empty and the installed connector did not have the Windows recovery profile configured.

PR910 implements the [versioned legacy proof contract](legacy-print-execution-clearance-v1.md) and evidence-bound retirement. An approved no-reference profile must establish exclusive physical-device control and bind every unresolved attempt to a durable submission barrier. No production profile is enabled by this change. For the historical attempt, keep the original QR and printer protected until an authorized evidence path establishes a safe disposition.

## Release and recovery boundary

### Terminal reconciliation in disposable environments

An authenticated manufacturer administrator can use the existing maintenance hold for a stopped run with acknowledged historical work and a missing spool reference. After stopping the run, inspect and segregate earlier output and complete the supported printer maintenance. Confirm those steps and accept the risk of delayed output in the Recovery Centre. The same registration must sign fresh observations at both verification and release. The hold serializes release with new acquisition. An active helper, nonterminal spool chunk, competing work, changed inventory, or failed observation blocks release.

The transaction records an audit decision for the original run and registration. It preserves the original job, item, QR binding, journal and both UNKNOWN outcomes. Under this policy, the prior-run scheduling check requires that decision before independently eligible work can continue. The existing strict and bounded proof paths retain their evidence requirements.

The test path requires `MSCQR_TERMINAL_PRINT_RECONCILIATION=true` in a development or test backend and `VITE_TERMINAL_PRINT_RECONCILIATION=true` in the development frontend. The production route refuses the policy, and the existing production successor remains byte-identical. A separately approved and certified successor and same-printer acceptance are required before rollout.

One application PR and one narrowly bound SQL successor. Existing backend and frontend rollout. Retain workers and connector artifacts. Before authorizing an inverse after new writes, verify that no pending or released generation would be interpreted under the predecessor's weaker coverage rule. Stop and retain containment if that cannot be established.

No historical Stop or recovery was executed during implementation. Physical qualification, deployed device configuration and the exact stopped-run QR binding still need separately authorized readback or acceptance. Native discovery samples showed four of 18 commands exceeding the existing 1,500 ms deadline. The relationship to WebSocket closure remains unverified.
