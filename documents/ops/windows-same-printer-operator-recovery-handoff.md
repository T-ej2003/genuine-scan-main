# Windows same-printer operator recovery handoff

## Qualification boundary

The Windows split between operator preparation and cryptographic verification is implemented behind the qualified native-provider boundary. Windows has no installed enforcing isolation provider for the ZT410 in this configuration. The shipped startup caller provides no qualification resolver and sends no legacy clearance capability. An environment flag, operator confirmation or a successful queue query cannot enable it.

Read-only Windows enumeration found one unshared Zebra ZT410 300dpi queue on USB001, with serial 18J194402001 reported by PnP and ZDesigner driver 8.6.4.23832. No Zebra commands were sent. Current firmware and the state of alternate device inputs were not measured.

Windows ACLs apply to print queues and ports that the spooler mediates. The Zebra Link-OS USB API can connect directly without a Windows driver, and the ZT410 has additional device inputs. A queue ACL, paused queue, Connector mutex or exclusive USB handle alone cannot exclude all producers. No stock Windows or Link-OS call was identified that acquires device-wide exclusivity for this profile. A supported qualification must hold enforceable exclusive access across USB, all other attached or enabled interfaces and all indirect producers. It must provide continuity evidence through activation and a tested, reversible restoration procedure. [Microsoft print-service security](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-prsod/fdfe950b-bdb5-47ff-8678-41d3b8ebe119), [Zebra direct USB API](https://techdocs.zebra.com/link-os/latest/pc_net/content/v403435/html/ab837158-704b-90f5-f754-c05091f89421), [ZT400 Series user guide](https://www.zebra.com/content/dam/support-dam/en/documentation/unrestricted/guide/product/zt400-ug-en.pdf#page=191).

## Existing application entry point

Printing Recovery Centre is rendered by `src/components/printing/PrintingRecoveryCentre.tsx` on `/printer-setup?recovery=1`. Its existing **Stop run** uses `POST /api/manufacturer/print-jobs/:jobId/stop`. It reads the selected run through `GET /api/manufacturer/print-jobs?recovery=true&jobId=…` and subscribes to `GET /api/manufacturer/print-jobs/:jobId/events?recovery=true`. There is no same-printer operator acknowledgement or verification action. The maintenance-hold control, diagnostic recovery, retirement and reissue retain their existing purposes.

## Proposed additive operator-window v1 controls

The following Connector controls are additive to the existing v1 frames. They are parsed on the trusted, already-bound recovery WebSocket when it has an exact qualification resolver. Existing proof, release and activation arrays, encodings and signatures are unchanged.

| Direction | Type | Fields and timing |
| --- | --- | --- |
| Backend → Connector | `print_legacy_clearance_operator_prepare` | `requestId` (UUID), exact v1 `scope`, fenced `generation` and `profileSha256`. Send after session capability acceptance and authoritative dispatch closure for the selected run and profile. |
| Connector → Backend | `print_legacy_clearance_operator_prepared` | Same `requestId`. Sent after durable scope/generation protection, Windows submission mutex checks and verification of the enforcing lease. Treat as progress from the current qualified socket. |
| Backend → Connector | `print_legacy_clearance_operator_verify` | Same fields and binding as prepare. Send after authorised acknowledgement of physical maintenance for this window. |
| Connector → Backend | `request_print_legacy_clearance` | Existing challenge request with the exact print job. The backend should require a still-current, acknowledged window before issuing the fresh challenge. |

Keep operator time separate from proof expiry. Only issue the short-lived challenge after the operator has finished. If the Connector disconnects before proof, reopen the same scoped recovery with a new authenticated window, keep the existing barrier, and request fresh authorisation after establishing isolation again. Where a proof was already recorded, release/activation requires the exact proof-bound isolation identity and start time. A lease reacquired after a gap cannot authorise activation. Reconciliation after a proof or release with lost isolation remains an explicit blocker.

The Connector verifies exact journal coverage and reads the registered native queue and device. For the operator-cleared path all paused and resumed buffer counts must be zero and any referenced Windows job must already be terminal or absent from the native queue. The Connector keeps isolation through signed proof, backend release, durable release checkpoint, signed activation and accepted activation checkpoint. It reports successor generation after this chain. A lost or failed step preserves the local execution barrier and original journal. The flow never marks an original label physically unprinted.

## Mac application integration

1. Add a scoped, idempotent request and operator acknowledgement to the selected run in the existing Recovery Centre. Authorise both from the manufacturer, printer registration, applicable role and exact protected run. Store operator acknowledgement separately from clearance evidence. Opening the screen must remain read-only.
2. Bind the window to the same connector session, qualified build, printer profile, scope, generation and request ID. Gate existing challenge issuance on that active acknowledged window. Project dispatch protected, awaiting operator, verifying, signed evidence submitted, release authorised, activation accepted and failure using authoritative records and the existing `execution_safety_changed` subscription. Project `operator_prepared` only from the exact live qualified session.
3. Retain the registered-key proof and existing `LEGACY_COMMIT`/ `LEGACY_ACTIVATE` transaction boundaries. Recheck authoritative obligations and competing work under the existing locks. A remote release by itself cannot restore local acquisition. Reconnect recovery for a recorded proof requires proven continuity of the same isolating lease.
4. Block readiness during recovery and refresh it after activation using fresh connector health for the same registration and selection. Refresh the run, its batch quantities and audit from existing authoritative reads. Preserve UNKNOWN physical outcomes, and keep retirement and reissue under their existing approval paths. No automatic change of QR identity eligibility follows an operator acknowledgement.

The application window consumes a procedure identifier from the verified recovery profile. The first v1 native profile provides the ZT410 instructions. The application checks the run and registration, then waits for signed release and activation using the same workflow for any future approved adapter. Adding another device requires qualification and corresponding wire evidence support plus its own instructions. Ordinary printer discovery, eligibility and ZPL dispatch continue to use their existing contracts.

The backend process hosting the Connector WebSocket owns the live operator window. Other replicas relay scoped requests over the existing internal Redis connection. The Connector owner rechecks the exact session and binding, and PostgreSQL retains the execution fence and acknowledgement after a process exits. A missing route or expired window leaves dispatch fenced.
