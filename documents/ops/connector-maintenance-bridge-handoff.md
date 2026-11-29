# Connector maintenance bridge Windows handoff

Bridge version `2026.11.29.3`. Reserve `2026.11.29.4` or later for the recovery connector. Start from protected main `fd70d95aafa1eee645e873b988bd9ff85ddf7046`. The signed `2026.11.24.1` source installer is from run `45599607765`. Compare the real installed executable SHA-256 and Authenticode identity to the runtime extracted by the existing `qualify_upgrade` workflow. Fresh-install certification run `45601340299` measured runtime SHA-256 `b1441b8b618645d36311e5ec9d02727c9e643f9618a2365e10ca94bcb001e704` with valid Authenticode from L&D Health Ltd. Read the real installed executable to establish that it matches this exact predecessor. The installer digest cannot substitute for the runtime digest. The compatibility allowlist admits this source version into qualification only. It does not certify or publish it.

Run this read-only check as the user who installed the existing connector:

```powershell
$runtime = Join-Path $env:LOCALAPPDATA 'MSCQR\local-print-agent\bin\mscqr-local-print-agent.exe'
Get-FileHash -LiteralPath $runtime -Algorithm SHA256
$signature = Get-AuthenticodeSignature -LiteralPath $runtime
$signature.Status
$signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
```

The Windows-owned changes belong on `handoff/connector-maintenance-bridge-windows`. Keep PR #891 commits, receipt capture and print-execution generation functionality out of this bridge. Coordinate changes to the shared maintenance evidence schemas before changing their wire shape.

## Local behavior

- The authenticated server must fence the exact registered device before the local connector enters hold. Reuse the existing maintenance marker and guarded worker drain. Retain a separate attempt binding and the private handoff token in the existing lifecycle area. Persist before acknowledging the hold. A reboot, interrupted shutdown, ambiguous state or mismatched device keeps work fenced.
- Use the existing signed maintenance checkpoint for process idleness, stopped acquisition, the closed print socket and complete journal. Windows must also prove that no previously accepted work can still reach the printer. Use exact queue and device identity. An empty queue, elapsed time or an operator assertion alone is insufficient. Previously unresolved identities and journals must remain intact. Fail closed if the supported device readback cannot resolve current execution safety.
- For release, obtain the authenticated receipt from the existing pinned HTTPS maintenance handoff. Check the exact attempt, registration, agent, device, printer and runtime digest. Reuse the guarded release-pending transition and normal launcher verification. If restart or receipt validation fails, retain the fence and durable state. Never clear historical dispatch records.
- Use synthetic jobs and the existing Windows fixture and signing pipeline. Cover an active accepted job, attempted diagnostics during hold, restart while fenced, receipt tampering and replay, interruption during release, and recovery with the unchanged binary and registration. Device testing and actual source-to-bridge upgrade require separate execution approval on the one Zebra.

## Backend wire contract

The browser uses the existing authenticated and CSRF-protected `POST /manufacturer/printers/:id/maintenance`. `hold-challenge` takes `operation`, `attemptId` and the SHA-256 of the UTF-8 encoding of the connector's private 64-character lowercase hex token. Send the returned challenge to the loopback connector. The respective `hold-request`, `hold-ready` and `hold-release` actions take a canonical `statement` and Ed25519 `signature`. The fixed challenge and statement schema is exported in `backend/src/services/connectorUpgradeDeviceProof.ts`. The statement includes null `windowsDrain` for the request, and fresh signed idle, closed-socket and journal/device evidence for ready and release.

Windows owns the loopback implementation. It must serve these existing maintenance-origin-protected POST operations:

- `/maintenance/hold-ticket` with `printerId` and `create`. Return data containing the locally durable `attemptId` and `tokenHash` plus current server `dispatchFenced` and `released` status when available. Keep the raw token private. Bind the ticket to the selected native queue and the same local runtime digest. A search for a released or pending ticket must survive restart.
- `/maintenance/hold-proof` with the challenge. Confirm runtime SHA-256 and local registration/agent/device/selected-printer identity. For ready or release, verify the backend is currently fenced for the exact ticket through the pinned HTTPS handoff before entering or retaining the local fence. Produce signed `windowsDrain` only after physical execution is known idle, the worker has drained, its socket has closed and a complete journal hash is available. Keep printing stopped if any check fails. Return data with `statement` and `signature`.
- `/maintenance/hold-finish` with `printerId`. The connector itself queries the existing pinned `POST /api/connector-upgrade/handoff` with `action: "hold-status"`, the raw token and exact signed binding. Only an exact `released=true` and `dispatchFenced=false` permits the existing durable release-pending transition and verified restart. Retry interrupted release using the durable receipt and original ticket. A new hold, invalid or lost receipt, or unknown execution state keeps the original safety barrier. Publish `capabilities.supportsTemporaryMaintenanceHold` in local status only when all three operations and the device drain check are supported.

Do not use browser response flags as local release authority. Do not advertise this capability in the existing readiness heartbeat as evidence of physical outcome.

## Independent release order

1. Run pre-merge Windows fixture and isolated integration tests against the final bridge PR head. The existing signed upgrade qualification requires protected main, so formal qualification follows a separately authorized merge. Pin the existing source installer and executable digest to test upgrade, interrupted hold and same-version release.
2. Authenticate the live catalogue and certify the three-function maintenance SQL transition against that exact predecessor. The backend and database contracts must both be available before enabling the hold on a signed connector.
3. A separately approved rollout must install the bridge on the existing registration through the signed upgrade path. The older connector cannot do a standalone authenticated maintenance release. The bridge runs with its own hold and release only.
4. Use the qualified bridge hold for exclusive access during separately authorized PR #891 testing. Any eventual PR #891 database transition must authenticate the catalogue that is live at that point, including any deployed bridge routines.
