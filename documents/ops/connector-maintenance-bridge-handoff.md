## Current release certification: artifact-level version pairs

Release eligibility no longer depends on production Manufacturer, printer or registration IDs.
The historical device-permit instructions below are superseded; retain them as historical evidence only.

- Reuse the existing signed installers and exact provenance bindings. Run `qualify_upgrade` on protected main
  for each source-version/runtime to target-installer/runtime pair using the existing Windows signing workflow.
- The disposable Windows job installs both signed artifacts and executes the unmodified target installer
  against the installed source. It interrupts the owned installer after its durable `ACTIVATED` checkpoint,
  invokes the supported `/MSCQRRECOVER=1` entry point, checks the restored source and retained evidence,
  then requires a successful installer upgrade, real runtime reconnect and committed transaction.
- Only the backend/Manufacturer authority is simulated using an isolated HTTPS/WebSocket fixture. The
  signed installer, helper subprocesses, runtime processes, registry, filesystem replacement and recovery are
  real. A temporary runner-only CA and hosts entries route production-origin bytes exclusively to loopback;
  external runtime traffic is blocked. They are restored in `finally`. No production account or registration is
  used. Existing device-proof and maintenance regressions independently test customer authorization.
- The filesystem-only fixture remains diagnostic; packaging requires additional actual-installer receipts
  (`actualInstaller=true`, `processesSimulated=false`, native exit code and committed/restored state).
  Simulated orchestration cannot certify the installer or replace those receipts. This is not physical printing.
- The job emits `nativeAcceptance` plus redacted upgrade/recovery receipts. No customer IDs, credentials,
  Manufacturer permit or manually supplied real-machine review is a packaging input. Earlier hosted reports
  without these native receipts cannot certify publication; preserve them as earlier evidence.
- `package_certified_upgrade` authenticates the signing and qualification archives, receipt hashes, workflow
  sources and exact pair before emitting the existing distribution artifact. Existing protected publication then
  exposes the signed certified-upgrade installer through the ordinary Connector Download UI.
- Every actual installation still independently authenticates its Manufacturer, proves device ownership, fences
  dispatch, reconciles the complete journal, protects uncertain work and requires verified recovery/release.
  Unsupported source hashes, unowned devices and unresolved invariants fail closed. Unpublished production
  installations are denied; there is no device certification override.
- Signed `2026.12.10.1` bytes may be reused if they pass this qualification. No runtime byte changes are made
  by this release-policy correction. Windows execution and protected publication remain separate approvals.

# Connector maintenance bridge Windows handoff

Bridge version `2026.11.29.3`. Reserve `2026.11.29.4` or later for the recovery connector. The exact protected-main bridge source is `4f03dca98702d5ba6a61e9651c849ebce20120bd`. The signed `2026.11.24.1` source installer is from run `45599607765`. Compare the real installed executable SHA-256 and Authenticode identity to the runtime extracted by the existing `qualify_upgrade` workflow. Fresh-install certification run `45601340299` measured runtime SHA-256 `b1441b8b618645d36311e5ec9d02727c9e643f9618a2365e10ca94bcb001e704` with valid Authenticode from L&D Health Ltd. Read the real installed executable to establish that it matches this exact predecessor. The installer digest cannot substitute for the runtime digest. The compatibility allowlist admits this source version into qualification only. It does not certify or publish it.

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

- The authenticated server must fence the exact registered device before the local connector enters hold. Reuse the existing maintenance marker and guarded worker drain. Retain a separate attempt binding and the private handoff token in the existing lifecycle area. Persist before acknowledging the hold. A reboot, interrupted shutdown, ambiguous state or mismatched device keeps work fenced. A request interrupted before the backend response can retry using the same ticket. The recovery session reports the queue unavailable while it renews device authentication.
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

## Signed upgrade and rollback qualification

1. Finish CI and exact-head review on PR #892. Windows confirmed the installed `2026.11.24.1` executable matched the signed reference above, with valid timestamped Authenticode. Preserve that production installation. Run all remaining upgrade and rollback tests against an isolated backend and connector registration.
2. From protected `main`, dispatch **Windows Connector Signed Release** with `execution_mode=build_verify_only`, `qualification_only=true`, `qualification_build_source_sha=4f03dca98702d5ba6a61e9651c849ebce20120bd`, and `connector_release_version=2026.11.29.3`. Pass only the approved isolated HTTPS API and browser origins. Record the run ID, signed installer SHA-256, and staged runtime SHA-256. The attested checkout must match the bridge's Git commit and tree.
3. Dispatch `qualify_upgrade` on protected `main` with `qualification_only=true`. Supply the exact target source through `signed_candidate_source_sha` and the signed installer/run/runtime evidence. For the bridge, use `upgrade_source_version=2026.11.24.1`, `upgrade_source_run_id=45599607765` and `upgrade_source_installer_sha256=fb0c3d1965e8460803f26a9735571f35aeca4a66d730c730ab8dd1bb7a6bb3f5`. For recovery, use `qualification_build_source_sha=9af68e54875da8ed10f2e7ce074d22f4b6b1a829` and the exact signed bridge qualification artifact as the source. The hosted workflow authenticates both installers and measures the installed source runtime. The actual upgrade and rollback are verified on the isolated Windows installation.
4. Prepare the isolated backend with the three qualified SQL definitions and the existing exact-device certification permit. On an isolated installation of the signed predecessor, register one test device and snapshot the registration, keys, configuration, journal, startup task and executable hashes. Run the signed installer transaction through the existing authorization and post-install release. Verify the same registration and unchanged historical attempt records.
5. Qualify the bridge on the Zebra under separately approved isolated hardware access. Configure `PRINT_AGENT_WINDOWS_MAINTENANCE_DEVICE` for the verified queue, serial, firmware, driver, absolute PowerShell executable and SDK/runtime directories. Close other print producers. Test an accepted submission in flight, incomplete drain, process interruption, restart while fenced and release with the same installed bridge. Capture exact queue and hardware identity and ordered Zebra status readback. A software fixture or an empty spooler does not qualify physical drain.
6. Exercise the existing installer transaction rollback on the isolated source installation. Interrupt a candidate upgrade before verified completion and verify the exact predecessor executable, launcher, startup task, registration, keys, configuration and journals are restored. Check that an active hold blocks rollback and that an interrupted release retains its fence. Restore normal operation through the existing authenticated path. Keep all unresolved attempts in their original state. Capture signature and file hash readback before and after each rollback.
7. Keep production release gated on a separately authenticated live catalogue, a bound SQL package and verified authorization for certified upgrade publication, deployment and installation. The existing publication job remains gated. If the bridge goes live first, bind the eventual PR #891 transition to that live predecessor including the bridge routines.

## Isolated loopback proposal

Use `https://127.0.0.1:18443` for both browser and backend. On the existing Windows qualification host, bind the TLS listener to `127.0.0.1` and serve the frontend there. Proxy `/api` and WebSocket upgrades to the existing disposable backend. Keep the test database, Redis, connector registration, and signing evidence separate from production. Leave outbound connectivity to production blocked on the isolated host.

Issue a short-lived test certificate with an IP SAN of `127.0.0.1`. Trust only its test CA in the disposable Windows user's certificate store. Supply that CA's public PEM through `NODE_EXTRA_CA_CERTS` in both the isolated connector's existing launcher environment file and the process that starts the signed installer. The installer starts the offline candidate directly, so it needs to inherit the CA separately from the normal launcher. The test frontend, backend CORS and connector UI settings must use the exact origin. Leave the existing port 17866 connector listener local. Use the same approved origin to configure the isolated predecessor before invoking the offline installer. Confirm ordinary TLS verification in the browser, PowerShell, and the signed connector before using the permit. Certificate mismatch, an untrusted chain, or a failed signed-runtime probe blocks qualification.

After approval, the existing `production-signing` environment can hold the two exact values in `MSCQR_APPROVED_QUALIFICATION_MAINTENANCE_API_ORIGIN` and `MSCQR_APPROVED_QUALIFICATION_UI_ORIGIN`. Leave `MSCQR_APPROVED_MAINTENANCE_API_ORIGIN` and the protected review requirement intact. Qualification artifacts are uploaded under a distinct name and cannot enter the existing publication workflow.
