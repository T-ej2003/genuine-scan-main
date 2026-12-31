const fs = require("fs");
const path = require("path");
const JSZip = require("jszip");

const assert = (condition, message) => {
  if (!condition) throw new Error(message);
};

const run = async () => {
  const packagingScriptPath = path.join(
    __dirname,
    "..",
    "local-print-agent",
    "packaging",
    "build-connector-release.mjs"
  );
  const packagingScript = fs.readFileSync(packagingScriptPath, "utf8");
  const installScriptPath = path.join(
    __dirname,
    "..",
    "local-print-agent",
    "install",
    "windows",
    "install-startup-task.ps1"
  );
  const installCmdPath = path.join(
    __dirname,
    "..",
    "local-print-agent",
    "install",
    "windows",
    "Install Connector.cmd"
  );
  const installerBuilderPath = path.join(
    __dirname,
    "..",
    "local-print-agent",
    "packaging",
    "build-windows-installer.mjs"
  );
  const signedReleasePublisherPath = path.join(
    __dirname,
    "..",
    "local-print-agent",
    "packaging",
    "publish-windows-connector-release.mjs"
  );
  const sourceVersionHelperPath = path.join(
    __dirname,
    "..",
    "local-print-agent",
    "packaging",
    "source-version.mjs"
  );
  const smokeScriptPath = path.join(
    __dirname,
    "..",
    "local-print-agent",
    "packaging",
    "connector-release-smoke.mjs"
  );
  const installerVerifierPath = path.join(
    __dirname,
    "..",
    "local-print-agent",
    "packaging",
    "verify-windows-installer.mjs"
  );
  const installerTemplatePath = path.join(
    __dirname,
    "..",
    "local-print-agent",
    "install",
    "windows",
    "MSCQR-Connector.iss.template"
  );
  const readmePath = path.join(
    __dirname,
    "..",
    "local-print-agent",
    "install",
    "windows",
    "README.txt"
  );
  const signedReleaseWorkflowPath = path.join(
    __dirname,
    "..",
    "..",
    ".github",
    "workflows",
    "windows-connector-signed-release.yml"
  );
  const releaseZipPath = path.join(
    __dirname,
    "..",
    "local-print-agent",
    "releases",
    "2026.3.12",
    "windows",
    "MSCQR-Connector-Windows-2026.3.12.zip"
  );

  const installScript = fs.readFileSync(installScriptPath, "utf8");
  const installCmd = fs.readFileSync(installCmdPath, "utf8");
  const installerBuilder = fs.readFileSync(installerBuilderPath, "utf8");
  const signedReleasePublisher = fs.readFileSync(signedReleasePublisherPath, "utf8");
  const installerVerifier = fs.readFileSync(installerVerifierPath, "utf8");
  const sourceVersionHelper = fs.readFileSync(sourceVersionHelperPath, "utf8");
  const smokeScript = fs.readFileSync(smokeScriptPath, "utf8");
  const installerTemplate = fs.readFileSync(installerTemplatePath, "utf8");
  const upgradeTransaction = fs.readFileSync(path.join(__dirname, '..', 'local-print-agent', 'install', 'windows', 'connector-upgrade-transaction.ps1'), 'utf8');
  const liveShutdown = upgradeTransaction.slice(upgradeTransaction.indexOf('function Stop-MscqrVerifiedRuntime'),
    upgradeTransaction.indexOf('function Start-MscqrVerifiedRuntime'));
  const existingUpgradeCertification = fs.readFileSync(path.join(__dirname, '..', 'local-print-agent', 'install', 'windows', 'certify-existing-upgrade.ps1'), 'utf8');
  const readme = fs.readFileSync(readmePath, "utf8");
  const signedReleaseWorkflow = fs.readFileSync(signedReleaseWorkflowPath, "utf8");

  assert(
    packagingScript.includes('readWindowsAssetTemplate("install-startup-task.ps1")'),
    "Release packaging should source the canonical Windows install PowerShell script"
  );
  assert(
    packagingScript.includes('readWindowsAssetTemplate("Install Connector.cmd")'),
    "Release packaging should source the canonical Windows install CMD entry point"
  );
  assert(
    packagingScript.includes("WINDOWS_CONNECTOR_SIGNED_INSTALLER_PATH"),
    "Generic packaging should reject path overrides and require the governed signed Windows workflow"
  );
  assert(
    packagingScript.includes("readConnectorSourceVersion") &&
      packagingScript.includes("minimumBuildVersion = version") &&
      packagingScript.includes("requiredProtocolVersion,"),
    "Release packaging should default to the source connector version and stamp build metadata"
  );
  assert(
    packagingScript.includes("WINDOWS_CONNECTOR_UNSIGNED_INSTALLER_PATH"),
    "Generic packaging should reject the former unsigned installer override"
  );
  assert(
    packagingScript.includes('NON-INSTALLABLE INSPECTION FIXTURE') && !packagingScript.includes('windowsTrustMode: "unsigned-test"'),
    "Unsigned Windows inspection output must not be advertised as a runnable download"
  );
  assert(
    packagingScript.includes("governed signed Windows workflow"),
    "Windows publishing must use the existing governed signing workflow"
  );
  assert(
    packagingScript.includes('INSPECTION-ONLY.zip') &&
      signedReleasePublisher.includes('label: freshInstallOnly ? "Windows installer (fresh installation only)" : "Windows installer"'),
    "Local inspection output and the governed signed Windows installer must remain distinct"
  );
  assert(
    installerBuilder.includes("MSCQR-Connector.iss.template") &&
      installerBuilder.includes("Inno Setup compiler was not found on this machine."),
    "Windows installer builder should scaffold the Inno Setup project and explain the next step when Inno Setup is missing"
  );
  assert(
    installerBuilder.includes('import { spawnSync } from "node:child_process"') &&
      installerBuilder.includes("shouldUseShell") &&
      installerBuilder.includes("Command failed while building the Windows connector installer."),
    "Windows installer builder should use a Windows-safe child process runner with clear command failure diagnostics"
  );
  assert(
    installerBuilder.includes("const expectedOutput = `${outputBase}.exe`;") &&
      installerBuilder.includes("Created files: ${createdFiles}"),
    "Windows installer builder should accept the explicit pkg .exe output and report created files if packaging output is missing"
  );
  assert(
    signedReleasePublisher.includes("LOCAL_AGENT_DIRECT_PROTOCOL_VERSION") &&
      signedReleasePublisher.includes("assertConnectorVersionMatchesSource") &&
      signedReleasePublisher.includes('readLocalAgentProtocolString("LOCAL_AGENT_PERSISTENT_SESSION_MIN_BUILD_VERSION"') &&
      signedReleasePublisher.includes(": sourceVersion"),
    "Signed publisher must preserve the existing-session minimum for fresh-only releases and block source version mismatches"
  );
  assert(
    signedReleaseWorkflow.includes("npm --prefix backend run connector:windows:publish-signed") &&
      signedReleaseWorkflow.includes("git add \"backend/local-print-agent/releases/manifest.json\"") &&
      signedReleaseWorkflow.includes("LOCAL_PRINT_AGENT_SOURCE_VERSION") &&
      signedReleaseWorkflow.includes("npm --prefix backend run connector:smoke"),
    "Signed Windows workflow should publish, smoke-check, and commit the manifest/artifact that production downloads use"
  );
  const freshInstallJob = signedReleaseWorkflow.split("\n  fresh-install:")[1]?.split("\n  upgrade-qualification:")[0] || "";
  assert(
    freshInstallJob.includes("git merge-base --is-ancestor $source $env:GITHUB_SHA") &&
      freshInstallJob.includes("$run.head_sha -cne $source") &&
      freshInstallJob.includes("--signer-workflow 'T-ej2003/genuine-scan-main/.github/workflows/windows-connector-signed-release.yml'") &&
      freshInstallJob.includes("--source-digest $source") &&
      freshInstallJob.includes("--predicate-type 'https://slsa.dev/provenance/v1'") &&
      freshInstallJob.includes("'publish_fresh_install' -and $source -cne $env:GITHUB_SHA") &&
      freshInstallJob.includes("$candidate[0].certification.targetSourceSha -cne $source") &&
      freshInstallJob.includes("$candidate[0].certification.installerSha256 -cne $expected") &&
      freshInstallJob.includes("$candidate[0].certification.runtimeSha256 -cne $expectedRuntime") &&
      freshInstallJob.includes("$null -ne $candidate[0].publishedAt") &&
      freshInstallJob.includes("$runtimeHash -cne $env:MSCQR_EXPECTED_RUNTIME_SHA256") &&
      freshInstallJob.includes("--validate-state") &&
      freshInstallJob.includes("fresh-install-certification.json"),
    "Historical signed-source certification must verify provenance and runtime identity without relaxing exact-main publication"
  );
  assert(
    sourceVersionHelper.includes("LOCAL_PRINT_AGENT_SOURCE_VERSION") &&
      sourceVersionHelper.includes("assertConnectorVersionMatchesSource"),
    "Packaging helpers should read the connector source version and reject stale release versions"
  );
  assert(
    smokeScript.includes("current git commit") &&
      smokeScript.includes("connector source version") &&
      smokeScript.includes("published connector metadata version") &&
      smokeScript.includes("published installer filename") &&
      smokeScript.includes("installer exists/readable"),
    "Connector smoke script should print the release fields needed for deploy validation"
  );
  assert(
    installerVerifier.includes("Get-AuthenticodeSignature"),
    "Windows installer verifier should inspect Authenticode signatures on Windows"
  );
  assert(
    installerTemplate.includes("PrivilegesRequired=lowest") &&
      installerTemplate.includes("Install Connector.cmd") &&
      installerTemplate.includes("Uninstall Connector.cmd"),
    "Windows installer template should run the packaged install and uninstall entry points without elevation"
  );
  assert(
    !/\{userprofile\}/i.test(installerTemplate) &&
      installerTemplate.includes("{%USERPROFILE}\\.mscqr\\local-print-agent-state.json") &&
      installerTemplate.includes("{%USERPROFILE}\\.authenticqr\\local-print-agent-state.json") &&
      installerTemplate.includes("if ExpandConstant('{%USERPROFILE}') = '' then begin"),
    "Windows installer must expand the supported per-user profile environment constant before signing"
  );
  const supportedInnoConstants = new Set([
    "app", "cmd", "tmp", "srcexe", "sys", "sysnative", "localappdata", "userstartup", "%USERPROFILE",
    "param:MSCQRRECOVER|",
  ]);
  assert(installerTemplate.includes("RunUpgrade('Acquire')") &&
    installerTemplate.includes("connector-upgrade\\authorization.json") &&
    !installerTemplate.includes('param:MSCQRAUTH|'),
    'existing installations must acquire a private installer authorization automatically');
  for (const [, pathExpression] of installerTemplate.matchAll(/ExpandConstant\('([^']+)'\)/g)) {
    for (const [, constant] of pathExpression.matchAll(/\{([^{}]+)\}/g)) {
      assert(supportedInnoConstants.has(constant), "Unsupported Inno runtime constant: " + constant);
    }
  }
  assert(
    !installerTemplate.includes("[UninstallRun]") &&
      installerTemplate.includes("InitializeUninstall") &&
      installerTemplate.includes("CurUninstallStepChanged") &&
      installerTemplate.includes("RunUninstallHelper('Preflight', Code)") &&
      installerTemplate.includes("'Complete', Code)"),
    "Windows removal must finish safety preflight before Inno deletes owned files and verify preservation afterwards"
  );
  const uninstallInitialization = installerTemplate.split("function InitializeUninstall(): Boolean;")[1]
    ?.split("function PowerShellLiteral")[0] || "";
  const uninstallStart = installerTemplate.split("if CurUninstallStep = usUninstall then begin")[1]
    ?.split("if CurUninstallStep <> usPostUninstall then exit;")[0] || "";
  assert(/Result := True;/.test(uninstallInitialization),
    "Uninstall initialization must permit the standard Inno confirmation");
  assert(!/CopyFile|Exec\(|-Operation Preflight|UninstallPrepared := True/.test(uninstallInitialization),
    "Declining the Inno uninstall confirmation must leave the installed connector usable");
  assert(uninstallStart.indexOf("RunUninstallHelper('Preflight', Code)") >= 0 &&
    uninstallStart.indexOf('UninstallPrepared := True') > uninstallStart.indexOf("RunUninstallHelper('Preflight', Code)") &&
    uninstallStart.includes('RaiseException('),
  "Uninstall preflight must start only after the user confirms removal and fail before Inno deletes files");
  assert(installationTrustPins(), "Uninstall must pin the helper and every sourced dependency from the compiled payload.");
  assert(installerTemplate.split('function RunUninstallHelper')[1]?.split('procedure CurUninstallStepChanged')[0]
    .includes("ExpandConstant('{sysnative}\\WindowsPowerShell\\v1.0\\powershell.exe')"),
    "Uninstall must inspect the connector process through native Windows PowerShell");
  assert(installerTemplate.includes("Exec(ExpandConstant('{sysnative}\\cmd.exe'), Parameters"),
    "Retained-state reinstall must use native Windows PowerShell for its verified restart");
  const retainedInitializer = installScript.split("function Initialize-AgentIdentity {")[1]?.split("function Register-StartupLauncher")[0];
  const retainedEntrypoint = installScript.split("$script:InstallStage = 'identity'")[1]?.split("$script:InstallStage = 'startup'")[0];
  assert(retainedInitializer && !retainedInitializer.includes("connector-upgrade-transaction.ps1") &&
    retainedEntrypoint?.includes("$signature.SignerCertificate.Thumbprint -cne $runtimeSignature.SignerCertificate.Thumbprint") &&
    retainedEntrypoint.indexOf(". (Join-Path $ScriptRoot 'connector-upgrade-transaction.ps1')") < retainedEntrypoint.indexOf("Initialize-AgentIdentity") &&
    retainedEntrypoint.indexOf(". (Join-Path $ScriptRoot 'connector-upgrade-transaction.ps1')") >= 0,
    "Install must load verified retained-state helpers in the scope shared by identity and fence checks");
  function installationTrustPins() {
    const expected = ["Helper", "Transaction", "Staging", "Backup", "State"];
    return expected.every((part) => installerTemplate.includes(`#define Removal${part}Hash GetSHA256OfFile(`) &&
      installerTemplate.includes(`{#Removal${part}Hash}`)) &&
      installerTemplate.includes("Hash -ine $pins[$file]") &&
      installerTemplate.includes("[IO.FileAttributes]::ReparsePoint") &&
      installerTemplate.includes("$signature.Status -ne ''Valid''") &&
      installerTemplate.includes("#ifndef MSCQR_SIGNED_RELEASE");
  }
  assert(installScript.includes("setupVerification"), "Canonical Windows installer should inspect setupVerification from the local agent status payload");
  assert(
    installScript.includes('state -eq "READY"'),
    "Windows installer should implement a READY install path"
  );
  assert(
    installScript.includes('state -eq "NO_PRINTERS"'),
    "Windows installer should implement a NO_PRINTERS partial-success path"
  );
  assert(
    installScript.includes('PRINTER_UNAVAILABLE'),
    "Windows installer should implement a PRINTER_UNAVAILABLE partial-success path"
  );
  assert(
    installScript.includes("requires verified migration; it has been preserved") &&
      !installScript.includes("Unregister-ScheduledTask") && !installScript.includes("sc.exe delete"),
    "Windows installer must preserve unverified legacy registrations"
  );
  assert(
    installScript.includes("Stop-RunningAgent") &&
      installScript.includes("Remove-LegacyRuntimeFiles") &&
      installScript.includes("Remove-LegacyStartupEntries") &&
      installScript.includes("Cleanup-LegacyServices") &&
      installScript.includes("Remove-LegacyRunRegistryEntries"),
    "Windows installer must check legacy paths before initialization"
  );
  assert(
    installScript.includes('Join-Path $env:LOCALAPPDATA "MSCQR\\local-print-agent"') &&
      installScript.includes('Join-Path $env:LOCALAPPDATA "Programs\\MSCQR Connector"') &&
      installScript.includes('Join-Path $env:PROGRAMDATA "Genuine Scan"'),
    "Windows installer must identify canonical and legacy roots"
  );
  assert(
    installScript.includes("agentId") === false &&
      installScript.includes("privateKeyPem") === false &&
      installScript.includes("publicKeyPem") === false,
    "Windows installer script should not read or log connector private identity material"
  );
  assert(
    !installScript.includes("Remove-Item -Path $root") &&
      !installScript.includes("Stop-Process") &&
      installScript.includes("Preserving install path and all unknown, pending and recovery data"),
    "Windows installer must preserve uncertain state and never force-stop a connector"
  );
  assert(!installerTemplate.includes('postinstall skipifsilent') && installerTemplate.includes('ResultCode <> 0') &&
    installerTemplate.includes('PrepareToInstall') && installerTemplate.includes('WizardSilent') &&
    installerTemplate.includes('if ResultCode = 10 then begin') && installerTemplate.includes('end else if ResultCode <> 0 then') &&
    installerTemplate.includes('Result := Result and (Code = 0)') && installerTemplate.indexOf("RunUpgrade('Activate')") < installerTemplate.indexOf('if ResultCode = 10 then begin'),
    'Mandatory initialization must run in both modes and propagate failure, with pre-copy upgrade refusal');
  assert(
    installScript.includes("supportsPersistentPrintSession") &&
      installScript.includes("websocket.supported") &&
      installScript.includes("websocketCapability"),
    "Windows installer should verify persistent WebSocket capability in local status and install result"
  );
  assert(
    installerTemplate.includes("DefaultDirName={localappdata}\\MSCQR\\local-print-agent"),
    "Windows installer should install into the canonical connector path rather than a side-by-side Programs path"
  );
  assert(
    installScript.includes("agentVersion") &&
      installScript.includes("buildVersion") &&
      installScript.includes("ExpectedVersion") &&
      installScript.includes("local-agent-direct-v2"),
    "Windows installer should verify the status endpoint is running the expected connector version and protocol"
  );
	  assert(
	    installScript.includes("Assert-PostInstallProcessState") &&
	      installScript.includes("exactly one MSCQR connector process") &&
	      installScript.includes("canonical path"),
	    "Windows installer should verify exactly one active connector process at the canonical binary path"
	  );
	  assert(
	    installScript.includes("return ,@($agentProcesses | Sort-Object ProcessId -Unique)") &&
	      installScript.includes("$activeAgents = @(Get-AgentProcessCandidates)") &&
	      installScript.includes("Post-install verification found exactly one MSCQR connector process"),
	    "Windows installer post-install process detection should treat one process as a one-item array"
	  );
  assert(
    installScript.includes('Start-Process $TargetUrl'),
    "Windows installer should attempt to open Printer Setup after success or partial success"
  );
  assert(
    installCmd.includes('set "MSCQR_PACKAGED_INSTALL=1"'),
    "Packaged Windows CMD should force packaged-install mode"
  );
  assert(
    installCmd.includes('set "MSCQR_WEB_APP_BASE_URL=__MSCQR_WEB_APP_BASE_URL__"'),
    "Packaged Windows CMD should inject the web app base URL"
  );
  const scriptSignatureGate = installCmd.indexOf('Get-AuthenticodeSignature -LiteralPath $env:INSTALL_SCRIPT');
  const scriptLaunch = installCmd.indexOf('-ExecutionPolicy RemoteSigned -File "%INSTALL_SCRIPT%"');
  assert(
    scriptSignatureGate >= 0 && scriptLaunch > scriptSignatureGate &&
      installCmd.indexOf('set "PSModulePath="') > installCmd.indexOf('setlocal EnableExtensions') &&
      installCmd.indexOf('set "PSModulePath="') < scriptSignatureGate &&
      installCmd.includes("$signature.Status -ne 'Valid'") &&
      installCmd.includes("$signature.TimeStamperCertificate") &&
      installCmd.includes("$runtime.Status -ne 'Valid'") &&
      installCmd.includes("$signature.SignerCertificate.Thumbprint -cne $runtime.SignerCertificate.Thumbprint") &&
      installCmd.includes("-cne 'L&D Health Ltd'") &&
      installCmd.includes('if errorlevel 1 (') &&
      !installCmd.includes('-ExecutionPolicy AllSigned -File "%INSTALL_SCRIPT%"'),
    "Fresh setup must verify the signed publisher before unattended script execution without a TrustedPublisher prompt"
  );
  assert(
    installerTemplate.includes('function GetCustomSetupExitCode: Integer;') &&
      installerTemplate.includes('if InitializationFailed then Result := 20') &&
      (installerTemplate.match(/InitializationFailed := True;/g) || []).length >= 4 &&
      installerTemplate.includes('if InitializationFailed then exit;') &&
      installerTemplate.indexOf('RaiseException(') > installerTemplate.indexOf('procedure CurUninstallStepChanged'),
    "A failed initialization must produce a nonzero Inno exit even when message boxes are suppressed"
  );
  assert(
    installerTemplate.includes('procedure CurPageChanged(CurPageID: Integer);') &&
      installerTemplate.includes('if (CurPageID = wpFinished) and InitializationFailed then begin') &&
      installerTemplate.includes("WizardForm.FinishedHeadingLabel.Caption := 'MSCQR Connector setup failed'") &&
      installerTemplate.includes("WizardForm.FinishedLabel.Caption := 'The connector upgrade did not complete.") &&
      installerTemplate.includes("WizardForm.FinishedLabel.Caption := 'The connector installation did not initialize successfully.") &&
      installerTemplate.includes('if UpgradePrepared and not SetupCommitted then') &&
      installerTemplate.includes("RunUpgrade('Recover')") &&
      !installerTemplate.includes('WizardForm.Close') &&
      !installerTemplate.includes('Abort;'),
    "Interactive failures must show a failed Finished page while upgrade recovery still runs at setup exit"
  );
  assert(
    installerTemplate.includes("FileExists(ExpandConstant('{localappdata}\\MSCQR\\connector-upgrade\\transaction.json'))") &&
      installerTemplate.indexOf("if not RunUpgrade('Recover') then begin") < installerTemplate.indexOf("if not RunUpgrade('Acquire') then") &&
      installerTemplate.includes('if RecoveryCompleted then begin'),
    "Double-clicking the installer must resume a fenced prior upgrade before creating another attempt"
  );
  assert(
    installerTemplate.includes('function VerifyUpgradePayloadSignatures: Boolean;') &&
      installerTemplate.includes('Result := VerifyUpgradePayloadSignatures;') &&
      installerTemplate.includes("$runtime.Status -ne ''Valid''") &&
      installerTemplate.includes('$signature.SignerCertificate.Thumbprint -cne $runtime.SignerCertificate.Thumbprint') &&
      installerTemplate.includes('connector-upgrade-staging.ps1') &&
      installerTemplate.includes('connector-upgrade-backup.ps1') &&
      installerTemplate.includes('connector-upgrade-state.ps1') &&
      installerTemplate.includes("$env:PSModulePath = [IO.Path]::Combine($PSHOME, ''Modules'')") &&
      installerTemplate.includes("Command := NativePowerShellModulePath + '& '") &&
      installerTemplate.includes('-ExecutionPolicy RemoteSigned -Command') &&
      !installerTemplate.includes('-ExecutionPolicy AllSigned -File'),
    "Upgrade execution must verify the signed transaction and sourced helper scripts before noninteractive launch"
  );
  assert(upgradeTransaction.includes('$sourceVersion=Get-MscqrCertifiedSource $authority $Version $installerSha256 $runtime $Live') &&
    upgradeTransaction.includes('certifiedUpgradeSources') &&
    !upgradeTransaction.includes("'2026.11.6.2'") &&
    upgradeTransaction.includes("Start-MscqrOfflineBridge $candidate $stateFile $sourceVersion") &&
    upgradeTransaction.includes("upgradeMode=$(if($offline){'OFFLINE_EXISTING_INSTALL'}") &&
    upgradeTransaction.includes("Assert-MscqrStoppedInstallation") &&
    upgradeTransaction.includes("if($Journal.binding.upgradeMode -ne 'OFFLINE_EXISTING_INSTALL')") &&
    upgradeTransaction.includes("Assert-MscqrDispatchJournalLive $journal.dispatchJournal"),
  "Stopped legacy upgrades must preserve the fence and journal without starting the legacy connector");
  const localRelease = upgradeTransaction.slice(upgradeTransaction.indexOf("[IO.File]::Move($marker,$pending)"),
    upgradeTransaction.indexOf("Remove-Item -LiteralPath $pending -Force -ErrorAction Stop", upgradeTransaction.indexOf("[IO.File]::Move($marker,$pending)")));
  assert(upgradeTransaction.includes("/status?upgrade=1") && localRelease.includes("Wait-MscqrRuntime $journal") &&
    !localRelease.includes("Wait-MscqrTrustedSession $journal"),
  "After verified backend release, software commit checks the runtime without waiting for a ready printer");
  assert(installerTemplate.includes('AppId={{D9B7502F-CB24-4A65-B84F-A5D9390C0D8A}') &&
    installerTemplate.includes('UsePreviousAppDir=yes') &&
    installerTemplate.includes("PowerShellLiteral(ExpandConstant('{app}')) +") &&
    installerTemplate.includes("' -AuthorizationFile ' + PowerShellLiteral") &&
    upgradeTransaction.includes('Previous connector installation directory requires separate compatibility verification.') &&
    upgradeTransaction.includes('Uninstall\\{D9B7502F-CB24-4A65-B84F-A5D9390C0D8A}_is1') &&
    upgradeTransaction.includes("Get-MscqrRuntimeVersion $runtime") &&
    upgradeTransaction.includes('Connector checkpoint listener ownership is unverified.') &&
    upgradeTransaction.includes('Connector did not reach a drained maintenance checkpoint.') &&
    upgradeTransaction.includes("$uri.AbsolutePath -cne '/api/connector-upgrade/handoff'") &&
    upgradeTransaction.includes("Handoff cannot carry browser credentials.") &&
    !upgradeTransaction.includes('X-Database-Session-Capability') &&
    liveShutdown.indexOf("Invoke-WebRequest -Uri 'http://127.0.0.1:17866/maintenance/shutdown' -UseBasicParsing -Method Options") > 0 &&
    liveShutdown.indexOf("Invoke-WebRequest -Uri 'http://127.0.0.1:17866/maintenance/shutdown' -UseBasicParsing -Method Options") < liveShutdown.indexOf("Invoke-RestMethod -Uri 'http://127.0.0.1:17866/maintenance/fence'") &&
    liveShutdown.indexOf("Invoke-RestMethod -Uri 'http://127.0.0.1:17866/maintenance/fence'") > 0 &&
    liveShutdown.indexOf("Invoke-RestMethod -Uri 'http://127.0.0.1:17866/maintenance/fence'") < liveShutdown.indexOf("Invoke-RestMethod -Uri 'http://127.0.0.1:17866/maintenance/checkpoint'") &&
    liveShutdown.indexOf("Invoke-RestMethod -Uri 'http://127.0.0.1:17866/maintenance/checkpoint'") > 0 &&
    liveShutdown.indexOf("Invoke-RestMethod -Uri 'http://127.0.0.1:17866/maintenance/checkpoint'") < liveShutdown.indexOf("Invoke-RestMethod -Uri 'http://127.0.0.1:17866/maintenance/shutdown'") &&
    !liveShutdown.includes('$process.Kill()'),
    "Upgrade must drain fenced work and request a connector-owned shutdown before replacement"
  );
  assert(existingUpgradeCertification.includes("[Parameter(Mandatory=$true)][ValidateSet('Before','After')][string]$Stage") &&
    existingUpgradeCertification.includes(' -TargetVersion $expectedTargetVersion') &&
    existingUpgradeCertification.includes("$version -cne $TargetVersion -or $runtimeHash -cne $TargetRuntimeSha256") &&
    existingUpgradeCertification.includes("$before.runtimeSha256 -ceq $record.runtimeSha256") &&
    existingUpgradeCertification.includes("$before.journal | ConvertTo-Json"),
    "Existing-install certification must prove the signed target replaced the old runtime without changing journal records"
  );
  assert(
    readme.includes("Needs attention: connector installed and running"),
    "Windows README should describe the partial-success outcome"
  );
  assert(
    readme.includes("Windows Smart App Control blocks"),
    "Windows README should explain the Smart App Control block path"
  );
  assert(
    readme.includes("Unsigned inspection ZIPs are not installable"),
    "Windows README must distinguish non-installable inspection output from signed setup"
  );

  const releaseZip = await JSZip.loadAsync(fs.readFileSync(releaseZipPath));
  const zippedInstallScript = await releaseZip.file("install-startup-task.ps1").async("string");
  const zippedInstallCmd = await releaseZip.file("Install Connector.cmd").async("string");
  const zippedReadme = await releaseZip.file("README.txt").async("string");

  assert(releaseZip.file("bin/mscqr-local-print-agent.exe"), "Windows ZIP should include the self-contained agent binary");
  assert(zippedInstallScript.includes("setupVerification"), "Windows ZIP should ship the canonical install verification logic");
  assert(zippedInstallCmd.includes('set "MSCQR_PACKAGED_INSTALL=1"'), "Windows ZIP should ship the packaged installer entry point");
  assert(zippedReadme.includes("Printer Setup URL:"), "Windows ZIP README should include the printer setup handoff");

  assert(fs.readFileSync(installerTemplatePath, 'utf8').includes('VersionInfoVersion=__MSCQR_CONNECTOR_VERSION__'),
    'Installer PE version must bind to the same authoritative connector version');

  const stagedIndex = process.argv.indexOf('--staged-root');
  if (stagedIndex !== -1) {
    assert(process.platform === 'win32', 'Compiled Windows payload verification requires Windows');
    const stage = path.resolve(process.argv[stagedIndex + 1]);
    const build = path.dirname(stage);
    const version = fs.readFileSync(path.join(__dirname, '../src/local-print-agent/version.ts'), 'utf8')
      .match(/LOCAL_PRINT_AGENT_SOURCE_VERSION\s*=\s*"([^"]+)"/)[1];
    const metadata = JSON.parse(fs.readFileSync(path.join(stage, 'installer-build.json'), 'utf8'));
    assert(metadata.version === version && metadata.mode === 'development' && metadata.productionEligible === false,
      'PR payload must be the current non-installable development build');
    assert(metadata.maintenanceOrigin === 'MSCQR_DEVELOPMENT_UPGRADES_DISABLED', 'Development maintenance must remain disabled');
    for (const name of ['install-startup-task.ps1', 'uninstall-startup-task.ps1', 'Install Connector.cmd',
      'Uninstall Connector.cmd', 'README.txt', 'connector-upgrade-staging.ps1', 'connector-upgrade-backup.ps1',
      'connector-upgrade-state.ps1', 'connector-upgrade-transaction.ps1']) {
      const expected = fs.readFileSync(path.join(path.dirname(installerTemplatePath), name), 'utf8')
        .replace(/__MSCQR_WEB_APP_BASE_URL__/g, 'http://127.0.0.1:5173')
        .replace(/__MSCQR_WINDOWS_WRAPPER_UI_ORIGIN__/g, 'http://127.0.0.1:5173')
        .replace(/__MSCQR_MAINTENANCE_API_ORIGIN__/g, metadata.maintenanceOrigin)
        .replace(/__MSCQR_CONNECTOR_VERSION__/g, version);
      assert(fs.readFileSync(path.join(stage, name), 'utf8') === expected, `Staged ${name} differs from corrected source`);
    }
    const expectedIss = '#define MSCQR_DEVELOPMENT_FIXTURE\n' + fs.readFileSync(installerTemplatePath, 'utf8')
      .replace(/__MSCQR_CONNECTOR_VERSION__/g, version)
      .replace(/__WINDOWS_STAGE_DIR__/g, stage.replace(/\\/g, '\\\\'))
      .replace(/__WINDOWS_OUTPUT_DIR__/g, path.join(build, 'output').replace(/\\/g, '\\\\'))
      .replace(/__MSCQR_BUILD_SUFFIX__/g, '-DEVELOPMENT');
    assert(fs.readFileSync(path.join(build, `MSCQR-Connector-${version}.iss`), 'utf8') === expectedIss,
      'Compiled Inno project differs from current source');
    const temporary = fs.mkdtempSync(path.join(require('os').tmpdir(), 'mscqr-staged-runtime-'));
    try {
      const env = { ...process.env, PRINT_AGENT_STATE_FILE: path.join(temporary, 'agent-state.json'),
        PRINT_AGENT_LOCK_DIR: path.join(temporary, 'locks') };
      delete env.PRINT_AGENT_VERSION;
      delete env.PRINT_AGENT_BUILD_VERSION;
      const runtime = path.join(stage, 'bin/mscqr-local-print-agent.exe');
      const invoke = argument => require('child_process').execFileSync(runtime, [argument], { env, timeout: 15000, encoding: 'utf8' }).trim();
      assert(invoke('--version') === version, 'Compiled runtime version does not match authoritative source');
      const initialized = JSON.parse(invoke('--initialize-state'));
      const validated = JSON.parse(invoke('--validate-state'));
      assert(initialized.agentId && initialized.deviceFingerprint && initialized.publicKeySha256,
        'Compiled runtime did not initialize an identity');
      for (const field of ['agentId', 'deviceFingerprint', 'publicKeySha256']) {
        assert(validated[field] === initialized[field], `Compiled runtime changed ${field} during validation`);
      }
    } finally { fs.rmSync(temporary, { recursive: true, force: true }); }
    console.log('PASS compiled source runtime, rendered payload and Inno build graph (not signed qualification)');
  }

  console.log("windows connector installer script tests passed");
};

run().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
