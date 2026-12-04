@echo off
setlocal EnableExtensions
rem Let Windows PowerShell rebuild its native module path after Inno/cmd launches it.
set "PSModulePath="
if /I "%~1"=="/MSCQRSILENT" set "MSCQR_SETUP_SILENT=1"
if /I "%~1"=="/MSCQRREINSTALL" set "MSCQR_RETAINED_REINSTALL=1"
if /I "%~2"=="/MSCQRREINSTALL" set "MSCQR_RETAINED_REINSTALL=1"
cd /d "%~dp0"

set "INSTALL_SCRIPT=%~dp0install-startup-task.ps1"
set "CONNECTOR_EXE=%~dp0bin\mscqr-local-print-agent.exe"
set "DIALOG_TITLE=MSCQR Connector Setup"

if not exist "%INSTALL_SCRIPT%" (
  echo.
  echo MSCQR Connector setup cannot start from inside the ZIP preview.
  echo Extract the entire ZIP to a normal folder first, then run Install Connector.cmd again.
  echo.
  echo Missing file:
  echo   %INSTALL_SCRIPT%
  set "DIALOG_MESSAGE=MSCQR Connector setup could not start. Extract the ZIP to a normal folder first, then run Install Connector.cmd again."
  set "DIALOG_ICON=Error"
  call :show_dialog
  if not "%MSCQR_SETUP_SILENT%"=="1" pause
  exit /b 1
)

if not exist "%CONNECTOR_EXE%" (
  echo.
  echo MSCQR Connector package is incomplete or was not fully extracted.
  echo Extract the entire ZIP to a normal folder first, then run Install Connector.cmd again.
  set "DIALOG_MESSAGE=MSCQR Connector setup could not start because the package is incomplete. Extract the ZIP to a normal folder first, then run Install Connector.cmd again."
  set "DIALOG_ICON=Error"
  call :show_dialog
  if not "%MSCQR_SETUP_SILENT%"=="1" pause
  exit /b 1
)

set "MSCQR_PACKAGED_INSTALL=1"
set "MSCQR_WEB_APP_BASE_URL=__MSCQR_WEB_APP_BASE_URL__"
set "MSCQR_CONNECTOR_VERSION=__MSCQR_CONNECTOR_VERSION__"

"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$signature = Get-AuthenticodeSignature -LiteralPath $env:INSTALL_SCRIPT; $runtime = Get-AuthenticodeSignature -LiteralPath $env:CONNECTOR_EXE; if ($signature.Status -ne 'Valid' -or -not $signature.TimeStamperCertificate -or $runtime.Status -ne 'Valid' -or -not $runtime.TimeStamperCertificate -or $signature.SignerCertificate.Thumbprint -cne $runtime.SignerCertificate.Thumbprint -or $signature.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -cne 'L&D Health Ltd') { exit 1 }"
if errorlevel 1 (
  echo MSCQR Connector setup script signature verification failed.
  exit /b 1
)

"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "%INSTALL_SCRIPT%"
set "EXITCODE=%ERRORLEVEL%"

if "%EXITCODE%"=="10" (
  echo.
  echo MSCQR Connector installed, but printer readiness still needs attention.
  exit /b 10
)

if "%EXITCODE%"=="11" (
  echo MSCQR Connector installed. Printing remains paused while the previous print state is unresolved.
  exit /b 11
)

if not "%EXITCODE%"=="0" (
  echo.
  echo MSCQR Connector setup did not complete.
  exit /b %EXITCODE%
)

echo.
echo MSCQR Connector setup is complete.
exit /b 0

:show_dialog
if "%MSCQR_SETUP_SILENT%"=="1" exit /b 0
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.MessageBox]::Show($env:DIALOG_MESSAGE, $env:DIALOG_TITLE, [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::%DIALOG_ICON%) | Out-Null" >nul 2>&1
exit /b 0
