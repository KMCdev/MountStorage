# Registers/migrates the MountStorage mount logon scheduled tasks for the current user.
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File setup-task.ps1
#
# Task registration now lives in MountStorage.exe --sync: it creates/migrates the
# task so Task Scheduler runs "MountStorage.exe --mount-helper <rclone> mount ..."
# instead of launching rclone.exe directly (which opens a visible console window).
$ErrorActionPreference = 'Stop'
$exe = Join-Path $PSScriptRoot 'MountStorage.exe'
if (-not (Test-Path $exe)) {
    throw "MountStorage.exe not found next to this script: $exe"
}

$p = Start-Process -FilePath $exe -ArgumentList '--sync' -Wait -PassThru
Write-Host ("MountStorage.exe --sync exited with code {0}" -f $p.ExitCode)
Write-Host ("  Task XML and migration are handled by the app; see manager.log for details.")
exit $p.ExitCode
