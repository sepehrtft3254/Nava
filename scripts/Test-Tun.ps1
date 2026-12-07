param(
    [string]$DotnetPath = 'dotnet',
    [string]$ReportPath = (Join-Path $env:LOCALAPPDATA 'Temp/opencode/nava-preview4-tun-verification.txt')
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$testDll = Join-Path $projectRoot 'tests/Nava.Tests/bin/Release/net10.0-windows/Nava.Tests.dll'
if (-not (Test-Path -LiteralPath $testDll)) { throw 'Build tests/Nava.Tests in Release first.' }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run this specific TUN test from an administrator PowerShell.' }
$resolvedDotnet = (Get-Command $DotnetPath -ErrorAction Stop).Source
$null = New-Item -ItemType Directory -Force -Path (Split-Path $ReportPath -Parent)
# Match the GUI application's lack of a caller console. This lets the runtime
# attach briefly to the core's hidden console and request graceful TUN cleanup.
$info = New-Object System.Diagnostics.ProcessStartInfo
$info.FileName = $resolvedDotnet
$info.Arguments = '"' + $testDll + '" --tun-tests "' + $projectRoot + '" "' + [IO.Path]::GetFullPath($ReportPath) + '"'
$info.UseShellExecute = $false
$info.CreateNoWindow = $true
$info.RedirectStandardOutput = $true
$info.RedirectStandardError = $true
$info.EnvironmentVariables['DOTNET_ROOT'] = Split-Path $resolvedDotnet -Parent
$process = New-Object System.Diagnostics.Process
$process.StartInfo = $info
try {
    if (-not $process.Start()) { throw 'Could not start the TUN verification host.' }
    $output = $process.StandardOutput.ReadToEndAsync()
    $errors = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit(100000)) { $process.Kill(); throw 'TUN verification host exceeded its deadline.' }
    $output.GetAwaiter().GetResult()
    $errors.GetAwaiter().GetResult()
    if (Test-Path -LiteralPath $ReportPath) { Get-Content -LiteralPath $ReportPath -Encoding UTF8 }
    if ($process.ExitCode -ne 0) { throw "TUN verification failed with code $($process.ExitCode)." }
}
finally { $process.Dispose() }
