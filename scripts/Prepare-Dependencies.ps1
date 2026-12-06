param(
    [ValidateSet('Sdk', 'Cores', 'All')][string]$Part = 'All'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$projectRoot = Split-Path $PSScriptRoot -Parent
$downloadRoot = Join-Path $env:LOCALAPPDATA 'Temp\opencode\nava-downloads'
New-Item -ItemType Directory -Force -Path $downloadRoot | Out-Null

if ($Part -in @('Sdk', 'All')) {
    $sdkRoot = Join-Path $env:LOCALAPPDATA 'Temp\opencode\dotnet-10'
    if (-not (Test-Path (Join-Path $sdkRoot 'dotnet.exe'))) {
        $metadata = Invoke-RestMethod 'https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/10.0/releases.json'
        $sdk = $metadata.releases[0].sdk
        $file = $sdk.files | Where-Object { $_.rid -eq 'win-x64' -and $_.name -like '*.zip' } | Select-Object -First 1
        if (-not $file) { throw 'Windows .NET SDK archive not found.' }
        $archive = Join-Path $downloadRoot 'dotnet-sdk.zip'
        Invoke-WebRequest -UseBasicParsing -Uri $file.url -OutFile $archive
        if ((Get-FileHash $archive -Algorithm SHA512).Hash -ne $file.hash) { throw '.NET SDK checksum mismatch.' }
        Expand-Archive -LiteralPath $archive -DestinationPath $sdkRoot -Force
        Write-Output "Installed verified .NET SDK $($sdk.version) at $sdkRoot"
    } else { Write-Output "SDK ready: $sdkRoot" }
}

if ($Part -in @('Cores', 'All')) {
    $coreRoot = Join-Path $projectRoot 'cores'
    New-Item -ItemType Directory -Force -Path $coreRoot | Out-Null
    $artifacts = @(
        @{ Name='sing-box'; Version='1.14.8'; Url='https://github.com/SagerNet/sing-box/releases/download/v1.14.8/sing-box-1.14.8-windows-amd64.zip'; Hash='2d92eebbfe43cba7830eabac506309a97bf7ba6b2e8ba54543dc49baf3fb84f6'; Exe='sing-box.exe' },
        @{ Name='xray'; Version='26.11.9'; Url='https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip'; Hash='1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d'; Exe='xray.exe' }
    )
    $manifest = @()
    foreach ($artifact in $artifacts) {
        $archive = Join-Path $downloadRoot ($artifact.Name + '.zip')
        if (-not (Test-Path $archive) -or (Get-FileHash $archive -Algorithm SHA256).Hash -ne $artifact.Hash) {
            Invoke-WebRequest -UseBasicParsing -Uri $artifact.Url -OutFile $archive
        }
        if ((Get-FileHash $archive -Algorithm SHA256).Hash -ne $artifact.Hash) { throw "$($artifact.Name) checksum mismatch." }
        $extraction = Join-Path $downloadRoot ($artifact.Name + '-unpacked')
        Expand-Archive -LiteralPath $archive -DestinationPath $extraction -Force
        $executable = Get-ChildItem -LiteralPath $extraction -Recurse -Filter $artifact.Exe | Select-Object -First 1
        if (-not $executable) { throw "Missing $($artifact.Exe)." }
        Copy-Item -LiteralPath $executable.FullName -Destination $coreRoot -Force
        $manifest += @{ file=$artifact.Exe; version=$artifact.Version; sha256=(Get-FileHash (Join-Path $coreRoot $artifact.Exe) -Algorithm SHA256).Hash.ToLower(); source=$artifact.Url }
        Write-Output "Verified $($artifact.Name) $($artifact.Version)"
    }
    $wintunArchive = Join-Path $downloadRoot 'wintun-0.14.1.zip'
    if (-not (Test-Path $wintunArchive)) { Invoke-WebRequest -UseBasicParsing 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $wintunArchive }
    $wintunExtraction = Join-Path $downloadRoot 'wintun-unpacked'
    Expand-Archive -LiteralPath $wintunArchive -DestinationPath $wintunExtraction -Force
    $wintunDll = Join-Path $wintunExtraction 'wintun\bin\amd64\wintun.dll'
    $signature = Get-AuthenticodeSignature -LiteralPath $wintunDll
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'WireGuard') { throw 'Wintun driver signature is invalid.' }
    Copy-Item -LiteralPath $wintunDll -Destination $coreRoot -Force
    Copy-Item -LiteralPath (Join-Path $wintunExtraction 'wintun\LICENSE.txt') -Destination (Join-Path $coreRoot 'WINTUN-LICENSE.txt') -Force
    $manifest += @{ file='wintun.dll'; version='0.14.1'; sha256=(Get-FileHash (Join-Path $coreRoot 'wintun.dll') -Algorithm SHA256).Hash.ToLower(); source='https://www.wintun.net/builds/wintun-0.14.1.zip' }
    $manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $coreRoot 'manifest.json') -Encoding UTF8
    Write-Output 'Verified signed Wintun 0.14.1; core bundle ready.'
    $sourceRoot = Join-Path $projectRoot 'upstream-source'
    New-Item -ItemType Directory -Force -Path $sourceRoot | Out-Null
    $sources = @(
        @{ File='sing-box-v1.14.8.tar.gz'; Url='https://github.com/SagerNet/sing-box/archive/refs/tags/v1.14.8.tar.gz'; Hash='253d963ad2a3faca734a0fdb83eaa4fcb56b904617f2da40a52a1b05123a03b2' },
        @{ File='Xray-core-v26.11.9.tar.gz'; Url='https://github.com/XTLS/Xray-core/archive/refs/tags/v26.11.9.tar.gz'; Hash='d5a47bed1b85e1cdfe3cb2f88a02e2db7144f0f8bee541d20b84fafa8fdf6c8d' }
    )
    foreach ($source in $sources) {
        $target = Join-Path $sourceRoot $source.File
        if (-not (Test-Path $target)) { Invoke-WebRequest -UseBasicParsing -Uri $source.Url -OutFile $target }
        if ((Get-FileHash $target -Algorithm SHA256).Hash -ne $source.Hash) { throw "Upstream source checksum mismatch: $($source.File)" }
    }
}
