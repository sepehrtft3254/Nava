param(
    [string]$DotnetPath = 'dotnet',
    [ValidatePattern('^[0-9A-Za-z][0-9A-Za-z.+-]*$')][string]$Version = '1.0.0-preview.1'
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$dist = Join-Path $projectRoot 'dist'
$packageName = "Nava-$Version-win-x64"
$publishDirectory = Join-Path $projectRoot ('artifacts/package-' + [guid]::NewGuid().ToString('N'))
$sourceStage = Join-Path $projectRoot ('artifacts/source-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Force -Path $dist, $publishDirectory, $sourceStage
foreach ($required in @('cores/sing-box.exe', 'cores/xray.exe', 'cores/wintun.dll', 'upstream-source/sing-box-v1.14.8.tar.gz', 'upstream-source/Xray-core-v26.11.9.tar.gz')) {
    if (-not (Test-Path (Join-Path $projectRoot $required))) { throw "Missing dependency: $required. Prepare dependencies and exact upstream source before packaging." }
}
$manifest = Get-Content (Join-Path $projectRoot 'cores/manifest.json') -Raw | ConvertFrom-Json
foreach ($entry in $manifest) {
    $actual = (Get-FileHash (Join-Path $projectRoot ('cores/' + $entry.file)) -Algorithm SHA256).Hash
    if ($actual -ne $entry.sha256) { throw "Bundled component hash mismatch: $($entry.file)" }
}
& $DotnetPath publish (Join-Path $projectRoot 'src/Nava.App/Nava.App.csproj') -c Release -r win-x64 --self-contained true -p:PublishSingleFile=false -p:PublishTrimmed=false -o $publishDirectory
if ($LASTEXITCODE -ne 0) { throw "Publish failed ($LASTEXITCODE)." }
foreach ($name in @('README.md', 'RELEASE-NOTES.md')) { Copy-Item (Join-Path $projectRoot $name) $publishDirectory }
Copy-Item (Join-Path $projectRoot 'upstream-source') $publishDirectory -Recurse
# Copy an explicit allowlist; never package local state, logs, build output, or credentials.
foreach ($name in @('src', 'tests', 'scripts', 'cores', 'macos', '.github')) {
    $base = Join-Path $projectRoot $name
    Get-ChildItem $base -File -Recurse | Where-Object {
        $_.FullName.Substring($base.Length) -notmatch '[\\/](bin|obj)[\\/]' -and
        ($name -ne 'cores' -or $_.Extension -notin @('.exe', '.dll'))
    } | ForEach-Object {
        $relative = $_.FullName.Substring($projectRoot.Length + 1)
        $target = Join-Path $sourceStage $relative
        $null = New-Item -ItemType Directory -Force -Path (Split-Path $target -Parent)
        Copy-Item -LiteralPath $_.FullName -Destination $target
    }
}
foreach ($name in @('.gitignore', 'Directory.Build.props', 'LICENSE', 'THIRD-PARTY-NOTICES.md', 'README.md', 'RELEASE-NOTES.md')) {
    Copy-Item (Join-Path $projectRoot $name) $sourceStage
}
$sourceZip = Join-Path $dist 'Nava-Source.zip'
Add-Type -AssemblyName System.IO.Compression.FileSystem
if (Test-Path $sourceZip) { [IO.File]::Delete($sourceZip) }
[IO.Compression.ZipFile]::CreateFromDirectory($sourceStage, $sourceZip)
Copy-Item $sourceZip $publishDirectory
$portableZip = Join-Path $dist ($packageName + '.zip')
Compress-Archive -Path (Join-Path $publishDirectory '*') -DestinationPath $portableZip -Force
$releaseFiles = @($portableZip, $sourceZip)
Get-ChildItem (Join-Path $projectRoot 'upstream-source') -File | ForEach-Object {
    $target = Join-Path $dist $_.Name
    Copy-Item $_.FullName $target -Force
    $releaseFiles += $target
}
$checksums = foreach ($file in $releaseFiles) { '{0}  {1}' -f (Get-FileHash $file -Algorithm SHA256).Hash.ToLowerInvariant(), (Split-Path $file -Leaf) }
[IO.File]::WriteAllLines((Join-Path $dist 'SHA256SUMS.txt'), $checksums, (New-Object Text.UTF8Encoding($false)))
Write-Output "Release ready: $portableZip"
