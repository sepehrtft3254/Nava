param(
    [string]$DotnetPath = 'dotnet',
    [ValidatePattern('^[0-9A-Za-z][0-9A-Za-z.+-]*$')][string]$Version = '1.0.0-preview.4'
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
& $DotnetPath publish (Join-Path $projectRoot 'src/Nava.App/Nava.App.csproj') -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:PublishTrimmed=false -p:DebugType=embedded -p:SatelliteResourceLanguages=en "-p:Version=$Version" -o $publishDirectory
if ($LASTEXITCODE -ne 0) { throw "Publish failed ($LASTEXITCODE)." }
$docs = Join-Path $publishDirectory 'docs'
$licenses = Join-Path $docs 'licenses'
$sourceDirectory = Join-Path $publishDirectory 'source'
$null = New-Item -ItemType Directory -Force -Path $docs, $licenses, $sourceDirectory
foreach ($name in @('README.md', 'RELEASE-NOTES.md')) { Copy-Item (Join-Path $projectRoot $name) $docs }
Copy-Item (Join-Path $PSScriptRoot 'PORTABLE-fa.txt') (Join-Path $docs 'START-HERE-fa.txt')
# Runtime license notices stay readable alongside the application license.
Get-ChildItem -LiteralPath $publishDirectory -File | Where-Object { $_.Extension -in @('.txt', '.md') } | ForEach-Object {
    Move-Item -LiteralPath $_.FullName -Destination (Join-Path $licenses $_.Name)
}
$unexpected = @(Get-ChildItem -LiteralPath $publishDirectory -File | Where-Object { $_.Name -ne 'Nava.exe' })
if ($unexpected.Count -gt 0) { throw "Unexpected loose application files: $($unexpected.Name -join ', ')" }
Copy-Item (Join-Path $projectRoot 'upstream-source') $sourceDirectory -Recurse
# Copy an explicit allowlist; never package local state, logs, build output, or credentials.
foreach ($name in @('src', 'tests', 'scripts', 'cores', 'macos', '.github')) {
    $base = Join-Path $projectRoot $name
    Get-ChildItem $base -File -Recurse | Where-Object {
        $_.FullName.Substring($base.Length) -notmatch '[\\/](bin|obj|__pycache__)[\\/]' -and
        $_.Extension -ne '.pyc' -and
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
Copy-Item $sourceZip $sourceDirectory
$portableZip = Join-Path $dist ($packageName + '.zip')
if (Test-Path $portableZip) { [IO.File]::Delete($portableZip) }
[IO.Compression.ZipFile]::CreateFromDirectory($publishDirectory, $portableZip, [IO.Compression.CompressionLevel]::Optimal, $false)
$releaseFiles = @($portableZip, $sourceZip)
Get-ChildItem (Join-Path $projectRoot 'upstream-source') -File | ForEach-Object {
    $target = Join-Path $dist $_.Name
    Copy-Item $_.FullName $target -Force
    $releaseFiles += $target
}
$checksums = foreach ($file in $releaseFiles) { '{0}  {1}' -f (Get-FileHash $file -Algorithm SHA256).Hash.ToLowerInvariant(), (Split-Path $file -Leaf) }
[IO.File]::WriteAllLines((Join-Path $dist 'SHA256SUMS.txt'), $checksums, (New-Object Text.UTF8Encoding($false)))
Write-Output "Release ready: $portableZip"
$files = @(Get-ChildItem -LiteralPath $publishDirectory -Recurse -File)
Write-Output "Portable folder: $publishDirectory"
Write-Output "Package: $($files.Count) files; $([math]::Round(($files | Measure-Object Length -Sum).Sum / 1MB, 1)) MB unpacked."
