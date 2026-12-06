param([string]$OutputDirectory = (Join-Path $PSScriptRoot '../src/Nava.App/Assets'))
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationCore, PresentationFramework, WindowsBase
$null = New-Item -ItemType Directory -Force -Path $OutputDirectory
# Render the same vector at native Windows icon sizes; PNG frames preserve alpha.
$frames = foreach ($size in @(16, 20, 24, 32, 40, 48, 64, 128, 256)) {
    $visual = New-Object Windows.Media.DrawingVisual
    $dc = $visual.RenderOpen()
    $dc.PushTransform((New-Object Windows.Media.ScaleTransform(($size / 256.0), ($size / 256.0))))
    $background = New-Object Windows.Media.LinearGradientBrush([Windows.Media.ColorConverter]::ConvertFromString('#213D39'), [Windows.Media.ColorConverter]::ConvertFromString('#101B26'), 55)
    $edge = New-Object Windows.Media.Pen((New-Object Windows.Media.SolidColorBrush([Windows.Media.ColorConverter]::ConvertFromString('#45675E'))), 2)
    $dc.DrawRoundedRectangle($background, $edge, (New-Object Windows.Rect(9, 9, 238, 238)), 62, 62)
    $route = [Windows.Media.Geometry]::Parse('M 72,177 L 72,79 Q 72,70 80,78 L 176,178 Q 184,186 184,177 L 184,79')
    $mint = New-Object Windows.Media.SolidColorBrush([Windows.Media.ColorConverter]::ConvertFromString('#A5F3CD'))
    $pen = New-Object Windows.Media.Pen($mint, 20)
    $pen.StartLineCap = 'Round'; $pen.EndLineCap = 'Round'; $pen.LineJoin = 'Round'
    $dc.DrawGeometry($null, $pen, $route)
    $dc.DrawEllipse((New-Object Windows.Media.SolidColorBrush([Windows.Media.ColorConverter]::ConvertFromString('#C4B5FD'))), $null, (New-Object Windows.Point(184, 67)), 12, 12)
    $dc.Pop(); $dc.Close()
    $bitmap = New-Object Windows.Media.Imaging.RenderTargetBitmap($size, $size, 96, 96, ([Windows.Media.PixelFormats]::Pbgra32))
    $bitmap.Render($visual)
    $encoder = New-Object Windows.Media.Imaging.PngBitmapEncoder
    $encoder.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bitmap))
    $stream = New-Object IO.MemoryStream
    $encoder.Save($stream)
    $bytes = $stream.ToArray(); $stream.Dispose()
    if ($size -eq 256) { [IO.File]::WriteAllBytes((Join-Path $OutputDirectory 'Nava.png'), $bytes) }
    [PSCustomObject]@{ Size = $size; Bytes = $bytes }
}
$file = [IO.File]::Create((Join-Path $OutputDirectory 'Nava.ico'))
$writer = New-Object IO.BinaryWriter($file)
try {
    $writer.Write([uint16]0); $writer.Write([uint16]1); $writer.Write([uint16]$frames.Count)
    $offset = 6 + 16 * $frames.Count
    foreach ($frame in $frames) {
        $dimension = if ($frame.Size -eq 256) { 0 } else { $frame.Size }
        $writer.Write([byte]$dimension); $writer.Write([byte]$dimension)
        $writer.Write([byte]0); $writer.Write([byte]0); $writer.Write([uint16]1); $writer.Write([uint16]32)
        $writer.Write([uint32]$frame.Bytes.Length); $writer.Write([uint32]$offset)
        $offset += $frame.Bytes.Length
    }
    foreach ($frame in $frames) { $writer.Write([byte[]]$frame.Bytes) }
} finally { $writer.Dispose(); $file.Dispose() }
Write-Output (Join-Path $OutputDirectory 'Nava.ico')
