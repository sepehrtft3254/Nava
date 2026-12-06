param([Parameter(Mandatory)][int]$ProcessId, [Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$null = New-Item -ItemType Directory -Path $OutputDirectory -Force
$process = Get-Process -Id $ProcessId
$root = [Windows.Automation.AutomationElement]::FromHandle($process.MainWindowHandle)
$condition = New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::ControlTypeProperty, [Windows.Automation.ControlType]::RadioButton)
$navigation = $root.FindAll([Windows.Automation.TreeScope]::Descendants, $condition)
if ($navigation.Count -ne 6) { throw 'Expected six navigation destinations.' }
foreach ($index in 0..5) {
    $pattern = $navigation[$index].GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern)
    $pattern.Select()
    Start-Sleep -Milliseconds 180
    if (-not $pattern.Current.IsSelected) { throw "Navigation $index did not select." }
    & (Join-Path $PSScriptRoot 'Capture-Window.ps1') -ProcessId $ProcessId -OutputPath (Join-Path $OutputDirectory "page-$index.png")
}
$transform = $root.GetCurrentPattern([Windows.Automation.TransformPattern]::Pattern)
$transform.Resize(1040, 720)
$navigation[0].GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
Start-Sleep -Milliseconds 180
& (Join-Path $PSScriptRoot 'Capture-Window.ps1') -ProcessId $ProcessId -OutputPath (Join-Path $OutputDirectory 'overview-minimum.png')
$navigation[1].GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
Start-Sleep -Milliseconds 180
$importCondition = New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::AutomationIdProperty, 'ImportLinkButton')
$import = $root.FindFirst([Windows.Automation.TreeScope]::Descendants, $importCondition)
$import.GetCurrentPattern([Windows.Automation.InvokePattern]::Pattern).Invoke()
Start-Sleep -Milliseconds 180
$dialogCondition = New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::NameProperty, 'Import a connection')
$dialog = $root.FindFirst([Windows.Automation.TreeScope]::Children, $dialogCondition)
if ($null -eq $dialog) { throw 'Import dialog was not found.' }
$submitCondition = New-Object Windows.Automation.PropertyCondition([Windows.Automation.AutomationElement]::AutomationIdProperty, 'SubmitInput')
$submit = $dialog.FindFirst([Windows.Automation.TreeScope]::Descendants, $submitCondition)
if ($submit.Current.IsEnabled) { throw 'Empty import should not be enabled.' }
$dialog.GetCurrentPattern([Windows.Automation.WindowPattern]::Pattern).Close()
Start-Sleep -Milliseconds 200
$transform.Resize(1240, 880)
$navigation[0].GetCurrentPattern([Windows.Automation.SelectionItemPattern]::Pattern).Select()
Write-Output 'Verified all six pages, minimum window size, and empty import validation.'
