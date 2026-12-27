#requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateRange(10, 600)]
    [int]$DurationSeconds = 60
)

$ErrorActionPreference = 'Stop'
$sourceName = 'DLP-Lab-ClipboardMetadata'
$eventId = 4201

# This watcher reads only the clipboard sequence counter. It never calls Get-Clipboard
# and never reads, writes, archives, hashes, or logs clipboard text/content.
if (-not [System.Diagnostics.EventLog]::SourceExists($sourceName)) {
    New-EventLog -LogName Application -Source $sourceName
}

if (-not ('DlpLabClipboardApi' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class DlpLabClipboardApi
{
    [DllImport("user32.dll")]
    public static extern uint GetClipboardSequenceNumber();
}
'@
}

$previous = [DlpLabClipboardApi]::GetClipboardSequenceNumber()
$deadline = (Get-Date).AddSeconds($DurationSeconds)
$changes = 0
Write-Host "Watching clipboard-change metadata for $DurationSeconds seconds." -ForegroundColor Cyan
Write-Host 'Copy only a synthetic test string such as DLP-LAB-CLIPBOARD-TEST.' -ForegroundColor Yellow
Write-Host 'Clipboard text/content is never read or stored.' -ForegroundColor Green

while ((Get-Date) -lt $deadline) {
    Start-Sleep -Milliseconds 500
    $current = [DlpLabClipboardApi]::GetClipboardSequenceNumber()
    if ($current -ne $previous) {
        $changes++
        $message = [ordered]@{
            event_type = 'clipboard_sequence_changed'
            timestamp = (Get-Date).ToUniversalTime().ToString('o')
            sequence_number = $current
            note = 'Metadata only. Clipboard text and contents were not accessed or stored.'
        } | ConvertTo-Json -Compress
        Write-EventLog -LogName Application -Source $sourceName -EntryType Information -EventId $eventId -Message $message
        Write-Host "Clipboard change metadata event written. Sequence=$current" -ForegroundColor Green
        $previous = $current
    }
}

Write-Host "Watcher finished. Metadata change events recorded: $changes" -ForegroundColor Cyan
Write-Host 'Check Windows Event Viewer > Windows Logs > Application, source DLP-Lab-ClipboardMetadata.'
