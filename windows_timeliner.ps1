param (
    [Parameter(Mandatory=$true)]
    [string]$StartTime,
    [Parameter(Mandatory=$true)]
    [string]$EndTime
)

# Parse input datetime
$start = [datetime]::Parse($StartTime)
$end = [datetime]::Parse($EndTime)

# Output CSV file
$hostname = $env:COMPUTERNAME
$outputFile = "timeline_$hostname.csv"

# Temporary array to store timeline events
$timeline = @()

Write-Host "========================================================================"
Write-Host "[STARTING...] windows_timeliner.ps1 - MS Windows logs timeline builder"
Write-Host "========================================================================"
Write-Host "[INFO] Building timeline from $($start.ToString('yyyy/MM/dd HH:mm:ss')) to $($end.ToString('yyyy/MM/dd HH:mm:ss'))"

# -------------------------
# Helper function: clean Event text
# -------------------------
function Clean-EventText($text) {
    if ($null -eq $text) { return "" }
    $clean = $text -replace '[\r\n\t;]+',' ' -replace '"','""'
    $maxLength = 32000
    if ($clean.Length -gt $maxLength) {
        $clean = $clean.Substring(0,$maxLength) + " [TRUNCATED]"
    }
    return $clean
}

# -------------------------
# 1. Security Events
# -------------------------
Write-Host "[INFO] Parsing Security Event Log"
$securityEvents = Get-WinEvent -FilterHashtable @{
    LogName   = 'Security'
    StartTime = $start
    EndTime   = $end
} -ErrorAction SilentlyContinue

foreach ($ev in $securityEvents) {
    $flag = ""
    switch ($ev.Id) {
        4625 { $flag = "FAILED_LOGIN" }
        4624 { $flag = "SUCCESSFUL_LOGIN" }
        default { $flag = "" }
    }

    $timeline += [PSCustomObject]@{
        Timestamp = $ev.TimeCreated.ToString("yyyy/MM/dd HH:mm:ss")
        EventID   = $ev.Id
        Event     = Clean-EventText $ev.Message
        Source    = "Security"
        Flags     = $flag
    }
}

# -------------------------
# 2. System Events
# -------------------------
Write-Host "[INFO] Parsing System Event Log"
$systemEvents = Get-WinEvent -FilterHashtable @{
    LogName   = 'System'
    StartTime = $start
    EndTime   = $end
} -ErrorAction SilentlyContinue

foreach ($ev in $systemEvents) {
    $timeline += [PSCustomObject]@{
        Timestamp = $ev.TimeCreated.ToString("yyyy/MM/dd HH:mm:ss")
        EventID   = $ev.Id
        Event     = Clean-EventText $ev.Message
        Source    = "System"
        Flags     = ""
    }
}

# -------------------------
# 3. Application Events
# -------------------------
Write-Host "[INFO] Parsing Application Event Log"
$appEvents = Get-WinEvent -FilterHashtable @{
    LogName   = 'Application'
    StartTime = $start
    EndTime   = $end
} -ErrorAction SilentlyContinue

foreach ($ev in $appEvents) {
    $flag = ""
    if ($ev.LevelDisplayName -eq "Error") { $flag = "ERROR" }
    elseif ($ev.LevelDisplayName -eq "Warning") { $flag = "WARNING" }

    $timeline += [PSCustomObject]@{
        Timestamp = $ev.TimeCreated.ToString("yyyy/MM/dd HH:mm:ss")
        EventID   = $ev.Id
        Event     = Clean-EventText $ev.Message
        Source    = "Application"
        Flags     = $flag
    }
}

# -------------------------
# 4. Windows Defender Events
# -------------------------
Write-Host "[INFO] Parsing Windows Defender Event Log"
$defenderEvents = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-Windows Defender/Operational'
    StartTime = $start
    EndTime   = $end
} -ErrorAction SilentlyContinue

foreach ($ev in $defenderEvents) {
    $flag = ""

    switch ($ev.Id) {
        1116 { $flag = "MALWARE_DETECTED" }
        1117 { $flag = "MALWARE_QUARANTINED" }
        1118 { $flag = "MALWARE_DELETED" }
        1119 { $flag = "MALWARE_ACTION_FAILED" }
        1121 { $flag = "SCAN_STARTED" }
        1122 { $flag = "SCAN_COMPLETED" }
        default { $flag = "" }
    }

    $timeline += [PSCustomObject]@{
        Timestamp = $ev.TimeCreated.ToString("yyyy/MM/dd HH:mm:ss")
        EventID   = $ev.Id
        Event     = Clean-EventText $ev.Message
        Source    = "Defender"
        Flags     = $flag
    }
}

# -------------------------
# 5. PowerShell Events
# -------------------------
Write-Host "[INFO] Parsing PowerShell Event Log"
$psEvents = Get-WinEvent -FilterHashtable @{
    LogName   = 'Microsoft-Windows-PowerShell/Operational'
    StartTime = $start
    EndTime   = $end
} -ErrorAction SilentlyContinue

foreach ($ev in $psEvents) {
    $flag = ""

    switch ($ev.Id) {
        4103 { $flag = "PS_COMMAND" }
        4104 { $flag = "PS_SCRIPTBLOCK" }
        default { $flag = "" }
    }

    $timeline += [PSCustomObject]@{
        Timestamp = $ev.TimeCreated.ToString("yyyy/MM/dd HH:mm:ss")
        EventID   = $ev.Id
        Event     = Clean-EventText $ev.Message
        Source    = "PowerShell"
        Flags     = $flag
    }
}

# -------------------------
# 6. IIS Logs (will convert IIS default timestamp : UTC → Local Time)
# -------------------------
Write-Host "[INFO] Parsing IIS Logs"
$IISLogPath = "$env:SystemDrive\inetpub\logs\LogFiles"

if (-Not (Test-Path $IISLogPath)) {
    Write-Host "[SKIP] IIS Log"
} else {
    $iisLogFiles = Get-ChildItem -Path $IISLogPath -Recurse -Filter *.log -ErrorAction SilentlyContinue |
        Where-Object {
            if ($_ -match 'u_ex(\d{6})') {
                try {
                    $logDate = [datetime]::ParseExact($matches[1], 'yyMMdd', $null)
                    return $logDate -ge $start.Date.AddDays(-1) -and $logDate -le $end.Date.AddDays(1)
                } catch { return $false }
            } else { return $false }
        }

    if ($iisLogFiles.Count -eq 0) {
        Write-Host "[SKIP] IIS Log"
    } else {
        foreach ($file in $iisLogFiles) {
            Get-Content $file.FullName | ForEach-Object {
                # IIS log line must start with a date like YYYY-MM-DD
                if ($_ -match '^\d{4}-\d{2}-\d{2}') {
                    $parts = $_.Split(" ")
                    try {
                        $utcTime = [datetime]::ParseExact(
                            "$($parts[0]) $($parts[1])",
                            "yyyy-MM-dd HH:mm:ss",
                            [System.Globalization.CultureInfo]::InvariantCulture,
                            [System.Globalization.DateTimeStyles]::AssumeUniversal
                        )
                        $localTime = $utcTime.ToLocalTime()
                    } catch { return }

                    if ($localTime -ge $start -and $localTime -le $end) {
                        # Remove the first 2 parts (date & time) from the log line for Event column
                        $eventMessage = ($parts[2..($parts.Length - 1)] -join " ")
                        $timeline += [PSCustomObject]@{
                            Timestamp = $localTime.ToString("yyyy/MM/dd HH:mm:ss")
                            EventID   = "-"
                            Event     = Clean-EventText $eventMessage
                            Source    = "IIS"
                            Flags     = ""
                        }
                    }
                }
            }
        }
    }
}

# -------------------------
# 7. Sort timeline by Timestamp
# -------------------------
Write-Host "[INFO] Sorting output..."
$timeline = $timeline | Sort-Object { [datetime]$_.Timestamp }

# -------------------------
# 8. Export to CSV
# -------------------------
$timeline | Export-Csv -Path $outputFile -NoTypeInformation -Encoding UTF8 -Force

Write-Host "[DONE] Timeline created: $outputFile"