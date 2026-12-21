<#
.SYNOPSIS
    Read-only Windows host triage collector for live incident investigation.

.DESCRIPTION
    Collects forensic-relevant host state without modifying the system.
    Designed as a companion to win-soc-baseline (compliance) for DFIR / SOC L2 triage.

    Outputs timestamped CSV / JSON / TXT summaries to .\TriageOutput

.NOTES
    Author: Achraf Mountassir
    License: MIT
    Requirements: Windows PowerShell 5.1+ (built-in)
    Elevation: Recommended for complete Event Log and process detail; runs limited without it.
    Caveats:
      - Event IDs 4688, 4697, 4698, 4657, 7034-7040, 1001 require appropriate audit policy.
      - Older tools (Rootkit Revealer, etc.) have limited value vs modern EDR/telemetry.
      - Large file scan is intentionally scoped (System32 + common paths) to avoid hangs.
#>

[CmdletBinding()]
param(
    [string]$OutputPath = ".\TriageOutput",
    [int]$LargeFileThresholdMB = 5,
    [switch]$IncludeHiddenFiles,
    [int]$EventLogMaxEvents = 200,
    [switch]$SkipEventLogs
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Write-TriageLog {
    param([string]$Message, [string]$Level = "INFO")
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$ts] [$Level] $Message"
    Write-Host $line
    if ($script:LogFile) {
        Add-Content -Path $script:LogFile -Value $line -ErrorAction SilentlyContinue
    }
}

function Ensure-OutputDir {
    if (-not (Test-Path -LiteralPath $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }
}

function Get-Timestamp {
    return (Get-Date -Format "yyyyMMdd-HHmmss")
}

function Export-TriageData {
    param(
        [Parameter(Mandatory)]
        $Data,
        [Parameter(Mandatory)]
        [string]$Name,
        [ValidateSet("CSV","JSON","TXT")]
        [string]$Format = "CSV"
    )
    $ts = Get-Timestamp
    $base = Join-Path $OutputPath "${Name}_${ts}"
    try {
        switch ($Format) {
            "CSV" {
                $path = "${base}.csv"
                $Data | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
            }
            "JSON" {
                $path = "${base}.json"
                $Data | ConvertTo-Json -Depth 6 | Set-Content -Path $path -Encoding UTF8
            }
            "TXT" {
                $path = "${base}.txt"
                $Data | Out-String | Set-Content -Path $path -Encoding UTF8
            }
        }
        Write-TriageLog "Exported $Name -> $path"
        return $path
    }
    catch {
        Write-TriageLog "Failed to export $Name : $_" -Level "ERROR"
        return $null
    }
}

function Test-IsElevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ---------------------------------------------------------------------------
# Collection functions (all read-only)
# ---------------------------------------------------------------------------

function Get-LocalAdminsAndUsers {
    Write-TriageLog "Collecting local administrators and user account hygiene..."
    $results = @()

    # Local Administrators group members (net localgroup equivalent)
    try {
        $admins = Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop
        foreach ($a in $admins) {
            $results += [PSCustomObject]@{
                Category     = "LocalAdministrators"
                Name         = $a.Name
                ObjectClass  = $a.ObjectClass
                PrincipalSource = $a.PrincipalSource
                SID          = $a.SID.Value
            }
        }
    }
    catch {
        # Fallback for older PowerShell / non-elevated
        try {
            $netOut = net localgroup administrators 2>&1
            $results += [PSCustomObject]@{
                Category = "LocalAdministrators"
                Name     = ($netOut -join "`n")
                ObjectClass = "RawNetOutput"
                PrincipalSource = "net localgroup"
                SID = ""
            }
        }
        catch {
            Write-TriageLog "Could not enumerate Administrators group: $_" -Level "WARN"
        }
    }

    # Local users (hygiene view)
    try {
        $users = Get-LocalUser -ErrorAction Stop
        foreach ($u in $users) {
            $results += [PSCustomObject]@{
                Category        = "LocalUser"
                Name            = $u.Name
                Enabled         = $u.Enabled
                PasswordRequired = $u.PasswordRequired
                PasswordExpires = $u.PasswordExpires
                LastLogon       = $u.LastLogon
                Description     = $u.Description
                SID             = $u.SID.Value
            }
        }
    }
    catch {
        Write-TriageLog "Get-LocalUser failed (may need elevation or older OS): $_" -Level "WARN"
        try {
            $netUsers = net user 2>&1
            $results += [PSCustomObject]@{
                Category = "LocalUser"
                Name     = ($netUsers -join "`n")
                Enabled  = "RawNetOutput"
            }
        }
        catch { }
    }

    return $results
}

function Get-LargeAndRecentFiles {
    param([int]$ThresholdMB = 5)
    Write-TriageLog "Scanning for large files (>$ThresholdMB MB) and recent files in System32 (scoped)..."
    $thresholdBytes = $ThresholdMB * 1MB
    $results = @()

    # Scoped paths to avoid hanging on deep / remote / protected trees
    $paths = @(
        "$env:SystemRoot\System32",
        "$env:SystemRoot\SysWOW64",
        "$env:ProgramData",
        "$env:TEMP",
        "$env:SystemRoot\Temp"
    )

    foreach ($p in $paths) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        try {
            # -File + depth limit via -Depth where available; fallback to Get-ChildItem -Recurse with error action
            $files = Get-ChildItem -LiteralPath $p -File -Recurse -ErrorAction SilentlyContinue -Force |
                     Where-Object { $_.Length -gt $thresholdBytes } |
                     Select-Object -First 150   # hard cap to prevent runaway

            foreach ($f in $files) {
                $results += [PSCustomObject]@{
                    Category     = "LargeFile"
                    FullName     = $f.FullName
                    LengthMB     = [math]::Round($f.Length / 1MB, 2)
                    LastWriteTime = $f.LastWriteTime
                    CreationTime = $f.CreationTime
                    Attributes   = $f.Attributes.ToString()
                }
            }
        }
        catch {
            Write-TriageLog "Large-file scan skipped for $p : $_" -Level "WARN"
        }
    }

    # Recent files specifically under System32 (last 7 days, non-recursive first then limited recurse)
    try {
        $cutoff = (Get-Date).AddDays(-7)
        $recent = Get-ChildItem -LiteralPath "$env:SystemRoot\System32" -File -ErrorAction SilentlyContinue |
                  Where-Object { $_.LastWriteTime -gt $cutoff } |
                  Select-Object -First 100
        foreach ($f in $recent) {
            $results += [PSCustomObject]@{
                Category      = "RecentSystem32File"
                FullName      = $f.FullName
                LengthMB      = [math]::Round($f.Length / 1MB, 2)
                LastWriteTime = $f.LastWriteTime
                CreationTime  = $f.CreationTime
                Attributes    = $f.Attributes.ToString()
            }
        }
    }
    catch {
        Write-TriageLog "Recent System32 file scan failed: $_" -Level "WARN"
    }

    return $results
}

function Get-HiddenFilesSample {
    Write-TriageLog "Enumerating hidden/system files (sample, scoped)..."
    $results = @()
    $paths = @(
        "$env:SystemRoot\System32",
        "$env:ProgramData",
        "$env:USERPROFILE"
    )

    foreach ($p in $paths) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        try {
            # Use cmd / native for reliable attribute visibility; limit depth
            $cmdOut = cmd /c "dir /a:h /s /b `"$p`" 2>nul" 2>$null | Select-Object -First 80
            foreach ($line in $cmdOut) {
                if ($line -and (Test-Path -LiteralPath $line -ErrorAction SilentlyContinue)) {
                    $item = Get-Item -LiteralPath $line -Force -ErrorAction SilentlyContinue
                    if ($item) {
                        $results += [PSCustomObject]@{
                            Category     = "HiddenFile"
                            FullName     = $item.FullName
                            Attributes   = $item.Attributes.ToString()
                            Length       = $item.Length
                            LastWriteTime = $item.LastWriteTime
                        }
                    }
                }
            }
        }
        catch {
            Write-TriageLog "Hidden file sample failed for $p : $_" -Level "WARN"
        }
    }
    return $results
}

function Get-PersistenceLocations {
    Write-TriageLog "Collecting Run / RunOnce / Startup folder persistence points..."
    $results = @()

    $regPaths = @(
        @{ Hive = "HKLM"; Path = "Software\Microsoft\Windows\CurrentVersion\Run"; Scope = "AllUsers" },
        @{ Hive = "HKLM"; Path = "Software\Microsoft\Windows\CurrentVersion\RunOnce"; Scope = "AllUsers" },
        @{ Hive = "HKLM"; Path = "Software\Microsoft\Windows\CurrentVersion\RunOnceEx"; Scope = "AllUsers" },
        @{ Hive = "HKLM"; Path = "Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"; Scope = "AllUsers-Wow64" },
        @{ Hive = "HKCU"; Path = "Software\Microsoft\Windows\CurrentVersion\Run"; Scope = "CurrentUser" },
        @{ Hive = "HKCU"; Path = "Software\Microsoft\Windows\CurrentVersion\RunOnce"; Scope = "CurrentUser" }
    )

    foreach ($rp in $regPaths) {
        try {
            $full = "$($rp.Hive):\$($rp.Path)"
            if (Test-Path -LiteralPath $full) {
                $props = Get-ItemProperty -LiteralPath $full -ErrorAction SilentlyContinue
                if ($props) {
                    $props.PSObject.Properties | Where-Object {
                        $_.Name -notin @("PSPath","PSParentPath","PSChildName","PSDrive","PSProvider")
                    } | ForEach-Object {
                        $results += [PSCustomObject]@{
                            Category = "RegistryRunKey"
                            Scope    = $rp.Scope
                            Key      = $full
                            Name     = $_.Name
                            Value    = [string]$_.Value
                        }
                    }
                }
            }
        }
        catch {
            Write-TriageLog "Registry read failed for $($rp.Path): $_" -Level "WARN"
        }
    }

    # Startup folders
    $startupFolders = @(
        @{ Path = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"; Scope = "AllUsers" },
        @{ Path = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup"; Scope = "CurrentUser" }
    )

    foreach ($sf in $startupFolders) {
        if (Test-Path -LiteralPath $sf.Path) {
            try {
                Get-ChildItem -LiteralPath $sf.Path -Force -ErrorAction SilentlyContinue | ForEach-Object {
                    $results += [PSCustomObject]@{
                        Category = "StartupFolder"
                        Scope    = $sf.Scope
                        Key      = $sf.Path
                        Name     = $_.Name
                        Value    = $_.FullName
                    }
                }
            }
            catch { }
        }
    }

    return $results
}

function Get-ProcessServiceShareSnapshot {
    Write-TriageLog "Collecting processes, services, shares, sessions..."
    $results = @()

    # Processes
    try {
        Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
            $path = $null
            try { $path = $_.Path } catch { }
            $results += [PSCustomObject]@{
                Category     = "Process"
                Name         = $_.Name
                Id           = $_.Id
                Path         = $path
                StartTime    = $_.StartTime
                WorkingSetMB = [math]::Round($_.WorkingSet64 / 1MB, 2)
                Company      = $_.Company
            }
        }
    }
    catch {
        Write-TriageLog "Process enumeration partial failure: $_" -Level "WARN"
    }

    # Services
    try {
        Get-Service -ErrorAction SilentlyContinue | ForEach-Object {
            $results += [PSCustomObject]@{
                Category    = "Service"
                Name        = $_.Name
                DisplayName = $_.DisplayName
                Status      = $_.Status.ToString()
                StartType   = $_.StartType.ToString()
            }
        }
    }
    catch {
        Write-TriageLog "Service enumeration failed: $_" -Level "WARN"
    }

    # SMB shares (Get-SmbShare if available, else net share)
    try {
        if (Get-Command Get-SmbShare -ErrorAction SilentlyContinue) {
            Get-SmbShare -ErrorAction SilentlyContinue | ForEach-Object {
                $results += [PSCustomObject]@{
                    Category    = "Share"
                    Name        = $_.Name
                    Path        = $_.Path
                    Description = $_.Description
                }
            }
        }
        else {
            $netShare = net share 2>&1
            $results += [PSCustomObject]@{
                Category = "Share"
                Name     = "RawNetShare"
                Path     = ($netShare -join "`n")
            }
        }
    }
    catch { }

    # Active sessions / connections
    try {
        $sessions = net session 2>&1
        $results += [PSCustomObject]@{
            Category = "NetSession"
            Name     = "net session"
            Path     = ($sessions -join "`n")
        }
    }
    catch { }

    try {
        $netUse = net use 2>&1
        $results += [PSCustomObject]@{
            Category = "NetUse"
            Name     = "net use"
            Path     = ($netUse -join "`n")
        }
    }
    catch { }

    # NetBIOS / listening ports snapshot (native)
    try {
        $netstat = netstat -ano 2>&1
        $results += [PSCustomObject]@{
            Category = "Netstat"
            Name     = "netstat -ano"
            Path     = ($netstat -join "`n")
        }
    }
    catch { }

    try {
        $nbt = nbtstat -n 2>&1
        $results += [PSCustomObject]@{
            Category = "NetBIOS"
            Name     = "nbtstat -n"
            Path     = ($nbt -join "`n")
        }
    }
    catch { }

    return $results
}

function Get-FilteredEventLogs {
    param([int]$MaxEvents = 200)
    Write-TriageLog "Pulling filtered Security / System event logs (audit-policy dependent)..."
    $results = @()

    # Security events of interest
    $secIds = @(4688, 4697, 4698, 4657)
    # System events
    $sysIds = @(7034, 7035, 7036, 7040, 1001)

    function Pull-Events {
        param($LogName, $Ids, $Max)
        try {
            $filter = @{
                LogName = $LogName
                Id      = $Ids
            }
            $events = Get-WinEvent -FilterHashtable $filter -MaxEvents $Max -ErrorAction Stop
            foreach ($e in $events) {
                $results += [PSCustomObject]@{
                    Category    = "EventLog"
                    LogName     = $LogName
                    Id          = $e.Id
                    TimeCreated = $e.TimeCreated
                    Level       = $e.LevelDisplayName
                    Provider    = $e.ProviderName
                    Message     = ($e.Message -replace "`r`n", " " -replace "`n", " ").Substring(0, [Math]::Min(500, ($e.Message).Length))
                }
            }
        }
        catch {
            $msg = $_.Exception.Message
            if ($msg -match "No events were found" -or $msg -match "could not be found") {
                Write-TriageLog "No matching events in $LogName for IDs $($Ids -join ','). Audit policy may be disabled." -Level "WARN"
            }
            else {
                Write-TriageLog "Event log query failed ($LogName): $msg" -Level "WARN"
            }
            # Record the failure as a note
            $results += [PSCustomObject]@{
                Category    = "EventLogNote"
                LogName     = $LogName
                Id          = ($Ids -join ",")
                TimeCreated = Get-Date
                Level       = "Note"
                Provider    = "TriageScript"
                Message     = "Query returned no data or failed. Common causes: audit policy not enabling these IDs, log cleared, or insufficient rights."
            }
        }
    }

    Pull-Events -LogName "Security" -Ids $secIds -Max $MaxEvents
    Pull-Events -LogName "System"   -Ids $sysIds -Max $MaxEvents

    return $results
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
$start = Get-Date
Ensure-OutputDir
$script:LogFile = Join-Path $OutputPath ("TriageLog_{0}.txt" -f (Get-Timestamp))

Write-TriageLog "=== Win-Host-Triage starting ==="
Write-TriageLog "Host: $env:COMPUTERNAME | User: $env:USERNAME | Elevated: $(Test-IsElevated)"
Write-TriageLog "Output: $((Resolve-Path $OutputPath).Path)"
Write-TriageLog "Large-file threshold: $LargeFileThresholdMB MB"

# 1. Local admins & users
$admins = Get-LocalAdminsAndUsers
Export-TriageData -Data $admins -Name "LocalAdminsUsers" -Format CSV
Export-TriageData -Data $admins -Name "LocalAdminsUsers" -Format JSON

# 2. Large / recent files
$files = Get-LargeAndRecentFiles -ThresholdMB $LargeFileThresholdMB
Export-TriageData -Data $files -Name "LargeRecentFiles" -Format CSV

# 3. Hidden files (optional)
if ($IncludeHiddenFiles) {
    $hidden = Get-HiddenFilesSample
    Export-TriageData -Data $hidden -Name "HiddenFilesSample" -Format CSV
}

# 4. Persistence
$persist = Get-PersistenceLocations
Export-TriageData -Data $persist -Name "Persistence" -Format CSV
Export-TriageData -Data $persist -Name "Persistence" -Format JSON

# 5. Processes / services / shares / network
$snapshot = Get-ProcessServiceShareSnapshot
Export-TriageData -Data $snapshot -Name "ProcessServiceShareNet" -Format CSV
# Also dump raw netstat/net session as TXT for readability
$rawNet = $snapshot | Where-Object { $_.Category -in @("Netstat","NetSession","NetUse","NetBIOS") }
Export-TriageData -Data $rawNet -Name "NetworkSnapshot" -Format TXT

# 6. Event logs
if (-not $SkipEventLogs) {
    $events = Get-FilteredEventLogs -MaxEvents $EventLogMaxEvents
    Export-TriageData -Data $events -Name "FilteredEvents" -Format CSV
    Export-TriageData -Data $events -Name "FilteredEvents" -Format JSON
}
else {
    Write-TriageLog "Event log collection skipped by operator."
}

# Summary
$duration = (Get-Date) - $start
Write-TriageLog "=== Triage complete in $([math]::Round($duration.TotalSeconds,1)) seconds ==="
Write-TriageLog "Review files under $OutputPath"
Write-TriageLog "Caveats: Event IDs require audit policy; elevation improves coverage; this is read-only triage only."

# Final operator note
$summary = @"
Win-Host-Triage Summary
=======================
Timestamp     : $(Get-Date -Format o)
Computer      : $env:COMPUTERNAME
User          : $env:USERNAME
Elevated      : $(Test-IsElevated)
Duration      : $([math]::Round($duration.TotalSeconds,1)) s
Output folder : $((Resolve-Path $OutputPath).Path)

Collected:
  - Local Administrators & user accounts
  - Large files (>$LargeFileThresholdMB MB) + recent System32 files
  - Run/RunOnce/RunOnceEx + Startup folders
  - Processes, services, shares, sessions, netstat/nbtstat
  $(if (-not $SkipEventLogs) { "- Filtered Event Logs (4688,4697,4698,4657,7034-7040,1001)" } else { "- Event logs skipped" })
  $(if ($IncludeHiddenFiles) { "- Hidden file sample" } else { "" })

IMPORTANT CAVEATS
-----------------
* Read-only: no registry writes, service changes, process kills, or firewall/AV changes.
* Event Log presence depends on audit policy (especially 4688 process creation).
* Without elevation some process paths, services, and Security log access are limited.
* Prefer Sysinternals (Autoruns, Process Explorer, TCPView) for interactive deep dives;
  this script produces portable, timestamped evidence for the case file.
* Rootkit Revealer and similar legacy tools have limited value against modern techniques;
  rely on EDR, ETW, and current Sysinternals instead.
"@

$summaryPath = Join-Path $OutputPath ("TriageSummary_{0}.txt" -f (Get-Timestamp))
$summary | Set-Content -Path $summaryPath -Encoding UTF8
Write-TriageLog "Summary written to $summaryPath"

return $summaryPath
