# win-triage-checklist

**Live host triage & incident investigation checklist for Windows**  
Companion repository to [win-soc-baseline](https://github.com/) (compliance / hardening baseline).

This project focuses on **read-only, evidence-oriented collection** during active investigations or SOC Level 2 escalation. It does **not** enforce baselines, change configuration, or remediate.

---

## What this is (and is not)

| Aspect                    | win-triage-checklist                          | win-soc-baseline                          |
|---------------------------|-----------------------------------------------|-------------------------------------------|
| Purpose                   | Live triage / DFIR collection                 | Compliance & hardening baseline           |
| System changes            | None (read-only)                              | Configuration checks / recommended fixes  |
| Primary output            | Timestamped CSV / JSON / TXT evidence         | Gap reports / desired-state assessment    |
| When to use               | Suspected compromise, IR, L2 investigation    | Periodic hygiene, audit, onboarding       |

---

## Quick start

```powershell
# From an elevated PowerShell 5.1+ prompt (recommended)
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\Invoke-WinHostTriage.ps1

# Common options
.\Invoke-WinHostTriage.ps1 -LargeFileThresholdMB 10 -IncludeHiddenFiles
.\Invoke-WinHostTriage.ps1 -SkipEventLogs          # if audit policy is known to be off
.\Invoke-WinHostTriage.ps1 -OutputPath "D:\Evidence\Host01"
```

All artifacts land in `.\TriageOutput\` (or the path you specify). A `TriageSummary_*.txt` and `TriageLog_*.txt` are always produced.

---

## What the script collects

1. **Local Administrators & user account hygiene**  
   Equivalent of `lusrmgr.msc` / `net localgroup administrators` + local user enabled/last-logon status.

2. **Large files & recent System32 files**  
   Files > configurable threshold (default 5 MB) under scoped paths (System32, SysWOW64, ProgramData, Temp). Recent files (last 7 days) under System32. Hard caps prevent hangs.

3. **Hidden-file sample** (optional `-IncludeHiddenFiles`)  
   Native `dir /a:h` style enumeration on a few high-value paths with error handling.

4. **Persistence locations**  
   - `HKLM` / `HKCU` Run, RunOnce, RunOnceEx (including Wow6432Node)  
   - All-Users and Current-User Startup folders

5. **Running processes, services, shares, sessions, network snapshot**  
   - Process list (name, PID, path, start time, working set)  
   - Service status & start type  
   - SMB shares (`Get-SmbShare` or `net share`)  
   - `net session`, `net use`  
   - `netstat -ano`, `nbtstat -n`

6. **Filtered Event Log pulls** (graceful when auditing is disabled)  
   - Security: 4688 (process creation), 4697/4698 (service install), 4657 (registry value)  
   - System: 7034/7035/7036/7040 (service control), 1001 (bugcheck / WER)

---

## When to reach for Sysinternals instead

| Goal                              | Prefer                          | Why                                      |
|-----------------------------------|---------------------------------|------------------------------------------|
| Interactive process tree / handles| Process Explorer                | Live view, DLL/handle inspection         |
| Autoruns deep dive                | Autoruns (Sysinternals)         | Far more locations than Run keys alone   |
| Live TCP/UDP endpoints            | TCPView                         | Real-time, process mapping               |
| Disk space visualization          | WinDirStat                      | UI for large-file hunting                |
| Portable evidence package         | **This script**                 | Timestamped, machine-readable, no GUI    |

Run the script first for a consistent evidence baseline, then use Sysinternals for interactive follow-up. Do not replace modern EDR / ETW telemetry with legacy tools.

---

## Important caveats

### Elevation
Many process paths, full service details, and the Security event log require an elevated token. The script detects elevation and continues with reduced coverage when not elevated. Always note the elevation status recorded in the summary.

### Audit policy dependency
The following Event IDs only appear when the corresponding audit policy is enabled:

- 4688 – Process Creation (Audit Process Creation)
- 4697 / 4698 – Service Install
- 4657 – Registry Value Modification
- 7034 / 7035 / 7036 / 7040 – Service Control Manager events
- 1001 – Windows Error Reporting / Bugcheck related

If the script reports “No events were found”, treat it as a possible audit-policy gap, not necessarily a clean host.

### Legacy tools
Tools such as Rootkit Revealer (and similar older rootkit detectors) have significant limitations against modern kernel techniques, living-off-the-land binaries, and in-memory only implants. Prefer:

- Current Sysinternals suite
- EDR / XDR telemetry
- ETW providers and Windows Event Forwarding
- Memory acquisition + volatility-class analysis when deeper inspection is required

### OPSEC & log handling
- The script itself generates process-creation and PowerShell events. Coordinate with the monitoring team if you are operating under stealth constraints.
- Treat `TriageOutput\` as evidence: hash the files, copy to a secure store, and avoid leaving them on the host longer than necessary.
- Never run untrusted scripts from the internet on a potentially compromised host without review.

---

## Safety guarantees

- **No registry writes**
- **No service start/stop**
- **No process termination**
- **No firewall or AV configuration changes**
- Core collection uses only built-in PowerShell 5.1 cmdlets and native commands (`net`, `netstat`, `nbtstat`, `cmd /c dir`)

Optional references (not required): Sysinternals Autoruns / Process Explorer / TCPView, WinDirStat.

---

## Repository layout

```
win-triage-checklist/
├── Invoke-WinHostTriage.ps1   # Main read-only collector
├── README.md
├── CHANGELOG.md
├── LICENSE                    # MIT
└── .gitignore                 # Excludes TriageOutput and report artifacts
```

---

## License

MIT License – Copyright (c) 2026 Achraf Mountassir  
See [LICENSE](LICENSE) for full text.
