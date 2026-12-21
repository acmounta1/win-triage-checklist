# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-21

### Added
- Initial release of `Invoke-WinHostTriage.ps1` — read-only live host triage collector.
- Collection modules:
  - Local Administrators group membership and local user account hygiene.
  - Scoped large-file scan (> configurable MB threshold) and recent System32 files.
  - Optional hidden-file sample via native enumeration.
  - Run / RunOnce / RunOnceEx registry keys (HKLM & HKCU, including Wow6432Node) plus Startup folders.
  - Process, service, SMB share, net session / net use, netstat, and NetBIOS snapshots.
  - Filtered Event Log extraction for Security (4688, 4697, 4698, 4657) and System (7034, 7035, 7036, 7040, 1001) with graceful handling when audit policy is disabled.
- Timestamped CSV / JSON / TXT exports under `TriageOutput/`.
- Operator summary and run log.
- README with workflow guidance, comparison to win-soc-baseline, Sysinternals usage notes, elevation and audit-policy caveats, and OPSEC warnings.
- MIT License (Copyright 2026 Achraf Mountassir).
- `.gitignore` excluding triage output and generated report files.
