# Technical guide

## Build and verification

Run the commands from the repository root in Windows PowerShell:

```powershell
powershell.exe -NoProfile -File .\Build.ps1
powershell.exe -NoProfile -File .\Test.ps1
Get-FileHash -Algorithm SHA256 -LiteralPath '.\Port Cleaner Pro.exe'
```

Build.ps1 finds the 64-bit .NET Framework C# compiler and falls back to the 32-bit installation. It compiles the checked-in WinForms source with framework references only; no NuGet restore, API keys or external services are needed. Architecture and OS combinations beyond the tested Windows environment have not been validated.

Test.ps1 waits for the app's `--self-test` result in a temporary file, checks the exit code and removes the file. Fixtures exercise native port-table decoders, CSV formula escaping, Node.js entry resolution, multi-row selection, batch grouping, protected targets and changed PID/binding checks. The real snapshot/UI smoke check is read-only. There is no automated destructive stop test.

## Data flow

1. `Ports.Scan` obtains the four native TCP/UDP and IPv4/IPv6 tables with Windows IP Helper APIs. TCP is filtered to LISTEN. Invalid buffers and failed reads abort the snapshot rather than supplying a partial list.
2. The app looks up process metadata per PID. For Node in the same session, it can inspect permitted WMI process information to locate an absolute local entry, then read the nearest acceptable package manifest. Relative/inline scripts, reparse paths, unsupported switches and dependency directories may remain unresolved.
3. The UI displays a snapshot. It resolves triage and stop eligibility separately. A stop plan groups rows by PID and checks all current bindings were selected.
4. After confirmation, the stop path pins the process handle, verifies creation time/path/session and rechecks bindings before requesting termination. It checks process exit and samples whether the selected ports remain bound. The recheck reduces races but cannot reserve a socket against another process.

## Repository layout

- `PortCleanerPro.cs`: native table decoding, process metadata, stop planning, UI and self-tests.
- `Build.ps1`, `Test.ps1`: build and read-only verification commands.
- `.github/workflows/windows.yml`: Windows CI for pushes and pull requests.
- `docs/`: workflow, safety and troubleshooting guides.

Please test changes to parsing and stop rules with synthetic fixtures. Do not publish real port snapshots, command lines, account names or paths from your computer.
