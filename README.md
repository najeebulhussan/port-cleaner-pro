# Port Cleaner Pro

**Find which application owns a Windows port before deciding what to close.**

Port Cleaner Pro is a native WinForms utility for developers and IT staff. It reads the local Windows network tables, links each TCP listener or UDP binding to its process, and lets you review a stop without guessing from the port number alone.

[Download v2.3.0](https://github.com/najeebulhussan/port-cleaner-pro/releases/tag/v2.3.0) · [User guide](docs/USER-GUIDE.md) · [Technical guide](docs/TECHNICAL.md) · [MIT license](LICENSE)

![Port Cleaner Pro with one demo app selected across TCP ports 3000 and 5173](docs/images/review-endpoints.png)

*The real Windows interface, populated with fictional example data.*

## Quick start

1. Extract the release ZIP. Launch **Port Cleaner Pro.exe** from the extracted folder. No installer is needed. This release is unsigned; if Windows warns you, verify the source and SHA-256 or build it yourself.
2. Search for the occupied port or process name. Use **Refresh** or **Watch changes** for a new snapshot, and click any column header to sort.
3. Select a row and read the process path and binding. Close the owning application normally if you can.
4. If you must force a stop, select the intended rows and click **Select app endpoints** to reveal all bindings for those processes. Inspect them, then use **Review stop**. **No** is the default. A stop terminates the whole process, not a single socket.

## What it shows

- TCP listeners and UDP bindings, across IPv4 and IPv6. Established TCP sessions are not shown.
- Process name, application label, PID, bind address, scope and available executable metadata.
- A best-effort Node.js project label when a verified local entry script leads to a readable package manifest. This is not a publisher verification.
- Multi-select and selection by process, CSV export, and copying selected endpoints.
- Local triage hints for unusual bindings. **High concern** is not a malware diagnosis; **Low signal** is not a safety guarantee.

## Build and test

Requires Windows with .NET Framework 4.x and its C# compiler. The portable release is intended for Windows 10/11. Build and read-only checks are covered in the [Technical guide](docs/TECHNICAL.md).

```powershell
powershell.exe -NoProfile -File .\Build.ps1
powershell.exe -NoProfile -File .\Test.ps1
```

The test runs synthetic fixtures and a read-only port-table and GUI smoke check. It does **not** start listeners or terminate a process.

## Privacy

The utility uses local Windows APIs and files. It does not send telemetry, run remote scans, or test whether a socket is reachable through your firewall. CSV output may reveal local IP addresses and process details; inspect it before sharing. See [Security and privacy](SECURITY.md).
