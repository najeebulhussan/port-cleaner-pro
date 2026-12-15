# User guide

## A local server says “port already in use”

1. Type the exact port in **Find** and choose TCP or UDP if known. Check each returned address and PID. An IPv4 and IPv6 pair may belong to the same process.
2. Select the row. Check the application label, actual executable, path and PID. A generic process such as Node may be hosting one of several applications. If the project label is unresolved, verify it in the application that started the server rather than guessing.
3. Prefer the app’s normal exit or stop command. Refresh to confirm the binding disappeared.
4. Use **Review stop** only if the app cannot close normally and you accept the risk of losing unsaved work.

## Filters and multi-selection

- Click headings to sort; click again to reverse. **Quick filters** includes 3000 and 5173; **Find** works for other ports.
- **Ctrl+click** toggles individual rows; **Shift+click** selects a range.
- **Select app endpoints** clears active filters and selects every known binding for the chosen PIDs. Review ports that were previously hidden.
- **Watch changes** refreshes the local snapshot approximately every three seconds. Turn it off while reviewing a selection if you want the view to stay still.

## Reading the labels

| Label | Meaning |
| --- | --- |
| Low signal | Local loopback and no obvious warning from these checks. |
| Unverified | Windows did not provide enough information to verify the executable path. |
| Review | For example, the app is bound beyond loopback or runs from Temp or Downloads. |
| High concern | For example, an executable uses a Windows process name outside Windows, or runs from Temp or Downloads and binds beyond loopback. |

A wildcard address uses all applicable interfaces. A non-loopback binding alone does not make an app reachable from the internet; firewall and network configuration still matter.

## Why Stop may be unavailable

Each selected PID must have a known executable and matching process identity, belong to your current non-system session, and have all its current bindings selected. System paths, known Windows process names, this utility itself and shared protocol/port ownership are protected. Review supports up to eight eligible processes per confirmation. If one target is blocked, the dialog identifies it separately from approved targets. Windows can additionally deny access, and a service manager or parent app can reopen a port.

## Safe troubleshooting

- **No row for a port:** Refresh and clear filters. A regular TCP connection, a Windows reserved port, or a listener in another virtual machine or container may not appear as the binding you expect.
- **No executable path:** Windows can hide another process’s metadata. Use the owning application’s usual controls. Don’t assume that elevating privileges is a safe workaround.
- **Port still bound after stop:** Refresh and check the new PID; a supervisor, child process or another owner may have reclaimed it.
- **CSV sharing:** Save a copy and redact local addresses and identifying app details. Do not attach an unredacted scan to an issue.
