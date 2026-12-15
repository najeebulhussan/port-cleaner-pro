# User guide

## Walkthrough: Port 3000 is already in use

### 1. Find and verify the owner

Type **3000** in **Find**, then select a matching row. In this example, both rows belong to **Demo Web App**, running as **node.exe**, PID **9101**. The two loopback addresses (`::1` for IPv6 and `127.0.0.1` for IPv4) are two bindings, not two separate apps. The details pane shows the executable path and, when available, how Port Cleaner identified the project.

![Search for port 3000: two TCP rows show the same fictional Node process](images/find-port.png)

### 2. See what else would be affected

Click **Select app endpoints**. The app clears the filter and highlights every binding for PID 9101. The demo process also owns **TCP 5173** on `0.0.0.0`, so stopping it would affect both ports. If you only meant to free 3000 and still need 5173, leave the process running and reconfigure the app instead.

![Three highlighted bindings reveal that the same demo process owns another port](images/review-endpoints.png)

### 3. Close normally, or review a forced stop

Close the app from its own terminal or window first, then click **Refresh**. If that is not an option, click **Review stop**, read the process list and affected ports, and confirm only if you are willing to end the entire process. **No** is the default. Afterward, refresh and check whether another process has taken the port.

The screenshots use only fictional apps, PIDs and paths. No actual PC scan was captured.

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
