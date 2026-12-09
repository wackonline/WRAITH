# Self-check

These commands only read. They do not change Windows Defender, a setting, or another computer. They do not run automatic actions, in any arm state. There is no exploit and no payload: a port check opens a TCP connection and closes it.

PowerShell 5 does not support `&&`. Chain commands with `;`.

## Inventory

```powershell
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith selfcheck inventory
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith --json selfcheck inventory
```

The text lists the OS version and build, installed programs, startup entries, listening ports and their programs, local users and groups, shared folders, and enabled optional features. `--json` prints the same facts as JSON.

On a system that is not Windows, the sections say they were not read. That is not a failure of the computer.

## Hardening

```powershell
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith selfcheck hardening
```

Each line is `PASS`, `WARN`, or `FAIL`, then a plain explanation and a manual fix. WRAITH does not apply the fix.

| Check | PASS | WARN or FAIL |
| --- | --- | --- |
| Firewall | On for Domain, Private, and Public | Off for any profile, or a profile was not read |
| SMBv1 | The feature is disabled | The feature is enabled |
| Remote Desktop | Off, or on with Network Level Authentication required | On without Network Level Authentication |
| UAC | On, at the default level or stricter | Off, or set to elevate without asking |
| Device encryption | BitLocker or device encryption is on | Off, or the status was not read. Home editions often have no BitLocker volume |
| Windows Update | The service is running and the last update date is recent | The service is stopped, or the last update is older than 35 days |
| Guest | The Guest account is disabled | The Guest account is enabled |
| Automatic login | Windows asks for a password | Automatic login is on |
| Execution policy | Restricted, AllSigned, or RemoteSigned | Unrestricted is a warning. Bypass is a failure |
| Shares | No file shares (IPC$ is ignored) | A share name is published |
| Listening ports | Listeners are on loopback only | A program listens on another address |
| Windows Defender | Real-time protection is on | It is off, or the status was not read. A failed read does not mean Defender is off. No Defender setting is changed |

## Port check

Register a host before you check it, unless it is loopback. Registration accepts only loopback and private LAN addresses: 10/8, 172.16/12, 192.168/16, and fc00::/7. A public address is refused.

```powershell
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith selfcheck hosts add 192.168.1.20 --label nas
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith selfcheck hosts list
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith selfcheck ports 127.0.0.1
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith selfcheck ports 192.168.1.20 --ports 22,80,445
```

`127.0.0.1` and `::1` can be checked without registration. Any other address must already be registered. At most 1024 ports are checked, and at most 32 connections are open at once. The timeout is short. Open Telnet, SMB, RDP, VNC, or FTP ports include a plain warning. Every run is an audit event with the target and the port count.

## Report

```powershell
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith selfcheck report
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith selfcheck report --html
```

The text report is `selfcheck-report.txt` in the WRAITH home. `--html` also writes `selfcheck-report.html`. The window's Self-check tab shows the text report. Run self-check writes a new one and does not change the computer.
