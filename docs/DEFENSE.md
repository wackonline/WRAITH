# Defense switch

Automatic responses stay off until you arm this computer. Manual actions from the window still ask you first, in every state. Windows Defender is not changed.

PowerShell 5 does not support `&&`. Chain commands with `;`.

These commands are for the install at `C:\Users\<you>\WRAITH\wraith` and its `.venv`.

## Install

```powershell
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\python -m pip install -e .; .\.venv\Scripts\wraith init
```

`init` adds the defense table. It does not reset grants, config, or the vault.

## Three states

| State | What automatic responses do |
| --- | --- |
| DISARMED | Nothing. This is the default. A missing or unreadable state is also disarmed. |
| DRY RUN | Records "would have run" and does not change the computer. |
| ARMED | Runs an action only when its grant, its automatic setting, and the rate limit all allow it, and the target is not refused. |

The window shows DISARMED and DRY RUN in amber, and ARMED (with the time left) in red.

```powershell
.\.venv\Scripts\wraith defense status
```

```powershell
.\.venv\Scripts\wraith defense dryrun
```

```powershell
.\.venv\Scripts\wraith defense disarm
```

Disarm does not ask again. In the window, **Disarm** is one click.

## Arm

A duration is required. The longest timed arm is 24 hours. You must type `ARM` unless you pass `--yes`.

```powershell
.\.venv\Scripts\wraith defense arm --for 2h
```

When the time passes, the next status read or monitor cycle returns to DISARMED and writes that expiry to the audit log.

Arming with no expiry is separate, and it stays on until you disarm:

```powershell
.\.venv\Scripts\wraith defense arm --no-expiry --i-understand
```

## Default policy

| Finding | Suggested action |
| --- | --- |
| A decoy file changed, deleted, or renamed, severity high | `lockdown` |
| A new startup entry whose path is in a `temp`, `tmp`, or `downloads` folder | `holdfile` on that file |
| A process running from a temp or downloads folder, or an unsigned process in a user-writable folder | `closeprogram` for that PID, then `holdfile` on the executable |
| A flagged program makes an outbound connection | `firewallrule` blocking that program's outbound traffic |
| An established connection to a blocklisted address | `firewallrule` blocking that remote IP |
| A program starts listening on a new non-loopback port | `firewallrule` blocking inbound traffic to that program. This one is suggestion-only and does not run while armed unless you set `"auto": true` on that rule |
| A high integrity finding | `lockdown`, suggestion-only. It does not run unless you set `"auto": true` on that rule |

## Process check

`processes` is read-only and off until granted. It lists PID, executable path, creation time, and parent PID. It reports a process once for that PID and creation time.

```powershell
.\.venv\Scripts\wraith module grant processes host:processes; .\.venv\Scripts\wraith module grant processes findings:write
```

| Rule | Where the executable is | Severity |
| --- | --- | --- |
| `temp-or-downloads` | `%TEMP%`, `%LOCALAPPDATA%\Temp`, `%USERPROFILE%\Downloads`, or `Windows\Temp` | medium |
| `unsigned-user` | Under the user profile, `%LOCALAPPDATA%`, `%APPDATA%`, or `%TEMP%`, and the Authenticode signature is not Valid | medium |
| both | Temp or downloads, and unsigned | high |

The signature check is one PowerShell `Get-AuthenticodeSignature` call for new paths only. The result is cached by path, size, and mtime. A file larger than 256 MB is not hashed. The check never closes a program or edits a file.

The allowlist starts empty. Add exact paths, prefixes, or SHA-256 values under `processes.allow` in `config.json`. Matching is case-insensitive. A listed process is not reported.

```json
{
  "processes": {
    "allow": {
      "paths": ["C:\\Tools\\known.exe"],
      "prefixes": ["C:\\Program Files\\Vendor\\"],
      "sha256": ["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]
    }
  }
}
```

## Connections

`connections` is read-only and off until granted. It lists TCP established connections, TCP listeners, and UDP listeners. It does not look up DNS names. Loopback and link-local addresses are ignored.

```powershell
.\.venv\Scripts\wraith module grant connections host:connections; .\.venv\Scripts\wraith module grant connections findings:write
```

| Rule | What it reports | Severity | Automatic response |
| --- | --- | --- | --- |
| `flagged-program` | An established outbound connection from a program the process check already flagged | high | Block that program's outbound traffic, when armed and the gates pass |
| `blocklist` | An established connection to an address in `connections.block.remote` | high | Block that remote IP, when armed and the gates pass |
| `new-listener` | A program starts listening on a port that was not in the baseline | medium | Suggestion only. The first run stores the baseline and reports nothing |

The blocklist and allowlist start empty. Addresses can be a single IP or a CIDR. Private LAN ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and IPv6 `fc00::/7`) are not blocked automatically unless that policy rule sets `"allow_private": true`. The default gateway is never blocked automatically. A manual block can still target it after a second confirmation. Undo deletes only the `WRAITH-` rule.

```json
{
  "connections": {
    "allow": {
      "paths": ["C:\\Program Files\\Browser\\browser.exe"],
      "remote": ["203.0.113.0/24"],
      "ports": [443]
    },
    "block": {
      "remote": ["198.51.100.0/24"]
    }
  }
}
```

The Connections tab shows the last list the check stored: program, remote address, port, and state. It refreshes with the rest of the window, no faster than every 5 seconds.

While disarmed, **Block this address** and **Block this program** ask before adding a firewall rule.

## Two-step response

For a process finding, dry run records both steps: it would close the program, then hold the file. Armed mode asks the program to close without `/F`. It holds the file only if that close finishes and the file's SHA-256 still matches the finding. A failed close, a reused PID, a protected process, or a changed hash skips the hold and records why. Forced close is never automatic.

While disarmed, the Findings tab still offers **Close program** and **Hold this file**. Those ask you first, in every state.

Suggestions stay on the Findings tab in every state. The Auto log tab lists dry-run rows, skipped rows, and automatic runs.

An armed action still needs:

- `wraith module grant actions action:holdfile` (or `firewallrule`, `closeprogram`, `offline`)
- `wraith respond auto enable <action>`
- for `closeprogram` and `offline`, `--i-understand` on that enable command
- the rate limit (300 seconds by default)
- a target that is not on a refusal list (core Windows processes, WRAITH itself, a reused PID, loopback and broadcast addresses, the gateway without a second confirmation, and system paths)

Otherwise the skip reason is stored and nothing is changed. Every automatic run is also a high finding. Where the action can be undone, **Undo** on the Actions tab still works.

```powershell
.\.venv\Scripts\wraith module grant actions action:offline; .\.venv\Scripts\wraith respond auto enable offline --i-understand
```

## Edit the policy

`config.json` in the data directory can replace the rules. Unknown actions and bad parameters are refused, and the previous file is left in place if you save it through WRAITH. A missing `defense` section means the default rules above.

```json
{
  "defense": {
    "rules": [
      {
        "name": "decoy-changed",
        "source": "decoys",
        "severity": "high",
        "match": "decoy changed",
        "action": "offline"
      }
    ]
  }
}
```

`source` is the finding's module. `severity` is info, low, medium, high, or critical. `action` is `holdfile`, `firewallrule`, `closeprogram`, `offline`, or `lockdown`. Add `match` (text in the title or evidence), `change` (`added`, `changed`, or `removed`), or `path_in` (folder names) so the rule is specific.

## Lockdown

Lockdown is one plan on this computer. Windows Defender is not changed. The default state stays DISARMED, so a decoy finding only suggests lockdown until you arm.

`wraith lockdown start` asks you to type `LOCKDOWN` and then needs an administrator. It runs three steps, in this order, and records them under one lockdown id:

1. Close programs that have an open high finding from `processes` or `connections`. This is a normal close, not a forced one. The existing refusal list and the PID-reuse check still apply.
2. Add `WRAITH-` firewall rules for those programs and for every address on the connection blocklist.
3. Turn on offline mode, which disables the adapters that are currently up.

Closing a program needs an administrator only when that program is elevated or running as another user. The firewall step and the offline step need an administrator. If you are not an administrator, the command stops before any step and nothing is changed. If a later step fails, lockdown continues with the next step and the status lists the failure.

`wraith lockdown status` prints whether a lockdown is active, when it started, and which steps ran.

`wraith lockdown restore` undoes the plan in reverse. It turns back on exactly the adapters that lockdown turned off, removes only the `WRAITH-` rules that this lockdown added, and leaves closed programs closed. It lists those programs. The same undo runs from `wraith actions restore-network` when a lockdown is active, so you can recover from an elevated PowerShell window if the dashboard will not open. Running restore again does nothing.

While DISARMED, a decoy finding is a suggestion only. While DRY RUN, WRAITH records the full three-step plan and runs none of it. While ARMED, an automatic lockdown runs only when `offline` is granted, its automatic setting is on (that setting requires `--i-understand`), and no automatic lockdown has started in the last 30 minutes. A skip is recorded with the reason. An automatic lockdown is also a high finding that includes the lockdown id.

```powershell
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith lockdown status
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith lockdown start
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith lockdown restore
```

If the window will not open, open an elevated PowerShell and run the restore command above. `wraith actions restore-network` from that same window does the same undo.

## Undo

Dry-run rows did not change the computer, so they have nothing to undo. An automatic `holdfile`, `firewallrule`, or `offline` can be undone from the Actions tab or, for offline, from PowerShell:

```powershell
.\.venv\Scripts\wraith actions restore-network
```

`closeprogram` cannot be undone. The confirm dialog already says so when you run it yourself.
