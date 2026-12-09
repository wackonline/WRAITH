# Actions and decoys

An action runs only after you grant it and confirm it. It changes this computer's own files or settings. Windows Defender is not changed.

PowerShell 5 does not support `&&`. Chain commands with `;`.

These steps are for the editable install at `C:\Users\<you>\WRAITH\wraith` and its existing `.venv`.

## Upgrade

From that directory, after the new code is in place:

```powershell
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\python -m pip install -e .; .\.venv\Scripts\wraith init
```

`init` adds the action and decoy tables. It does not reset config, grants, or the vault. No new package is required. `cryptography` is still the only dependency.

## Actions

| Action | Needs admin | Undo | What it changes |
| --- | --- | --- | --- |
| `holdfile` | No, for your own files | Moves the file back after a hash check. It will not overwrite a file already at the original path. | Moves one file into `%LOCALAPPDATA%\WRAITH\holding` and adds `.held`. It does not delete it. |
| `firewallrule` | Yes | Deletes that one rule by its `WRAITH-` name. | Adds one outbound Windows Firewall block for one remote address or one program. |
| `closeprogram` | Only when that program is elevated or running as another user | Cannot be undone. The dialog says so. | Asks the program to close with `taskkill` without `/F`. A second confirmation can force it. |
| `offline` | Yes | Turns back on only the adapters this action turned off. | Disables the network adapters that are up. |

## Grant them

Each action stays off until its own grant.

```powershell
.\.venv\Scripts\wraith module grant actions action:holdfile; .\.venv\Scripts\wraith module grant actions action:firewallrule; .\.venv\Scripts\wraith module grant actions action:closeprogram; .\.venv\Scripts\wraith module grant actions action:offline; .\.venv\Scripts\wraith module list
```

The decoy check is separate:

```powershell
.\.venv\Scripts\wraith module grant decoys host:decoys; .\.venv\Scripts\wraith module grant decoys findings:write
```

## Window

```powershell
.\.venv\Scripts\wraith app
```

On the Findings tab, select a finding. **Hold this file**, **Block connection**, and **Close program** appear only when that finding names a file, an address or program, or a PID with its executable path and start time. The dialog says what will happen, whether it can be undone, and whether an administrator is required. Cancel changes nothing.

**Relaunch as admin** asks Windows to show the normal UAC prompt. WRAITH does not elevate by itself. If an action needs an administrator and this window is not elevated, it says so and changes nothing.

**Go offline** asks before it turns adapters off. While offline mode is on, a large **Go back online** button is shown.

The Actions tab lists past actions. **Undo** is available when the action can be undone.

Firewall rules are named `WRAITH-` plus eight letters or digits. WRAITH does not list or delete any other firewall rule. It refuses loopback, unspecified, and broadcast addresses, and it refuses the default gateway unless you confirm that address again.

Closing a program checks that the PID still has the same executable path and start time as the finding. A reused PID is left alone. Core Windows processes and WRAITH itself are refused. A normal close is tried first. If the program is still running, a second dialog offers a forced close and says that cannot be undone.

## If the window will not open

Offline mode can be undone from PowerShell. This turns on only the adapters the last offline action turned off:

```powershell
.\.venv\Scripts\wraith actions restore-network
```

If that says an administrator is required, open an elevated PowerShell and run the same command. It does not need the window.

## Decoy files

A decoy is a small text file with no passwords, keys, or other secrets. You choose the path. The folder must already exist, and the path must not.

```powershell
.\.venv\Scripts\wraith decoy add C:\Users\<you>\Documents\wraith-decoy.txt; .\.venv\Scripts\wraith decoy list
```

After the `decoys` grant above, the monitor reports a high finding when that file is changed, deleted, or renamed. The same unchanged state is not reported again on the next check.

```powershell
.\.venv\Scripts\wraith decoy remove C:\Users\<you>\Documents\wraith-decoy.txt
```

Remove refuses, and deletes nothing, when the file no longer matches the recorded hash.

## Automatic setting

Every automatic setting is off. The rate limit is 300 seconds. Enabling automatic `closeprogram` or `offline` requires `--i-understand`. An automatic run is stored as a high finding. The monitor does not start one by itself.

```powershell
.\.venv\Scripts\wraith respond auto disable holdfile; .\.venv\Scripts\wraith respond auto disable firewallrule; .\.venv\Scripts\wraith respond auto disable closeprogram; .\.venv\Scripts\wraith respond auto disable offline
```

Every run, undo, refusal, and failure is written to the audit log with the related finding id.

```powershell
.\.venv\Scripts\wraith audit verify
```
