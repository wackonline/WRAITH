# Monitor

The monitor watches this computer and reports. It does not delete files, does not edit the registry, and does not change scheduled tasks. It is a foreground program. It is not a Windows service and it does not need an administrator account.

Checks do nothing until you grant them. Autostart is off until you enable it.

PowerShell 5 does not support `&&`. Chain commands with `;`.

The commands below assume the checkout at `C:\Users\<you>\WRAITH\wraith` and the virtual environment already in that folder. Run them from that directory.

## Upgrade an existing install

Pull the new code, then reinstall the editable package so the `wraith` command picks it up. No new packages are required. `cryptography` is still the only dependency.

```powershell
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\python -m pip install -e .
```

`wraith init` is safe to run again. It applies new tables, including the action and decoy tables, and does not reset config, grants, or the vault.

```powershell
.\.venv\Scripts\wraith init
```

The vault file and existing encrypted backups keep working. You do not type the passphrase for the upgrade.

## Grant the checks

Each check also needs `findings:write`, because a change is stored as a verified finding. Granting only the read permission still denies the module.

```powershell
.\.venv\Scripts\wraith module grant files host:files; .\.venv\Scripts\wraith module grant files findings:write; .\.venv\Scripts\wraith module grant startup host:startup; .\.venv\Scripts\wraith module grant startup findings:write; .\.venv\Scripts\wraith module grant network host:network; .\.venv\Scripts\wraith module grant network findings:write; .\.venv\Scripts\wraith module grant logins host:logins; .\.venv\Scripts\wraith module grant logins findings:write; .\.venv\Scripts\wraith module grant antivirus host:antivirus; .\.venv\Scripts\wraith module grant antivirus findings:write; .\.venv\Scripts\wraith module grant decoys host:decoys; .\.venv\Scripts\wraith module grant decoys findings:write; .\.venv\Scripts\wraith module grant processes host:processes; .\.venv\Scripts\wraith module grant processes findings:write; .\.venv\Scripts\wraith module grant connections host:connections; .\.venv\Scripts\wraith module grant connections findings:write; .\.venv\Scripts\wraith module list
```

## Run and stop

`start` runs in this window until you stop it. Open a second window for `stop`.

```powershell
.\.venv\Scripts\wraith monitor start
```

```powershell
.\.venv\Scripts\wraith monitor stop
```

`stop` writes `monitor.stop` in the data directory. The running process checks for that file about every 2 seconds, so it can take up to 2 seconds to notice, and then it exits. It is not killed with a signal. The first check can finish before the process notices the file. Closing the window also stops it. That path is recorded as an interrupted stop.

`status` shows `monitor_running: yes` while the pid file names a live process. `daemon` stays no.

```powershell
.\.venv\Scripts\wraith status; .\.venv\Scripts\wraith finding list; .\.venv\Scripts\wraith audit verify
```

## What the checks report

The first successful check stores a baseline and writes no findings. Later checks compare against it.

`files`, when `monitor.paths` is empty, hashes:

- your Startup folder (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`)
- the hosts file (`%SYSTEMROOT%\System32\drivers\etc\hosts`)
- the `wraith` package directory (the code that is running)

A directory is one fingerprint per file. `__pycache__` and `.pyc` files are skipped. Symlinks are not followed. A file larger than 32 MiB is recorded by size and mtime instead of being read through. The walk stops after 2000 files. The check does not write to those paths.

`startup` reads, and only reads:

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- your Startup folder and the common Startup folder (`%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\Startup`)
- `schtasks /query /fo csv`

Next-run time and last-run time are ignored, so a task that merely comes due again is not a finding. If a registry key cannot be opened, or `schtasks` fails, the previous entries from that source stay in the baseline. A failed read is not treated as "everything was removed." The baseline keeps a SHA-256 fingerprint, not the file body.

`network` runs `netstat -ano` and `tasklist /fo csv`. It does not use `netstat -b`, which needs an administrator to print executable paths. A listening port is recorded as protocol, local address, and process name. An established connection records the process name only. Remote addresses are not stored. The first check is the baseline. Later checks report a new listening port, and a connection from a process name that was not in the baseline (including processes previously seen only as listeners). A new connection from a process that was already seen is not a finding. PIDs are not part of the baseline, because they change when a program restarts. If either command fails, the previous baseline is kept.

`logins` records only what a normal account can read. See the next section for what needs an administrator and is not queried.

`antivirus` runs this command and no other:

```text
powershell -NoProfile -Command "Get-MpComputerStatus | ConvertTo-Json"
```

It never calls `Set-MpPreference`, `Start-MpScan`, or any other cmdlet that changes Defender. The baseline stores whether real-time protection and the related Defender services are enabled. It does not store signature timestamps. If real-time protection is off on the first check, the summary says so and no finding is written yet. The next check writes one high finding, `real-time protection is off`, and later checks stay quiet until the value changes. A failed read is not treated as protection being off. Turning protection back on is a low finding.

A file change is severity medium. An added or changed startup entry, a new listener, and real-time protection turning off are high. A removal is low. Disposition is `verified`. The same action is an audit event (`finding.add`, and `module.run` for the check). Values that look like tokens are redacted before they are stored.

You can run one check without leaving the monitor up:

```powershell
.\.venv\Scripts\wraith module run files; .\.venv\Scripts\wraith module run startup; .\.venv\Scripts\wraith module run network; .\.venv\Scripts\wraith module run logins; .\.venv\Scripts\wraith module run antivirus
```

## Sign-in checks and what needs an administrator

A standard account on Windows 11 Home cannot read another user's sign-in history. This check does not ask for elevation and does not call anything that would change audit policy.

Collected without administrator rights:

- `query user` shows sessions this account is allowed to see, including the logon time. Idle time is ignored, because it changes while you are away from the keyboard. A new session, or a new logon time on a session you already recorded, is a finding on a later check.
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\LogonUI`, opened with read access only. The values read are `LastLoggedOnSAMUser` and, if that value is absent, `LastLoggedOnUser`. That is the last interactive account Windows showed on the sign-in screen. If Windows refuses the open, the previous value stays in the baseline and nothing is elevated.

Skipped because they need an administrator:

- The Security event log. Successful sign-in is event 4624, a failed sign-in is 4625, logoff is 4634, and an explicit credential use is 4648. `wevtutil qe Security` and `Get-WinEvent -LogName Security` are not run. Failed sign-ins, network sign-ins, and sign-ins that have already ended are in this log, so they are not in WRAITH's baseline.
- `net session`, which lists SMB sessions and requires an administrator.
- `auditpol`, which reads or changes audit policy. It is not run, and logging policy is not changed.

There is no history of past logons beyond the current `query user` table and the one last-user registry value. That is the limit of a normal account.

## Interval and paths

The same interval applies to every granted check: files, startup, network, logins, and antivirus. The default pause between checks is 3600 seconds. Edit `config.json` in the data directory while the monitor is stopped, or between checks (the process reloads the file). An invalid file is left unused for that cycle.

```json
"monitor": {
  "interval_seconds": 3600,
  "paths": []
}
```

`interval_seconds` must be from 60 to 86400. An empty `paths` list means the three defaults above. A non-empty list replaces the defaults. Use one path per string. At most 32 paths. Example, watching only the hosts file:

```json
"monitor": {
  "interval_seconds": 3600,
  "paths": [
    "C:\\Windows\\System32\\drivers\\etc\\hosts"
  ]
}
```

Relative paths are resolved from the portable folder when you are running from one, otherwise from the data directory. Do not put secrets in this file. A value that looks like a token is refused.

## Autostart

Off by default. Enable adds a value named `WRAITH` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`. That is per-user login startup. It does not touch `HKLM` and it does not need an administrator. The command uses `pythonw.exe` when that program sits next to the current interpreter, so login does not open a console window. If `pythonw.exe` is not there, it falls back to the normal interpreter. Disable deletes that value.

```powershell
.\.venv\Scripts\wraith monitor autostart enable
```

```powershell
.\.venv\Scripts\wraith monitor autostart disable
```

The next startup check will report the new `WRAITH` value once, then treat it as part of the baseline. After you move a portable folder, enable autostart again so the login entry points at the new launcher.

`monitor.start`, `monitor.stop`, `monitor.autostart.enable`, and `monitor.autostart.disable` are audit events.

## Portable folder

From the checkout:

```powershell
.\.venv\Scripts\wraith portable make E:\WRAITH
```

The destination must be empty and must not be inside the data directory or the checkout. The folder contains the code, a `data` directory (a snapshot of the current data directory, including `vault.bin` if the vault exists), `.wraith-portable`, `wraith.cmd`, and `wraith.ps1`.

The marker file says `data`, not a drive letter. The launchers set the data directory from their own location. `E:\WRAITH\wraith.cmd` and, after a move, `F:\WRAITH\wraith.cmd` both use the `data` folder beside the launcher.

```powershell
E:\WRAITH\wraith.cmd status; E:\WRAITH\wraith.cmd monitor start
```

PowerShell:

```powershell
E:\WRAITH\wraith.ps1 status
```

`--home` still wins, and so does `WRAITH_HOME` if it is already set. Existing encrypted backups are not rewritten by `portable make`. Verify one the same way as before:

```powershell
.\.venv\Scripts\wraith backup verify --from E:\WRAITH\backups\wraith-backup-YYYYMMDDTHHMMSSZ.tar.enc
```

`python.path` inside the portable folder is the interpreter that created the copy. The data directory does not depend on that path. If that interpreter is gone, the launcher tries `py -3`, then `python`. That interpreter needs `cryptography`, which the upgrade command above installs into the virtual environment.
