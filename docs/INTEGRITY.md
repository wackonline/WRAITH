# Integrity

This check only detects and reports. It does not hide WRAITH, stop you from closing it, or change other software. Windows Defender is not changed. The monitor still starts at login only if you already turned that on. There is no service and no self-restart loop.

PowerShell 5 does not support `&&`. Chain commands with `;`.

## Build and verify

The manifest records SHA-256, size, and mtime for the installed `wraith` package, `config.json`, and the defense policy. It is signed with an HMAC key that stays in the WRAITH home. The key is not written to the audit log or the findings.

```powershell
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith integrity build
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith integrity verify
```

`wraith init` tells you to build the manifest. After a successful upgrade, run:

```powershell
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\python -m pip install -e .; .\.venv\Scripts\wraith integrity build --after-upgrade
```

`--after-upgrade` records an audit entry that says the manifest was rebuilt after `pip install -e .`.

`wraith integrity verify` prints `changed`, `missing`, and `new` files. A manifest whose signature does not match the key is rejected and is not used as the list of files.

## The check

`integrity` is off until you grant it.

```powershell
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith module grant integrity host:integrity; .\.venv\Scripts\wraith module grant integrity findings:write
```

On a monitor cycle, and by default about once an hour, it verifies the manifest, the hash-chained audit log, and `PRAGMA quick_check`. `config.json` key `integrity.every_cycles` is how many monitor cycles pass between checks. With the default one-hour monitor interval, `1` means once an hour. The audit log is checked incrementally since the last full verify, and fully once a day.

| Finding | Severity | What to do |
| --- | --- | --- |
| A WRAITH file, `config.json`, or the policy changed, is missing, or is new | high | Read the path. If you edited it or just upgraded, run `wraith integrity build` or `wraith integrity build --after-upgrade`. If you did not, treat the install as untrusted. |
| The manifest signature does not match | high | Do not trust that manifest. Build a new one only after you know the package is the one you installed. |
| The audit chain is broken | high | Someone changed or deleted an audit row. Export a copy of the database before you keep using it. |
| `PRAGMA quick_check` failed | high | The database file is damaged. Stop the monitor and copy the home directory before you replace it. |
| The manifest is missing | medium | Run `wraith integrity build`. |
| The arm state does not match its audit entry | high | The defense state was changed outside WRAITH. Run `wraith defense status`. Disarm, then arm again, if you still want automatic responses. |

High integrity findings suggest lockdown and do not run it. Set `"auto": true` on the `integrity-suggest` rule if you want an armed WRAITH to run lockdown, and only after the offline grant, its automatic setting, and the 30-minute limit already allow that.

## Monitor health

If the monitor has not finished a cycle in three times its interval, the window shows a warning and `wraith status` reports it. Start it again by signing in, which is what `wraith monitor autostart enable` already does. WRAITH does not add a service or a scheduled task.

```powershell
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\wraith status
```
