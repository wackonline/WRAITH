# Dashboard

A private page for this computer. It listens on `127.0.0.1` only. Each launch picks a new token. A browser on another computer cannot open it, and a request without the token is refused.

The page does not change Windows Defender, does not run checks by itself, and does not fix anything. Start and stop use the same monitor commands as the CLI. Login start stays off until you turn it on.

PowerShell 5 does not support `&&`. Chain commands with `;`.

These steps are for the editable install at `C:\Users\<you>\WRAITH\wraith`.

## Install

From that directory, after you have the new code:

```powershell
cd C:\Users\<you>\WRAITH\wraith; .\.venv\Scripts\python -m pip install -e .; .\.venv\Scripts\wraith init
```

`init` applies any new database migrations. It does not reset config, grants, or the vault. The base install still has one dependency, `cryptography`.

The normal window is Tkinter, which is in the standard library. No new package is required for it.

The rich window is optional. It uses pywebview 6.2.1, a pure-Python wheel that runs on Python 3.13. On Windows, that extra also installed:

- `pythonnet` 3.2.1, whose wheel tag includes CPython 3.13 (`cp311` through `cp315`)
- `clr_loader` 0.3.1, a pure-Python wheel
- `cffi` if the environment does not already have 1.17 or newer (`cffi` 2.1.1 has a `cp313-win_amd64` wheel; this venv may already have `cffi` from `cryptography`)
- `bottle` 0.13.4 and `typing_extensions`, both universal wheels
- `proxy_tools` 0.1.0, which has no wheel, only a small pure-Python source archive

Reinstall that extra only if you want the rich window again:

```powershell
.\.venv\Scripts\python -m pip install -e ".[app]"
```

The rich window needs the Edge WebView2 runtime. WRAITH only reads the runtime files and the EdgeUpdate registry key. It does not install WebView2 and it does not need an administrator. If pywebview is missing, or WebView2 is not found, `wraith app --rich` says so and opens the browser instead.

## Open the dashboard

```powershell
.\.venv\Scripts\wraith app
```

`wraith dashboard` opens the same Tk window. The title is WRAITH. The packaged icon is the window icon and the taskbar icon. Closing the window does not stop the background monitor.

In one measurement, the pywebview window plus WebView2 used about 445 MB. The Tk window is the one to use day to day. The rich window is still there:

```powershell
.\.venv\Scripts\wraith app --rich
```

Force the browser with:

```powershell
.\.venv\Scripts\wraith dashboard --browser
```

The browser and the rich window use `http://127.0.0.1` and a one-time token. The server starts accepting connections before either one opens. The token is not written to the log.

The Tk window and the page show the same things: monitor status, the last check, which checks are granted, findings newest first, Start and Stop, the vault form, the audit log with the chain line, and the login-start switch. The Tk window refreshes every 5 seconds, and when you press Refresh. It does not poll faster than that.

Colors live in one theme module (`wraith/dashboard/theme.py`): an amber BIOS palette on a near-black background, with red kept for real failures, an armed switch, or an active lockdown.

## Memory

Open Task Manager and choose Details. Sort by name.

- The monitor is a `pythonw.exe` whose command line contains `monitor start`. In one measurement, that was about 7 MB.
- The Tk dashboard is the other `pythonw.exe`, started by the shortcut or by `wraith app`. Expect it to stay well under 100 MB.
- `wraith app --rich` adds WebView2 processes. Together those were about 445 MB and left about 660 MB free. Use the Tk window on a low-memory machine.

## Vault passphrase

The CLI prompt now says that typing is hidden. `wraith secret init` was accepting input; the characters just were not shown.

```powershell
.\.venv\Scripts\wraith secret init
```

On the dashboard, type the passphrase in both fields. A new vault must be at least 12 characters, and the two fields must match. If the vault already exists, the same form unlocks it and does not apply the 12-character rule. The passphrase is not written to the page, the log, the database, or the audit detail. A wrong passphrase or a mismatch leaves the vault unchanged.

## Desktop shortcut

This writes `WRAITH Dashboard.lnk` on the Windows desktop through `WScript.Shell`, with the WRAITH icon. If that fails, it writes `WRAITH Dashboard.vbs` instead. Either one starts `pythonw.exe` when it is available, so no console window opens, and runs `wraith dashboard`, which opens the Tk window.

After this update, create the shortcut again so it points at the new window:

```powershell
.\.venv\Scripts\wraith shortcut create
```

## Start the monitor at login

Still off until you enable it. The Run value is per-user. It does not need an administrator. The command prefers `pythonw.exe`, so Windows does not open a console at login.

From PowerShell:

```powershell
.\.venv\Scripts\wraith monitor autostart enable
```

Or use **Turn on login start** on the dashboard. Turn it off with:

```powershell
.\.venv\Scripts\wraith monitor autostart disable
```

The monitor then runs the checks you have granted, on the interval in `config.json` (default 3600 seconds). It does not change files, startup entries, or Defender.

## Actions

The Findings tab lists a finding's suggested action: hold a file, block one address or program, or close one program. Each button asks first, and the dialog says whether it can be undone. **Go offline** asks before it turns adapters off. While that is active, **Go back online** is shown, and `wraith actions restore-network` does the same thing if the window will not open. The steps are in `docs/ACTIONS.md`. **Relaunch as admin** is there for an action that needs an administrator. Holding one of your own files does not. Closing the window still does not stop the monitor.

## Stop

On the dashboard, **Stop monitor** asks the monitor to exit. The same request from PowerShell:

```powershell
.\.venv\Scripts\wraith monitor stop
```
